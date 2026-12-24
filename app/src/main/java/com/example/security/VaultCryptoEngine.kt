package com.example.security

import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.EOFException
import java.io.InputStream
import java.io.OutputStream
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.security.SecureRandom
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Standard AES-256-GCM authenticated encryption engine for KeyStack metadata and document streams.
 *
 * - Single-shot envelope (`KSV1`): used for encrypted metadata JSON stored in Room.
 * - Chunked streaming envelope (`KSVF`): used for document files so large PDFs/images encrypt
 *   and decrypt with constant memory while giving EVERY chunk a fresh 12-byte random nonce and
 *   binding chunk index + final flag + profileId + documentId as GCM Associated Data (AAD).
 */
object VaultCryptoEngine {

    const val ENCRYPTION_VERSION: Int = 1
    private const val AES_GCM_TRANSFORMATION = "AES/GCM/NoPadding"
    private const val KEY_LENGTH_BYTES = 32
    private const val NONCE_LENGTH_BYTES = 12
    private const val GCM_TAG_BITS = 128
    private const val DEFAULT_CHUNK_SIZE = 1024 * 1024 // 1 MiB

    private val META_MAGIC = byteArrayOf('K'.code.toByte(), 'S'.code.toByte(), 'V'.code.toByte(), '1'.code.toByte())
    private val FILE_MAGIC = byteArrayOf('K'.code.toByte(), 'S'.code.toByte(), 'V'.code.toByte(), 'F'.code.toByte())

    private val secureRandom = SecureRandom()

    fun generateDataKey(): ByteArray =
        ByteArray(KEY_LENGTH_BYTES).also { secureRandom.nextBytes(it) }

    fun metadataAad(profileId: String, documentId: String): ByteArray =
        "keystack:meta:$profileId:$documentId:v$ENCRYPTION_VERSION".toByteArray(StandardCharsets.UTF_8)

    fun fileChunkAad(profileId: String, documentId: String, chunkIndex: Int, isFinal: Boolean): ByteArray =
        "keystack:file:$profileId:$documentId:v$ENCRYPTION_VERSION:$chunkIndex:${if (isFinal) 1 else 0}"
            .toByteArray(StandardCharsets.UTF_8)

    fun profileKeyAad(profileId: String): ByteArray =
        "keystack:dek:$profileId:v$ENCRYPTION_VERSION".toByteArray(StandardCharsets.UTF_8)

    fun credentialAad(profileId: String, credentialId: String): ByteArray =
        "keystack:cred:$profileId:$credentialId:v$ENCRYPTION_VERSION".toByteArray(StandardCharsets.UTF_8)

    fun profileInfoAad(profileId: String): ByteArray =
        "keystack:profile:$profileId:v$ENCRYPTION_VERSION".toByteArray(StandardCharsets.UTF_8)

    fun encryptBytes(keyBytes: ByteArray, plaintext: ByteArray, associatedData: ByteArray): ByteArray {
        validateKeyLength(keyBytes)
        val nonce = ByteArray(NONCE_LENGTH_BYTES).also { secureRandom.nextBytes(it) }
        val keySpec = SecretKeySpec(keyBytes, "AES")
        val cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, keySpec, GCMParameterSpec(GCM_TAG_BITS, nonce))
        cipher.updateAAD(associatedData)
        val ciphertext = cipher.doFinal(plaintext)

        return ByteBuffer.allocate(META_MAGIC.size + 2 + nonce.size + ciphertext.size)
            .put(META_MAGIC)
            .put(ENCRYPTION_VERSION.toByte())
            .put(nonce.size.toByte())
            .put(nonce)
            .put(ciphertext)
            .array()
    }

    fun decryptBytes(keyBytes: ByteArray, envelope: ByteArray, associatedData: ByteArray): ByteArray {
        validateKeyLength(keyBytes)
        val minHeader = META_MAGIC.size + 2 + NONCE_LENGTH_BYTES + (GCM_TAG_BITS / 8)
        if (envelope.size < minHeader) {
            throw VaultCryptoException("Encrypted metadata is truncated or corrupted.")
        }
        val buffer = ByteBuffer.wrap(envelope)
        val magic = ByteArray(META_MAGIC.size)
        buffer.get(magic)
        if (!magic.contentEquals(META_MAGIC)) {
            throw VaultCryptoException("Unrecognized encrypted metadata header.")
        }
        val version = buffer.get().toInt() and 0xFF
        if (version != ENCRYPTION_VERSION) {
            throw VaultCryptoException("Unsupported encryption version: $version.")
        }
        val nonceLen = buffer.get().toInt() and 0xFF
        if (nonceLen != NONCE_LENGTH_BYTES || buffer.remaining() <= nonceLen) {
            throw VaultCryptoException("Invalid nonce metadata.")
        }
        val nonce = ByteArray(nonceLen)
        buffer.get(nonce)
        val ciphertext = ByteArray(buffer.remaining())
        buffer.get(ciphertext)

        return try {
            val keySpec = SecretKeySpec(keyBytes, "AES")
            val cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, keySpec, GCMParameterSpec(GCM_TAG_BITS, nonce))
            cipher.updateAAD(associatedData)
            cipher.doFinal(ciphertext)
        } catch (e: AEADBadTagException) {
            throw VaultCryptoException("Authentication failed: wrong key or corrupted metadata.", e)
        }
    }

    /**
     * Encrypts an arbitrary [InputStream] into [OutputStream] using chunked AES-256-GCM frames.
     * Returns the total plaintext byte count read and encrypted.
     */
    fun encryptStream(
        keyBytes: ByteArray,
        input: InputStream,
        output: OutputStream,
        profileId: String,
        documentId: String,
        chunkSize: Int = DEFAULT_CHUNK_SIZE
    ): Long {
        validateKeyLength(keyBytes)
        if (chunkSize <= 0 || chunkSize > 16 * 1024 * 1024) {
            throw VaultCryptoException("Invalid encrypted chunk size.")
        }
        val keySpec = SecretKeySpec(keyBytes, "AES")
        val bufferedIn = BufferedInputStream(input)
        val dataOut = DataOutputStream(BufferedOutputStream(output))

        dataOut.write(FILE_MAGIC)
        dataOut.writeByte(ENCRYPTION_VERSION)
        dataOut.writeInt(chunkSize)

        val currentBuffer = ByteArray(chunkSize)
        val nextBuffer = ByteArray(chunkSize)

        return try {
            var currentRead = readFullyUpTo(bufferedIn, currentBuffer)
            if (currentRead == 0) {
                // Empty streams are rejected by caller; never write empty documents.
                throw VaultCryptoException("Selected file is empty.")
            }

            var totalPlaintextBytes = 0L
            var chunkIndex = 0

            while (currentRead > 0) {
                val nextRead = readFullyUpTo(bufferedIn, nextBuffer)
                val isFinal = nextRead <= 0

                val nonce = ByteArray(NONCE_LENGTH_BYTES).also { secureRandom.nextBytes(it) }
                val cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION)
                cipher.init(Cipher.ENCRYPT_MODE, keySpec, GCMParameterSpec(GCM_TAG_BITS, nonce))
                cipher.updateAAD(fileChunkAad(profileId, documentId, chunkIndex, isFinal))
                val ciphertext = cipher.doFinal(currentBuffer, 0, currentRead)

                dataOut.writeByte(if (isFinal) 1 else 0)
                dataOut.writeByte(nonce.size)
                dataOut.write(nonce)
                dataOut.writeInt(ciphertext.size)
                dataOut.write(ciphertext)

                totalPlaintextBytes += currentRead
                chunkIndex++

                if (isFinal) {
                    break
                }
                System.arraycopy(nextBuffer, 0, currentBuffer, 0, nextRead)
                currentRead = nextRead
            }

            dataOut.flush()
            totalPlaintextBytes
        } finally {
            currentBuffer.fill(0)
            nextBuffer.fill(0)
        }
    }

    /**
     * Decrypts a chunked AES-256-GCM file stream into [output], authenticating every chunk
     * and rejecting truncated files or trailing unexpected bytes.
     */
    fun decryptStream(
        keyBytes: ByteArray,
        input: InputStream,
        output: OutputStream,
        profileId: String,
        documentId: String
    ): Long {
        validateKeyLength(keyBytes)
        val keySpec = SecretKeySpec(keyBytes, "AES")
        val dataIn = DataInputStream(BufferedInputStream(input))
        val bufferedOut = BufferedOutputStream(output)

        val magic = ByteArray(FILE_MAGIC.size)
        return try {
            dataIn.readFully(magic)
            if (!magic.contentEquals(FILE_MAGIC)) {
                throw VaultCryptoException("Unrecognized encrypted document header.")
            }
            val version = dataIn.readUnsignedByte()
            if (version != ENCRYPTION_VERSION) {
                throw VaultCryptoException("Unsupported encrypted file version: $version.")
            }
            val chunkSize = dataIn.readInt()
            if (chunkSize <= 0 || chunkSize > 16 * 1024 * 1024) {
                throw VaultCryptoException("Invalid encrypted chunk size.")
            }

            var chunkIndex = 0
            var totalDecrypted = 0L
            var sawFinal = false

            while (!sawFinal) {
                val finalFlag = dataIn.readUnsignedByte()
                if (finalFlag != 0 && finalFlag != 1) {
                    throw VaultCryptoException("Corrupted frame flag in encrypted document.")
                }
                val isFinal = finalFlag == 1
                val nonceLen = dataIn.readUnsignedByte()
                if (nonceLen != NONCE_LENGTH_BYTES) {
                    throw VaultCryptoException("Invalid chunk nonce length.")
                }
                val nonce = ByteArray(nonceLen)
                dataIn.readFully(nonce)
                val cipherLen = dataIn.readInt()
                val maxExpectedCipherLen = chunkSize + (GCM_TAG_BITS / 8)
                if (cipherLen <= (GCM_TAG_BITS / 8) || cipherLen > maxExpectedCipherLen) {
                    throw VaultCryptoException("Invalid encrypted chunk length.")
                }
                val ciphertext = ByteArray(cipherLen)
                dataIn.readFully(ciphertext)

                val plaintext = try {
                    val cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION)
                    cipher.init(Cipher.DECRYPT_MODE, keySpec, GCMParameterSpec(GCM_TAG_BITS, nonce))
                    cipher.updateAAD(fileChunkAad(profileId, documentId, chunkIndex, isFinal))
                    cipher.doFinal(ciphertext)
                } catch (e: AEADBadTagException) {
                    throw VaultCryptoException("Document authentication failed: file may be corrupted or tampered with.", e)
                }

                try {
                    bufferedOut.write(plaintext)
                    totalDecrypted += plaintext.size
                } finally {
                    plaintext.fill(0)
                }
                chunkIndex++
                sawFinal = isFinal
            }

            if (dataIn.read() != -1) {
                throw VaultCryptoException("Unexpected trailing bytes in encrypted document.")
            }

            bufferedOut.flush()
            totalDecrypted
        } catch (e: EOFException) {
            throw VaultCryptoException("Encrypted document appears truncated or corrupted.", e)
        }
    }

    /**
     * Re-encrypts a chunked AES-256-GCM stream from [sourceDocumentId] AAD to [targetDocumentId]
     * AAD using fresh 12-byte random nonces per chunk and constant memory, never writing plaintext
     * to disk and zeroing each chunk buffer immediately after re-encryption.
     */
    fun reencryptStream(
        keyBytes: ByteArray,
        input: InputStream,
        output: OutputStream,
        profileId: String,
        sourceDocumentId: String,
        targetDocumentId: String
    ): Long {
        validateKeyLength(keyBytes)
        val keySpec = SecretKeySpec(keyBytes, "AES")
        val dataIn = DataInputStream(BufferedInputStream(input))
        val dataOut = DataOutputStream(BufferedOutputStream(output))

        val magic = ByteArray(FILE_MAGIC.size)
        return try {
            dataIn.readFully(magic)
            if (!magic.contentEquals(FILE_MAGIC)) {
                throw VaultCryptoException("Unrecognized encrypted document header.")
            }
            val version = dataIn.readUnsignedByte()
            if (version != ENCRYPTION_VERSION) {
                throw VaultCryptoException("Unsupported encrypted file version: $version.")
            }
            val chunkSize = dataIn.readInt()
            if (chunkSize <= 0 || chunkSize > 16 * 1024 * 1024) {
                throw VaultCryptoException("Invalid encrypted chunk size.")
            }

            dataOut.write(FILE_MAGIC)
            dataOut.writeByte(ENCRYPTION_VERSION)
            dataOut.writeInt(chunkSize)

            var chunkIndex = 0
            var totalPlaintextBytes = 0L
            var sawFinal = false

            while (!sawFinal) {
                val finalFlag = dataIn.readUnsignedByte()
                if (finalFlag != 0 && finalFlag != 1) {
                    throw VaultCryptoException("Corrupted frame flag in encrypted document.")
                }
                val isFinal = finalFlag == 1
                val srcNonceLen = dataIn.readUnsignedByte()
                if (srcNonceLen != NONCE_LENGTH_BYTES) {
                    throw VaultCryptoException("Invalid chunk nonce length.")
                }
                val srcNonce = ByteArray(srcNonceLen)
                dataIn.readFully(srcNonce)
                val srcCipherLen = dataIn.readInt()
                val maxExpectedCipherLen = chunkSize + (GCM_TAG_BITS / 8)
                if (srcCipherLen <= (GCM_TAG_BITS / 8) || srcCipherLen > maxExpectedCipherLen) {
                    throw VaultCryptoException("Invalid encrypted chunk length.")
                }
                val srcCiphertext = ByteArray(srcCipherLen)
                dataIn.readFully(srcCiphertext)

                val plaintext = try {
                    val decCipher = Cipher.getInstance(AES_GCM_TRANSFORMATION)
                    decCipher.init(Cipher.DECRYPT_MODE, keySpec, GCMParameterSpec(GCM_TAG_BITS, srcNonce))
                    decCipher.updateAAD(fileChunkAad(profileId, sourceDocumentId, chunkIndex, isFinal))
                    decCipher.doFinal(srcCiphertext)
                } catch (e: AEADBadTagException) {
                    throw VaultCryptoException("Staged draft authentication failed: file may be corrupted or tampered with.", e)
                }

                try {
                    val dstNonce = ByteArray(NONCE_LENGTH_BYTES).also { secureRandom.nextBytes(it) }
                    val encCipher = Cipher.getInstance(AES_GCM_TRANSFORMATION)
                    encCipher.init(Cipher.ENCRYPT_MODE, keySpec, GCMParameterSpec(GCM_TAG_BITS, dstNonce))
                    encCipher.updateAAD(fileChunkAad(profileId, targetDocumentId, chunkIndex, isFinal))
                    val dstCiphertext = encCipher.doFinal(plaintext)

                    dataOut.writeByte(if (isFinal) 1 else 0)
                    dataOut.writeByte(dstNonce.size)
                    dataOut.write(dstNonce)
                    dataOut.writeInt(dstCiphertext.size)
                    dataOut.write(dstCiphertext)
                    totalPlaintextBytes += plaintext.size
                } finally {
                    plaintext.fill(0)
                }

                chunkIndex++
                sawFinal = isFinal
            }

            if (dataIn.read() != -1) {
                throw VaultCryptoException("Unexpected trailing bytes in encrypted draft.")
            }

            dataOut.flush()
            totalPlaintextBytes
        } catch (e: EOFException) {
            throw VaultCryptoException("Encrypted draft appears truncated or corrupted.", e)
        }
    }

    private fun readFullyUpTo(input: InputStream, target: ByteArray): Int {
        var totalRead = 0
        while (totalRead < target.size) {
            val n = input.read(target, totalRead, target.size - totalRead)
            if (n == -1) break
            totalRead += n
        }
        return totalRead
    }

    private fun validateKeyLength(keyBytes: ByteArray) {
        if (keyBytes.size != KEY_LENGTH_BYTES) {
            throw VaultCryptoException("Invalid AES-256 key length.")
        }
    }
}
