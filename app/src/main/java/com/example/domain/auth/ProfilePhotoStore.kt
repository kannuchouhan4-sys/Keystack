package com.example.domain.auth

import android.content.ContentResolver
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Matrix
import android.media.ExifInterface
import android.net.Uri
import android.util.LruCache
import androidx.core.graphics.scale
import com.example.security.VaultCryptoEngine
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.charset.StandardCharsets
import java.security.MessageDigest

/**
 * Encrypted, app-private per-profile avatar storage.
 *
 * Security & reliability design:
 * - Never depends on expiring Android Photo Picker `content://` URI permissions after selection.
 * - Downsamples large camera/gallery photos (max 384x384), applies EXIF orientation correction,
 *   and re-encodes as compact JPEG before encrypting with the profile's 256-bit DEK via AES-256-GCM.
 * - Uses atomic temp-file writes and dedicated AAD (`keystack:profile_photo:v1:<profileId>`) so
 *   photos are strictly isolated per profile and never leak in plaintext to disk or cache.
 * - Keeps decoded thumbnails in a bounded in-memory [LruCache] cleared immediately on lock/delete.
 */
class ProfilePhotoStore(
    private val photosRootDir: File,
    private val maxDimensionPx: Int = DEFAULT_MAX_DIMENSION_PX,
    private val jpegQuality: Int = DEFAULT_JPEG_QUALITY
) {
    private val memoryCache = LruCache<String, Bitmap>(MAX_CACHED_AVATARS)

    fun savePhotoFromUri(
        contentResolver: ContentResolver,
        profileId: String,
        dekBytes: ByteArray,
        uri: Uri
    ): Result<String> = runCatching {
        requireValidProfileId(profileId)
        val rawBytes = contentResolver.openInputStream(uri)?.use { stream ->
            readBoundedBytes(stream, MAX_SOURCE_IMAGE_BYTES)
        } ?: throw IllegalStateException("Selected photo could not be opened.")
        savePhotoFromBytesInternal(profileId, dekBytes, rawBytes)
    }

    fun savePhotoFromBitmap(
        profileId: String,
        dekBytes: ByteArray,
        bitmap: Bitmap
    ): Result<String> = runCatching {
        requireValidProfileId(profileId)
        val scaled = scaleDownIfNeeded(bitmap, maxDimensionPx)
        val jpegBytes = compressToJpeg(scaled, jpegQuality)
        if (scaled !== bitmap) {
            runCatching { scaled.recycle() }
        }
        encryptAndPersist(profileId, dekBytes, jpegBytes)
    }

    fun savePhotoFromBytes(
        profileId: String,
        dekBytes: ByteArray,
        rawBytes: ByteArray
    ): Result<String> = runCatching {
        requireValidProfileId(profileId)
        savePhotoFromBytesInternal(profileId, dekBytes, rawBytes)
    }

    /**
     * Loads and decrypts the profile avatar thumbnail. Returns null gracefully when absent,
     * unreadable, or tampered so UI falls back to initials or default icon without crashing.
     */
    fun loadDecryptedPhoto(
        profileId: String,
        dekBytes: ByteArray,
        photoMarker: String?
    ): Bitmap? {
        if (!isManagedPhotoMarker(photoMarker) || !SAFE_PROFILE_ID_REGEX.matches(profileId)) {
            return null
        }
        val cacheKey = cacheKey(profileId, photoMarker.orEmpty(), dekBytes)
        synchronized(memoryCache) {
            memoryCache.get(cacheKey)?.takeUnless { it.isRecycled }?.let { return it }
        }
        val file = photoFile(profileId)
        if (!file.exists() || !file.isFile) return null

        val plaintext = try {
            val envelope = file.readBytes()
            VaultCryptoEngine.decryptBytes(
                keyBytes = dekBytes,
                envelope = envelope,
                associatedData = photoAad(profileId)
            )
        } catch (_: Exception) {
            return null
        }

        return try {
            val decoded = decodeDownsampledBitmap(plaintext, maxDimensionPx) ?: return null
            synchronized(memoryCache) {
                memoryCache.put(cacheKey, decoded)
            }
            decoded
        } catch (_: Exception) {
            null
        } finally {
            plaintext.fill(0)
        }
    }

    fun deletePhoto(profileId: String): Boolean {
        if (!SAFE_PROFILE_ID_REGEX.matches(profileId)) return false
        evictProfileFromCache(profileId)
        val file = photoFile(profileId)
        val tmp = tempPhotoFile(profileId)
        val tmpDeleted = !tmp.exists() || tmp.delete()
        val fileDeleted = !file.exists() || file.delete()
        return tmpDeleted && fileDeleted
    }

    fun clearMemoryCache() {
        synchronized(memoryCache) {
            memoryCache.evictAll()
        }
    }

    fun hasEncryptedPhotoFile(profileId: String): Boolean {
        if (!SAFE_PROFILE_ID_REGEX.matches(profileId)) return false
        val file = photoFile(profileId)
        return file.exists() && file.isFile && file.length() > 0L
    }

    private fun savePhotoFromBytesInternal(
        profileId: String,
        dekBytes: ByteArray,
        rawBytes: ByteArray
    ): String {
        if (rawBytes.isEmpty()) {
            throw IllegalArgumentException("Selected photo is empty.")
        }
        val decoded = decodeDownsampledBitmap(rawBytes, maxDimensionPx)
            ?: throw IllegalArgumentException("Selected file is not a valid image.")
        val oriented = applyExifOrientation(decoded, rawBytes)
        val scaled = scaleDownIfNeeded(oriented, maxDimensionPx)
        val jpegBytes = try {
            compressToJpeg(scaled, jpegQuality)
        } finally {
            if (scaled !== oriented && scaled !== decoded) runCatching { scaled.recycle() }
            if (oriented !== decoded) runCatching { oriented.recycle() }
            runCatching { decoded.recycle() }
        }
        return encryptAndPersist(profileId, dekBytes, jpegBytes)
    }

    private fun encryptAndPersist(
        profileId: String,
        dekBytes: ByteArray,
        jpegBytes: ByteArray
    ): String {
        return try {
            if (!photosRootDir.exists() && !photosRootDir.mkdirs()) {
                throw IllegalStateException("Could not create encrypted profile photo directory.")
            }
            val envelope = VaultCryptoEngine.encryptBytes(
                keyBytes = dekBytes,
                plaintext = jpegBytes,
                associatedData = photoAad(profileId)
            )
            val tmpFile = tempPhotoFile(profileId)
            val targetFile = photoFile(profileId)
            tmpFile.outputStream().use { out ->
                out.write(envelope)
                out.fd.sync()
            }
            if (!tmpFile.renameTo(targetFile)) {
                tmpFile.copyTo(targetFile, overwrite = true)
                tmpFile.delete()
            }
            evictProfileFromCache(profileId)
            buildPhotoMarker(profileId, System.currentTimeMillis())
        } finally {
            jpegBytes.fill(0)
        }
    }

    private fun evictProfileFromCache(profileId: String) {
        val prefix = "$profileId|"
        synchronized(memoryCache) {
            val keysToRemove = memoryCache.snapshot().keys.filter { it.startsWith(prefix) }
            keysToRemove.forEach { memoryCache.remove(it) }
        }
    }

    private fun photoFile(profileId: String): File = File(photosRootDir, "$profileId.enc")
    private fun tempPhotoFile(profileId: String): File = File(photosRootDir, "$profileId.enc.tmp")

    private fun cacheKey(profileId: String, marker: String, dekBytes: ByteArray): String =
        "$profileId|$marker|${dekTag(dekBytes)}"

    private fun dekTag(dekBytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(dekBytes)
        return buildString(16) {
            for (i in 0 until 8) {
                val b = digest[i].toInt() and 0xFF
                append(HEX_CHARS[b ushr 4])
                append(HEX_CHARS[b and 0x0F])
            }
        }
    }

    private fun requireValidProfileId(profileId: String) {
        require(SAFE_PROFILE_ID_REGEX.matches(profileId)) { "Invalid profile identifier." }
    }

    companion object {
        const val PROFILE_PHOTOS_DIR = "profile_photos"
        const val PHOTO_MARKER_SCHEME = "keystack-photo://"
        const val DEFAULT_MAX_DIMENSION_PX = 384
        const val DEFAULT_JPEG_QUALITY = 85
        private const val MAX_CACHED_AVATARS = 8
        private const val MAX_SOURCE_IMAGE_BYTES = 16 * 1024 * 1024 // 16 MB safety cap
        private val SAFE_PROFILE_ID_REGEX = Regex("^[A-Za-z0-9_-]{1,64}$")
        private const val HEX_CHARS = "0123456789abcdef"

        fun buildPhotoMarker(profileId: String, versionMillis: Long): String =
            "$PHOTO_MARKER_SCHEME$profileId?v=$versionMillis"

        fun isManagedPhotoMarker(marker: String?): Boolean =
            !marker.isNullOrBlank() && marker.startsWith(PHOTO_MARKER_SCHEME)

        fun photoAad(profileId: String): ByteArray =
            "keystack:profile_photo:v1:$profileId".toByteArray(StandardCharsets.UTF_8)

        /**
         * Computes a power-of-two [BitmapFactory.Options.inSampleSize] so large photos never
         * decode at full multi-megapixel resolution into memory.
         */
        fun computeInSampleSize(
            rawWidth: Int,
            rawHeight: Int,
            reqWidth: Int,
            reqHeight: Int
        ): Int {
            if (rawWidth <= 0 || rawHeight <= 0 || reqWidth <= 0 || reqHeight <= 0) return 1
            var inSampleSize = 1
            if (rawHeight > reqHeight || rawWidth > reqWidth) {
                val halfHeight = rawHeight / 2
                val halfWidth = rawWidth / 2
                while ((halfHeight / inSampleSize) >= reqHeight &&
                    (halfWidth / inSampleSize) >= reqWidth
                ) {
                    inSampleSize *= 2
                }
            }
            return inSampleSize.coerceAtLeast(1)
        }

        fun decodeDownsampledBitmap(bytes: ByteArray, maxDim: Int = DEFAULT_MAX_DIMENSION_PX): Bitmap? {
            val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
            BitmapFactory.decodeByteArray(bytes, 0, bytes.size, bounds)
            if (bounds.outWidth <= 0 || bounds.outHeight <= 0) return null
            val sampleSize = computeInSampleSize(bounds.outWidth, bounds.outHeight, maxDim, maxDim)
            val options = BitmapFactory.Options().apply {
                inSampleSize = sampleSize
                inPreferredConfig = Bitmap.Config.ARGB_8888
            }
            return BitmapFactory.decodeByteArray(bytes, 0, bytes.size, options)
        }

        fun decodeDownsampledUri(
            contentResolver: ContentResolver,
            uri: Uri,
            maxDim: Int = DEFAULT_MAX_DIMENSION_PX
        ): Bitmap? = try {
            val rawBytes = contentResolver.openInputStream(uri)?.use { stream ->
                readBoundedBytes(stream, MAX_SOURCE_IMAGE_BYTES)
            } ?: return null
            val decoded = decodeDownsampledBitmap(rawBytes, maxDim) ?: return null
            val oriented = applyExifOrientation(decoded, rawBytes)
            val scaled = scaleDownIfNeeded(oriented, maxDim)
            if (scaled !== oriented && scaled !== decoded) {
                runCatching { oriented.recycle() }
                runCatching { decoded.recycle() }
            } else if (oriented !== decoded) {
                runCatching { decoded.recycle() }
            }
            scaled
        } catch (_: Exception) {
            null
        }

        private fun readBoundedBytes(input: java.io.InputStream, maxBytes: Int): ByteArray {
            val out = ByteArrayOutputStream()
            val buffer = ByteArray(16 * 1024)
            var total = 0
            while (true) {
                val read = input.read(buffer)
                if (read == -1) break
                total += read
                if (total > maxBytes) {
                    throw IllegalArgumentException("Selected photo is too large (max ${maxBytes / (1024 * 1024)} MB).")
                }
                out.write(buffer, 0, read)
            }
            return out.toByteArray()
        }

        private fun applyExifOrientation(bitmap: Bitmap, imageBytes: ByteArray): Bitmap {
            val orientation = try {
                ByteArrayInputStream(imageBytes).use { stream ->
                    ExifInterface(stream).getAttributeInt(
                        ExifInterface.TAG_ORIENTATION,
                        ExifInterface.ORIENTATION_NORMAL
                    )
                }
            } catch (_: Exception) {
                ExifInterface.ORIENTATION_NORMAL
            }
            val matrix = Matrix()
            when (orientation) {
                ExifInterface.ORIENTATION_ROTATE_90 -> matrix.postRotate(90f)
                ExifInterface.ORIENTATION_ROTATE_180 -> matrix.postRotate(180f)
                ExifInterface.ORIENTATION_ROTATE_270 -> matrix.postRotate(270f)
                ExifInterface.ORIENTATION_FLIP_HORIZONTAL -> matrix.preScale(-1f, 1f)
                ExifInterface.ORIENTATION_FLIP_VERTICAL -> matrix.preScale(1f, -1f)
                ExifInterface.ORIENTATION_TRANSPOSE -> {
                    matrix.postRotate(90f)
                    matrix.preScale(-1f, 1f)
                }
                ExifInterface.ORIENTATION_TRANSVERSE -> {
                    matrix.postRotate(270f)
                    matrix.preScale(-1f, 1f)
                }
                else -> return bitmap
            }
            return try {
                Bitmap.createBitmap(bitmap, 0, 0, bitmap.width, bitmap.height, matrix, true)
            } catch (_: Exception) {
                bitmap
            }
        }

        private fun scaleDownIfNeeded(bitmap: Bitmap, maxDim: Int): Bitmap {
            val w = bitmap.width
            val h = bitmap.height
            if (w <= maxDim && h <= maxDim) return bitmap
            val scale = minOf(maxDim.toFloat() / w.toFloat(), maxDim.toFloat() / h.toFloat())
            val targetW = (w * scale).toInt().coerceAtLeast(1)
            val targetH = (h * scale).toInt().coerceAtLeast(1)
            return bitmap.scale(targetW, targetH)
        }

        private fun compressToJpeg(bitmap: Bitmap, quality: Int): ByteArray {
            val out = ByteArrayOutputStream()
            val ok = bitmap.compress(Bitmap.CompressFormat.JPEG, quality.coerceIn(40, 95), out)
            if (!ok) throw IllegalStateException("Could not encode profile photograph.")
            return out.toByteArray()
        }
    }
}
