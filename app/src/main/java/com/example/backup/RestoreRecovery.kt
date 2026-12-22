package com.example.backup

import com.example.domain.vault.EncryptedDocumentRepository
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.nio.charset.StandardCharsets
import java.util.UUID
import kotlinx.coroutines.CancellationException
import org.json.JSONArray
import org.json.JSONObject

/**
 * Durable state machine phases persisted to `.restore_recovery_journal.json` in `vaultRootDir`.
 *
 * Strictly contains opaque identifiers, relative directory/file names, byte sizes, SHA-256
 * checksums, and non-sensitive diagnostic messages — NEVER PINs, passwords, recovery keys,
 * DEKs, OAuth tokens, or plaintext document/profile names.
 */
enum class RestoreJournalState {
    RESTORE_STARTED,
    NEW_DATA_STAGED,
    OLD_DATA_STAGED,
    DATABASE_UPDATED,
    NEW_DATA_VERIFIED,
    RESTORE_COMMITTED,
    ROLLBACK_REQUIRED,
    ROLLBACK_COMPLETED,
    RECOVERY_REQUIRED;

    companion object {
        fun fromStorageKey(raw: String?): RestoreJournalState? =
            entries.firstOrNull { it.name == raw }
    }
}

data class RestoreExpectedFile(
    val fileName: String,
    val sizeBytes: Long,
    val sha256Hex: String
)

data class RestoreJournalEntry(
    val profileId: String,
    val backupId: String,
    val state: RestoreJournalState,
    val destProfileDirName: String,
    val newStageDirName: String,
    val oldRollbackDirName: String? = null,
    val hadExistingDir: Boolean = false,
    val expectedNewFiles: List<RestoreExpectedFile> = emptyList(),
    val expectedOldFiles: List<RestoreExpectedFile> = emptyList(),
    val updatedAtMillis: Long = 0L,
    val detail: String? = null,
    val durabilityUncertain: Boolean = false,
    val expectedOldDocFileNames: List<String>? = null,
    val expectedNewDocFileNames: List<String>? = null,
    val expectedOldCredCount: Int? = null,
    val expectedNewCredCount: Int? = null,
    val expectedOldProfileLastActiveMillis: Long? = null,
    val expectedNewProfileLastActiveMillis: Long? = null,
    val pendingTerminalState: RestoreJournalState? = null
)

data class RestoreRecoveryReport(
    val completedCommits: List<String> = emptyList(),
    val completedRollbacks: List<String> = emptyList(),
    val cleanedStaleEntries: List<String> = emptyList(),
    val unresolved: List<RestoreJournalEntry> = emptyList()
)

/**
 * Filesystem abstraction allowing deterministic failure injection for rename, copy, delete,
 * atomic replacement, and POSIX parent-directory fsync during Milestone 10.1 verification.
 */
interface RestoreFileOps {
    fun renameDirectory(source: File, target: File): Boolean
    fun copyFile(source: File, target: File)
    fun deleteRecursively(target: File): Boolean
    fun atomicReplaceFile(source: File, target: File)
    fun syncDirectory(directory: File)
}

object DefaultRestoreFileOps : RestoreFileOps {
    override fun renameDirectory(source: File, target: File): Boolean =
        source.renameTo(target)

    override fun copyFile(source: File, target: File) {
        source.inputStream().use { input ->
            FileOutputStream(target).use { output ->
                val buffer = ByteArray(BACKUP_STREAM_BUFFER_BYTES)
                while (true) {
                    val read = input.read(buffer)
                    if (read <= 0) break
                    output.write(buffer, 0, read)
                }
                output.flush()
                output.fd.sync()
            }
        }
    }

    override fun deleteRecursively(target: File): Boolean =
        if (!target.exists()) true else target.deleteRecursively()

    override fun atomicReplaceFile(source: File, target: File) {
        EncryptedDocumentRepository.atomicReplaceJournalFile(source, target)
    }

    override fun syncDirectory(directory: File) {
        EncryptedDocumentRepository.syncDirectoryOrThrow(directory)
    }
}

internal object RestoreJournalConstants {
    const val JOURNAL_FILE_NAME = ".restore_recovery_journal.json"
    const val JOURNAL_FILE_PREFIX = ".restore_recovery_journal"
    const val RESTORING_DIR_PREFIX = ".restoring_"
    const val NEW_STAGE_PREFIX = ".restoring_new_"
    const val OLD_ROLLBACK_PREFIX = ".restoring_old_"
    const val FAILED_QUARANTINE_PREFIX = ".restoring_failed_"
    const val JOURNAL_VERSION = 1
}

internal object RestoreJournalCodec {

    fun serialize(entries: List<RestoreJournalEntry>): String {
        val arr = JSONArray()
        entries.forEach { entry ->
            arr.put(
                JSONObject().apply {
                    put("profileId", entry.profileId)
                    put("backupId", entry.backupId)
                    put("state", entry.state.name)
                    put("destProfileDirName", entry.destProfileDirName)
                    put("newStageDirName", entry.newStageDirName)
                    if (!entry.oldRollbackDirName.isNullOrBlank()) {
                        put("oldRollbackDirName", entry.oldRollbackDirName)
                    }
                    put("hadExistingDir", entry.hadExistingDir)
                    put("expectedNewFiles", serializeFiles(entry.expectedNewFiles))
                    put("expectedOldFiles", serializeFiles(entry.expectedOldFiles))
                    put("updatedAtMillis", entry.updatedAtMillis)
                    if (!entry.detail.isNullOrBlank()) {
                        put("detail", entry.detail)
                    }
                    entry.expectedOldDocFileNames?.let { list ->
                        put("expectedOldDocFileNames", JSONArray(list))
                    }
                    entry.expectedNewDocFileNames?.let { list ->
                        put("expectedNewDocFileNames", JSONArray(list))
                    }
                    entry.expectedOldCredCount?.let { put("expectedOldCredCount", it) }
                    entry.expectedNewCredCount?.let { put("expectedNewCredCount", it) }
                    entry.expectedOldProfileLastActiveMillis?.let { put("expectedOldProfileLastActiveMillis", it) }
                    entry.expectedNewProfileLastActiveMillis?.let { put("expectedNewProfileLastActiveMillis", it) }
                    entry.pendingTerminalState?.let { put("pendingTerminalState", it.name) }
                }
            )
        }
        return JSONObject().apply {
            put("version", RestoreJournalConstants.JOURNAL_VERSION)
            put("entries", arr)
        }.toString()
    }

    fun parse(jsonString: String): List<RestoreJournalEntry> {
        val root = JSONObject(jsonString)
        val version = root.getInt("version")
        if (version != RestoreJournalConstants.JOURNAL_VERSION) {
            throw IOException("Unsupported restore recovery journal version: $version")
        }
        val arr = root.getJSONArray("entries")
        return buildList {
            for (i in 0 until arr.length()) {
                val obj = arr.getJSONObject(i)
                val stateRaw = obj.getString("state")
                val state = RestoreJournalState.fromStorageKey(stateRaw)
                    ?: throw IOException("Unknown restore recovery journal state: $stateRaw")
                add(
                    RestoreJournalEntry(
                        profileId = obj.getString("profileId"),
                        backupId = obj.getString("backupId"),
                        state = state,
                        destProfileDirName = obj.getString("destProfileDirName"),
                        newStageDirName = obj.getString("newStageDirName"),
                        oldRollbackDirName = obj.optString("oldRollbackDirName", "").ifBlank { null },
                        hadExistingDir = obj.optBoolean("hadExistingDir", false),
                        expectedNewFiles = parseFiles(obj.optJSONArray("expectedNewFiles")),
                        expectedOldFiles = parseFiles(obj.optJSONArray("expectedOldFiles")),
                        updatedAtMillis = obj.optLong("updatedAtMillis", 0L),
                        detail = obj.optString("detail", "").ifBlank { null },
                        expectedOldDocFileNames = parseStringList(obj.optJSONArray("expectedOldDocFileNames")),
                        expectedNewDocFileNames = parseStringList(obj.optJSONArray("expectedNewDocFileNames")),
                        expectedOldCredCount = if (obj.has("expectedOldCredCount") && !obj.isNull("expectedOldCredCount")) obj.getInt("expectedOldCredCount") else null,
                        expectedNewCredCount = if (obj.has("expectedNewCredCount") && !obj.isNull("expectedNewCredCount")) obj.getInt("expectedNewCredCount") else null,
                        expectedOldProfileLastActiveMillis = if (obj.has("expectedOldProfileLastActiveMillis") && !obj.isNull("expectedOldProfileLastActiveMillis")) obj.getLong("expectedOldProfileLastActiveMillis") else null,
                        expectedNewProfileLastActiveMillis = if (obj.has("expectedNewProfileLastActiveMillis") && !obj.isNull("expectedNewProfileLastActiveMillis")) obj.getLong("expectedNewProfileLastActiveMillis") else null,
                        pendingTerminalState = obj.optString("pendingTerminalState", "")
                            .ifBlank { null }
                            ?.let { RestoreJournalState.fromStorageKey(it) }
                    )
                )
            }
        }
    }

    private fun parseStringList(arr: JSONArray?): List<String>? {
        if (arr == null) return null
        return buildList {
            for (i in 0 until arr.length()) {
                add(arr.getString(i))
            }
        }
    }

    private fun serializeFiles(files: List<RestoreExpectedFile>): JSONArray =
        JSONArray().apply {
            files.forEach { file ->
                put(
                    JSONObject().apply {
                        put("fileName", file.fileName)
                        put("sizeBytes", file.sizeBytes)
                        put("sha256Hex", file.sha256Hex)
                    }
                )
            }
        }

    private fun parseFiles(arr: JSONArray?): List<RestoreExpectedFile> {
        if (arr == null) return emptyList()
        return buildList {
            for (i in 0 until arr.length()) {
                val obj = arr.getJSONObject(i)
                add(
                    RestoreExpectedFile(
                        fileName = obj.getString("fileName"),
                        sizeBytes = obj.getLong("sizeBytes"),
                        sha256Hex = obj.getString("sha256Hex")
                    )
                )
            }
        }
    }
}

/**
 * Atomic, parent-directory-synced persistence manager for `.restore_recovery_journal.json`.
 *
 * Reuses [EncryptedDocumentRepository.atomicReplaceJournalFile] and
 * [EncryptedDocumentRepository.syncDirectoryOrThrow] via [RestoreFileOps].
 */
internal class RestoreJournalStore(
    private val vaultRootDir: File,
    private val fileOps: RestoreFileOps
) {
    val journalFile: File
        get() = File(vaultRootDir, RestoreJournalConstants.JOURNAL_FILE_NAME)

    fun read(): Result<List<RestoreJournalEntry>> {
        val file = journalFile
        if (!file.exists()) {
            return Result.success(emptyList())
        }
        return try {
            val content = file.readText(StandardCharsets.UTF_8)
            Result.success(RestoreJournalCodec.parse(content))
        } catch (ce: CancellationException) {
            throw ce
        } catch (e: Exception) {
            Result.failure(IOException("Restore recovery journal is unreadable or corrupt.", e))
        }
    }

    fun writeEntriesDurably(entries: List<RestoreJournalEntry>): List<RestoreJournalEntry> {
        if (!vaultRootDir.exists() && !vaultRootDir.mkdirs()) {
            throw IOException("Unable to create vault root directory for restore recovery journal.")
        }
        val target = journalFile
        val tmpFile = File(
            vaultRootDir,
            "${RestoreJournalConstants.JOURNAL_FILE_NAME}.${UUID.randomUUID()}.tmp"
        )
        val payload = RestoreJournalCodec.serialize(entries).toByteArray(StandardCharsets.UTF_8)
        var replaced = false
        try {
            FileOutputStream(tmpFile).use { output ->
                output.write(payload)
                output.flush()
                output.fd.sync()
            }
            fileOps.atomicReplaceFile(tmpFile, target)
            replaced = true
            try {
                fileOps.syncDirectory(vaultRootDir)
            } catch (ce: CancellationException) {
                throw ce
            } catch (syncErr: Exception) {
                throw RestoreJournalDurabilityException(
                    "Restore journal replaced, but parent directory fsync failed; durability is uncertain.",
                    syncErr
                )
            }
            return entries
        } catch (ce: CancellationException) {
            throw ce
        } finally {
            if (!replaced && tmpFile.exists()) {
                runCatching { tmpFile.delete() }
            }
        }
    }

    fun deleteJournalDurably() {
        val target = journalFile
        if (!target.exists()) {
            try {
                fileOps.syncDirectory(vaultRootDir)
            } catch (ce: CancellationException) {
                throw ce
            } catch (syncErr: Exception) {
                throw RestoreJournalDurabilityException(
                    "Restore journal is absent, but parent directory fsync failed; durability is uncertain.",
                    syncErr
                )
            }
            return
        }
        if (!target.delete()) {
            throw IOException("Failed to delete restore recovery journal.")
        }
        try {
            fileOps.syncDirectory(vaultRootDir)
        } catch (ce: CancellationException) {
            throw ce
        } catch (syncErr: Exception) {
            throw RestoreJournalDurabilityException(
                "Restore journal deleted, but parent directory fsync failed; durability is uncertain.",
                syncErr
            )
        }
    }
}

internal class RestoreJournalDurabilityException(
    message: String,
    cause: Throwable? = null
) : IOException(message, cause)

internal object RestoreDirectoryVerifier {

    fun isStrictlyInside(parentDir: File, candidate: File): Boolean {
        val parentCanonical = parentDir.canonicalPath
        val prefix = if (parentCanonical.endsWith(File.separator)) parentCanonical else parentCanonical + File.separator
        return candidate.canonicalPath.startsWith(prefix)
    }

    /**
     * Snapshots every regular file directly inside [dir] with exact byte size and SHA-256 hash.
     * Refuses unexpected nested subdirectories so files can never be silently dropped.
     */
    fun snapshotDirectory(dir: File): List<RestoreExpectedFile> {
        if (!dir.exists()) return emptyList()
        if (!dir.isDirectory) {
            throw IOException("Expected directory for restore snapshot: ${dir.name}")
        }
        val children = dir.listFiles()
            ?: throw IOException("Unable to list directory contents for restore snapshot: ${dir.name}")
        return children.sortedBy { it.name }.map { child ->
            if (!child.isFile) {
                throw IOException("Unexpected non-file entry inside vault directory: ${child.name}")
            }
            RestoreExpectedFile(
                fileName = child.name,
                sizeBytes = child.length(),
                sha256Hex = BackupCrypto.sha256Hex(child)
            )
        }
    }

    /**
     * Verifies that [dir] contains the exact set of files in [expected] (no missing files,
     * no extra files, no unexpected subdirectories) with matching byte sizes and SHA-256 hashes.
     */
    fun verifyDirectoryMatchesSnapshot(
        dir: File,
        expected: List<RestoreExpectedFile>
    ): Boolean {
        if (!dir.exists() || !dir.isDirectory) return false
        val children = dir.listFiles() ?: return false
        if (children.size != expected.size) return false
        val expectedByName = expected.associateBy { it.fileName }
        if (expectedByName.size != expected.size) return false
        return children.all { child ->
            if (!child.isFile) return@all false
            val exp = expectedByName[child.name] ?: return@all false
            if (child.length() != exp.sizeBytes) return@all false
            try {
                val actualHash = BackupCrypto.sha256Hex(child)
                BackupCrypto.verifySha256Hex(exp.sha256Hex, actualHash)
            } catch (ce: CancellationException) {
                throw ce
            } catch (_: Exception) {
                false
            }
        }
    }

    /**
     * Copies every expected file from [source] to a brand-new [target] directory and verifies
     * the destination matches [expected] (count, names, byte sizes, and SHA-256 checksums)
     * plus parent-directory fsync. On failure, leaves [source] untouched and attempts to clean
     * up only the incomplete [target] inside [vaultRootDir].
     */
    fun copyDirectoryAndVerify(
        vaultRootDir: File,
        source: File,
        target: File,
        expected: List<RestoreExpectedFile>,
        fileOps: RestoreFileOps,
        preserveTargetIfVerifiedOnSyncError: Boolean = false
    ): Result<Unit> {
        if (!isStrictlyInside(vaultRootDir, target)) {
            return Result.failure(IOException("Target copy path escapes vault root directory."))
        }
        if (target.exists()) {
            return Result.failure(IOException("Target directory already exists; refusing to overwrite unverified data."))
        }
        if (!verifyDirectoryMatchesSnapshot(source, expected)) {
            return Result.failure(IOException("Source directory failed integrity verification before copy."))
        }
        var targetVerified = false
        return try {
            if (!target.mkdirs()) {
                throw IOException("Unable to create target directory: ${target.name}")
            }
            for (exp in expected) {
                val srcFile = File(source, exp.fileName)
                val dstFile = File(target, exp.fileName)
                if (!isStrictlyInside(target, dstFile)) {
                    throw IOException("Copy entry escapes target directory.")
                }
                fileOps.copyFile(srcFile, dstFile)
                if (dstFile.length() != exp.sizeBytes) {
                    throw IOException("Copied file size mismatch for ${exp.fileName}.")
                }
                val copiedSha = BackupCrypto.sha256Hex(dstFile)
                if (!BackupCrypto.verifySha256Hex(exp.sha256Hex, copiedSha)) {
                    throw IOException("Copied file SHA-256 mismatch for ${exp.fileName}.")
                }
            }
            if (!verifyDirectoryMatchesSnapshot(target, expected)) {
                throw IOException("Destination directory failed post-copy snapshot verification.")
            }
            targetVerified = true
            fileOps.syncDirectory(target)
            fileOps.syncDirectory(vaultRootDir)
            Result.success(Unit)
        } catch (ce: CancellationException) {
            throw ce
        } catch (e: Exception) {
            val keepTarget = targetVerified && preserveTargetIfVerifiedOnSyncError
            if (!keepTarget && isStrictlyInside(vaultRootDir, target) && target.exists()) {
                runCatching { fileOps.deleteRecursively(target) }
            }
            Result.failure(e)
        }
    }

    /**
     * Safely rolls back [destProfileDir] from a verified [oldRollbackDir] without ever deleting
     * [oldRollbackDir] until [destProfileDir] is verified intact with every expected file.
     *
     * If [destProfileDir] currently exists, it is quarantined into a temporary sibling directory
     * inside [vaultRootDir] BEFORE moving/copying [oldRollbackDir] back, and the quarantine
     * directory is deleted only after rollback verification succeeds.
     */
    fun restoreRollbackDirectoryVerified(
        vaultRootDir: File,
        oldRollbackDir: File,
        destProfileDir: File,
        expectedOldFiles: List<RestoreExpectedFile>,
        fileOps: RestoreFileOps
    ): Result<Unit> {
        if (!isStrictlyInside(vaultRootDir, oldRollbackDir) || !isStrictlyInside(vaultRootDir, destProfileDir)) {
            return Result.failure(IOException("Rollback path escapes vault root directory."))
        }
        if (!verifyDirectoryMatchesSnapshot(oldRollbackDir, expectedOldFiles)) {
            return Result.failure(IOException("Rollback directory is missing or failed integrity verification."))
        }

        var quarantineDir: File? = null
        try {
            if (destProfileDir.exists()) {
                val qDir = File(
                    vaultRootDir,
                    "${RestoreJournalConstants.FAILED_QUARANTINE_PREFIX}${UUID.randomUUID()}"
                )
                if (!isStrictlyInside(vaultRootDir, qDir)) {
                    throw IOException("Quarantine directory escapes vault root directory.")
                }
                if (!fileOps.renameDirectory(destProfileDir, qDir)) {
                    throw IOException("Unable to move incomplete restored directory out of the way for rollback.")
                }
                quarantineDir = qDir
                fileOps.syncDirectory(vaultRootDir)
            }

            val renamedRollback = fileOps.renameDirectory(oldRollbackDir, destProfileDir)
            if (renamedRollback) {
                if (oldRollbackDir.exists() || !verifyDirectoryMatchesSnapshot(destProfileDir, expectedOldFiles)) {
                    throw IOException("Rollback rename did not produce a verified vault directory.")
                }
                fileOps.syncDirectory(vaultRootDir)
            } else {
                val copyResult = copyDirectoryAndVerify(
                    vaultRootDir = vaultRootDir,
                    source = oldRollbackDir,
                    target = destProfileDir,
                    expected = expectedOldFiles,
                    fileOps = fileOps,
                    preserveTargetIfVerifiedOnSyncError = true
                )
                if (copyResult.isFailure) {
                    throw copyResult.exceptionOrNull()
                        ?: IOException("Rollback copy verification failed.")
                }
                // Rollback target is now verified and synced — remove rollback copy cleanly.
                if (!fileOps.deleteRecursively(oldRollbackDir)) {
                    runCatching { fileOps.syncDirectory(vaultRootDir) }
                    return Result.failure(
                        IOException("Original vault restored and verified, but rollback directory could not be removed.")
                    )
                }
                fileOps.syncDirectory(vaultRootDir)
            }

            // Rollback is verified complete; safe to delete quarantined incomplete new directory.
            if (quarantineDir != null && quarantineDir.exists() && isStrictlyInside(vaultRootDir, quarantineDir)) {
                try {
                    fileOps.deleteRecursively(quarantineDir)
                    fileOps.syncDirectory(vaultRootDir)
                } catch (ce: CancellationException) {
                    throw ce
                } catch (_: Exception) {
                    // Verified original vault is already safely restored at destProfileDir.
                }
            }
            return Result.success(Unit)
        } catch (ce: CancellationException) {
            throw ce
        } catch (e: Exception) {
            return Result.failure(e)
        }
    }
}
