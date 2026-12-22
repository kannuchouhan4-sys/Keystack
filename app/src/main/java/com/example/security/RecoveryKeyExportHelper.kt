package com.example.security

import android.content.ContentResolver
import android.net.Uri
import android.os.ParcelFileDescriptor
import android.provider.OpenableColumns
import java.io.FileDescriptor
import java.io.IOException
import java.io.OutputStream
import java.io.SyncFailedException
import java.nio.charset.StandardCharsets
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * Outcome of exporting a plain-text recovery key via Android's Storage Access Framework (SAF).
 *
 * Provider limitations:
 * - Local SAF providers normally expose a seekable [ParcelFileDescriptor] whose
 *   [FileDescriptor.sync] flushes dirty pages to storage.
 * - Cloud, virtual, or piped SAF providers may omit a raw [FileDescriptor], omit
 *   [OpenableColumns.SIZE], refuse read-only preflight inspection, or throw
 *   [UnsupportedOperationException] on sync.
 * - When overwrite is disallowed (`allowOverwriteExisting = false`), this helper inspects the
 *   destination non-destructively BEFORE opening any write handle. If emptiness cannot be
 *   verified, it conservatively returns [RefusedUnverifiedDestination] instead of truncating or
 *   overwriting potential existing recovery material.
 * - When the provider genuinely does not expose a synchronizable descriptor, it returns
 *   [SavedSyncUnsupported] instead of claiming durable storage. Actual sync failures or close
 *   failures return [Failed].
 */
sealed interface RecoveryExportResult {
    data object SavedDurable : RecoveryExportResult
    data object SavedSyncUnsupported : RecoveryExportResult
    data object RefusedExistingFile : RecoveryExportResult
    data object RefusedUnverifiedDestination : RecoveryExportResult
    data class Failed(val safeMessage: String) : RecoveryExportResult
}

internal enum class DestinationPreflightState {
    EMPTY,
    NON_EMPTY,
    UNKNOWN
}

internal enum class RecoveryDescriptorSyncOutcome {
    SYNCED,
    UNSUPPORTED,
    FAILED
}

internal interface RecoveryExportTarget {
    fun openOutputStream(): OutputStream?
    fun syncDescriptor(): RecoveryDescriptorSyncOutcome
    fun close()
}

internal object RecoveryKeyExportHelper {

    internal const val SAFE_EXPORT_FAILURE =
        "Could not finish saving the recovery key file. Do not rely on a partial file; copy it down or choose another location."
    internal const val SAFE_SYNC_FAILURE =
        "Recovery key was written, but storage synchronization failed. Verify the file or save to a different location."
    internal const val SAFE_CLOSE_FAILURE =
        "Recovery key file could not be finalized cleanly. Verify the saved file or choose another location."

    suspend fun exportToUri(
        contentResolver: ContentResolver,
        uri: Uri,
        recoveryKey: String,
        allowOverwriteExisting: Boolean = false
    ): RecoveryExportResult = withContext(Dispatchers.IO) {
        exportWithTargetProvider(
            recoveryKey = recoveryKey,
            allowOverwriteExisting = allowOverwriteExisting,
            preflightInspector = { inspectDestinationNonDestructively(contentResolver, uri) },
            targetProvider = { openSafWriteTarget(contentResolver, uri) }
        )
    }

    internal fun exportWithTargetProvider(
        recoveryKey: String,
        allowOverwriteExisting: Boolean = false,
        preflightInspector: () -> DestinationPreflightState = { DestinationPreflightState.UNKNOWN },
        targetProvider: () -> RecoveryExportTarget?
    ): RecoveryExportResult {
        if (recoveryKey.isBlank()) {
            return RecoveryExportResult.Failed("Recovery key is unavailable. Please regenerate or try again.")
        }
        val payloadBytes = formatPayload(recoveryKey).toByteArray(StandardCharsets.UTF_8)
        return exportWithPayloadBytes(
            payloadBytes = payloadBytes,
            allowOverwriteExisting = allowOverwriteExisting,
            preflightInspector = preflightInspector,
            targetProvider = targetProvider
        )
    }

    /**
     * Core export lifecycle operating on a caller-owned [payloadBytes] array so deterministic
     * unit tests can verify zeroization across every exit path.
     *
     * Lifecycle order:
     * 1. Non-destructive preflight inspection (BEFORE opening any write handle).
     * 2. Open writable target and output stream.
     * 3. Write payload and flush stream.
     * 4. Synchronize descriptor while stream and descriptor are STILL open and valid.
     * 5. Close stream, then close descriptor (both always attempted).
     * 6. Zeroize [payloadBytes] in outermost `finally`.
     */
    internal fun exportWithPayloadBytes(
        payloadBytes: ByteArray,
        allowOverwriteExisting: Boolean = false,
        preflightInspector: () -> DestinationPreflightState,
        targetProvider: () -> RecoveryExportTarget?
    ): RecoveryExportResult {
        var target: RecoveryExportTarget? = null
        var stream: OutputStream? = null
        var primaryError: Throwable? = null
        var streamCloseError: Throwable? = null
        var descriptorCloseError: Throwable? = null
        var syncOutcome = RecoveryDescriptorSyncOutcome.UNSUPPORTED
        var preflightRefusal: RecoveryExportResult? = null
        var earlyFailure: RecoveryExportResult? = null

        try {
            if (payloadBytes.isEmpty()) {
                earlyFailure = RecoveryExportResult.Failed(
                    "Recovery key is unavailable. Please regenerate or try again."
                )
                return earlyFailure
            }

            // 1. Non-destructive preflight check BEFORE opening any write handle.
            if (!allowOverwriteExisting) {
                val state = try {
                    preflightInspector()
                } catch (ce: CancellationException) {
                    primaryError = ce
                    throw ce
                } catch (_: Exception) {
                    DestinationPreflightState.UNKNOWN
                }
                when (state) {
                    DestinationPreflightState.NON_EMPTY -> {
                        preflightRefusal = RecoveryExportResult.RefusedExistingFile
                        return preflightRefusal
                    }
                    DestinationPreflightState.UNKNOWN -> {
                        preflightRefusal = RecoveryExportResult.RefusedUnverifiedDestination
                        return preflightRefusal
                    }
                    DestinationPreflightState.EMPTY -> Unit
                }
            }

            // 2. Open destination for writing only after preflight passes.
            target = targetProvider()
            if (target == null) {
                earlyFailure = RecoveryExportResult.Failed("Could not open the selected destination file.")
                return earlyFailure
            }

            stream = target.openOutputStream()
            if (stream == null) {
                earlyFailure = RecoveryExportResult.Failed("Could not open a writable stream for the selected file.")
                return earlyFailure
            }

            // 3. Write and flush while keeping the stream and underlying descriptor open.
            stream.write(payloadBytes)
            stream.flush()

            // 4. Sync the underlying descriptor BEFORE closing the stream.
            syncOutcome = try {
                target.syncDescriptor()
            } catch (ce: CancellationException) {
                throw ce
            } catch (_: UnsupportedOperationException) {
                RecoveryDescriptorSyncOutcome.UNSUPPORTED
            } catch (_: SyncFailedException) {
                RecoveryDescriptorSyncOutcome.FAILED
            } catch (_: IOException) {
                RecoveryDescriptorSyncOutcome.FAILED
            }
        } catch (ce: CancellationException) {
            primaryError = ce
        } catch (t: Throwable) {
            primaryError = t
        } finally {
            // 5a. Always attempt stream closure after sync attempt.
            if (stream != null) {
                try {
                    stream.close()
                } catch (closeErr: Throwable) {
                    if (primaryError != null) {
                        primaryError.addSuppressed(closeErr)
                    } else {
                        streamCloseError = closeErr
                    }
                }
            }

            // 5b. Always attempt descriptor/target closure.
            if (target != null) {
                try {
                    target.close()
                } catch (closeErr: Throwable) {
                    if (primaryError != null) {
                        primaryError.addSuppressed(closeErr)
                    } else if (streamCloseError != null) {
                        streamCloseError.addSuppressed(closeErr)
                    } else {
                        descriptorCloseError = closeErr
                    }
                }
            }

            // 6. Always zeroize sensitive recovery-key bytes on every exit path.
            payloadBytes.fill(0)
        }

        // Preserve CancellationException across primary, stream-close, and descriptor-close paths.
        if (primaryError is CancellationException) throw primaryError
        if (streamCloseError is CancellationException) throw streamCloseError
        if (descriptorCloseError is CancellationException) throw descriptorCloseError

        if (preflightRefusal != null) return preflightRefusal
        if (earlyFailure != null) {
            return if (streamCloseError != null || descriptorCloseError != null) {
                RecoveryExportResult.Failed(SAFE_CLOSE_FAILURE)
            } else {
                earlyFailure
            }
        }
        if (primaryError != null) {
            return RecoveryExportResult.Failed(SAFE_EXPORT_FAILURE)
        }
        if (streamCloseError != null || descriptorCloseError != null) {
            return RecoveryExportResult.Failed(SAFE_CLOSE_FAILURE)
        }

        return when (syncOutcome) {
            RecoveryDescriptorSyncOutcome.SYNCED -> RecoveryExportResult.SavedDurable
            RecoveryDescriptorSyncOutcome.UNSUPPORTED -> RecoveryExportResult.SavedSyncUnsupported
            RecoveryDescriptorSyncOutcome.FAILED -> RecoveryExportResult.Failed(SAFE_SYNC_FAILURE)
        }
    }

    /**
     * Performs strictly non-destructive inspection of a SAF URI before opening a write handle.
     *
     * Checks:
     * 1. Non-destructive read-only descriptor (`"r"`): checks `statSize` and probes 1 byte.
     * 2. Fallback read-only `openInputStream(uri)`: probes 1 byte for EOF.
     * 3. Metadata query (`OpenableColumns.SIZE`): used as a corroborating check only if read-only
     *    open is unavailable; returns [DestinationPreflightState.UNKNOWN] when emptiness cannot be
     *    reliably confirmed.
     */
    internal fun inspectDestinationNonDestructively(
        contentResolver: ContentResolver,
        uri: Uri
    ): DestinationPreflightState {
        // 1. Try read-only ParcelFileDescriptor (never truncates).
        val readPfdResult = try {
            val pfd = contentResolver.openFileDescriptor(uri, "r")
            if (pfd != null) {
                var streamOwnsPfd = false
                try {
                    val statSize = pfd.statSize
                    if (statSize > 0L) {
                        return DestinationPreflightState.NON_EMPTY
                    }
                    if (pfd.fileDescriptor.valid()) {
                        streamOwnsPfd = true
                        ParcelFileDescriptor.AutoCloseInputStream(pfd).use { input ->
                            val firstByte = input.read()
                            if (firstByte != -1) {
                                DestinationPreflightState.NON_EMPTY
                            } else {
                                DestinationPreflightState.EMPTY
                            }
                        }
                    } else {
                        null
                    }
                } finally {
                    if (!streamOwnsPfd) {
                        pfd.close()
                    }
                }
            } else {
                null
            }
        } catch (ce: CancellationException) {
            throw ce
        } catch (_: Exception) {
            null
        }
        if (readPfdResult != null) {
            return readPfdResult
        }

        // 2. Fallback: non-destructive read-only stream probe.
        val readStreamResult = try {
            contentResolver.openInputStream(uri)?.use { input ->
                val firstByte = input.read()
                if (firstByte != -1) {
                    DestinationPreflightState.NON_EMPTY
                } else {
                    DestinationPreflightState.EMPTY
                }
            }
        } catch (ce: CancellationException) {
            throw ce
        } catch (_: Exception) {
            null
        }
        if (readStreamResult != null) {
            return readStreamResult
        }

        // 3. Metadata query fallback (strictly non-destructive).
        return try {
            contentResolver.query(uri, arrayOf(OpenableColumns.SIZE), null, null, null)?.use { cursor ->
                if (!cursor.moveToFirst()) {
                    return DestinationPreflightState.UNKNOWN
                }
                val sizeIndex = cursor.getColumnIndex(OpenableColumns.SIZE)
                if (sizeIndex < 0 || cursor.isNull(sizeIndex)) {
                    DestinationPreflightState.UNKNOWN
                } else {
                    val reportedSize = cursor.getLong(sizeIndex)
                    when {
                        reportedSize > 0L -> DestinationPreflightState.NON_EMPTY
                        reportedSize == 0L -> DestinationPreflightState.UNKNOWN
                        else -> DestinationPreflightState.UNKNOWN
                    }
                }
            } ?: DestinationPreflightState.UNKNOWN
        } catch (ce: CancellationException) {
            throw ce
        } catch (_: Exception) {
            DestinationPreflightState.UNKNOWN
        }
    }

    private fun openSafWriteTarget(contentResolver: ContentResolver, uri: Uri): RecoveryExportTarget? {
        val pfd: ParcelFileDescriptor? = try {
            contentResolver.openFileDescriptor(uri, "w")
        } catch (ce: CancellationException) {
            throw ce
        } catch (_: Exception) {
            null
        }
        if (pfd != null) {
            return ParcelFdTarget(pfd)
        }
        // Fallback for virtual/cloud SAF providers that do not expose a raw FileDescriptor.
        val stream = contentResolver.openOutputStream(uri) ?: return null
        return StreamOnlyTarget(stream)
    }

    private class ParcelFdTarget(
        private val pfd: ParcelFileDescriptor
    ) : RecoveryExportTarget {
        private var autoCloseStreamCreated = false
        private var streamClosed = false

        override fun openOutputStream(): OutputStream {
            autoCloseStreamCreated = true
            val delegate = ParcelFileDescriptor.AutoCloseOutputStream(pfd)
            return object : OutputStream() {
                override fun write(b: Int) {
                    delegate.write(b)
                }

                override fun write(b: ByteArray, off: Int, len: Int) {
                    delegate.write(b, off, len)
                }

                override fun flush() {
                    delegate.flush()
                }

                override fun close() {
                    try {
                        delegate.close()
                    } finally {
                        streamClosed = true
                    }
                }
            }
        }

        override fun syncDescriptor(): RecoveryDescriptorSyncOutcome {
            val fd: FileDescriptor = pfd.fileDescriptor
            if (!fd.valid()) return RecoveryDescriptorSyncOutcome.UNSUPPORTED
            fd.sync()
            return RecoveryDescriptorSyncOutcome.SYNCED
        }

        override fun close() {
            // AutoCloseOutputStream closes the underlying ParcelFileDescriptor inside stream.close(),
            // avoiding double-close EBADF errors while still guaranteeing closure if stream was not opened.
            if (!autoCloseStreamCreated || !streamClosed) {
                pfd.close()
            }
        }
    }

    private class StreamOnlyTarget(
        private val stream: OutputStream
    ) : RecoveryExportTarget {
        override fun openOutputStream(): OutputStream = stream
        override fun syncDescriptor(): RecoveryDescriptorSyncOutcome =
            RecoveryDescriptorSyncOutcome.UNSUPPORTED

        override fun close() {
            // Closed cleanly via stream.close() during lifecycle step 5a; avoid double-close errors.
        }
    }

    internal fun formatPayload(recoveryKey: String): String = buildString {
        appendLine("KeyStack Offline Recovery Key")
        appendLine("Store this file outside your device (e.g., encrypted drive or printed paper).")
        appendLine("Anyone with this key can decrypt your profile.")
        appendLine()
        appendLine(recoveryKey)
    }
}
