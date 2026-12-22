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

    internal const val SAFE_EMPTY_PAYLOAD_FAILURE =
        "Recovery key is unavailable. Please regenerate or try again."
    internal const val SAFE_TARGET_OPEN_FAILURE =
        "Could not open the selected destination file."
    internal const val SAFE_NULL_STREAM_FAILURE =
        "Could not open a writable stream for the selected file."
    internal const val SAFE_NULL_STREAM_AND_CLOSE_FAILURE =
        "Could not open a writable stream for the selected file, and closing the destination descriptor also failed. Choose another location or write the key down."
    internal const val SAFE_EXPORT_FAILURE =
        "Could not finish saving the recovery key file. Do not rely on a partial file; copy it down or choose another location."
    internal const val SAFE_EXPORT_AND_STREAM_CLOSE_FAILURE =
        "Could not finish saving the recovery key file, and closing the output stream also failed. Do not rely on a partial file; copy it down or choose another location."
    internal const val SAFE_EXPORT_AND_DESCRIPTOR_CLOSE_FAILURE =
        "Could not finish saving the recovery key file, and closing the destination descriptor also failed. Do not rely on a partial file; copy it down or choose another location."
    internal const val SAFE_EXPORT_AND_BOTH_CLOSE_FAILURES =
        "Could not finish saving the recovery key file, and closing both the output stream and destination descriptor failed. Do not rely on a partial file; copy it down or choose another location."
    internal const val SAFE_SYNC_FAILURE =
        "Recovery key was written, but storage synchronization failed. Verify the file or save to a different location."
    internal const val SAFE_SYNC_AND_STREAM_CLOSE_FAILURE =
        "Recovery key was written, but storage synchronization failed and closing the output stream also failed. Verify the file or save to a different location."
    internal const val SAFE_SYNC_AND_DESCRIPTOR_CLOSE_FAILURE =
        "Recovery key was written, but storage synchronization failed and closing the destination descriptor also failed. Verify the file or save to a different location."
    internal const val SAFE_SYNC_AND_BOTH_CLOSE_FAILURES =
        "Recovery key was written, but storage synchronization failed and closing both the output stream and destination descriptor failed. Verify the file or save to a different location."
    internal const val SAFE_STREAM_CLOSE_FAILURE =
        "Recovery key file could not be finalized cleanly: closing the output stream failed. Verify the saved file or choose another location."
    internal const val SAFE_DESCRIPTOR_CLOSE_FAILURE =
        "Recovery key file could not be finalized cleanly: closing the destination descriptor failed. Verify the saved file or choose another location."
    internal const val SAFE_BOTH_CLOSE_FAILURES =
        "Recovery key file could not be finalized cleanly: closing the output stream and destination descriptor failed. Verify the saved file or choose another location."

    private sealed interface ProvisionalOutcome {
        data object EmptyPayload : ProvisionalOutcome
        data object RefusedExistingFile : ProvisionalOutcome
        data object RefusedUnverifiedDestination : ProvisionalOutcome
        data object TargetOpenFailed : ProvisionalOutcome
        data object NullOutputStream : ProvisionalOutcome
        data object OperationFailed : ProvisionalOutcome
        data class SyncCompleted(val outcome: RecoveryDescriptorSyncOutcome) : ProvisionalOutcome
    }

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
            return RecoveryExportResult.Failed(SAFE_EMPTY_PAYLOAD_FAILURE)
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
     * Lifecycle order (no early returns inside the resource-management block):
     * 1. Validate payload is non-empty.
     * 2. Non-destructive preflight inspection (BEFORE opening any write handle).
     * 3. Open writable target and output stream.
     * 4. Write payload and flush stream.
     * 5. Synchronize descriptor while stream and descriptor are STILL open and valid.
     * 6. In `finally`, always close stream, then close descriptor, and zeroize [payloadBytes].
     *
     * Outcome precedence (evaluated strictly after cleanup completes):
     * 1. Any [CancellationException] (primary -> stream close -> descriptor close) is rethrown
     *    with any other distinct failure(s) attached via [Throwable.addSuppressed].
     * 2. Provisional outcome combined explicitly with stream-close and descriptor-close failure
     *    flags:
     *    - Earlier failures are never overwritten by cleanup success.
     *    - Cleanup failures are never discarded and always override `SavedDurable` /
     *      `SavedSyncUnsupported`.
     *    - Multiple simultaneous failures (such as null stream + descriptor close, write/flush +
     *      close, sync + close, or stream + descriptor close) return a safe composite message
     *      identifying each failure category without exposing raw exceptions or recovery-key data.
     */
    internal fun exportWithPayloadBytes(
        payloadBytes: ByteArray,
        allowOverwriteExisting: Boolean = false,
        preflightInspector: () -> DestinationPreflightState,
        targetProvider: () -> RecoveryExportTarget?
    ): RecoveryExportResult {
        var target: RecoveryExportTarget? = null
        var stream: OutputStream? = null
        var provisionalOutcome: ProvisionalOutcome = ProvisionalOutcome.OperationFailed
        var primaryError: Throwable? = null
        var streamCloseError: Throwable? = null
        var descriptorCloseError: Throwable? = null

        try {
            if (payloadBytes.isEmpty()) {
                provisionalOutcome = ProvisionalOutcome.EmptyPayload
            } else {
                // 1. Non-destructive preflight check BEFORE opening any write handle.
                val preflightState = if (!allowOverwriteExisting) {
                    try {
                        preflightInspector()
                    } catch (ce: CancellationException) {
                        throw ce
                    } catch (_: Exception) {
                        DestinationPreflightState.UNKNOWN
                    }
                } else {
                    DestinationPreflightState.EMPTY
                }

                when (preflightState) {
                    DestinationPreflightState.NON_EMPTY -> {
                        provisionalOutcome = ProvisionalOutcome.RefusedExistingFile
                    }
                    DestinationPreflightState.UNKNOWN -> {
                        provisionalOutcome = ProvisionalOutcome.RefusedUnverifiedDestination
                    }
                    DestinationPreflightState.EMPTY -> {
                        // 2. Open destination for writing only after preflight passes.
                        target = targetProvider()
                        if (target == null) {
                            provisionalOutcome = ProvisionalOutcome.TargetOpenFailed
                        } else {
                            stream = target.openOutputStream()
                            if (stream == null) {
                                provisionalOutcome = ProvisionalOutcome.NullOutputStream
                            } else {
                                // 3. Write and flush while keeping the stream and underlying descriptor open.
                                stream.write(payloadBytes)
                                stream.flush()

                                // 4. Sync the underlying descriptor BEFORE closing the stream.
                                val syncOutcome = try {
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
                                provisionalOutcome = ProvisionalOutcome.SyncCompleted(syncOutcome)
                            }
                        }
                    }
                }
            }
        } catch (t: Throwable) {
            primaryError = t
            provisionalOutcome = ProvisionalOutcome.OperationFailed
        } finally {
            // 5a. Always attempt stream closure after sync attempt.
            if (stream != null) {
                try {
                    stream.close()
                } catch (closeErr: Throwable) {
                    streamCloseError = closeErr
                }
            }

            // 5b. Always attempt descriptor/target closure.
            if (target != null) {
                try {
                    target.close()
                } catch (closeErr: Throwable) {
                    descriptorCloseError = closeErr
                }
            }

            // 6. Always zeroize sensitive recovery-key bytes on every exit path.
            payloadBytes.fill(0)
        }

        // Preserve CancellationException across primary, stream-close, and descriptor-close paths.
        val cancellationError: CancellationException? =
            (primaryError as? CancellationException)
                ?: (streamCloseError as? CancellationException)
                ?: (descriptorCloseError as? CancellationException)
        if (cancellationError != null) {
            if (primaryError != null && primaryError !== cancellationError) {
                cancellationError.addSuppressed(primaryError)
            }
            if (streamCloseError != null && streamCloseError !== cancellationError) {
                cancellationError.addSuppressed(streamCloseError)
            }
            if (descriptorCloseError != null && descriptorCloseError !== cancellationError) {
                cancellationError.addSuppressed(descriptorCloseError)
            }
            throw cancellationError
        }

        return selectFinalOutcome(
            provisionalOutcome = provisionalOutcome,
            streamCloseFailed = streamCloseError != null,
            descriptorCloseFailed = descriptorCloseError != null
        )
    }

    private fun selectFinalOutcome(
        provisionalOutcome: ProvisionalOutcome,
        streamCloseFailed: Boolean,
        descriptorCloseFailed: Boolean
    ): RecoveryExportResult = when (provisionalOutcome) {
        ProvisionalOutcome.EmptyPayload ->
            RecoveryExportResult.Failed(SAFE_EMPTY_PAYLOAD_FAILURE)

        ProvisionalOutcome.RefusedExistingFile ->
            RecoveryExportResult.RefusedExistingFile

        ProvisionalOutcome.RefusedUnverifiedDestination ->
            RecoveryExportResult.RefusedUnverifiedDestination

        ProvisionalOutcome.TargetOpenFailed ->
            RecoveryExportResult.Failed(SAFE_TARGET_OPEN_FAILURE)

        ProvisionalOutcome.NullOutputStream ->
            if (streamCloseFailed || descriptorCloseFailed) {
                RecoveryExportResult.Failed(SAFE_NULL_STREAM_AND_CLOSE_FAILURE)
            } else {
                RecoveryExportResult.Failed(SAFE_NULL_STREAM_FAILURE)
            }

        ProvisionalOutcome.OperationFailed -> when {
            streamCloseFailed && descriptorCloseFailed ->
                RecoveryExportResult.Failed(SAFE_EXPORT_AND_BOTH_CLOSE_FAILURES)
            streamCloseFailed ->
                RecoveryExportResult.Failed(SAFE_EXPORT_AND_STREAM_CLOSE_FAILURE)
            descriptorCloseFailed ->
                RecoveryExportResult.Failed(SAFE_EXPORT_AND_DESCRIPTOR_CLOSE_FAILURE)
            else ->
                RecoveryExportResult.Failed(SAFE_EXPORT_FAILURE)
        }

        is ProvisionalOutcome.SyncCompleted -> when (provisionalOutcome.outcome) {
            RecoveryDescriptorSyncOutcome.SYNCED -> when {
                streamCloseFailed && descriptorCloseFailed ->
                    RecoveryExportResult.Failed(SAFE_BOTH_CLOSE_FAILURES)
                streamCloseFailed ->
                    RecoveryExportResult.Failed(SAFE_STREAM_CLOSE_FAILURE)
                descriptorCloseFailed ->
                    RecoveryExportResult.Failed(SAFE_DESCRIPTOR_CLOSE_FAILURE)
                else ->
                    RecoveryExportResult.SavedDurable
            }

            RecoveryDescriptorSyncOutcome.UNSUPPORTED -> when {
                streamCloseFailed && descriptorCloseFailed ->
                    RecoveryExportResult.Failed(SAFE_BOTH_CLOSE_FAILURES)
                streamCloseFailed ->
                    RecoveryExportResult.Failed(SAFE_STREAM_CLOSE_FAILURE)
                descriptorCloseFailed ->
                    RecoveryExportResult.Failed(SAFE_DESCRIPTOR_CLOSE_FAILURE)
                else ->
                    RecoveryExportResult.SavedSyncUnsupported
            }

            RecoveryDescriptorSyncOutcome.FAILED -> when {
                streamCloseFailed && descriptorCloseFailed ->
                    RecoveryExportResult.Failed(SAFE_SYNC_AND_BOTH_CLOSE_FAILURES)
                streamCloseFailed ->
                    RecoveryExportResult.Failed(SAFE_SYNC_AND_STREAM_CLOSE_FAILURE)
                descriptorCloseFailed ->
                    RecoveryExportResult.Failed(SAFE_SYNC_AND_DESCRIPTOR_CLOSE_FAILURE)
                else ->
                    RecoveryExportResult.Failed(SAFE_SYNC_FAILURE)
            }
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

    /**
     * Minimal abstraction over Android's [ParcelFileDescriptor] so closure-state transitions can
     * be verified deterministically in JVM unit tests without mocking final framework classes.
     */
    internal interface ParcelFdHandle {
        fun openAutoCloseOutputStream(): OutputStream
        fun syncDescriptor(): RecoveryDescriptorSyncOutcome

        /**
         * Returns `true` only when the underlying descriptor is independently confirmed closed
         * (for example, [FileDescriptor.valid] returns `false`), `false` if it still appears open,
         * or `null` if the platform/provider cannot reliably report closure state.
         */
        fun isDescriptorConfirmedClosed(): Boolean?

        fun closeDescriptor()
    }

    private class RealParcelFdHandle(
        private val pfd: ParcelFileDescriptor
    ) : ParcelFdHandle {
        override fun openAutoCloseOutputStream(): OutputStream =
            ParcelFileDescriptor.AutoCloseOutputStream(pfd)

        override fun syncDescriptor(): RecoveryDescriptorSyncOutcome {
            val fd: FileDescriptor = pfd.fileDescriptor
            if (!fd.valid()) return RecoveryDescriptorSyncOutcome.UNSUPPORTED
            fd.sync()
            return RecoveryDescriptorSyncOutcome.SYNCED
        }

        override fun isDescriptorConfirmedClosed(): Boolean? = try {
            !pfd.fileDescriptor.valid()
        } catch (ce: CancellationException) {
            throw ce
        } catch (_: Throwable) {
            null
        }

        override fun closeDescriptor() {
            pfd.close()
        }
    }

    /**
     * [RecoveryExportTarget] backed by a [ParcelFileDescriptor] / `AutoCloseOutputStream`.
     *
     * Ownership & closure strategy:
     * - Tracks five distinct lifecycle states rather than a single `streamClosed` boolean:
     *   [streamCloseAttempted], [streamCloseSucceeded], [descriptorClosureConfirmed],
     *   [independentDescriptorCloseAttempted], and [descriptorCloseFailed].
     * - After `AutoCloseOutputStream.close()` runs (whether it succeeds or throws), this target
     *   queries [ParcelFdHandle.isDescriptorConfirmedClosed]. It skips calling `pfd.close()` ONLY
     *   when descriptor closure is independently confirmed (`true`).
     * - If stream close failed, or if closure state is `false` (still open) or `null` (cannot be
     *   reliably determined), [close] conservatively attempts an independent `pfd.close()` and
     *   never swallows any thrown failure.
     * - Limitation: on Android providers where `AutoCloseOutputStream.close()` throws without
     *   exposing reliable fd validity status, `isDescriptorConfirmedClosed()` returns `null` and
     *   a conservative independent `pfd.close()` is attempted; any resulting exception is
     *   propagated and combined cleanly with the stream-close failure.
     */
    internal class ParcelFdTarget internal constructor(
        private val handle: ParcelFdHandle
    ) : RecoveryExportTarget {
        constructor(pfd: ParcelFileDescriptor) : this(RealParcelFdHandle(pfd))

        var streamCloseAttempted: Boolean = false
            private set
        var streamCloseSucceeded: Boolean = false
            private set
        var descriptorClosureConfirmed: Boolean = false
            private set
        var independentDescriptorCloseAttempted: Boolean = false
            private set
        var descriptorCloseFailed: Boolean = false
            private set

        override fun openOutputStream(): OutputStream {
            val delegate = handle.openAutoCloseOutputStream()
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
                    streamCloseAttempted = true
                    try {
                        delegate.close()
                        streamCloseSucceeded = true
                    } finally {
                        // Never infer confirmed descriptor closure solely from calling close()
                        // or catching an exception. Confirm independently via the handle.
                        descriptorClosureConfirmed = (handle.isDescriptorConfirmedClosed() == true)
                    }
                }
            }
        }

        override fun syncDescriptor(): RecoveryDescriptorSyncOutcome = handle.syncDescriptor()

        override fun close() {
            if (descriptorClosureConfirmed) {
                return
            }
            if (independentDescriptorCloseAttempted && !descriptorCloseFailed) {
                return
            }
            if (handle.isDescriptorConfirmedClosed() == true) {
                descriptorClosureConfirmed = true
                return
            }
            independentDescriptorCloseAttempted = true
            try {
                handle.closeDescriptor()
                descriptorCloseFailed = false
                if (handle.isDescriptorConfirmedClosed() == true) {
                    descriptorClosureConfirmed = true
                }
            } catch (t: Throwable) {
                descriptorCloseFailed = true
                throw t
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
