package com.example

import android.content.ClipData
import android.content.ContentProvider
import android.content.ContentResolver
import android.content.ContentValues
import android.content.Context
import android.database.Cursor
import android.database.MatrixCursor
import android.net.Uri
import android.os.ParcelFileDescriptor
import android.provider.OpenableColumns
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.example.backup.BackupErrorCategory
import com.example.backup.BackupErrorSanitizer
import com.example.backup.DriveHttpException
import com.example.backup.DriveNetworkException
import com.example.backup.DriveNotFoundException
import com.example.backup.DriveUnauthorizedException
import com.example.backup.RestoreJournalDurabilityException
import com.example.data.local.KeyStackDatabase
import com.example.data.local.ProfileDao
import com.example.domain.auth.BiometricDisableResult
import com.example.domain.auth.LocalUnlockResult
import com.example.domain.auth.ProfileAuthRepository
import com.example.domain.auth.ProfileSecurityMethod
import com.example.domain.auth.RegisteredProfileDetails
import com.example.domain.vault.EncryptedDocumentRepository
import com.example.security.BiometricKeyDeletionResult
import com.example.security.BiometricKeyHelper
import com.example.security.DestinationPreflightState
import com.example.security.JceMasterKeyCipher
import com.example.security.ProfileKeyManager
import com.example.security.RecoveryDescriptorSyncOutcome
import com.example.security.RecoveryExportResult
import com.example.security.RecoveryKeyExportHelper
import com.example.security.RecoveryExportTarget
import com.example.security.SensitiveClipboardHelper
import com.example.security.VaultCryptoException
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileNotFoundException
import java.io.IOException
import java.io.OutputStream
import java.io.SyncFailedException
import java.nio.file.Files
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import javax.crypto.SecretKey
import javax.crypto.spec.SecretKeySpec
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.test.runTest
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner

/**
 * Targeted Milestone 12.1 regression suite verifying:
 * 1. SensitiveClipboardHelper concurrency, generation-guarded expiration, external replacement, and cancellation.
 * 2. BiometricKeyHelper / ProfileAuthRepository Keystore deletion reliability, DB consistency, and PIN fallback.
 * 3. RecoveryKeyExportHelper SAF flush/sync durability, non-overwrite guard, fallback, and cancellation.
 * 4. EncryptedDocumentRepository.installEncryptedFileDurably fallback-copy verification, sync, and preservation.
 * 5. BackupErrorSanitizer redaction of secrets, paths, tokens, stack traces, and raw response bodies.
 */
@RunWith(RobolectricTestRunner::class)
class Milestone121ReliabilityTest {

    @After
    fun tearDown() {
        SensitiveClipboardHelper.resetTestSeams()
        BiometricKeyHelper.resetTestBackend()
    }

    // ---- 1. Clipboard Concurrency ----

    private class FakeClipboardBackend : SensitiveClipboardHelper.ClipboardBackend {
        @Volatile
        var currentLabel: String? = null
        @Volatile
        var currentText: String? = null
        val clearCount = java.util.concurrent.atomic.AtomicInteger(0)

        override fun setPrimaryClip(context: Context, clip: ClipData) {
            currentLabel = clip.description?.label?.toString()
            currentText = clip.getItemAt(0)?.text?.toString()
        }

        override fun getPrimaryClipLabel(context: Context): String? = currentLabel

        override fun clearPrimaryClip(context: Context) {
            clearCount.incrementAndGet()
            currentLabel = null
            currentText = null
        }
    }

    private class ManualScheduler : SensitiveClipboardHelper.ClearScheduler {
        data class Scheduled(val task: Runnable, val cancelled: AtomicBoolean = AtomicBoolean(false))

        val scheduled = CopyOnWriteArrayList<Scheduled>()

        override fun schedule(
            delayMillis: Long,
            task: Runnable
        ): SensitiveClipboardHelper.CancellableTask {
            val entry = Scheduled(task)
            scheduled += entry
            return object : SensitiveClipboardHelper.CancellableTask {
                override fun cancel() {
                    entry.cancelled.set(true)
                }
            }
        }
    }

    @Test
    fun clipboard_twoConsecutiveWrites_cancelsFirstAndExpiresSecond() {
        val ctx = ApplicationProvider.getApplicationContext<Context>()
        val backend = FakeClipboardBackend()
        val scheduler = ManualScheduler()
        SensitiveClipboardHelper.installTestSeams(backend, scheduler)

        SensitiveClipboardHelper.copySensitiveText(ctx, "first-secret", autoClearDelayMillis = 30_000L)
        assertEquals("first-secret", backend.currentText)
        assertEquals(1, scheduler.scheduled.size)

        SensitiveClipboardHelper.copySensitiveText(ctx, "second-secret", autoClearDelayMillis = 30_000L)
        assertEquals("second-secret", backend.currentText)
        assertEquals(2, scheduler.scheduled.size)
        assertTrue("First timer must be cancelled", scheduler.scheduled[0].cancelled.get())
        assertFalse("Second timer must remain active", scheduler.scheduled[1].cancelled.get())

        // Firing the stale first task (even bypassing cancellation flag) must NOT clear second value.
        scheduler.scheduled[0].task.run()
        assertEquals("second-secret", backend.currentText)
        assertEquals(0, backend.clearCount.get())

        // Firing the active second task MUST clear second value.
        scheduler.scheduled[1].task.run()
        assertNull(backend.currentText)
        assertEquals(1, backend.clearCount.get())
    }

    @Test
    fun clipboard_externalReplacement_isPreservedOnExpiration() {
        val ctx = ApplicationProvider.getApplicationContext<Context>()
        val backend = FakeClipboardBackend()
        val scheduler = ManualScheduler()
        SensitiveClipboardHelper.installTestSeams(backend, scheduler)

        SensitiveClipboardHelper.copySensitiveText(ctx, "vault-password", autoClearDelayMillis = 30_000L)
        assertEquals("vault-password", backend.currentText)

        // External app overwrites clipboard with ordinary non-sensitive text.
        backend.currentLabel = "plain_text_from_other_app"
        backend.currentText = "shopping list"

        // Expiration must NOT wipe the external app's clipboard content.
        scheduler.scheduled[0].task.run()
        assertEquals("shopping list", backend.currentText)
        assertEquals(0, backend.clearCount.get())
    }

    @Test
    fun clipboard_cancelPendingClear_cancelsTimerWithoutWipingClipboard() {
        val ctx = ApplicationProvider.getApplicationContext<Context>()
        val backend = FakeClipboardBackend()
        val scheduler = ManualScheduler()
        SensitiveClipboardHelper.installTestSeams(backend, scheduler)

        SensitiveClipboardHelper.copySensitiveText(ctx, "temp-code", autoClearDelayMillis = 30_000L)
        SensitiveClipboardHelper.cancelPendingClear()

        assertTrue(scheduler.scheduled[0].cancelled.get())
        scheduler.scheduled[0].task.run()
        assertEquals("temp-code", backend.currentText)
        assertEquals(0, backend.clearCount.get())
    }

    @Test
    fun clipboard_concurrentCopyAndClear_neverDeadlocksOrCorruptsState() {
        val ctx = ApplicationProvider.getApplicationContext<Context>()
        val backend = FakeClipboardBackend()
        val scheduler = ManualScheduler()
        SensitiveClipboardHelper.installTestSeams(backend, scheduler)

        val pool = Executors.newFixedThreadPool(4)
        val latch = CountDownLatch(4)
        val errors = CopyOnWriteArrayList<Throwable>()

        try {
            repeat(2) { worker ->
                pool.submit {
                    try {
                        repeat(40) { i ->
                            SensitiveClipboardHelper.copySensitiveText(
                                ctx,
                                "secret-$worker-$i",
                                autoClearDelayMillis = 30_000L
                            )
                        }
                    } catch (t: Throwable) {
                        errors += t
                    } finally {
                        latch.countDown()
                    }
                }
            }
            repeat(2) {
                pool.submit {
                    try {
                        repeat(40) {
                            SensitiveClipboardHelper.clearIfLabelMatches(ctx)
                        }
                    } catch (t: Throwable) {
                        errors += t
                    } finally {
                        latch.countDown()
                    }
                }
            }
            assertTrue("Concurrent clipboard operations timed out", latch.await(10, TimeUnit.SECONDS))
            assertTrue("Unexpected concurrency errors: $errors", errors.isEmpty())

            // Final clear of whatever active value remains must succeed cleanly.
            SensitiveClipboardHelper.clearIfLabelMatches(ctx)
            assertNull(backend.currentText)
        } finally {
            pool.shutdownNow()
        }
    }

    // ---- 2. Biometric Keystore Cleanup Reliability ----

    private class FakeKeyStoreBackend : BiometricKeyHelper.BiometricKeyStoreBackend {
        val keys = linkedMapOf<String, SecretKey>()
        var failDeleteWithException = false
        var leaveAliasAfterDelete = false

        override fun containsAlias(alias: String): Boolean = keys.containsKey(alias)

        override fun deleteEntry(alias: String) {
            if (failDeleteWithException) {
                throw SecurityException("RAW_INTERNAL_KEYSTORE_DETAIL_XYZ")
            }
            if (!leaveAliasAfterDelete) {
                keys.remove(alias)
            }
        }

        override fun getSecretKey(alias: String): SecretKey? = keys[alias]

        override fun generateKey(alias: String): SecretKey {
            val key = SecretKeySpec(ByteArray(32) { 1 }, "AES")
            keys[alias] = key
            return key
        }
    }

    @Test
    fun biometricDelete_handlesDeletedMissingFailedAndPostDeleteVerification() {
        val fake = FakeKeyStoreBackend()
        BiometricKeyHelper.installTestBackend(fake)
        val profileId = "profile-bio-1"
        val alias = BiometricKeyHelper.keyAliasForProfile(profileId)

        // Missing key -> AlreadyAbsent
        assertEquals(BiometricKeyDeletionResult.AlreadyAbsent, BiometricKeyHelper.deleteBiometricKey(profileId))

        // Existing key + successful delete -> Deleted
        fake.generateKey(alias)
        assertEquals(BiometricKeyDeletionResult.Deleted, BiometricKeyHelper.deleteBiometricKey(profileId))
        assertFalse(fake.containsAlias(alias))

        // Exception during delete -> Failed with safe message (no raw exception text)
        fake.generateKey(alias)
        fake.failDeleteWithException = true
        val exResult = BiometricKeyHelper.deleteBiometricKey(profileId)
        assertTrue(exResult is BiometricKeyDeletionResult.Failed)
        assertFalse((exResult as BiometricKeyDeletionResult.Failed).safeMessage.contains("RAW_INTERNAL_KEYSTORE_DETAIL_XYZ"))

        // Alias still present after deleteEntry returns -> Failed
        fake.failDeleteWithException = false
        fake.leaveAliasAfterDelete = true
        val stuckResult = BiometricKeyHelper.deleteBiometricKey(profileId)
        assertTrue(stuckResult is BiometricKeyDeletionResult.Failed)
        assertTrue(fake.containsAlias(alias))

        // Once Keystore allows removal, retry succeeds
        fake.leaveAliasAfterDelete = false
        assertEquals(BiometricKeyDeletionResult.Deleted, BiometricKeyHelper.deleteBiometricKey(profileId))
        assertFalse(fake.containsAlias(alias))
    }

    @Test
    fun biometricRepository_neverClearsDbOnKeystoreFailureAndKeepsPinFallback() = runTest {
        val ctx = ApplicationProvider.getApplicationContext<Context>()
        val db = Room.inMemoryDatabaseBuilder(ctx, KeyStackDatabase::class.java)
            .allowMainThreadQueries()
            .build()
        val fakeKs = FakeKeyStoreBackend()
        BiometricKeyHelper.installTestBackend(fakeKs)

        try {
            val masterKey = ByteArray(32) { (it + 3).toByte() }
            val keyManager = ProfileKeyManager(db.profileDao(), JceMasterKeyCipher(masterKey))
            val repo = ProfileAuthRepository(
                profileDao = db.profileDao(),
                keyManager = keyManager,
                pinHardwareKeyCipher = null
            )
            val details = RegisteredProfileDetails(
                firstName = "Alex",
                lastName = "Test",
                email = "alex@example.com",
                countryCode = "+1",
                mobileNumber = "5550100",
                dateOfBirthMillis = null,
                gender = "Other",
                photoUriString = null,
                securityMethod = ProfileSecurityMethod.PIN,
                createdAtMillis = System.currentTimeMillis()
            )
            val reg = repo.registerProfile(details, "123456".toCharArray()).getOrThrow()
            val profileId = reg.profileId
            val alias = BiometricKeyHelper.keyAliasForProfile(profileId)
            fakeKs.generateKey(alias)
            assertTrue(repo.enableBiometricEnvelope(profileId, """{"ver":1,"ivB64":"aXY=","ctB64":"Y3Q="}""").isSuccess)

            // Fail Keystore deletion: DB state must NOT be wiped to pretend deletion succeeded.
            fakeKs.failDeleteWithException = true
            val failedDisable = repo.disableBiometric(profileId)
            assertTrue(failedDisable is BiometricDisableResult.KeystoreCleanupFailed)
            val stillEnabled = db.profileDao().getProfileById(profileId)
            assertNotNull(stillEnabled)
            assertTrue(stillEnabled!!.biometricEnabled)

            // PIN unlock fallback MUST still work cleanly even with biometric cleanup failure.
            keyManager.lockProfile(profileId)
            val pinUnlock = repo.unlockWithSecret(profileId, "123456".toCharArray())
            assertTrue("PIN unlock fallback must remain available", pinUnlock is LocalUnlockResult.Unlocked)

            // Retry after cleanup succeeds -> DB cleared cleanly.
            fakeKs.failDeleteWithException = false
            val okDisable = repo.disableBiometric(profileId)
            assertEquals(BiometricDisableResult.Disabled, okDisable)
            val afterDisable = db.profileDao().getProfileById(profileId)!!
            assertFalse(afterDisable.biometricEnabled)
            assertNull(afterDisable.biometricKeyEnvelopeBase64)
            assertFalse(fakeKs.containsAlias(alias))
        } finally {
            db.close()
        }
    }

    @Test
    fun biometricRepository_reportsDatabaseFailureAfterKeystoreDeletion() = runTest {
        val ctx = ApplicationProvider.getApplicationContext<Context>()
        val db = Room.inMemoryDatabaseBuilder(ctx, KeyStackDatabase::class.java)
            .allowMainThreadQueries()
            .build()
        val fakeKs = FakeKeyStoreBackend()
        BiometricKeyHelper.installTestBackend(fakeKs)

        try {
            val masterKey = ByteArray(32) { (it + 5).toByte() }
            val realDao = db.profileDao()
            var failBioUpdate = false
            val failingDao = object : ProfileDao by realDao {
                override suspend fun updateBiometricState(
                    profileId: String,
                    enabled: Boolean,
                    envelope: String?
                ) {
                    if (failBioUpdate) throw IOException("Simulated DB write failure")
                    realDao.updateBiometricState(profileId, enabled, envelope)
                }
            }
            val repo = ProfileAuthRepository(
                profileDao = failingDao,
                keyManager = ProfileKeyManager(failingDao, JceMasterKeyCipher(masterKey)),
                pinHardwareKeyCipher = null
            )
            val profileId = "bio-db-fail"
            val alias = BiometricKeyHelper.keyAliasForProfile(profileId)
            fakeKs.generateKey(alias)

            failBioUpdate = true
            val enableResult = repo.enableBiometricEnvelope(profileId, "{}")
            assertTrue(enableResult.isFailure)

            val disableResult = repo.disableBiometric(profileId)
            assertTrue(disableResult is BiometricDisableResult.DatabaseUpdateFailed)
            assertFalse("Keystore key must be removed even if DB update fails", fakeKs.containsAlias(alias))
        } finally {
            db.close()
        }
    }

    // ---- 3. Recovery-Key Export Durability & Overwrite Safety (M12.1 / M12.1.1) ----

    private fun newTestPayload(key: String = "AAAA-BBBB-CCCC-DDDD-EEEE-FFFF-GGGG-HHHH"): ByteArray =
        RecoveryKeyExportHelper.formatPayload(key).toByteArray(Charsets.UTF_8)

    private fun assertZeroized(bytes: ByteArray, context: String) {
        assertTrue("Payload buffer was not zeroized on $context", bytes.all { it == 0.toByte() })
    }

    @Test
    fun recoveryKeyExport_syncsDescriptorBeforeStreamClose_andReturnsSavedDurable() {
        val key = "AAAA-BBBB-CCCC-DDDD-EEEE-FFFF-GGGG-HHHH"
        val payload = newTestPayload(key)
        val events = mutableListOf<String>()
        val written = ByteArrayOutputStream()

        val result = RecoveryKeyExportHelper.exportWithPayloadBytes(
            payloadBytes = payload,
            allowOverwriteExisting = false,
            preflightInspector = {
                events.add("preflight")
                DestinationPreflightState.EMPTY
            },
            targetProvider = {
                events.add("openTarget")
                object : RecoveryExportTarget {
                    override fun openOutputStream(): OutputStream {
                        events.add("openStream")
                        return object : OutputStream() {
                            override fun write(b: Int) {
                                written.write(b)
                            }

                            override fun write(b: ByteArray, off: Int, len: Int) {
                                events.add("write")
                                written.write(b, off, len)
                            }

                            override fun flush() {
                                events.add("flush")
                            }

                            override fun close() {
                                events.add("streamClose")
                            }
                        }
                    }

                    override fun syncDescriptor(): RecoveryDescriptorSyncOutcome {
                        events.add("sync")
                        assertFalse("Descriptor sync must happen before stream close", "streamClose" in events)
                        return RecoveryDescriptorSyncOutcome.SYNCED
                    }

                    override fun close() {
                        events.add("targetClose")
                    }
                }
            }
        )

        assertEquals(RecoveryExportResult.SavedDurable, result)
        assertEquals(
            listOf("preflight", "openTarget", "openStream", "write", "flush", "sync", "streamClose", "targetClose"),
            events
        )
        assertTrue(written.toString("UTF-8").contains(key))
        assertZeroized(payload, "SavedDurable")
    }

    @Test
    fun recoveryKeyExport_unsupportedSyncReturnsSavedSyncUnsupported() {
        val outcomes = listOf<() -> RecoveryDescriptorSyncOutcome>(
            { RecoveryDescriptorSyncOutcome.UNSUPPORTED },
            { throw UnsupportedOperationException("No raw descriptor") }
        )

        for (syncBehavior in outcomes) {
            val payload = newTestPayload()
            val events = mutableListOf<String>()
            val result = RecoveryKeyExportHelper.exportWithPayloadBytes(
                payloadBytes = payload,
                preflightInspector = { DestinationPreflightState.EMPTY },
                targetProvider = {
                    object : RecoveryExportTarget {
                        override fun openOutputStream(): OutputStream = object : OutputStream() {
                            override fun write(b: Int) = Unit
                            override fun close() {
                                events.add("streamClose")
                            }
                        }

                        override fun syncDescriptor(): RecoveryDescriptorSyncOutcome {
                            events.add("sync")
                            return syncBehavior()
                        }

                        override fun close() {
                            events.add("targetClose")
                        }
                    }
                }
            )
            assertEquals(RecoveryExportResult.SavedSyncUnsupported, result)
            assertEquals(listOf("sync", "streamClose", "targetClose"), events)
            assertZeroized(payload, "SavedSyncUnsupported")
        }
    }

    @Test
    fun recoveryKeyExport_failedSyncNeverReturnsSavedDurable() {
        val behaviors = listOf<() -> RecoveryDescriptorSyncOutcome>(
            { RecoveryDescriptorSyncOutcome.FAILED },
            { throw SyncFailedException("fsync failed") },
            { throw IOException("storage io error during sync") }
        )

        for (syncBehavior in behaviors) {
            val payload = newTestPayload()
            val events = mutableListOf<String>()
            val result = RecoveryKeyExportHelper.exportWithPayloadBytes(
                payloadBytes = payload,
                preflightInspector = { DestinationPreflightState.EMPTY },
                targetProvider = {
                    object : RecoveryExportTarget {
                        override fun openOutputStream(): OutputStream = object : OutputStream() {
                            override fun write(b: Int) = Unit
                            override fun close() {
                                events.add("streamClose")
                            }
                        }

                        override fun syncDescriptor(): RecoveryDescriptorSyncOutcome {
                            events.add("sync")
                            return syncBehavior()
                        }

                        override fun close() {
                            events.add("targetClose")
                        }
                    }
                }
            )
            assertEquals(RecoveryExportResult.Failed(RecoveryKeyExportHelper.SAFE_SYNC_FAILURE), result)
            assertEquals(listOf("sync", "streamClose", "targetClose"), events)
            assertZeroized(payload, "sync failure")
        }
    }

    @Test
    fun recoveryKeyExport_existingNonEmptyFileRefusedWithoutOpeningWriteHandle() {
        val payload = newTestPayload()
        var targetOpened = false

        val result = RecoveryKeyExportHelper.exportWithPayloadBytes(
            payloadBytes = payload,
            allowOverwriteExisting = false,
            preflightInspector = { DestinationPreflightState.NON_EMPTY },
            targetProvider = {
                targetOpened = true
                null
            }
        )

        assertEquals(RecoveryExportResult.RefusedExistingFile, result)
        assertFalse("Must never open writable handle for an existing non-empty file", targetOpened)
        assertZeroized(payload, "RefusedExistingFile")
    }

    @Test
    fun recoveryKeyExport_unknownDestinationSizeRefusedConservativelyWithoutOpeningWriteHandle() {
        val inspectors = listOf<() -> DestinationPreflightState>(
            { DestinationPreflightState.UNKNOWN },
            { throw SecurityException("Provider denied read-only preflight") }
        )

        for (inspector in inspectors) {
            val payload = newTestPayload()
            var targetOpened = false

            val result = RecoveryKeyExportHelper.exportWithPayloadBytes(
                payloadBytes = payload,
                allowOverwriteExisting = false,
                preflightInspector = inspector,
                targetProvider = {
                    targetOpened = true
                    null
                }
            )

            assertEquals(RecoveryExportResult.RefusedUnverifiedDestination, result)
            assertFalse("Must never bypass overwrite protection when size/emptiness is unknown", targetOpened)
            assertZeroized(payload, "RefusedUnverifiedDestination")
        }
    }

    @Test
    fun recoveryKeyExport_streamCloseFailureIsReportedHonestlyAndStillClosesTarget() {
        val payload = newTestPayload()
        val events = mutableListOf<String>()

        val result = RecoveryKeyExportHelper.exportWithPayloadBytes(
            payloadBytes = payload,
            preflightInspector = { DestinationPreflightState.EMPTY },
            targetProvider = {
                object : RecoveryExportTarget {
                    override fun openOutputStream(): OutputStream = object : OutputStream() {
                        override fun write(b: Int) = Unit
                        override fun close() {
                            events.add("streamClose")
                            throw IOException("close flush failure")
                        }
                    }

                    override fun syncDescriptor(): RecoveryDescriptorSyncOutcome {
                        events.add("sync")
                        return RecoveryDescriptorSyncOutcome.SYNCED
                    }

                    override fun close() {
                        events.add("targetClose")
                    }
                }
            }
        )

        assertEquals(RecoveryExportResult.Failed(RecoveryKeyExportHelper.SAFE_STREAM_CLOSE_FAILURE), result)
        assertEquals(listOf("sync", "streamClose", "targetClose"), events)
        assertZeroized(payload, "streamClose failure")
    }

    @Test
    fun recoveryKeyExport_descriptorCloseFailureIsReportedHonestly() {
        val payload = newTestPayload()
        val events = mutableListOf<String>()

        val result = RecoveryKeyExportHelper.exportWithPayloadBytes(
            payloadBytes = payload,
            preflightInspector = { DestinationPreflightState.EMPTY },
            targetProvider = {
                object : RecoveryExportTarget {
                    override fun openOutputStream(): OutputStream = object : OutputStream() {
                        override fun write(b: Int) = Unit
                        override fun close() {
                            events.add("streamClose")
                        }
                    }

                    override fun syncDescriptor(): RecoveryDescriptorSyncOutcome {
                        events.add("sync")
                        return RecoveryDescriptorSyncOutcome.SYNCED
                    }

                    override fun close() {
                        events.add("targetClose")
                        throw IOException("descriptor close error")
                    }
                }
            }
        )

        assertEquals(RecoveryExportResult.Failed(RecoveryKeyExportHelper.SAFE_DESCRIPTOR_CLOSE_FAILURE), result)
        assertEquals(listOf("sync", "streamClose", "targetClose"), events)
        assertZeroized(payload, "descriptorClose failure")
    }

    @Test
    fun recoveryKeyExport_nullStreamPlusSuccessfulDescriptorClose() {
        val payload = newTestPayload()
        val events = mutableListOf<String>()

        val result = RecoveryKeyExportHelper.exportWithPayloadBytes(
            payloadBytes = payload,
            preflightInspector = {
                events.add("preflight")
                DestinationPreflightState.EMPTY
            },
            targetProvider = {
                events.add("openTarget")
                object : RecoveryExportTarget {
                    override fun openOutputStream(): OutputStream? {
                        events.add("openStreamNull")
                        return null
                    }

                    override fun syncDescriptor(): RecoveryDescriptorSyncOutcome {
                        events.add("sync")
                        return RecoveryDescriptorSyncOutcome.SYNCED
                    }

                    override fun close() {
                        events.add("targetClose")
                    }
                }
            }
        )

        assertEquals(RecoveryExportResult.Failed(RecoveryKeyExportHelper.SAFE_NULL_STREAM_FAILURE), result)
        assertEquals(listOf("preflight", "openTarget", "openStreamNull", "targetClose"), events)
        assertZeroized(payload, "null stream with clean descriptor close")
    }

    @Test
    fun recoveryKeyExport_nullStreamPlusDescriptorCloseFailureReportsBothCategoriesSafely() {
        val key = "ZZZZ-YYYY-XXXX-WWWW-VVVV-UUUU-TTTT-SSSS"
        val payload = newTestPayload(key)
        val events = mutableListOf<String>()

        val result = RecoveryKeyExportHelper.exportWithPayloadBytes(
            payloadBytes = payload,
            preflightInspector = {
                events.add("preflight")
                DestinationPreflightState.EMPTY
            },
            targetProvider = {
                events.add("openTarget")
                object : RecoveryExportTarget {
                    override fun openOutputStream(): OutputStream? {
                        events.add("openStreamNull")
                        return null
                    }

                    override fun syncDescriptor(): RecoveryDescriptorSyncOutcome {
                        events.add("sync")
                        return RecoveryDescriptorSyncOutcome.SYNCED
                    }

                    override fun close() {
                        events.add("targetClose")
                        throw IOException("/private/provider/fd-close-secret-$key")
                    }
                }
            }
        )

        assertEquals(RecoveryExportResult.Failed(RecoveryKeyExportHelper.SAFE_NULL_STREAM_AND_CLOSE_FAILURE), result)
        val message = (result as RecoveryExportResult.Failed).safeMessage
        assertTrue("Message must report missing writable stream", message.contains("writable stream", ignoreCase = true))
        assertTrue("Message must report descriptor close failure", message.contains("descriptor", ignoreCase = true))
        assertFalse(message.contains("/private/provider"))
        assertFalse(message.contains(key))
        assertEquals(listOf("preflight", "openTarget", "openStreamNull", "targetClose"), events)
        assertZeroized(payload, "null stream plus descriptor close failure")
    }

    @Test
    fun recoveryKeyExport_writeFailurePlusStreamCloseFailureReportsBothSafely() {
        val key = "AAAA-1111-BBBB-2222-CCCC-3333-DDDD-4444"
        val payload = newTestPayload(key)
        val events = mutableListOf<String>()

        val result = RecoveryKeyExportHelper.exportWithPayloadBytes(
            payloadBytes = payload,
            preflightInspector = { DestinationPreflightState.EMPTY },
            targetProvider = {
                object : RecoveryExportTarget {
                    override fun openOutputStream(): OutputStream = object : OutputStream() {
                        override fun write(b: Int) = Unit
                        override fun write(b: ByteArray, off: Int, len: Int) {
                            events.add("write")
                            throw IOException("/secret/write/$key")
                        }

                        override fun close() {
                            events.add("streamClose")
                            throw IOException("/secret/stream-close/$key")
                        }
                    }

                    override fun syncDescriptor(): RecoveryDescriptorSyncOutcome {
                        events.add("sync")
                        return RecoveryDescriptorSyncOutcome.SYNCED
                    }

                    override fun close() {
                        events.add("targetClose")
                    }
                }
            }
        )

        assertEquals(RecoveryExportResult.Failed(RecoveryKeyExportHelper.SAFE_EXPORT_AND_STREAM_CLOSE_FAILURE), result)
        val message = (result as RecoveryExportResult.Failed).safeMessage
        assertTrue(message.contains("saving", ignoreCase = true))
        assertTrue(message.contains("output stream", ignoreCase = true))
        assertFalse(message.contains("/secret/"))
        assertFalse(message.contains(key))
        assertEquals(listOf("write", "streamClose", "targetClose"), events)
        assertZeroized(payload, "write plus streamClose failure")
    }

    @Test
    fun recoveryKeyExport_flushFailurePlusDescriptorCloseFailureSkipsSyncAndReportsBoth() {
        val payload = newTestPayload()
        val events = mutableListOf<String>()

        val result = RecoveryKeyExportHelper.exportWithPayloadBytes(
            payloadBytes = payload,
            preflightInspector = { DestinationPreflightState.EMPTY },
            targetProvider = {
                object : RecoveryExportTarget {
                    override fun openOutputStream(): OutputStream = object : OutputStream() {
                        override fun write(b: Int) = Unit
                        override fun write(b: ByteArray, off: Int, len: Int) {
                            events.add("write")
                        }

                        override fun flush() {
                            events.add("flush")
                            throw IOException("/internal/flush/failure")
                        }

                        override fun close() {
                            events.add("streamClose")
                        }
                    }

                    override fun syncDescriptor(): RecoveryDescriptorSyncOutcome {
                        events.add("sync")
                        return RecoveryDescriptorSyncOutcome.SYNCED
                    }

                    override fun close() {
                        events.add("targetClose")
                        throw IOException("/internal/descriptor/close")
                    }
                }
            }
        )

        assertEquals(RecoveryExportResult.Failed(RecoveryKeyExportHelper.SAFE_EXPORT_AND_DESCRIPTOR_CLOSE_FAILURE), result)
        assertFalse((result as RecoveryExportResult.Failed).safeMessage.contains("/internal/"))
        assertEquals(listOf("write", "flush", "streamClose", "targetClose"), events)
        assertZeroized(payload, "flush plus descriptorClose failure")
    }

    @Test
    fun recoveryKeyExport_syncFailurePlusDescriptorCloseFailureReportsBothSafely() {
        val payload = newTestPayload()
        val events = mutableListOf<String>()

        val result = RecoveryKeyExportHelper.exportWithPayloadBytes(
            payloadBytes = payload,
            preflightInspector = { DestinationPreflightState.EMPTY },
            targetProvider = {
                object : RecoveryExportTarget {
                    override fun openOutputStream(): OutputStream = object : OutputStream() {
                        override fun write(b: Int) = Unit
                        override fun write(b: ByteArray, off: Int, len: Int) {
                            events.add("write")
                        }

                        override fun flush() {
                            events.add("flush")
                        }

                        override fun close() {
                            events.add("streamClose")
                        }
                    }

                    override fun syncDescriptor(): RecoveryDescriptorSyncOutcome {
                        events.add("sync")
                        throw SyncFailedException("/raw/sync/err")
                    }

                    override fun close() {
                        events.add("targetClose")
                        throw IOException("/raw/close/err")
                    }
                }
            }
        )

        assertEquals(RecoveryExportResult.Failed(RecoveryKeyExportHelper.SAFE_SYNC_AND_DESCRIPTOR_CLOSE_FAILURE), result)
        val message = (result as RecoveryExportResult.Failed).safeMessage
        assertTrue(message.contains("synchronization failed", ignoreCase = true))
        assertTrue(message.contains("descriptor", ignoreCase = true))
        assertFalse(message.contains("/raw/"))
        assertEquals(listOf("write", "flush", "sync", "streamClose", "targetClose"), events)
        assertZeroized(payload, "sync plus descriptorClose failure")
    }

    @Test
    fun recoveryKeyExport_multipleSimultaneousFailuresNeverReportSuccessOrLeakSecrets() {
        val key = "MMMM-NNNN-OOOO-PPPP-QQQQ-RRRR-SSSS-TTTT"

        // 1. Write + stream close + descriptor close
        val writePayload = newTestPayload(key)
        val writeEvents = mutableListOf<String>()
        val writeAllFailed = RecoveryKeyExportHelper.exportWithPayloadBytes(
            payloadBytes = writePayload,
            preflightInspector = { DestinationPreflightState.EMPTY },
            targetProvider = {
                object : RecoveryExportTarget {
                    override fun openOutputStream(): OutputStream = object : OutputStream() {
                        override fun write(b: Int) = Unit
                        override fun write(b: ByteArray, off: Int, len: Int) {
                            writeEvents.add("write")
                            throw IOException("raw-write-$key")
                        }

                        override fun close() {
                            writeEvents.add("streamClose")
                            throw IOException("raw-stream-$key")
                        }
                    }

                    override fun syncDescriptor(): RecoveryDescriptorSyncOutcome {
                        writeEvents.add("sync")
                        return RecoveryDescriptorSyncOutcome.SYNCED
                    }

                    override fun close() {
                        writeEvents.add("targetClose")
                        throw IOException("raw-target-$key")
                    }
                }
            }
        )
        assertEquals(RecoveryExportResult.Failed(RecoveryKeyExportHelper.SAFE_EXPORT_AND_BOTH_CLOSE_FAILURES), writeAllFailed)
        assertFalse((writeAllFailed as RecoveryExportResult.Failed).safeMessage.contains("raw-"))
        assertFalse(writeAllFailed.safeMessage.contains(key))
        assertEquals(listOf("write", "streamClose", "targetClose"), writeEvents)
        assertZeroized(writePayload, "write + both close failures")

        // 2. Sync failed + stream close + descriptor close
        val syncPayload = newTestPayload(key)
        val syncEvents = mutableListOf<String>()
        val syncAllFailed = RecoveryKeyExportHelper.exportWithPayloadBytes(
            payloadBytes = syncPayload,
            preflightInspector = { DestinationPreflightState.EMPTY },
            targetProvider = {
                object : RecoveryExportTarget {
                    override fun openOutputStream(): OutputStream = object : OutputStream() {
                        override fun write(b: Int) = Unit
                        override fun write(b: ByteArray, off: Int, len: Int) {
                            syncEvents.add("write")
                        }

                        override fun flush() {
                            syncEvents.add("flush")
                        }

                        override fun close() {
                            syncEvents.add("streamClose")
                            throw IOException("raw-stream-$key")
                        }
                    }

                    override fun syncDescriptor(): RecoveryDescriptorSyncOutcome {
                        syncEvents.add("sync")
                        return RecoveryDescriptorSyncOutcome.FAILED
                    }

                    override fun close() {
                        syncEvents.add("targetClose")
                        throw IOException("raw-target-$key")
                    }
                }
            }
        )
        assertEquals(RecoveryExportResult.Failed(RecoveryKeyExportHelper.SAFE_SYNC_AND_BOTH_CLOSE_FAILURES), syncAllFailed)
        assertFalse((syncAllFailed as RecoveryExportResult.Failed).safeMessage.contains("raw-"))
        assertFalse(syncAllFailed.safeMessage.contains(key))
        assertEquals(listOf("write", "flush", "sync", "streamClose", "targetClose"), syncEvents)
        assertZeroized(syncPayload, "sync + both close failures")

        // 3. Sync succeeded + both stream close and descriptor close fail -> NEVER SavedDurable
        val bothClosePayload = newTestPayload(key)
        val bothCloseEvents = mutableListOf<String>()
        val bothCloseResult = RecoveryKeyExportHelper.exportWithPayloadBytes(
            payloadBytes = bothClosePayload,
            preflightInspector = { DestinationPreflightState.EMPTY },
            targetProvider = {
                object : RecoveryExportTarget {
                    override fun openOutputStream(): OutputStream = object : OutputStream() {
                        override fun write(b: Int) = Unit
                        override fun close() {
                            bothCloseEvents.add("streamClose")
                            throw IOException("raw-stream")
                        }
                    }

                    override fun syncDescriptor(): RecoveryDescriptorSyncOutcome {
                        bothCloseEvents.add("sync")
                        return RecoveryDescriptorSyncOutcome.SYNCED
                    }

                    override fun close() {
                        bothCloseEvents.add("targetClose")
                        throw IOException("raw-target")
                    }
                }
            }
        )
        assertEquals(RecoveryExportResult.Failed(RecoveryKeyExportHelper.SAFE_BOTH_CLOSE_FAILURES), bothCloseResult)
        assertEquals(listOf("sync", "streamClose", "targetClose"), bothCloseEvents)
        assertZeroized(bothClosePayload, "synced + both close failures")

        // 4. Sync unsupported + descriptor close failure -> NEVER SavedSyncUnsupported
        val unsupportedClosePayload = newTestPayload(key)
        val unsupportedCloseEvents = mutableListOf<String>()
        val unsupportedCloseResult = RecoveryKeyExportHelper.exportWithPayloadBytes(
            payloadBytes = unsupportedClosePayload,
            preflightInspector = { DestinationPreflightState.EMPTY },
            targetProvider = {
                object : RecoveryExportTarget {
                    override fun openOutputStream(): OutputStream = object : OutputStream() {
                        override fun write(b: Int) = Unit
                        override fun close() {
                            unsupportedCloseEvents.add("streamClose")
                        }
                    }

                    override fun syncDescriptor(): RecoveryDescriptorSyncOutcome {
                        unsupportedCloseEvents.add("sync")
                        return RecoveryDescriptorSyncOutcome.UNSUPPORTED
                    }

                    override fun close() {
                        unsupportedCloseEvents.add("targetClose")
                        throw IOException("raw-target")
                    }
                }
            }
        )
        assertEquals(RecoveryExportResult.Failed(RecoveryKeyExportHelper.SAFE_DESCRIPTOR_CLOSE_FAILURE), unsupportedCloseResult)
        assertEquals(listOf("sync", "streamClose", "targetClose"), unsupportedCloseEvents)
        assertZeroized(unsupportedClosePayload, "unsupported sync + descriptor close failure")
    }

    @Test
    fun recoveryKeyExport_nullStreamAndMixedFailureStillPropagateCancellationAfterCleanup() {
        // 1. Null output stream + CancellationException during target.close()
        val nullStreamPayload = newTestPayload()
        val nullStreamEvents = mutableListOf<String>()
        try {
            RecoveryKeyExportHelper.exportWithPayloadBytes(
                payloadBytes = nullStreamPayload,
                preflightInspector = { DestinationPreflightState.EMPTY },
                targetProvider = {
                    object : RecoveryExportTarget {
                        override fun openOutputStream(): OutputStream? {
                            nullStreamEvents.add("openStreamNull")
                            return null
                        }

                        override fun syncDescriptor(): RecoveryDescriptorSyncOutcome {
                            nullStreamEvents.add("sync")
                            return RecoveryDescriptorSyncOutcome.SYNCED
                        }

                        override fun close() {
                            nullStreamEvents.add("targetClose")
                            throw CancellationException("target close cancelled after null stream")
                        }
                    }
                }
            )
            fail("Expected CancellationException from target.close() after null stream")
        } catch (ce: CancellationException) {
            assertEquals("target close cancelled after null stream", ce.message)
            assertEquals(listOf("openStreamNull", "targetClose"), nullStreamEvents)
            assertZeroized(nullStreamPayload, "null stream + target close cancellation")
        }

        // 2. Write IOException + streamClose CancellationException + targetClose IOException
        val mixedPayload = newTestPayload()
        val mixedEvents = mutableListOf<String>()
        try {
            RecoveryKeyExportHelper.exportWithPayloadBytes(
                payloadBytes = mixedPayload,
                preflightInspector = { DestinationPreflightState.EMPTY },
                targetProvider = {
                    object : RecoveryExportTarget {
                        override fun openOutputStream(): OutputStream = object : OutputStream() {
                            override fun write(b: Int) = Unit
                            override fun write(b: ByteArray, off: Int, len: Int) {
                                mixedEvents.add("write")
                                throw IOException("write boom")
                            }

                            override fun close() {
                                mixedEvents.add("streamClose")
                                throw CancellationException("stream close cancelled")
                            }
                        }

                        override fun syncDescriptor(): RecoveryDescriptorSyncOutcome {
                            mixedEvents.add("sync")
                            return RecoveryDescriptorSyncOutcome.SYNCED
                        }

                        override fun close() {
                            mixedEvents.add("targetClose")
                            throw IOException("target close boom")
                        }
                    }
                }
            )
            fail("Expected CancellationException to propagate despite prior write/target errors")
        } catch (ce: CancellationException) {
            assertEquals("stream close cancelled", ce.message)
            assertEquals(listOf("write", "streamClose", "targetClose"), mixedEvents)
            val suppressedMessages = ce.suppressed.map { it.message }
            assertTrue("Expected write error in suppressed", "write boom" in suppressedMessages)
            assertTrue("Expected target close error in suppressed", "target close boom" in suppressedMessages)
            assertZeroized(mixedPayload, "mixed write + cancel + target close")
        }
    }

    @Test
    fun recoveryKeyExport_writeFailureReturnsSafeMessageClosesResourcesAndZeroizesPayload() {
        val payload = newTestPayload()
        val events = mutableListOf<String>()

        val result = RecoveryKeyExportHelper.exportWithPayloadBytes(
            payloadBytes = payload,
            preflightInspector = { DestinationPreflightState.EMPTY },
            targetProvider = {
                object : RecoveryExportTarget {
                    override fun openOutputStream(): OutputStream = object : OutputStream() {
                        override fun write(b: Int) {
                            throw IOException("/secret/internal/path/boom")
                        }

                        override fun write(b: ByteArray, off: Int, len: Int) {
                            events.add("write")
                            throw IOException("/secret/internal/path/boom")
                        }

                        override fun close() {
                            events.add("streamClose")
                        }
                    }

                    override fun syncDescriptor(): RecoveryDescriptorSyncOutcome {
                        events.add("sync")
                        return RecoveryDescriptorSyncOutcome.SYNCED
                    }

                    override fun close() {
                        events.add("targetClose")
                    }
                }
            }
        )

        assertTrue(result is RecoveryExportResult.Failed)
        assertFalse((result as RecoveryExportResult.Failed).safeMessage.contains("/secret/internal"))
        assertEquals(listOf("write", "streamClose", "targetClose"), events)
        assertZeroized(payload, "write failure")
    }

    @Test
    fun recoveryKeyExport_cancellationPropagatesFromEveryStageWithCleanupAndZeroization() {
        // 1. Preflight cancellation
        val preflightPayload = newTestPayload()
        var targetOpened = false
        try {
            RecoveryKeyExportHelper.exportWithPayloadBytes(
                payloadBytes = preflightPayload,
                preflightInspector = { throw CancellationException("preflight cancelled") },
                targetProvider = {
                    targetOpened = true
                    null
                }
            )
            fail("Expected CancellationException during preflight")
        } catch (ce: CancellationException) {
            assertEquals("preflight cancelled", ce.message)
            assertFalse(targetOpened)
            assertZeroized(preflightPayload, "preflight cancellation")
        }

        // 2. Write, sync, stream-close, and target-close cancellation
        for (stage in listOf("write", "sync", "streamClose", "targetClose")) {
            val payload = newTestPayload()
            val events = mutableListOf<String>()
            val expectedMsg = "$stage cancelled"
            try {
                RecoveryKeyExportHelper.exportWithPayloadBytes(
                    payloadBytes = payload,
                    preflightInspector = { DestinationPreflightState.EMPTY },
                    targetProvider = {
                        object : RecoveryExportTarget {
                            override fun openOutputStream(): OutputStream = object : OutputStream() {
                                override fun write(b: Int) = Unit
                                override fun write(b: ByteArray, off: Int, len: Int) {
                                    events.add("write")
                                    if (stage == "write") throw CancellationException(expectedMsg)
                                }

                                override fun close() {
                                    events.add("streamClose")
                                    if (stage == "streamClose") throw CancellationException(expectedMsg)
                                }
                            }

                            override fun syncDescriptor(): RecoveryDescriptorSyncOutcome {
                                events.add("sync")
                                if (stage == "sync") throw CancellationException(expectedMsg)
                                return RecoveryDescriptorSyncOutcome.SYNCED
                            }

                            override fun close() {
                                events.add("targetClose")
                                if (stage == "targetClose") throw CancellationException(expectedMsg)
                            }
                        }
                    }
                )
                fail("Expected CancellationException at stage $stage")
            } catch (ce: CancellationException) {
                assertEquals(expectedMsg, ce.message)
                assertTrue("streamClose must run for stage $stage", "streamClose" in events)
                assertTrue("targetClose must run for stage $stage", "targetClose" in events)
                assertZeroized(payload, "cancellation at $stage")
            }
        }
    }

    @Test
    fun recoveryKeyExport_preflightInspectorUsesReadOnlyModeAndRefusesUnverifiedMetadata() {
        val openedModes = mutableListOf<String>()
        var simulatedFile: File? = null
        var metadataSize: Long? = null
        val authority = "com.example.test.m1211.preflight"
        val testUri = Uri.parse("content://$authority/recovery.txt")

        val provider = object : ContentProvider() {
            override fun onCreate(): Boolean = true
            override fun query(
                uri: Uri,
                projection: Array<out String>?,
                selection: String?,
                selectionArgs: Array<out String>?,
                sortOrder: String?
            ): Cursor? {
                val reported = metadataSize ?: return null
                return MatrixCursor(arrayOf(OpenableColumns.SIZE)).apply {
                    addRow(arrayOf(reported))
                }
            }

            override fun openFile(uri: Uri, mode: String): ParcelFileDescriptor {
                openedModes.add(mode)
                val file = simulatedFile ?: throw FileNotFoundException("No raw descriptor")
                return ParcelFileDescriptor.open(file, ParcelFileDescriptor.parseMode(mode))
            }

            override fun openAssetFile(uri: Uri, mode: String): android.content.res.AssetFileDescriptor? {
                openedModes.add("asset:$mode")
                if (simulatedFile == null) {
                    throw FileNotFoundException("No raw descriptor")
                }
                return super.openAssetFile(uri, mode)
            }

            override fun getType(uri: Uri): String = "text/plain"
            override fun insert(uri: Uri, values: ContentValues?): Uri? = null
            override fun delete(uri: Uri, selection: String?, selectionArgs: Array<out String>?): Int = 0
            override fun update(uri: Uri, values: ContentValues?, selection: String?, selectionArgs: Array<out String>?): Int = 0
        }

        val ctx = ApplicationProvider.getApplicationContext<Context>()
        provider.attachInfo(
            ctx,
            android.content.pm.ProviderInfo().apply {
                this.authority = authority
                this.exported = true
            }
        )
        val contentResolver: ContentResolver = ctx.contentResolver
        org.robolectric.shadows.ShadowContentResolver.registerProviderInternal(authority, provider)

        fun assertReadOnlyModes() {
            val writeOrTruncate = openedModes.filter { entry ->
                val rawMode = entry.substringAfter(':')
                'w' in rawMode || 't' in rawMode
            }
            assertTrue("Preflight must never open write/truncate mode, saw: $openedModes", writeOrTruncate.isEmpty())
        }

        val dir = Files.createTempDirectory("m1211_preflight").toFile()
        try {
            // Case 1: Non-empty existing file -> NON_EMPTY and content untouched, never opened with "w"
            val existing = File(dir, "existing.txt").apply { writeText("DO-NOT-TRUNCATE") }
            simulatedFile = existing
            openedModes.clear()
            assertEquals(
                DestinationPreflightState.NON_EMPTY,
                RecoveryKeyExportHelper.inspectDestinationNonDestructively(contentResolver, testUri)
            )
            assertEquals("DO-NOT-TRUNCATE", existing.readText())
            assertReadOnlyModes()

            // Case 2: Verified empty file -> EMPTY, never opened with "w"
            val empty = File(dir, "empty.txt").apply { createNewFile() }
            simulatedFile = empty
            openedModes.clear()
            assertEquals(
                DestinationPreflightState.EMPTY,
                RecoveryKeyExportHelper.inspectDestinationNonDestructively(contentResolver, testUri)
            )
            assertReadOnlyModes()

            // Case 3: No descriptor & no stream, metadata SIZE == 0 -> UNKNOWN (never blindly trusted)
            simulatedFile = null
            metadataSize = 0L
            openedModes.clear()
            assertEquals(
                DestinationPreflightState.UNKNOWN,
                RecoveryKeyExportHelper.inspectDestinationNonDestructively(contentResolver, testUri)
            )
            assertReadOnlyModes()

            // Case 4: No descriptor & no stream, metadata SIZE > 0 -> NON_EMPTY
            metadataSize = 64L
            assertEquals(
                DestinationPreflightState.NON_EMPTY,
                RecoveryKeyExportHelper.inspectDestinationNonDestructively(contentResolver, testUri)
            )
        } finally {
            dir.deleteRecursively()
        }
    }

    // ---- 3b. ParcelFdTarget Closure Verification (M12.1.1.2) ----

    private fun fakeParcelFdHandle(
        events: MutableList<String>,
        written: ByteArrayOutputStream = ByteArrayOutputStream(),
        syncBehavior: () -> RecoveryDescriptorSyncOutcome = { RecoveryDescriptorSyncOutcome.SYNCED },
        streamCloseBehavior: () -> Unit = {},
        confirmedClosedProvider: () -> Boolean? = { true },
        descriptorCloseBehavior: () -> Unit = {}
    ): RecoveryKeyExportHelper.ParcelFdHandle = object : RecoveryKeyExportHelper.ParcelFdHandle {
        override fun openAutoCloseOutputStream(): OutputStream {
            events.add("openStream")
            return object : OutputStream() {
                override fun write(b: Int) {
                    written.write(b)
                }

                override fun write(b: ByteArray, off: Int, len: Int) {
                    events.add("write")
                    written.write(b, off, len)
                }

                override fun flush() {
                    events.add("flush")
                }

                override fun close() {
                    events.add("streamClose")
                    streamCloseBehavior()
                }
            }
        }

        override fun syncDescriptor(): RecoveryDescriptorSyncOutcome {
            events.add("sync")
            return syncBehavior()
        }

        override fun isDescriptorConfirmedClosed(): Boolean? {
            val state = confirmedClosedProvider()
            events.add("checkClosed:$state")
            return state
        }

        override fun closeDescriptor() {
            events.add("closeDescriptor")
            descriptorCloseBehavior()
        }
    }

    @Test
    fun parcelFdTarget_successfulStreamCloseWithConfirmedDescriptorClosure_skipsDuplicateClose() {
        val key = "ABCD-EFGH-IJKL-MNOP-QRST-UVWX-YZ12-3456"
        val payload = newTestPayload(key)
        val events = mutableListOf<String>()
        val written = ByteArrayOutputStream()
        var closedByStream = false
        val target = RecoveryKeyExportHelper.ParcelFdTarget(
            fakeParcelFdHandle(
                events = events,
                written = written,
                streamCloseBehavior = { closedByStream = true },
                confirmedClosedProvider = { closedByStream }
            )
        )

        val result = RecoveryKeyExportHelper.exportWithPayloadBytes(
            payloadBytes = payload,
            preflightInspector = { DestinationPreflightState.EMPTY },
            targetProvider = { target }
        )

        assertEquals(RecoveryExportResult.SavedDurable, result)
        assertEquals(
            listOf("openStream", "write", "flush", "sync", "streamClose", "checkClosed:true"),
            events
        )
        assertTrue(written.toString("UTF-8").contains(key))
        assertTrue(target.streamCloseAttempted)
        assertTrue(target.streamCloseSucceeded)
        assertTrue(target.descriptorClosureConfirmed)
        assertFalse(target.independentDescriptorCloseAttempted)
        assertFalse(target.descriptorCloseFailed)
        assertZeroized(payload, "ParcelFdTarget normal SavedDurable")
    }

    @Test
    fun parcelFdTarget_failedStreamCloseWithOpenDescriptor_attemptsIndependentDescriptorClose() {
        val payload = newTestPayload()
        val events = mutableListOf<String>()
        var closedByDescriptor = false
        val target = RecoveryKeyExportHelper.ParcelFdTarget(
            fakeParcelFdHandle(
                events = events,
                streamCloseBehavior = { throw IOException("stream close boom") },
                confirmedClosedProvider = { closedByDescriptor },
                descriptorCloseBehavior = { closedByDescriptor = true }
            )
        )

        val result = RecoveryKeyExportHelper.exportWithPayloadBytes(
            payloadBytes = payload,
            preflightInspector = { DestinationPreflightState.EMPTY },
            targetProvider = { target }
        )

        assertEquals(RecoveryExportResult.Failed(RecoveryKeyExportHelper.SAFE_STREAM_CLOSE_FAILURE), result)
        assertEquals(
            listOf(
                "openStream",
                "write",
                "flush",
                "sync",
                "streamClose",
                "checkClosed:false",
                "checkClosed:false",
                "closeDescriptor",
                "checkClosed:true"
            ),
            events
        )
        assertTrue(target.streamCloseAttempted)
        assertFalse(target.streamCloseSucceeded)
        assertTrue(target.independentDescriptorCloseAttempted)
        assertFalse(target.descriptorCloseFailed)
        assertTrue(target.descriptorClosureConfirmed)
        assertZeroized(payload, "ParcelFdTarget failed stream close with independent close")
    }

    @Test
    fun parcelFdTarget_failedStreamCloseWithUnknownClosureState_conservativelyAttemptsIndependentClose() {
        val payload = newTestPayload()
        val events = mutableListOf<String>()
        val target = RecoveryKeyExportHelper.ParcelFdTarget(
            fakeParcelFdHandle(
                events = events,
                streamCloseBehavior = { throw IOException("stream close failed") },
                confirmedClosedProvider = { null }
            )
        )

        val result = RecoveryKeyExportHelper.exportWithPayloadBytes(
            payloadBytes = payload,
            preflightInspector = { DestinationPreflightState.EMPTY },
            targetProvider = { target }
        )

        assertEquals(RecoveryExportResult.Failed(RecoveryKeyExportHelper.SAFE_STREAM_CLOSE_FAILURE), result)
        assertTrue(target.streamCloseAttempted)
        assertFalse(target.streamCloseSucceeded)
        assertTrue(target.independentDescriptorCloseAttempted)
        assertFalse(target.descriptorCloseFailed)
        assertFalse(target.descriptorClosureConfirmed)
        assertTrue("Expected conservative closeDescriptor call", "closeDescriptor" in events)
        assertZeroized(payload, "ParcelFdTarget unknown closure state after failed stream close")
    }

    @Test
    fun parcelFdTarget_failedStreamCloseWithConfirmedDescriptorClosure_skipsRedundantCloseButStillFails() {
        val payload = newTestPayload()
        val events = mutableListOf<String>()
        var descriptorClosed = false
        val target = RecoveryKeyExportHelper.ParcelFdTarget(
            fakeParcelFdHandle(
                events = events,
                streamCloseBehavior = {
                    descriptorClosed = true
                    throw IOException("stream flush during close failed")
                },
                confirmedClosedProvider = { descriptorClosed }
            )
        )

        val result = RecoveryKeyExportHelper.exportWithPayloadBytes(
            payloadBytes = payload,
            preflightInspector = { DestinationPreflightState.EMPTY },
            targetProvider = { target }
        )

        assertEquals(RecoveryExportResult.Failed(RecoveryKeyExportHelper.SAFE_STREAM_CLOSE_FAILURE), result)
        assertFalse("Should not double-close already-confirmed closed descriptor", "closeDescriptor" in events)
        assertTrue(target.streamCloseAttempted)
        assertFalse(target.streamCloseSucceeded)
        assertTrue(target.descriptorClosureConfirmed)
        assertFalse(target.independentDescriptorCloseAttempted)
        assertFalse(target.descriptorCloseFailed)
        assertZeroized(payload, "ParcelFdTarget failed stream close with confirmed closed fd")
    }

    @Test
    fun parcelFdTarget_descriptorCloseFailureAfterUnconfirmedStreamClose_isReportedAndNeverSavedDurable() {
        val payload = newTestPayload()
        val events = mutableListOf<String>()
        val target = RecoveryKeyExportHelper.ParcelFdTarget(
            fakeParcelFdHandle(
                events = events,
                confirmedClosedProvider = { false },
                descriptorCloseBehavior = { throw IOException("fd close failure") }
            )
        )

        val result = RecoveryKeyExportHelper.exportWithPayloadBytes(
            payloadBytes = payload,
            preflightInspector = { DestinationPreflightState.EMPTY },
            targetProvider = { target }
        )

        assertEquals(RecoveryExportResult.Failed(RecoveryKeyExportHelper.SAFE_DESCRIPTOR_CLOSE_FAILURE), result)
        assertTrue(target.streamCloseAttempted)
        assertTrue(target.streamCloseSucceeded)
        assertFalse(target.descriptorClosureConfirmed)
        assertTrue(target.independentDescriptorCloseAttempted)
        assertTrue(target.descriptorCloseFailed)
        assertTrue(events.indexOf("streamClose") < events.indexOf("closeDescriptor"))
        assertZeroized(payload, "ParcelFdTarget descriptor close failure")
    }

    @Test
    fun parcelFdTarget_bothStreamAndDescriptorCloseFailuresArePreservedAndPayloadZeroized() {
        val payload = newTestPayload()
        val events = mutableListOf<String>()
        val target = RecoveryKeyExportHelper.ParcelFdTarget(
            fakeParcelFdHandle(
                events = events,
                streamCloseBehavior = { throw IOException("stream close failed") },
                confirmedClosedProvider = { false },
                descriptorCloseBehavior = { throw IOException("descriptor close failed") }
            )
        )

        val result = RecoveryKeyExportHelper.exportWithPayloadBytes(
            payloadBytes = payload,
            preflightInspector = { DestinationPreflightState.EMPTY },
            targetProvider = { target }
        )

        assertEquals(RecoveryExportResult.Failed(RecoveryKeyExportHelper.SAFE_BOTH_CLOSE_FAILURES), result)
        assertTrue(target.streamCloseAttempted)
        assertFalse(target.streamCloseSucceeded)
        assertFalse(target.descriptorClosureConfirmed)
        assertTrue(target.independentDescriptorCloseAttempted)
        assertTrue(target.descriptorCloseFailed)
        assertTrue(events.indexOf("sync") < events.indexOf("streamClose"))
        assertTrue(events.indexOf("streamClose") < events.indexOf("closeDescriptor"))
        assertZeroized(payload, "ParcelFdTarget both stream and descriptor close failures")
    }

    @Test
    fun parcelFdTarget_cancellationDuringStreamCloseStillAttemptsDescriptorCleanupAndPreservesSuppressed() {
        val payload = newTestPayload()
        val events = mutableListOf<String>()
        val target = RecoveryKeyExportHelper.ParcelFdTarget(
            fakeParcelFdHandle(
                events = events,
                streamCloseBehavior = { throw CancellationException("stream close cancelled") },
                confirmedClosedProvider = { false },
                descriptorCloseBehavior = { throw IOException("descriptor close failed on cancel") }
            )
        )

        try {
            RecoveryKeyExportHelper.exportWithPayloadBytes(
                payloadBytes = payload,
                preflightInspector = { DestinationPreflightState.EMPTY },
                targetProvider = { target }
            )
            fail("Expected CancellationException to propagate")
        } catch (ce: CancellationException) {
            assertEquals("stream close cancelled", ce.message)
            assertTrue(target.streamCloseAttempted)
            assertFalse(target.streamCloseSucceeded)
            assertTrue(target.independentDescriptorCloseAttempted)
            assertTrue(target.descriptorCloseFailed)
            assertFalse(target.descriptorClosureConfirmed)
            assertTrue(events.indexOf("sync") < events.indexOf("streamClose"))
            assertTrue(events.indexOf("streamClose") < events.indexOf("closeDescriptor"))
            assertEquals(listOf("descriptor close failed on cancel"), ce.suppressed.map { it.message })
            assertZeroized(payload, "ParcelFdTarget cancellation during stream close")
        }
    }

    @Test
    fun parcelFdTarget_unsupportedSyncWithCleanClosureReturnsSavedSyncUnsupported() {
        val payload = newTestPayload()
        val events = mutableListOf<String>()
        var closedByStream = false
        val target = RecoveryKeyExportHelper.ParcelFdTarget(
            fakeParcelFdHandle(
                events = events,
                syncBehavior = { RecoveryDescriptorSyncOutcome.UNSUPPORTED },
                streamCloseBehavior = { closedByStream = true },
                confirmedClosedProvider = { closedByStream }
            )
        )

        val result = RecoveryKeyExportHelper.exportWithPayloadBytes(
            payloadBytes = payload,
            preflightInspector = { DestinationPreflightState.EMPTY },
            targetProvider = { target }
        )

        assertEquals(RecoveryExportResult.SavedSyncUnsupported, result)
        assertTrue(events.indexOf("sync") < events.indexOf("streamClose"))
        assertTrue(target.streamCloseSucceeded)
        assertTrue(target.descriptorClosureConfirmed)
        assertFalse(target.independentDescriptorCloseAttempted)
        assertZeroized(payload, "ParcelFdTarget unsupported sync clean close")
    }

    // ---- 4. Document Fallback-Copy Durability ----

    @Test
    fun documentFallbackCopy_succeedsWithSyncAndChecksumVerification() {
        val dir = Files.createTempDirectory("m121_doc_ok").toFile()
        try {
            val source = File(dir, "doc.tmp").apply { writeBytes("encrypted-payload-bytes".toByteArray()) }
            val dest = File(dir, "doc.enc")
            var fileSynced = false
            var dirSynced = false

            EncryptedDocumentRepository.installEncryptedFileDurably(
                sourceTempFile = source,
                destFile = dest,
                parentDir = dir,
                renamer = { _, _ -> false }, // Force fallback copy path
                directorySyncer = { dirSynced = true },
                fileSyncer = { output ->
                    output.flush()
                    fileSynced = true
                }
            )

            assertTrue(fileSynced)
            assertTrue(dirSynced)
            assertTrue(dest.exists())
            assertEquals("encrypted-payload-bytes", dest.readText())
            assertFalse("Source temp should be deleted only after verified durable install", source.exists())
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun documentFallbackCopy_preservesSourceOnPartialCopyChecksumMismatchSyncFailureAndCancel() {
        val dir = Files.createTempDirectory("m121_doc_fail").toFile()
        try {
            val payload = "original-verified-ciphertext".toByteArray()

            // A. Partial copy failure
            val srcPartial = File(dir, "partial.tmp").apply { writeBytes(payload) }
            val dstPartial = File(dir, "partial.enc")
            try {
                EncryptedDocumentRepository.installEncryptedFileDurably(
                    sourceTempFile = srcPartial,
                    destFile = dstPartial,
                    parentDir = dir,
                    renamer = { _, _ -> false },
                    directorySyncer = {},
                    fileSyncer = {},
                    fileCopier = { _, target, _, _ ->
                        target.writeBytes(payload.copyOf(5))
                        throw IOException("Disk full during copy")
                    }
                )
                fail("Expected IOException on partial copy")
            } catch (_: IOException) {
                assertTrue("Original must be preserved", srcPartial.exists())
                assertFalse("Destination must not exist", dstPartial.exists())
                assertTrue("No staged copytmp may remain", dir.listFiles().orEmpty().none { it.name.endsWith(".copytmp") })
            }

            // B. Checksum mismatch
            val srcMismatch = File(dir, "mismatch.tmp").apply { writeBytes(payload) }
            val dstMismatch = File(dir, "mismatch.enc")
            try {
                EncryptedDocumentRepository.installEncryptedFileDurably(
                    sourceTempFile = srcMismatch,
                    destFile = dstMismatch,
                    parentDir = dir,
                    renamer = { _, _ -> false },
                    directorySyncer = {},
                    fileSyncer = {},
                    fileCopier = { _, target, _, _ ->
                        // Same size, corrupted content
                        val bad = payload.copyOf()
                        bad[0] = (bad[0].toInt() xor 0xFF).toByte()
                        target.writeBytes(bad)
                    }
                )
                fail("Expected IOException on checksum mismatch")
            } catch (_: IOException) {
                assertTrue("Original must be preserved", srcMismatch.exists())
                assertFalse("Corrupted dest must not exist", dstMismatch.exists())
                assertTrue(dir.listFiles().orEmpty().none { it.name.endsWith(".copytmp") })
            }

            // C. Directory fsync failure
            val srcSyncFail = File(dir, "sync.tmp").apply { writeBytes(payload) }
            val dstSyncFail = File(dir, "sync.enc")
            try {
                EncryptedDocumentRepository.installEncryptedFileDurably(
                    sourceTempFile = srcSyncFail,
                    destFile = dstSyncFail,
                    parentDir = dir,
                    renamer = { _, _ -> false },
                    directorySyncer = { throw IOException("Simulated fsync error") },
                    fileSyncer = {}
                )
                fail("Expected IOException on dir sync failure")
            } catch (_: IOException) {
                assertTrue("Original must be preserved when dir sync fails", srcSyncFail.exists())
                assertFalse("Unverified/unsynced dest must be rolled back", dstSyncFail.exists())
            }

            // D. CancellationException during copy
            val srcCancel = File(dir, "cancel.tmp").apply { writeBytes(payload) }
            val dstCancel = File(dir, "cancel.enc")
            val cancelEx = CancellationException("user cancelled")
            try {
                EncryptedDocumentRepository.installEncryptedFileDurably(
                    sourceTempFile = srcCancel,
                    destFile = dstCancel,
                    parentDir = dir,
                    renamer = { _, _ -> false },
                    directorySyncer = {},
                    fileSyncer = {},
                    fileCopier = { _, target, _, _ ->
                        target.writeBytes(payload.copyOf(4))
                        throw cancelEx
                    }
                )
                fail("Expected CancellationException")
            } catch (ce: CancellationException) {
                assertEquals(cancelEx.message, ce.message)
                assertTrue("Original must be preserved on cancellation", srcCancel.exists())
                assertFalse(dstCancel.exists())
                assertTrue(dir.listFiles().orEmpty().none { it.name.endsWith(".copytmp") })
            }

            // E. Refuse to overwrite existing destination file
            val srcOverwrite = File(dir, "new.tmp").apply { writeBytes(payload) }
            val dstExisting = File(dir, "existing.enc").apply { writeBytes("existing-data".toByteArray()) }
            try {
                EncryptedDocumentRepository.installEncryptedFileDurably(
                    sourceTempFile = srcOverwrite,
                    destFile = dstExisting,
                    parentDir = dir,
                    renamer = { _, _ -> false },
                    directorySyncer = {},
                    fileSyncer = {}
                )
                fail("Expected IOException when destination already exists")
            } catch (_: IOException) {
                assertEquals("existing-data", dstExisting.readText())
                assertTrue(srcOverwrite.exists())
            }
        } finally {
            dir.deleteRecursively()
        }
    }

    // ---- 5. Backup Error-Message Sanitization ----

    @Test
    fun backupErrorSanitizer_redactsSensitiveDetailsAndPreservesCategories() {
        val fallback = "Encrypted backup could not be completed."
        val sensitiveSamples = listOf(
            "Failed with Bearer ya29.a0AfH6SMB_secret_token_value",
            "Authorization: Basic dXNlcjpwYXNz",
            "Error opening /data/user/0/com.example/files/encrypted_vault/doc.enc",
            "Recovery key invalid: ABCD-EFGH-JKLM-NPQR-STUV-WXYZ",
            """HTTP 500 {"error":{"message":"internal db secret"}}""",
            "<html><body>502 Bad Gateway</body></html>",
            "java.io.IOException: boom\n\tat com.example.Foo.bar(Foo.kt:42)",
            "access_token=supersecret123456"
        )

        sensitiveSamples.forEach { sample ->
            val sanitized = BackupErrorSanitizer.sanitizeMessage(sample, fallback)
            assertEquals("Expected fallback for sensitive error: $sample", fallback, sanitized)
        }

        // Typed exceptions map cleanly without echoing raw messages.
        assertEquals(
            BackupErrorCategory.AUTH_EXPIRED,
            BackupErrorSanitizer.classifyBackupError(DriveUnauthorizedException("ya29.secret"))
        )
        assertFalse(
            BackupErrorSanitizer.sanitizeThrowable(DriveUnauthorizedException("ya29.secret"))
                .contains("ya29")
        )
        assertEquals(
            "Google Drive rate limit reached. Please try again in a moment.",
            BackupErrorSanitizer.sanitizeThrowable(DriveHttpException(429, """{"error":"raw"}"""))
        )
        assertEquals(
            "Backup file was not found in Google Drive.",
            BackupErrorSanitizer.sanitizeThrowable(DriveNotFoundException("/data/secret/path"))
        )
        assertEquals(
            "Network error while communicating with Google Drive. Check your connection and try again.",
            BackupErrorSanitizer.sanitizeThrowable(DriveNetworkException("Bearer abc"))
        )
        assertEquals(
            BackupErrorCategory.INTEGRITY,
            BackupErrorSanitizer.classifyBackupError(
                RestoreJournalDurabilityException("fsync /data/user/0/vault")
            )
        )
        assertFalse(
            BackupErrorSanitizer.sanitizeThrowable(
                VaultCryptoException("Bad recovery key ABCD-EFGH-JKLM-NPQR")
            ).contains("ABCD")
        )
        assertEquals(
            "Another backup or restore operation is already running.",
            BackupErrorSanitizer.sanitizeThrowable(IllegalStateException("Operation already running"))
        )
    }
}
