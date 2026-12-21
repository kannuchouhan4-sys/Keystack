const {
  initializeTestEnvironment,
  assertFails,
  assertSucceeds,
} = require("@firebase/rules-unit-testing");
const { test, before, after, beforeEach } = require("node:test");
const fs = require("node:fs");

let testEnv;
const PROJECT_ID = process.env.GCP_PROJECT || "demo-no-project";
const ALICE_UID = "alice_vault_1";
const BOB_UID = "bob_vault_2";

const [emulatorHost, emulatorPortStr] = (
  process.env.FIRESTORE_EMULATOR_HOST || "127.0.0.1:8085"
).split(":");
const emulatorPort = parseInt(emulatorPortStr, 10);

before(async () => {
  const rules = fs.readFileSync("./firestore.rules", "utf8");
  testEnv = await initializeTestEnvironment({
    projectId: PROJECT_ID,
    firestore: {
      rules,
      host: emulatorHost,
      port: emulatorPort,
    },
  });
});

after(async () => {
  if (testEnv) {
    await testEnv.cleanup();
  }
});

beforeEach(async () => {
  if (testEnv) {
    await testEnv.clearFirestore();
  }
});

function sampleProfile(uid, profileId, now) {
  return {
    userId: uid,
    profileRefId: profileId,
    encryptedMetadataBlob: "ZW5jcnlwdGVkX2Jsb2JfZXhhbXBsZQ==",
    kdfAlgorithm: "PBKDF2-HMAC-SHA256",
    kdfIterations: 150000,
    kdfSaltB64: "c2FsdF8xMjM0NTY3ODkwMTIzNDU2",
    documentCount: 0,
    credentialCount: 0,
    storageBytes: 0,
    driveBackupConnected: false,
    schemaVersion: 1,
    createdAt: now,
    updatedAt: now,
  };
}

function sampleBackup(uid, profileId, now, status = "EXPORTED") {
  return {
    userId: uid,
    profileRefId: profileId,
    versionNumber: 1,
    checksumSha256: "a".repeat(64),
    itemCount: 3,
    totalBytes: 4096,
    status,
    encryptedManifestBlob: "bWFuaWZlc3RfYmxvYl9leGFtcGxl",
    destination: "LOCAL_EXPORT",
    createdAt: now,
    updatedAt: now,
  };
}

test("Unauthenticated users are denied access to all collections", async () => {
  const db = testEnv.unauthenticatedContext().firestore();
  const now = new Date(Date.now() - 2000);
  await assertFails(db.collection("users").doc(ALICE_UID).get());
  await assertFails(
    db.collection("users").doc(ALICE_UID).set({
      userId: ALICE_UID,
      autoLockSeconds: 60,
      biometricEnabled: false,
      themeMode: "system",
      createdAt: now,
      updatedAt: now,
    })
  );
  await assertFails(
    db.collection("users").doc(ALICE_UID).collection("profiles").get()
  );
});

test("AccountRecord: owner can create/update; cross-user and extra keys rejected", async () => {
  const aliceDb = testEnv.authenticatedContext(ALICE_UID).firestore();
  const bobDb = testEnv.authenticatedContext(BOB_UID).firestore();
  const now = new Date(Date.now() - 5000);

  await assertSucceeds(
    aliceDb.collection("users").doc(ALICE_UID).set({
      userId: ALICE_UID,
      accountLabel: "Alice Vault",
      autoLockSeconds: 60,
      biometricEnabled: true,
      themeMode: "light",
      createdAt: now,
      updatedAt: now,
    })
  );

  await assertSucceeds(
    aliceDb.collection("users").doc(ALICE_UID).update({
      autoLockSeconds: 300,
      themeMode: "dark",
      updatedAt: new Date(Date.now() - 1000),
    })
  );

  // Immutable createdAt cannot be altered
  await assertFails(
    aliceDb.collection("users").doc(ALICE_UID).update({
      createdAt: new Date(Date.now() - 1000),
      updatedAt: new Date(Date.now() - 1000),
    })
  );

  // Cross-user read & write blocked
  await assertFails(bobDb.collection("users").doc(ALICE_UID).get());
  await assertFails(
    bobDb.collection("users").doc(ALICE_UID).update({
      themeMode: "light",
      updatedAt: new Date(Date.now() - 1000),
    })
  );

  // Future timestamp rejected
  await assertFails(
    aliceDb.collection("users").doc(ALICE_UID).update({
      autoLockSeconds: 30,
      updatedAt: new Date(Date.now() + 60000),
    })
  );

  // Ghost field injection blocked
  await assertFails(
    bobDb.collection("users").doc(BOB_UID).set({
      userId: BOB_UID,
      autoLockSeconds: 60,
      biometricEnabled: false,
      themeMode: "system",
      isAdmin: true,
      createdAt: now,
      updatedAt: now,
    })
  );
});

test("CloudProfileManifest: owner isolation, empty list, shadow update, and @DocumentId absence", async () => {
  const aliceDb = testEnv.authenticatedContext(ALICE_UID).firestore();
  const bobDb = testEnv.authenticatedContext(BOB_UID).firestore();
  const now = new Date(Date.now() - 5000);
  const profileId = "pf_8f91a2c3d4e5";

  // Empty list query succeeds for owner
  await assertSucceeds(
    aliceDb.collection("users").doc(ALICE_UID).collection("profiles").get()
  );

  await assertSucceeds(
    aliceDb
      .collection("users")
      .doc(ALICE_UID)
      .collection("profiles")
      .doc(profileId)
      .set(sampleProfile(ALICE_UID, profileId, now))
  );

  // Partial update allowed for counts/blob
  await assertSucceeds(
    aliceDb
      .collection("users")
      .doc(ALICE_UID)
      .collection("profiles")
      .doc(profileId)
      .update({
        documentCount: 4,
        credentialCount: 2,
        storageBytes: 81920,
        updatedAt: new Date(Date.now() - 1000),
      })
  );

  // Extra "id" key rejected (matches @DocumentId)
  await assertFails(
    aliceDb
      .collection("users")
      .doc(ALICE_UID)
      .collection("profiles")
      .doc("pf_bad_id")
      .set({
        id: "pf_bad_id",
        ...sampleProfile(ALICE_UID, "pf_bad_id", now),
      })
  );

  // Cross-user access blocked
  await assertFails(
    bobDb
      .collection("users")
      .doc(ALICE_UID)
      .collection("profiles")
      .doc(profileId)
      .get()
  );
  await assertFails(
    bobDb.collection("users").doc(ALICE_UID).collection("profiles").get()
  );
});

test("CloudBackupRecord: requires parent profile, terminal VERIFIED lock, valid SHA-256", async () => {
  const aliceDb = testEnv.authenticatedContext(ALICE_UID).firestore();
  const now = new Date(Date.now() - 5000);
  const profileId = "pf_8f91a2c3d4e5";

  // Orphan backup without parent profile fails
  await assertFails(
    aliceDb
      .collection("users")
      .doc(ALICE_UID)
      .collection("profiles")
      .doc("pf_missing")
      .collection("backups")
      .doc("bk_1")
      .set(sampleBackup(ALICE_UID, "pf_missing", now))
  );

  await assertSucceeds(
    aliceDb
      .collection("users")
      .doc(ALICE_UID)
      .collection("profiles")
      .doc(profileId)
      .set(sampleProfile(ALICE_UID, profileId, now))
  );

  // Invalid checksum rejected
  await assertFails(
    aliceDb
      .collection("users")
      .doc(ALICE_UID)
      .collection("profiles")
      .doc(profileId)
      .collection("backups")
      .doc("bk_bad")
      .set({
        ...sampleBackup(ALICE_UID, profileId, now),
        checksumSha256: "not-a-sha256",
      })
  );

  await assertSucceeds(
    aliceDb
      .collection("users")
      .doc(ALICE_UID)
      .collection("profiles")
      .doc(profileId)
      .collection("backups")
      .doc("bk_1")
      .set(sampleBackup(ALICE_UID, profileId, now, "EXPORTED"))
  );

  // Transition EXPORTED -> VERIFIED succeeds
  await assertSucceeds(
    aliceDb
      .collection("users")
      .doc(ALICE_UID)
      .collection("profiles")
      .doc(profileId)
      .collection("backups")
      .doc("bk_1")
      .update({
        status: "VERIFIED",
        updatedAt: new Date(Date.now() - 1000),
      })
  );

  // Terminal VERIFIED record cannot be mutated
  await assertFails(
    aliceDb
      .collection("users")
      .doc(ALICE_UID)
      .collection("profiles")
      .doc(profileId)
      .collection("backups")
      .doc("bk_1")
      .update({
        status: "FAILED",
        updatedAt: new Date(Date.now() - 500),
      })
  );

  // Owner list succeeds
  await assertSucceeds(
    aliceDb
      .collection("users")
      .doc(ALICE_UID)
      .collection("profiles")
      .doc(profileId)
      .collection("backups")
      .get()
  );
});
