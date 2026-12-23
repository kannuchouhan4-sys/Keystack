import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import vm from "node:vm";
import { fileURLToPath } from "node:url";
import {
  signForwardingRequest,
  type SupportedEmailAction,
} from "../functions/send-email/core.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CODE_GS_PATH = path.join(__dirname, "Code.gs");
const CODE_GS_SOURCE = fs.readFileSync(CODE_GS_PATH, "utf8");

// Strictly test-only constants (never real credentials or real OTPs).
const TEST_HMAC_SECRET = "test-only-gas-hmac-secret-minimum-32-bytes-012345";
const TEST_EMAIL = "vault.user@example.test";
const TEST_BASE_MS = 1_760_000_000_000;
const TEST_BASE_SEC = Math.floor(TEST_BASE_MS / 1000);

interface SentMail {
  to: string;
  name?: string;
  subject: string;
  body: string;
  htmlBody?: string;
}

interface AppsScriptEnvOptions {
  initialProps?: Record<string, string>;
  remainingQuota?: number;
  tryLockBehavior?: () => boolean;
  onGetProperties?: () => void;
  onSetProperties?: (batch: Record<string, string>, store: Map<string, string>) => void;
  onSetProperty?: (key: string, value: string, store: Map<string, string>) => void;
  onDeleteProperty?: (key: string, store: Map<string, string>) => void;
  onSendEmail?: (mail: SentMail, stateSnapshot: Record<string, string>) => void;
  getUuid?: () => string;
  nowMs?: () => number;
}

interface AppsScriptModule {
  doGet(e: unknown): { getContent(): string; getMimeType(): string };
  doPost(e: unknown): { getContent(): string; getMimeType(): string };
  getMailerStatus(): {
    hmacSecretConfigured: boolean;
    hmacSecretByteLength: number;
    remainingDailyMailQuota: number | null;
    globalRateStateCorrupt: boolean;
    counts: Record<string, number>;
  };
  diagnoseRateLimitState(): {
    globalState: string;
    globalReason: string | null;
    validRecipientBuckets: number;
    corruptRecipientBuckets: number;
  };
  resetCorruptRateLimitState(
    target: string,
    confirmToken: string,
  ): {
    ok: boolean;
    clearedGlobal?: boolean;
    clearedRecipientBuckets?: number;
    error?: string;
  };
  cleanupExpiredRecords(): { ok: boolean; deletedCount?: number; error?: string };
  reconcileWebhookRecord(
    webhookId: string,
    resolution: string,
  ): { ok: boolean; state?: string; error?: string; currentState?: string; uncertain?: boolean };
  runKeyStackRuntimeSelfTest(): {
    ok: boolean;
    runtimeChecksPassed: number;
    runtimeChecksFailed: number;
    runtimeChecksSkipped: number;
    checks: Array<{ name: string; status: string; detail?: string }>;
    skippedChecks: string[];
    mailAppInvoked: boolean;
    productionStateModified: boolean;
    tempPropertiesCleaned: boolean;
    timestampUtc: string;
  };
}

function toSignedJavaBytes(buf: Buffer): number[] {
  const out: number[] = [];
  for (let i = 0; i < buf.length; i++) {
    const b = buf[i];
    out.push(b >= 128 ? b - 256 : b);
  }
  return out;
}

function createMockAppsScriptEnv(options?: AppsScriptEnvOptions) {
  const store = new Map<string, string>(
    Object.entries({
      KEYSTACK_MAILER_HMAC_SECRET: TEST_HMAC_SECRET,
      ...(options?.initialProps ?? {}),
    }),
  );
  const sentMails: SentMail[] = [];
  const logs: string[] = [];
  const stateHistory: Array<{ key: string; state: string }> = [];
  let lockHeld = false;
  let tryLockCalls = 0;
  let releaseCalls = 0;
  let quota = options?.remainingQuota ?? 100;
  let currentNowMs = options?.nowMs ? options.nowMs() : TEST_BASE_MS;

  function recordIfWebhook(key: string, val: string): void {
    if (key.startsWith("w:")) {
      try {
        const parsed = JSON.parse(val) as { s?: string };
        if (parsed.s) {
          stateHistory.push({ key, state: parsed.s });
        }
      } catch {
        // ignore non-json
      }
    }
  }

  const scriptProps = {
    getProperty(key: string): string | null {
      return store.has(key) ? store.get(key)! : null;
    },
    getProperties(): Record<string, string> {
      if (options?.onGetProperties) {
        options.onGetProperties();
      }
      return Object.fromEntries(store.entries());
    },
    setProperty(key: string, value: string): void {
      if (options?.onSetProperty) {
        options.onSetProperty(key, String(value), store);
      }
      store.set(key, String(value));
      recordIfWebhook(key, String(value));
    },
    setProperties(batch: Record<string, string>, deleteAllOthers?: boolean): void {
      if (options?.onSetProperties) {
        options.onSetProperties(batch, store);
      }
      if (deleteAllOthers) {
        store.clear();
      }
      for (const [k, v] of Object.entries(batch)) {
        store.set(k, String(v));
        recordIfWebhook(k, String(v));
      }
    },
    deleteProperty(key: string): void {
      if (options?.onDeleteProperty) {
        options.onDeleteProperty(key, store);
      }
      store.delete(key);
    },
  };

  const sandbox = {
    module: { exports: {} as AppsScriptModule },
    exports: {},
    Date: class MockDate extends Date {
      constructor(...args: ConstructorParameters<typeof Date>) {
        if (args.length === 0) {
          super(options?.nowMs ? options.nowMs() : currentNowMs);
        } else {
          super(...args);
        }
      }
      static now(): number {
        return options?.nowMs ? options.nowMs() : currentNowMs;
      }
    },
    PropertiesService: {
      getScriptProperties: () => scriptProps,
    },
    Logger: {
      log(msg: string): void {
        logs.push(String(msg));
      },
    },
    LockService: {
      getScriptLock: () => ({
        tryLock(_timeoutMs: number): boolean {
          tryLockCalls += 1;
          if (options?.tryLockBehavior) {
            const acquired = options.tryLockBehavior();
            if (acquired) lockHeld = true;
            return acquired;
          }
          if (lockHeld) return false;
          lockHeld = true;
          return true;
        },
        releaseLock(): void {
          releaseCalls += 1;
          lockHeld = false;
        },
      }),
    },
    Utilities: {
      Charset: { UTF_8: "UTF_8" },
      DigestAlgorithm: { SHA_256: "SHA_256" },
      computeHmacSha256Signature(value: string, key: string): number[] {
        const mac = crypto
          .createHmac("sha256", Buffer.from(key, "utf8"))
          .update(Buffer.from(value, "utf8"))
          .digest();
        return toSignedJavaBytes(mac);
      },
      computeDigest(_alg: string, value: string): number[] {
        const digest = crypto
          .createHash("sha256")
          .update(Buffer.from(value, "utf8"))
          .digest();
        return toSignedJavaBytes(digest);
      },
      newBlob(str: string) {
        return {
          getBytes: () => toSignedJavaBytes(Buffer.from(str, "utf8")),
        };
      },
      getUuid(): string {
        return options?.getUuid ? options.getUuid() : crypto.randomUUID();
      },
    },
    MailApp: {
      getRemainingDailyQuota: () => quota,
      sendEmail(mail: SentMail): void {
        const snapshot = Object.fromEntries(store.entries());
        if (options?.onSendEmail) {
          options.onSendEmail(mail, snapshot);
        }
        sentMails.push(mail);
        quota = Math.max(0, quota - 1);
      },
    },
    ContentService: {
      MimeType: { JSON: "application/json" },
      createTextOutput(text: string) {
        let mimeType = "text/plain";
        const output = {
          setMimeType(m: string) {
            mimeType = m;
            return output;
          },
          getContent: () => text,
          getMimeType: () => mimeType,
        };
        return output;
      },
    },
  };

  vm.runInNewContext(CODE_GS_SOURCE, sandbox, { filename: "Code.gs" });

  function parseOutput(out: { getContent(): string; getMimeType(): string }) {
    assert.equal(out.getMimeType(), "application/json");
    return JSON.parse(out.getContent()) as {
      ok: boolean;
      error?: string;
      uncertain?: boolean;
    };
  }

  return {
    api: sandbox.module.exports,
    store,
    sentMails,
    logs,
    stateHistory,
    setNowSec(sec: number) {
      currentNowMs = sec * 1000;
    },
    getLockStats: () => ({ tryLockCalls, releaseCalls, lockHeld }),
    parseOutput,
  };
}

function nonceHex(seed: number): string {
  return seed.toString(16).padStart(32, "0");
}

function webhookKeyFor(webhookId: string): string {
  return (
    "w:" +
    crypto.createHash("sha256").update(webhookId, "utf8").digest("hex").slice(0, 32)
  );
}

function nonceKeyFor(nonce: string): string {
  return (
    "n:" + crypto.createHash("sha256").update(nonce, "utf8").digest("hex").slice(0, 32)
  );
}

async function makeSignedEvent(overrides?: {
  webhookId?: string;
  email?: string;
  otp?: string;
  action?: SupportedEmailAction;
  timestampSeconds?: number;
  nonce?: string;
  secret?: string;
  includeHeaders?: boolean;
  headerOverrides?: Record<string, string>;
  contentType?: string;
}) {
  const signed = await signForwardingRequest(
    overrides?.webhookId ?? "msg_gas_001",
    {
      email: overrides?.email ?? TEST_EMAIL,
      otp: overrides?.otp ?? "000123",
      action: overrides?.action ?? "signup",
    },
    overrides?.secret ?? TEST_HMAC_SECRET,
    overrides?.timestampSeconds ?? TEST_BASE_SEC,
    overrides?.nonce ?? nonceHex(1),
  );

  const event: Record<string, unknown> = {
    postData: {
      type: overrides?.contentType ?? "application/json; charset=utf-8",
      contents: signed.bodyText,
      length: Buffer.byteLength(signed.bodyText, "utf8"),
      name: "postData",
    },
  };

  if (overrides?.includeHeaders) {
    event.headers = {
      ...signed.headers,
      ...(overrides.headerOverrides ?? {}),
    };
  }

  return { event, signed };
}

test("accepts valid KEYSTACK-MAILER-V2 request from core.ts (no e.headers), preserves leading-zero OTP, and orders states properly", async () => {
  let stateDuringSend: string | null = null;
  const env = createMockAppsScriptEnv({
    onSendEmail: (_mail, snapshot) => {
      const rec = JSON.parse(snapshot[webhookKeyFor("msg_gas_valid_1")]) as { s: string };
      stateDuringSend = rec.s;
    },
  });

  // Real Apps Script Web App has no e.headers.
  const { event } = await makeSignedEvent({
    webhookId: "msg_gas_valid_1",
    otp: "000123",
    action: "signup",
    nonce: nonceHex(101),
    includeHeaders: false,
  });
  const res = env.parseOutput(env.api.doPost(event));

  assert.deepEqual(res, { ok: true });
  assert.equal(env.sentMails.length, 1);
  assert.equal(env.sentMails[0].to, TEST_EMAIL);
  assert.equal(env.sentMails[0].name, "KeyStack");
  assert.equal(env.sentMails[0].subject, "Your KeyStack verification code");
  assert.equal(env.sentMails[0].htmlBody, undefined);
  assert.equal(env.sentMails[0].body.includes("000123"), true);
  assert.equal(env.sentMails[0].body.includes("http://"), false);
  assert.equal(env.sentMails[0].body.includes("https://"), false);
  assert.equal(env.sentMails[0].body.toLowerCase().includes("never share"), true);

  // State MUST be SENDING while MailApp.sendEmail executes, and strictly RESERVED -> SENDING -> DELIVERED.
  assert.equal(stateDuringSend, "SENDING");
  assert.deepEqual(
    env.stateHistory.map((h) => h.state),
    ["RESERVED", "SENDING", "DELIVERED"],
  );
  // Privacy check: raw email, OTP, webhook_id, and nonce must not appear in ScriptProperties.
  const allSerialized = JSON.stringify(Object.fromEntries(env.store.entries()));
  assert.equal(allSerialized.includes(TEST_EMAIL), false);
  assert.equal(allSerialized.includes("000123"), false);
  assert.equal(allSerialized.includes("msg_gas_valid_1"), false);
  assert.equal(allSerialized.includes(nonceHex(101)), false);
  assert.equal(env.getLockStats().lockHeld, false);
});

test("supports magiclink action with numeric OTP only and accepts matching optional headers", async () => {
  const env = createMockAppsScriptEnv();
  const { event } = await makeSignedEvent({
    webhookId: "msg_gas_magic_1",
    otp: "042009",
    action: "magiclink",
    nonce: nonceHex(102),
    includeHeaders: true,
  });

  const res = env.parseOutput(env.api.doPost(event));
  assert.deepEqual(res, { ok: true });
  assert.equal(env.sentMails.length, 1);
  assert.equal(env.sentMails[0].body.includes("042009"), true);
  assert.equal(env.sentMails[0].body.includes("sign in"), true);
});

test("rejects invalid signature and mismatched webhook-id header without sending or mutating state", async () => {
  const env = createMockAppsScriptEnv();

  // Wrong secret signature.
  const badSig = await makeSignedEvent({
    webhookId: "msg_bad_sig",
    nonce: nonceHex(201),
    secret: "wrong-test-only-secret-minimum-32-bytes-long-99999",
  });
  const badSigRes = env.parseOutput(env.api.doPost(badSig.event));
  assert.deepEqual(badSigRes, { ok: false, error: "invalid_signature", uncertain: false });

  // Header webhook-id differs from signed JSON body webhook_id.
  const mismatch = await makeSignedEvent({
    webhookId: "msg_body_id",
    nonce: nonceHex(202),
    includeHeaders: true,
    headerOverrides: { "X-KeyStack-Webhook-Id": "msg_other_header_id" },
  });
  const mismatchRes = env.parseOutput(env.api.doPost(mismatch.event));
  assert.deepEqual(mismatchRes, {
    ok: false,
    error: "header_mismatch_webhook_id",
    uncertain: false,
  });

  assert.equal(env.sentMails.length, 0);
  assert.equal(env.store.has(webhookKeyFor("msg_bad_sig")), false);
  assert.equal(env.store.has(webhookKeyFor("msg_body_id")), false);
});

test("rejects replayed webhook_id and replayed nonce durably", async () => {
  const env = createMockAppsScriptEnv();

  const first = await makeSignedEvent({ webhookId: "msg_replay_a", nonce: nonceHex(301) });
  assert.deepEqual(env.parseOutput(env.api.doPost(first.event)), { ok: true });

  // Same webhook_id, fresh nonce.
  const replayId = await makeSignedEvent({ webhookId: "msg_replay_a", nonce: nonceHex(302) });
  assert.deepEqual(env.parseOutput(env.api.doPost(replayId.event)), {
    ok: false,
    error: "duplicate_webhook",
    uncertain: true,
  });

  // Fresh webhook_id, same nonce.
  const replayNonce = await makeSignedEvent({ webhookId: "msg_replay_b", nonce: nonceHex(301) });
  assert.deepEqual(env.parseOutput(env.api.doPost(replayNonce.event)), {
    ok: false,
    error: "replayed_nonce",
    uncertain: false,
  });

  assert.equal(env.sentMails.length, 1);
});

test("rejects expired timestamps, invalid OTPs, invalid actions, unexpected fields, GET, and non-JSON", async () => {
  const env = createMockAppsScriptEnv();

  // Expired timestamp.
  const stale = await makeSignedEvent({
    webhookId: "msg_stale",
    nonce: nonceHex(401),
    timestampSeconds: TEST_BASE_SEC - 301,
  });
  assert.deepEqual(env.parseOutput(env.api.doPost(stale.event)), {
    ok: false,
    error: "stale_timestamp",
    uncertain: false,
  });

  // Invalid OTPs (including numeric 123456 instead of string).
  for (const badOtp of ["", "12345", "1234567", "12ab56", 123456]) {
    const res = env.parseOutput(
      env.api.doPost({
        postData: {
          type: "application/json",
          contents: JSON.stringify({
            webhook_id: "msg_bad_otp",
            email: TEST_EMAIL,
            otp: badOtp,
            action: "signup",
            timestamp: String(TEST_BASE_SEC),
            nonce: nonceHex(402),
            signature_version: "v2",
            signature: "a".repeat(64),
          }),
        },
      }),
    );
    assert.deepEqual(res, { ok: false, error: "invalid_otp", uncertain: false });
  }

  // Unsupported actions (including email_change).
  for (const badAction of ["email_change", "recovery", "invite", "unknown"]) {
    const res = env.parseOutput(
      env.api.doPost({
        postData: {
          type: "application/json",
          contents: JSON.stringify({
            webhook_id: "msg_bad_action",
            email: TEST_EMAIL,
            otp: "000123",
            action: badAction,
            timestamp: String(TEST_BASE_SEC),
            nonce: nonceHex(403),
            signature_version: "v2",
            signature: "a".repeat(64),
          }),
        },
      }),
    );
    assert.deepEqual(res, { ok: false, error: "unsupported_action", uncertain: false });
  }

  // Unexpected fields (confirmation_url, htmlBody, token_hash, etc.).
  const extraField = await makeSignedEvent({ webhookId: "msg_extra", nonce: nonceHex(404) });
  const parsed = JSON.parse(extraField.signed.bodyText) as Record<string, unknown>;
  parsed.confirmation_url = "https://example.invalid/click";
  assert.deepEqual(
    env.parseOutput(
      env.api.doPost({
        postData: { type: "application/json", contents: JSON.stringify(parsed) },
      }),
    ),
    { ok: false, error: "unexpected_payload_fields", uncertain: false },
  );

  // GET rejected.
  assert.deepEqual(env.parseOutput(env.api.doGet({})), {
    ok: false,
    error: "method_not_allowed",
    uncertain: false,
  });

  // Non-JSON content type rejected.
  assert.deepEqual(
    env.parseOutput(
      env.api.doPost({
        postData: { type: "text/plain", contents: "{}" },
      }),
    ),
    { ok: false, error: "unsupported_media_type", uncertain: false },
  );

  assert.equal(env.sentMails.length, 0);
});

test("handles concurrent lock contention and in-flight SENDING duplicate safely", async () => {
  // 1. Lock timeout fails cleanly without creating records.
  const lockedEnv = createMockAppsScriptEnv({
    tryLockBehavior: () => false,
  });
  const req1 = await makeSignedEvent({ webhookId: "msg_locked", nonce: nonceHex(501) });
  assert.deepEqual(lockedEnv.parseOutput(lockedEnv.api.doPost(req1.event)), {
    ok: false,
    error: "lock_timeout",
    uncertain: false,
  });
  assert.equal(lockedEnv.sentMails.length, 0);
  assert.equal(lockedEnv.store.has(webhookKeyFor("msg_locked")), false);

  // 2. Existing SENDING record blocks duplicate concurrent execution.
  const existingKey = webhookKeyFor("msg_inflight");
  const inflightEnv = createMockAppsScriptEnv({
    initialProps: {
      [existingKey]: JSON.stringify({
        s: "SENDING",
        t: TEST_BASE_SEC,
        u: TEST_BASE_SEC,
      }),
    },
  });
  const dupReq = await makeSignedEvent({ webhookId: "msg_inflight", nonce: nonceHex(502) });
  assert.deepEqual(inflightEnv.parseOutput(inflightEnv.api.doPost(dupReq.event)), {
    ok: false,
    error: "webhook_in_progress",
    uncertain: true,
  });
  assert.equal(inflightEnv.sentMails.length, 0);
});

test("enforces per-recipient and global rate limits and quota reserve without false DELIVERED records", async () => {
  // Per-recipient limit = 2 per 10-min window.
  const env = createMockAppsScriptEnv({
    initialProps: {
      RATE_LIMIT_PER_RECIPIENT_MAX: "2",
      RATE_LIMIT_PER_RECIPIENT_WINDOW_SEC: "600",
      RATE_LIMIT_GLOBAL_MINUTE_MAX: "3",
      MIN_REMAINING_QUOTA_RESERVE: "5",
    },
  });

  const r1 = await makeSignedEvent({ webhookId: "msg_rl_1", nonce: nonceHex(601) });
  const r2 = await makeSignedEvent({ webhookId: "msg_rl_2", nonce: nonceHex(602) });
  const r3 = await makeSignedEvent({ webhookId: "msg_rl_3", nonce: nonceHex(603) });

  assert.deepEqual(env.parseOutput(env.api.doPost(r1.event)), { ok: true });
  assert.deepEqual(env.parseOutput(env.api.doPost(r2.event)), { ok: true });
  assert.deepEqual(env.parseOutput(env.api.doPost(r3.event)), {
    ok: false,
    error: "rate_limited",
    uncertain: false,
  });
  // Crucial: rate-limited webhook MUST NOT be recorded as DELIVERED or UNCERTAIN.
  assert.equal(env.store.has(webhookKeyFor("msg_rl_3")), false);
  assert.equal(env.store.has(nonceKeyFor(nonceHex(603))), false);

  // Global minute limit blocks a different recipient after 1 more send (total 3 in 60s).
  const other1 = await makeSignedEvent({
    webhookId: "msg_rl_other_1",
    email: "other1@example.test",
    nonce: nonceHex(604),
  });
  const other2 = await makeSignedEvent({
    webhookId: "msg_rl_other_2",
    email: "other2@example.test",
    nonce: nonceHex(605),
  });
  assert.deepEqual(env.parseOutput(env.api.doPost(other1.event)), { ok: true });
  assert.deepEqual(env.parseOutput(env.api.doPost(other2.event)), {
    ok: false,
    error: "rate_limited",
    uncertain: false,
  });
  assert.equal(env.store.has(webhookKeyFor("msg_rl_other_2")), false);

  // After window expires, the earlier rate-limited request succeeds cleanly.
  env.setNowSec(TEST_BASE_SEC + 601);
  const r3Later = await makeSignedEvent({
    webhookId: "msg_rl_3",
    nonce: nonceHex(603),
    timestampSeconds: TEST_BASE_SEC + 601,
  });
  assert.deepEqual(env.parseOutput(env.api.doPost(r3Later.event)), { ok: true });

  // Quota reserve blocks send without false DELIVERED record.
  const lowQuotaEnv = createMockAppsScriptEnv({
    remainingQuota: 5,
    initialProps: { MIN_REMAINING_QUOTA_RESERVE: "5" },
  });
  const qReq = await makeSignedEvent({ webhookId: "msg_quota", nonce: nonceHex(606) });
  assert.deepEqual(lowQuotaEnv.parseOutput(lowQuotaEnv.api.doPost(qReq.event)), {
    ok: false,
    error: "quota_exhausted",
    uncertain: false,
  });
  assert.equal(lowQuotaEnv.store.has(webhookKeyFor("msg_quota")), false);
  assert.equal(lowQuotaEnv.sentMails.length, 0);
});

test("MailApp failure marks UNCERTAIN, blocks automatic retry, and supports manual reconciliation", async () => {
  const env = createMockAppsScriptEnv({
    onSendEmail: () => {
      throw new Error("Transient Apps Script mail error");
    },
  });

  const first = await makeSignedEvent({ webhookId: "msg_fail_1", nonce: nonceHex(701) });
  assert.deepEqual(env.parseOutput(env.api.doPost(first.event)), {
    ok: false,
    error: "mail_delivery_uncertain",
    uncertain: true,
  });

  const stored = JSON.parse(env.store.get(webhookKeyFor("msg_fail_1"))!) as { s: string };
  assert.equal(stored.s, "UNCERTAIN");

  // Retry with same webhook_id and fresh nonce is strictly blocked.
  const retry = await makeSignedEvent({ webhookId: "msg_fail_1", nonce: nonceHex(702) });
  assert.deepEqual(env.parseOutput(env.api.doPost(retry.event)), {
    ok: false,
    error: "webhook_uncertain",
    uncertain: true,
  });

  // Cleanup MUST NOT delete UNCERTAIN or SENDING records even far in the future.
  const sendingKey = webhookKeyFor("msg_stuck_sending");
  env.store.set(
    sendingKey,
    JSON.stringify({ s: "SENDING", t: TEST_BASE_SEC - 1_000_000, u: TEST_BASE_SEC - 1_000_000 }),
  );
  const deliveredKey = webhookKeyFor("msg_old_delivered");
  env.store.set(
    deliveredKey,
    JSON.stringify({ s: "DELIVERED", t: TEST_BASE_SEC - 700_000, u: TEST_BASE_SEC - 700_000 }),
  );

  env.setNowSec(TEST_BASE_SEC + 1_000_000);
  const cleanup = env.api.cleanupExpiredRecords();
  assert.equal(cleanup.ok, true);
  assert.equal(env.store.has(deliveredKey), false);
  assert.equal(env.store.has(webhookKeyFor("msg_fail_1")), true);
  assert.equal(env.store.has(sendingKey), true);

  // Manual reconciliation to CLEAR deletes webhook lock without clearing an active nonce.
  assert.equal(env.store.has(nonceKeyFor(nonceHex(701))), false); // expired and pruned by +1_000_000s cleanup
  env.store.set(nonceKeyFor(nonceHex(799)), String(TEST_BASE_SEC + 1_000_000));
  const recResult = env.api.reconcileWebhookRecord("msg_fail_1", "CLEAR");
  assert.deepEqual({ ...recResult }, { ok: true, state: "CLEARED" });
  assert.equal(env.store.has(webhookKeyFor("msg_fail_1")), false);
  assert.equal(env.store.has(nonceKeyFor(nonceHex(799))), true);

  // Manual reconciliation of stuck SENDING to DELIVERED marks it finalized.
  const recSending = env.api.reconcileWebhookRecord("msg_stuck_sending", "DELIVERED");
  assert.deepEqual({ ...recSending }, { ok: true, state: "DELIVERED" });
  assert.equal(
    (JSON.parse(env.store.get(sendingKey)!) as { s: string }).s,
    "DELIVERED",
  );

  // Post-send lock timeout after MailApp succeeds leaves SENDING and returns uncertain:true.
  let lockAttempt = 0;
  const postLockEnv = createMockAppsScriptEnv({
    tryLockBehavior: () => {
      lockAttempt += 1;
      return lockAttempt === 1;
    },
  });
  const postLockReq = await makeSignedEvent({ webhookId: "msg_post_lock", nonce: nonceHex(703) });
  assert.deepEqual(postLockEnv.parseOutput(postLockEnv.api.doPost(postLockReq.event)), {
    ok: false,
    error: "post_send_state_persist_failed",
    uncertain: true,
  });
  assert.equal(postLockEnv.sentMails.length, 1);
  assert.equal(
    (JSON.parse(postLockEnv.store.get(webhookKeyFor("msg_post_lock"))!) as { s: string }).s,
    "SENDING",
  );
});

test("fails closed when HMAC secret is missing or storage approaches capacity", async () => {
  const noSecretEnv = createMockAppsScriptEnv({
    initialProps: { KEYSTACK_MAILER_HMAC_SECRET: "too-short" },
  });
  const req = await makeSignedEvent({ webhookId: "msg_no_secret", nonce: nonceHex(801) });
  assert.deepEqual(noSecretEnv.parseOutput(noSecretEnv.api.doPost(req.event)), {
    ok: false,
    error: "server_misconfigured",
    uncertain: false,
  });

  // Fill store with UNCERTAIN records up to MAX_TRACKED_PROPERTIES (50).
  const props: Record<string, string> = { MAX_TRACKED_PROPERTIES: "50" };
  for (let i = 0; i < 49; i++) {
    props[`w:${i.toString(16).padStart(32, "0")}`] = JSON.stringify({
      s: "UNCERTAIN",
      t: TEST_BASE_SEC,
      u: TEST_BASE_SEC,
    });
  }
  const fullEnv = createMockAppsScriptEnv({ initialProps: props });
  const reqFull = await makeSignedEvent({ webhookId: "msg_full", nonce: nonceHex(802) });
  assert.deepEqual(fullEnv.parseOutput(fullEnv.api.doPost(reqFull.event)), {
    ok: false,
    error: "storage_capacity_reached",
    uncertain: false,
  });
  assert.equal(fullEnv.sentMails.length, 0);
  // All 49 UNCERTAIN records remain untouched.
  for (let i = 0; i < 49; i++) {
    assert.equal(fullEnv.store.has(`w:${i.toString(16).padStart(32, "0")}`), true);
  }
});

test("getMailerStatus exposes counts and quota without leaking secrets", async () => {
  const env = createMockAppsScriptEnv();
  const req = await makeSignedEvent({ webhookId: "msg_status", nonce: nonceHex(901) });
  assert.deepEqual(env.parseOutput(env.api.doPost(req.event)), { ok: true });

  const status = env.api.getMailerStatus();
  assert.equal(status.hmacSecretConfigured, true);
  assert.equal(status.remainingDailyMailQuota, 99);
  assert.equal(status.globalRateStateCorrupt, false);
  assert.equal(status.counts.DELIVERED, 1);
  assert.equal(status.counts.CORRUPT_RECIPIENT_BUCKETS, 0);
  assert.equal(JSON.stringify(status).includes(TEST_HMAC_SECRET), false);
});

function recipientKeyFor(email: string): string {
  return (
    "r:" +
    crypto.createHash("sha256").update(email, "utf8").digest("hex").slice(0, 32)
  );
}

test("Issue A regression: classifies pre-write failures as uncertain:false and post-write failures as uncertain:true", async () => {
  // 1. Failure strictly before any persistent write -> definite rejection (uncertain:false), safe to retry.
  let shouldFailRead = true;
  const preWriteEnv = createMockAppsScriptEnv({
    onGetProperties: () => {
      if (shouldFailRead) throw new Error("Transient read failure");
    },
  });
  const preWriteReq = await makeSignedEvent({ webhookId: "msg_pre_write", nonce: nonceHex(1001) });
  assert.deepEqual(preWriteEnv.parseOutput(preWriteEnv.api.doPost(preWriteReq.event)), {
    ok: false,
    error: "reservation_failed",
    uncertain: false,
  });
  assert.equal(preWriteEnv.sentMails.length, 0);
  assert.equal(preWriteEnv.store.has(webhookKeyFor("msg_pre_write")), false);

  shouldFailRead = false;
  assert.deepEqual(preWriteEnv.parseOutput(preWriteEnv.api.doPost(preWriteReq.event)), {
    ok: true,
  });
  assert.equal(preWriteEnv.sentMails.length, 1);

  // 2. Failure during batch write after partial mutation -> uncertain:true, retry blocked.
  let failBatchWrite = true;
  const partialBatchEnv = createMockAppsScriptEnv({
    onSetProperties: (batch, store) => {
      if (failBatchWrite) {
        const wKey = webhookKeyFor("msg_partial_batch");
        store.set(wKey, batch[wKey]); // simulate partial persistence before RPC error
        throw new Error("Partial batch write error");
      }
    },
  });
  const partialReq = await makeSignedEvent({ webhookId: "msg_partial_batch", nonce: nonceHex(1002) });
  assert.deepEqual(partialBatchEnv.parseOutput(partialBatchEnv.api.doPost(partialReq.event)), {
    ok: false,
    error: "reservation_uncertain",
    uncertain: true,
  });
  assert.equal(partialBatchEnv.sentMails.length, 0);
  // Repeated delivery MUST stay blocked (never silently transitions to DELIVERED or sends).
  failBatchWrite = false;
  const partialRetry = await makeSignedEvent({
    webhookId: "msg_partial_batch",
    nonce: nonceHex(1003),
  });
  assert.deepEqual(partialBatchEnv.parseOutput(partialBatchEnv.api.doPost(partialRetry.event)), {
    ok: false,
    error: "webhook_in_progress",
    uncertain: true,
  });
  assert.equal(partialBatchEnv.sentMails.length, 0);
  // Stuck RESERVED record can be manually reconciled by owner.
  const recReserved = partialBatchEnv.api.reconcileWebhookRecord("msg_partial_batch", "CLEAR");
  assert.deepEqual({ ...recReserved }, { ok: true, state: "CLEARED" });

  // 3. Failure immediately after RESERVED persistence (before SENDING write throws) -> uncertain:true.
  const afterReservedEnv = createMockAppsScriptEnv({
    onSetProperty: (key) => {
      if (key === webhookKeyFor("msg_after_reserved")) {
        throw new Error("SENDING transition write failed");
      }
    },
  });
  const afterResReq = await makeSignedEvent({
    webhookId: "msg_after_reserved",
    nonce: nonceHex(1004),
  });
  assert.deepEqual(afterReservedEnv.parseOutput(afterReservedEnv.api.doPost(afterResReq.event)), {
    ok: false,
    error: "reservation_uncertain",
    uncertain: true,
  });
  assert.equal(afterReservedEnv.sentMails.length, 0);
  assert.equal(
    (JSON.parse(afterReservedEnv.store.get(webhookKeyFor("msg_after_reserved"))!) as { s: string }).s,
    "RESERVED",
  );
  const afterResRetry = await makeSignedEvent({
    webhookId: "msg_after_reserved",
    nonce: nonceHex(1005),
  });
  assert.deepEqual(afterReservedEnv.parseOutput(afterReservedEnv.api.doPost(afterResRetry.event)), {
    ok: false,
    error: "webhook_in_progress",
    uncertain: true,
  });
  assert.equal(afterReservedEnv.sentMails.length, 0);

  // 4. Failure during transition to DELIVERED (after MailApp returns) -> uncertain:true, leaves SENDING.
  const failDeliveredEnv = createMockAppsScriptEnv({
    onSetProperty: (_key, val) => {
      if (val.includes('"DELIVERED"')) {
        throw new Error("DELIVERED write failed");
      }
    },
  });
  const delReq = await makeSignedEvent({ webhookId: "msg_fail_delivered", nonce: nonceHex(1006) });
  assert.deepEqual(failDeliveredEnv.parseOutput(failDeliveredEnv.api.doPost(delReq.event)), {
    ok: false,
    error: "post_send_state_persist_failed",
    uncertain: true,
  });
  assert.equal(failDeliveredEnv.sentMails.length, 1);
  assert.equal(
    (JSON.parse(failDeliveredEnv.store.get(webhookKeyFor("msg_fail_delivered"))!) as { s: string }).s,
    "SENDING",
  );
  const delRetry = await makeSignedEvent({
    webhookId: "msg_fail_delivered",
    nonce: nonceHex(1007),
  });
  assert.deepEqual(failDeliveredEnv.parseOutput(failDeliveredEnv.api.doPost(delRetry.event)), {
    ok: false,
    error: "webhook_in_progress",
    uncertain: true,
  });
  assert.equal(failDeliveredEnv.sentMails.length, 1);

  // 5. Failure during transition to UNCERTAIN (after MailApp throws) -> uncertain:true, leaves SENDING.
  const failUncertainEnv = createMockAppsScriptEnv({
    onSendEmail: () => {
      throw new Error("MailApp transport error");
    },
    onSetProperty: (_key, val) => {
      if (val.includes('"UNCERTAIN"')) {
        throw new Error("UNCERTAIN write failed");
      }
    },
  });
  const uncReq = await makeSignedEvent({ webhookId: "msg_fail_uncertain", nonce: nonceHex(1008) });
  assert.deepEqual(failUncertainEnv.parseOutput(failUncertainEnv.api.doPost(uncReq.event)), {
    ok: false,
    error: "mail_delivery_uncertain",
    uncertain: true,
  });
  assert.equal(
    (JSON.parse(failUncertainEnv.store.get(webhookKeyFor("msg_fail_uncertain"))!) as { s: string }).s,
    "SENDING",
  );
  const uncRetry = await makeSignedEvent({
    webhookId: "msg_fail_uncertain",
    nonce: nonceHex(1009),
  });
  assert.deepEqual(failUncertainEnv.parseOutput(failUncertainEnv.api.doPost(uncRetry.event)), {
    ok: false,
    error: "webhook_in_progress",
    uncertain: true,
  });

  // 6. Failure during reconcileWebhookRecord write reports uncertain:true.
  const failReconcileEnv = createMockAppsScriptEnv({
    initialProps: {
      [webhookKeyFor("msg_rec_fail")]: JSON.stringify({
        s: "UNCERTAIN",
        t: TEST_BASE_SEC,
        u: TEST_BASE_SEC,
      }),
    },
    onSetProperty: () => {
      throw new Error("Reconcile write failed");
    },
  });
  const recFail = failReconcileEnv.api.reconcileWebhookRecord("msg_rec_fail", "DELIVERED");
  assert.deepEqual({ ...recFail }, {
    ok: false,
    error: "reconcile_write_uncertain",
    uncertain: true,
  });
});

test("Issue B regression: corrupt recipient and global rate-limit states fail closed without overwriting", async () => {
  const recKey = recipientKeyFor(TEST_EMAIL);
  const todayKey = new Date(TEST_BASE_SEC * 1000).toISOString().slice(0, 10);
  const futureDayKey = new Date((TEST_BASE_SEC + 86400 * 3) * 1000).toISOString().slice(0, 10);

  const corruptRecipientCases: Array<{ name: string; raw: string }> = [
    { name: "malformed json", raw: "[not-json" },
    { name: "empty string", raw: "" },
    { name: "wrong data type (object)", raw: JSON.stringify({ count: 1 }) },
    { name: "string timestamp entry", raw: JSON.stringify([String(TEST_BASE_SEC)]) },
    { name: "negative timestamp", raw: JSON.stringify([-10]) },
    { name: "non-integer timestamp", raw: JSON.stringify([TEST_BASE_SEC + 0.5]) },
    { name: "future timestamp beyond skew", raw: JSON.stringify([TEST_BASE_SEC + 301]) },
  ];

  for (let i = 0; i < corruptRecipientCases.length; i++) {
    const tc = corruptRecipientCases[i];
    const env = createMockAppsScriptEnv({
      initialProps: { [recKey]: tc.raw },
    });
    const req = await makeSignedEvent({
      webhookId: `msg_corrupt_rec_${i}`,
      nonce: nonceHex(1100 + i),
    });
    const res = env.parseOutput(env.api.doPost(req.event));
    assert.deepEqual(res, { ok: false, error: "rate_limit_state_corrupt", uncertain: false }, tc.name);
    assert.equal(env.sentMails.length, 0, tc.name);
    // Stored corrupted data must NOT be overwritten or deleted by request or cleanup.
    assert.equal(env.store.get(recKey), tc.raw, tc.name);
    assert.equal(env.store.has(webhookKeyFor(`msg_corrupt_rec_${i}`)), false, tc.name);
    env.api.cleanupExpiredRecords();
    assert.equal(env.store.get(recKey), tc.raw, `${tc.name} after cleanup`);
  }

  const corruptGlobalCases: Array<{ name: string; raw: string }> = [
    { name: "malformed global json", raw: "{broken" },
    { name: "global array instead of object", raw: "[]" },
    { name: "missing global fields", raw: JSON.stringify({ m: [], h: [] }) },
    { name: "extra global field", raw: JSON.stringify({ m: [], h: [], dk: todayKey, dc: 0, extra: 1 }) },
    { name: "invalid minute array", raw: JSON.stringify({ m: "nope", h: [], dk: todayKey, dc: 0 }) },
    { name: "invalid hour array entry", raw: JSON.stringify({ m: [], h: [TEST_BASE_SEC + 999], dk: todayKey, dc: 0 }) },
    { name: "negative daily counter", raw: JSON.stringify({ m: [], h: [], dk: todayKey, dc: -1 }) },
    { name: "non-integer daily counter", raw: JSON.stringify({ m: [], h: [], dk: todayKey, dc: 1.5 }) },
    { name: "invalid calendar day key", raw: JSON.stringify({ m: [], h: [], dk: "2025-02-31", dc: 0 }) },
    { name: "future day key", raw: JSON.stringify({ m: [], h: [], dk: futureDayKey, dc: 0 }) },
  ];

  for (let i = 0; i < corruptGlobalCases.length; i++) {
    const tc = corruptGlobalCases[i];
    const env = createMockAppsScriptEnv({
      initialProps: { "g:rate": tc.raw },
    });
    const req = await makeSignedEvent({
      webhookId: `msg_corrupt_glob_${i}`,
      nonce: nonceHex(1200 + i),
    });
    const res = env.parseOutput(env.api.doPost(req.event));
    assert.deepEqual(res, { ok: false, error: "rate_limit_state_corrupt", uncertain: false }, tc.name);
    assert.equal(env.sentMails.length, 0, tc.name);
    assert.equal(env.store.get("g:rate"), tc.raw, tc.name);
    assert.equal(env.store.has(webhookKeyFor(`msg_corrupt_glob_${i}`)), false, tc.name);
  }

  // Owner-only diagnostic & targeted recovery helpers never leak secrets or delete healthy buckets.
  const healthyRecKey = recipientKeyFor("healthy@example.test");
  const recoveryEnv = createMockAppsScriptEnv({
    initialProps: {
      [recKey]: "[broken",
      [healthyRecKey]: JSON.stringify([TEST_BASE_SEC]),
      "g:rate": "{corrupt",
    },
  });
  const diag = recoveryEnv.api.diagnoseRateLimitState();
  assert.deepEqual({ ...diag }, {
    globalState: "CORRUPT",
    globalReason: "malformed_json",
    validRecipientBuckets: 1,
    corruptRecipientBuckets: 1,
  });
  assert.equal(JSON.stringify(diag).includes(TEST_EMAIL), false);
  assert.equal(JSON.stringify(diag).includes(TEST_HMAC_SECRET), false);

  // Without confirmation token, recovery refuses.
  assert.deepEqual(
    { ...recoveryEnv.api.resetCorruptRateLimitState("GLOBAL", "WRONG") },
    { ok: false, error: "confirmation_required" },
  );
  // Clears only corrupt global and corrupt recipient buckets, keeping healthy bucket intact.
  assert.deepEqual(
    { ...recoveryEnv.api.resetCorruptRateLimitState("GLOBAL", "CONFIRM_RESET_CORRUPT_RATE_LIMITS") },
    { ok: true, clearedGlobal: true, clearedRecipientBuckets: 0 },
  );
  assert.deepEqual(
    {
      ...recoveryEnv.api.resetCorruptRateLimitState(
        "CORRUPT_RECIPIENTS",
        "CONFIRM_RESET_CORRUPT_RATE_LIMITS",
      ),
    },
    { ok: true, clearedGlobal: false, clearedRecipientBuckets: 1 },
  );
  assert.equal(recoveryEnv.store.has(recKey), false);
  assert.equal(recoveryEnv.store.has("g:rate"), false);
  assert.equal(recoveryEnv.store.has(healthyRecKey), true);

  // Refuses to wipe a healthy global counter.
  const afterSendReq = await makeSignedEvent({
    webhookId: "msg_after_recovery",
    nonce: nonceHex(1300),
  });
  assert.deepEqual(recoveryEnv.parseOutput(recoveryEnv.api.doPost(afterSendReq.event)), {
    ok: true,
  });
  assert.deepEqual(
    { ...recoveryEnv.api.resetCorruptRateLimitState("GLOBAL", "CONFIRM_RESET_CORRUPT_RATE_LIMITS") },
    { ok: false, error: "global_state_not_corrupt" },
  );
});

function signRawV2Payload(fields: {
  webhook_id: string;
  email: string;
  otp: string;
  action: string;
  timestamp: string;
  nonce: string;
}): Record<string, string> {
  const canonical = [
    "KEYSTACK-MAILER-V2",
    fields.webhook_id,
    fields.timestamp,
    fields.nonce,
    fields.action,
    fields.email,
    fields.otp,
  ].join("\n");
  const signature = crypto
    .createHmac("sha256", Buffer.from(TEST_HMAC_SECRET, "utf8"))
    .update(Buffer.from(canonical, "utf8"))
    .digest("hex");
  return {
    ...fields,
    signature_version: "v2",
    signature,
  };
}

test("Allowlist hardening regression: rejects inherited property names in actions and keys and safely handles shadowed optional headers", async () => {
  const env = createMockAppsScriptEnv();

  // 1. Validly signed actions named hasOwnProperty, constructor, __proto__, and toString are rejected.
  const inheritedActions = ["hasOwnProperty", "constructor", "__proto__", "toString"];
  for (let i = 0; i < inheritedActions.length; i++) {
    const action = inheritedActions[i];
    const bodyObj = signRawV2Payload({
      webhook_id: `msg_inh_act_${i}`,
      email: TEST_EMAIL,
      otp: "000123",
      action,
      timestamp: String(TEST_BASE_SEC),
      nonce: nonceHex(1400 + i),
    });
    const res = env.parseOutput(
      env.api.doPost({
        postData: {
          type: "application/json; charset=utf-8",
          contents: JSON.stringify(bodyObj),
        },
      }),
    );
    assert.deepEqual(res, { ok: false, error: "unsupported_action", uncertain: false }, action);
  }

  // 2. Unexpected payload keys involving inherited property names (8 keys total, replacing a real key)
  //    AND extra 9th inherited property key are both rejected with unexpected_payload_fields.
  const inheritedKeys = ["hasOwnProperty", "constructor", "__proto__", "toString"];
  for (let i = 0; i < inheritedKeys.length; i++) {
    const badKey = inheritedKeys[i];
    const base = signRawV2Payload({
      webhook_id: `msg_inh_key_${i}`,
      email: TEST_EMAIL,
      otp: "000123",
      action: "signup",
      timestamp: String(TEST_BASE_SEC),
      nonce: nonceHex(1420 + i),
    });

    // Replace one allowlisted key with an inherited property name (keeps length === 8).
    const replacedEntries = Object.entries(base).filter(([k]) => k !== "nonce");
    replacedEntries.push([badKey, nonceHex(1420 + i)]);
    const replacedJson =
      "{" +
      replacedEntries
        .map(([k, v]) => `${JSON.stringify(k)}:${JSON.stringify(v)}`)
        .join(",") +
      "}";
    const replacedRes = env.parseOutput(
      env.api.doPost({
        postData: {
          type: "application/json; charset=utf-8",
          contents: replacedJson,
        },
      }),
    );
    assert.deepEqual(
      replacedRes,
      { ok: false, error: "unexpected_payload_fields", uncertain: false },
      `replaced key ${badKey}`,
    );

    // Extra 9th inherited key alongside all 8 valid keys.
    const extraJson =
      JSON.stringify(base).slice(0, -1) + `,${JSON.stringify(badKey)}:"shadow"}`;
    const extraRes = env.parseOutput(
      env.api.doPost({
        postData: {
          type: "application/json; charset=utf-8",
          contents: extraJson,
        },
      }),
    );
    assert.deepEqual(
      extraRes,
      { ok: false, error: "unexpected_payload_fields", uncertain: false },
      `extra key ${badKey}`,
    );
  }

  // 3. Optional headers shadowing Object.prototype methods (hasOwnProperty, constructor, toString, __proto__)
  //    do not throw or break validation for legitimate signup and magiclink requests.
  const validSignup = await makeSignedEvent({
    webhookId: "msg_shadow_hdr_signup",
    action: "signup",
    nonce: nonceHex(1440),
    includeHeaders: true,
    headerOverrides: {
      hasOwnProperty: "not-a-function",
      constructor: "shadowed",
      toString: "shadowed",
      ["__proto__"]: "shadowed",
    },
  });
  assert.deepEqual(env.parseOutput(env.api.doPost(validSignup.event)), { ok: true });

  const validMagic = await makeSignedEvent({
    webhookId: "msg_shadow_hdr_magic",
    action: "magiclink",
    nonce: nonceHex(1441),
    includeHeaders: true,
    headerOverrides: {
      hasOwnProperty: "not-a-function",
      "X-KeyStack-Webhook-Id": "msg_shadow_hdr_magic",
    },
  });
  assert.deepEqual(env.parseOutput(env.api.doPost(validMagic.event)), { ok: true });

  // Shadowed header alongside mismatched webhook-id is still rejected cleanly.
  const mismatchedWithShadow = await makeSignedEvent({
    webhookId: "msg_shadow_mismatch_body",
    action: "signup",
    nonce: nonceHex(1442),
    includeHeaders: true,
    headerOverrides: {
      hasOwnProperty: "not-a-function",
      "X-KeyStack-Webhook-Id": "msg_shadow_mismatch_header",
    },
  });
  assert.deepEqual(env.parseOutput(env.api.doPost(mismatchedWithShadow.event)), {
    ok: false,
    error: "header_mismatch_webhook_id",
    uncertain: false,
  });

  assert.equal(env.sentMails.length, 2);
});

test("runKeyStackRuntimeSelfTest verifies V8 helpers safely without email, production mutations, or secret leaks", () => {
  const existingWebhookKey = webhookKeyFor("msg_prod_keep");
  const existingNonceKey = nonceKeyFor(nonceHex(1501));
  const existingRecipientKey = recipientKeyFor(TEST_EMAIL);
  const initialProps: Record<string, string> = {
    [existingWebhookKey]: JSON.stringify({
      s: "DELIVERED",
      t: TEST_BASE_SEC - 10,
      u: TEST_BASE_SEC - 10,
    }),
    [existingNonceKey]: String(TEST_BASE_SEC - 10),
    [existingRecipientKey]: JSON.stringify([TEST_BASE_SEC - 10]),
    "g:rate": JSON.stringify({
      m: [TEST_BASE_SEC - 10],
      h: [TEST_BASE_SEC - 10],
      dk: new Date(TEST_BASE_SEC * 1000).toISOString().slice(0, 10),
      dc: 1,
    }),
  };
  const env = createMockAppsScriptEnv({ initialProps });
  const beforeSnapshot = Object.fromEntries(env.store.entries());

  const report = env.api.runKeyStackRuntimeSelfTest();
  assert.equal(report.ok, true);
  assert.equal(report.runtimeChecksPassed, 12);
  assert.equal(report.runtimeChecksFailed, 0);
  assert.equal(report.runtimeChecksSkipped, 0);
  assert.equal(report.mailAppInvoked, false);
  assert.equal(report.productionStateModified, false);
  assert.equal(report.tempPropertiesCleaned, true);
  assert.equal(report.skippedChecks.some((s) => s.includes("MailApp.sendEmail")), true);
  assert.equal(report.skippedChecks.some((s) => s.includes("doPost")), true);
  assert.equal(env.sentMails.length, 0);
  assert.equal(env.getLockStats().lockHeld, false);

  // Every pre-existing Script Property is untouched and zero temp keys remain.
  assert.deepEqual(Object.fromEntries(env.store.entries()), beforeSnapshot);
  assert.equal(
    Array.from(env.store.keys()).some((k) => k.startsWith("__keystack_selftest_")),
    false,
  );

  // Returned JSON must never leak secrets, HMAC digests, emails, OTPs, nonces, or webhook IDs.
  const serialized = JSON.stringify(report);
  assert.equal(env.logs.length, 1);
  assert.equal(env.logs[0], serialized);
  assert.equal(serialized.includes(TEST_HMAC_SECRET), false);
  assert.equal(serialized.includes("keystack-selftest-only-hmac-key"), false);
  assert.equal(serialized.includes("@"), false);
  assert.equal(serialized.includes("000123"), false);
  assert.equal(serialized.includes("042009"), false);
  assert.equal(serialized.includes("msg_selftest"), false);
  assert.equal(/[a-f0-9]{64}/.test(serialized), false);
  assert.equal(/[a-f0-9]{32}/.test(serialized), false);

  // Lock contention skips script_lock_roundtrip cleanly without releasing an unacquired lock.
  const busyEnv = createMockAppsScriptEnv({
    initialProps,
    tryLockBehavior: () => false,
  });
  const busyReport = busyEnv.api.runKeyStackRuntimeSelfTest();
  assert.equal(busyReport.ok, true);
  assert.equal(busyReport.runtimeChecksSkipped, 1);
  assert.equal(busyEnv.getLockStats().releaseCalls, 0);
  assert.equal(
    busyReport.checks.find((c) => c.name === "script_lock_roundtrip")?.status,
    "SKIP",
  );
  assert.equal(busyEnv.sentMails.length, 0);

  // Partial write failure still cleans up the temp key in finally without touching production keys.
  const writeFailEnv = createMockAppsScriptEnv({
    initialProps,
    onSetProperty: (key, value, store) => {
      if (key.startsWith("__keystack_selftest_")) {
        store.set(key, value); // simulate partial write before error
        throw new Error("simulated_temp_write_failure");
      }
    },
  });
  const writeFailReport = writeFailEnv.api.runKeyStackRuntimeSelfTest();
  assert.equal(writeFailReport.ok, false);
  assert.equal(writeFailReport.runtimeChecksFailed, 1);
  assert.equal(writeFailReport.tempPropertiesCleaned, true);
  assert.deepEqual(Object.fromEntries(writeFailEnv.store.entries()), beforeSnapshot);
  assert.equal(writeFailEnv.sentMails.length, 0);

  // Cleanup failure sets tempPropertiesCleaned: false and ok: false.
  const cleanupFailEnv = createMockAppsScriptEnv({
    initialProps,
    onDeleteProperty: (key) => {
      if (key.startsWith("__keystack_selftest_")) {
        throw new Error("simulated_cleanup_failure");
      }
    },
  });
  const cleanupFailReport = cleanupFailEnv.api.runKeyStackRuntimeSelfTest();
  assert.equal(cleanupFailReport.ok, false);
  assert.equal(cleanupFailReport.tempPropertiesCleaned, false);
  assert.equal(
    cleanupFailReport.checks.some((c) => c.name === "script_properties_temp_cleanup"),
    true,
  );
  assert.equal(cleanupFailEnv.sentMails.length, 0);
});

test("runKeyStackRuntimeSelfTest skips without overwriting or deleting a pre-existing colliding temporary key", () => {
  const fixedUuid = "11111111-2222-3333-4444-555555555555";
  const collidingKey = `__keystack_selftest_${fixedUuid}_probe`;
  const collidingOriginalValue = "pre_existing_sentinel_value";
  let setCalledForCollidingKey = false;
  let deleteCalledForCollidingKey = false;

  const collisionEnv = createMockAppsScriptEnv({
    initialProps: {
      [collidingKey]: collidingOriginalValue,
    },
    getUuid: () => fixedUuid,
    onSetProperty: (key) => {
      if (key === collidingKey) {
        setCalledForCollidingKey = true;
      }
    },
    onDeleteProperty: (key) => {
      if (key === collidingKey) {
        deleteCalledForCollidingKey = true;
      }
    },
  });
  const beforeSnapshot = Object.fromEntries(collisionEnv.store.entries());

  const report = collisionEnv.api.runKeyStackRuntimeSelfTest();
  assert.equal(report.ok, true);
  assert.equal(report.runtimeChecksFailed, 0);
  assert.equal(report.runtimeChecksSkipped, 1);
  assert.equal(report.tempPropertiesCleaned, true);
  assert.equal(report.mailAppInvoked, false);
  assert.equal(report.productionStateModified, false);
  const tempCheck = report.checks.find((c) => c.name === "script_properties_temp_roundtrip");
  assert.ok(tempCheck);
  assert.deepEqual(
    { ...tempCheck },
    { name: "script_properties_temp_roundtrip", status: "SKIP", detail: "temp_key_collision" },
  );
  assert.equal(setCalledForCollidingKey, false);
  assert.equal(deleteCalledForCollidingKey, false);
  assert.equal(collisionEnv.store.get(collidingKey), collidingOriginalValue);
  assert.deepEqual(Object.fromEntries(collisionEnv.store.entries()), beforeSnapshot);
  assert.equal(collisionEnv.sentMails.length, 0);

  const serialized = JSON.stringify(report);
  assert.equal(serialized.includes(fixedUuid), false);
  assert.equal(serialized.includes(collidingOriginalValue), false);
  assert.equal(serialized.includes(TEST_HMAC_SECRET), false);
});

test("doPost bounds inline opportunistic cleanup of expired DELIVERED records on the hot path", async () => {
  const expiredTs = TEST_BASE_SEC - 1_000_000;
  const initialProps: Record<string, string> = {};
  for (let i = 0; i < 15; i++) {
    initialProps[`w:${i.toString(16).padStart(32, "0")}`] = JSON.stringify({
      s: "DELIVERED",
      t: expiredTs,
      u: expiredTs,
    });
  }
  const uncertainKey = `w:${"f".repeat(32)}`;
  initialProps[uncertainKey] = JSON.stringify({
    s: "UNCERTAIN",
    t: expiredTs,
    u: expiredTs,
  });

  let deletedInline = 0;
  const env = createMockAppsScriptEnv({
    initialProps,
    onDeleteProperty: (key) => {
      if (key.startsWith("w:")) deletedInline += 1;
    },
  });

  const { event } = await makeSignedEvent({
    webhookId: "msg_hotpath_cleanup_001",
    nonce: nonceHex(991),
    timestamp: TEST_BASE_SEC,
    includeHeaders: false,
  });
  const res = env.parseOutput(env.api.doPost(event));
  assert.deepEqual(res, { ok: true });
  assert.equal(env.sentMails.length, 1);
  assert.equal(deletedInline, 5);
  assert.equal(env.store.has(uncertainKey), true);
});




