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
  onSendEmail?: (mail: SentMail, stateSnapshot: Record<string, string>) => void;
  nowMs?: () => number;
}

interface AppsScriptModule {
  doGet(e: unknown): { getContent(): string; getMimeType(): string };
  doPost(e: unknown): { getContent(): string; getMimeType(): string };
  getMailerStatus(): {
    hmacSecretConfigured: boolean;
    hmacSecretByteLength: number;
    remainingDailyMailQuota: number | null;
    counts: Record<string, number>;
  };
  cleanupExpiredRecords(): { ok: boolean; deletedCount?: number; error?: string };
  reconcileWebhookRecord(
    webhookId: string,
    resolution: string,
  ): { ok: boolean; state?: string; error?: string; currentState?: string };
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
      return Object.fromEntries(store.entries());
    },
    setProperty(key: string, value: string): void {
      store.set(key, String(value));
      recordIfWebhook(key, String(value));
    },
    setProperties(batch: Record<string, string>, deleteAllOthers?: boolean): void {
      if (deleteAllOthers) {
        store.clear();
      }
      for (const [k, v] of Object.entries(batch)) {
        store.set(k, String(v));
        recordIfWebhook(k, String(v));
      }
    },
    deleteProperty(key: string): void {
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
  assert.equal(status.counts.DELIVERED, 1);
  assert.equal(JSON.stringify(status).includes(TEST_HMAC_SECRET), false);
});
