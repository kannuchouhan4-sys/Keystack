import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import test from "node:test";
import { pathToFileURL } from "node:url";
import {
  CANONICAL_MESSAGE_VERSION,
  DEFAULT_DOWNSTREAM_TIMEOUT_MS,
  LIFECYCLE_DIAGNOSTIC_EVENT,
  MAX_DOWNSTREAM_TIMEOUT_MS,
  MAX_WEBHOOK_BODY_BYTES,
  MIN_DOWNSTREAM_TIMEOUT_MS,
  REJECTION_DIAGNOSTIC_EVENT,
  SIGNATURE_VERSION_HEADER,
  SUPPORTED_EMAIL_ACTIONS,
  buildCanonicalMessage,
  createInMemoryWebhookReplayGuard,
  createSendEmailHandler,
  normalizeSupabaseHookSecret,
  resolveDownstreamTimeoutMs,
  verifyForwardingSignature,
  type ForwardingPayload,
  type ForwardingWirePayload,
  type LifecycleDiagnosticLog,
  type RejectionDiagnosticLog,
  type SendEmailConfig,
  type WebhookHeaders,
  type WebhookVerifier,
} from "./core.ts";

interface StandardWebhookInstance {
  verify(payload: string, headers: WebhookHeaders | Record<string, string>): unknown;
  sign(msgId: string, timestamp: Date, payload: string): string;
}

type StandardWebhookConstructor = new (secret: string) => StandardWebhookInstance;

async function loadRealStandardWebhookConstructor(): Promise<StandardWebhookConstructor> {
  const candidates: string[] = [];
  if (process.env.STANDARDWEBHOOKS_MODULE_PATH) {
    candidates.push(process.env.STANDARDWEBHOOKS_MODULE_PATH);
  }
  const tmpSdkPath = "/tmp/sw_verify/node_modules/standardwebhooks/dist/index.js";
  if (existsSync(tmpSdkPath)) {
    candidates.push(tmpSdkPath);
  }
  candidates.push("standardwebhooks");

  let lastError: unknown;
  for (const candidate of candidates) {
    try {
      const specifier =
        candidate.startsWith("/") ? pathToFileURL(candidate).href : candidate;
      const mod = (await import(specifier)) as {
        Webhook?: StandardWebhookConstructor;
        default?: { Webhook?: StandardWebhookConstructor };
      };
      const ctor = mod.Webhook ?? mod.default?.Webhook;
      if (typeof ctor === "function") {
        return ctor;
      }
    } catch (err) {
      lastError = err;
    }
  }

  throw new Error(
    "Could not load real standardwebhooks@1.0.0 package. " +
      "Set STANDARDWEBHOOKS_MODULE_PATH or install it outside the repo " +
      "(e.g. npm --prefix /tmp/sw_verify install --no-save standardwebhooks@1.0.0). " +
      `Last error: ${String(lastError)}`,
  );
}

const RealWebhook = await loadRealStandardWebhookConstructor();

// Strictly test-only constants (never real credentials or real OTPs).
const TEST_RAW_HOOK_BYTES = new Uint8Array(32).fill(0x5a);
const TEST_BASE64_HOOK_SECRET = btoa(String.fromCharCode(...TEST_RAW_HOOK_BYTES));
const TEST_SUPABASE_HOOK_SECRET = `v1,whsec_${TEST_BASE64_HOOK_SECRET}`;
const TEST_OTHER_BASE64_SECRET = btoa(
  String.fromCharCode(...new Uint8Array(32).fill(0x3c)),
);
const TEST_MAILER_URL = "https://script.google.com/macros/s/test-deployment-id/exec";
const TEST_HMAC_SECRET = "test-only-hmac-secret-minimum-32-bytes-long-012345";
// standardwebhooks@1.0.0 validates timestamps against wall-clock time (±300 s).
const TEST_NOW_MS = Date.now();
const TEST_NOW_SECONDS = Math.floor(TEST_NOW_MS / 1000);
const TEST_NONCE = "0123456789abcdef0123456789abcdef";
const TEST_OTP = "000123";
const TEST_EMAIL = "vault.user@example.test";

/**
 * Mirrors production `index.ts` exactly by delegating verification to the official
 * `standardwebhooks@1.0.0` `Webhook` class.
 */
function createProductionStandardWebhookVerifier(base64Secret: string): WebhookVerifier {
  const wh = new RealWebhook(base64Secret);
  return {
    verify(rawBody: string, headers: WebhookHeaders): void {
      wh.verify(rawBody, headers);
    },
  };
}

function makeSignedRequest(
  rawBody: string,
  options?: {
    id?: string;
    timestampSeconds?: number;
    secretBase64?: string;
    overrideIdHeader?: string;
    overrideSignature?: string;
    prependInvalidSignature?: boolean;
    extraHeaders?: Record<string, string>;
    method?: string;
  },
): Request {
  const id = options?.id ?? "msg_test_001";
  const timestampSeconds = options?.timestampSeconds ?? TEST_NOW_SECONDS;
  const secretBase64 = options?.secretBase64 ?? TEST_BASE64_HOOK_SECRET;
  const signer = new RealWebhook(secretBase64);
  const validSig = signer.sign(id, new Date(timestampSeconds * 1000), rawBody);
  const signatureHeader = options?.overrideSignature
    ? options.overrideSignature
    : options?.prependInvalidSignature
      ? `v1,AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA= ${validSig}`
      : validSig;

  const headers = new Headers({
    "Content-Type": "application/json; charset=utf-8",
    "webhook-id": options?.overrideIdHeader ?? id,
    "webhook-timestamp": String(timestampSeconds),
    "webhook-signature": signatureHeader,
    ...(options?.extraHeaders ?? {}),
  });

  return new Request("https://example.supabase.co/functions/v1/send-email", {
    method: options?.method ?? "POST",
    headers,
    body: rawBody,
  });
}

function makeConfig(overrides?: Partial<SendEmailConfig>): SendEmailConfig {
  return {
    webhookSecret: TEST_SUPABASE_HOOK_SECRET,
    mailerUrl: TEST_MAILER_URL,
    mailerHmacSecret: TEST_HMAC_SECRET,
    downstreamTimeoutMs: 1_000,
    timestampToleranceSeconds: 300,
    ...overrides,
  };
}

function makePayload(overrides?: {
  email?: unknown;
  action?: unknown;
  token?: unknown;
}): string {
  return JSON.stringify({
    user: {
      id: "00000000-0000-0000-0000-000000000001",
      email: overrides && "email" in overrides ? overrides.email : TEST_EMAIL,
    },
    email_data: {
      token: overrides && "token" in overrides ? overrides.token : TEST_OTP,
      token_hash: "ignored-token-hash-must-never-be-forwarded",
      redirect_to: "https://example.invalid/magic-link-must-never-be-sent",
      email_action_type: overrides && "action" in overrides ? overrides.action : "signup",
      site_url: "https://example.invalid",
    },
  });
}

function okMailerFetch(captured?: Array<{ url: string; init?: RequestInit }>): typeof fetch {
  return async (input, init) => {
    captured?.push({ url: String(input), init });
    return new Response(JSON.stringify({ ok: true }), {
      status: 200,
      headers: { "Content-Type": "application/json; charset=utf-8" },
    });
  };
}

test("normalizeSupabaseHookSecret handles v1,whsec_ and matches real standardwebhooks@1.0.0 expectations", () => {
  const normalized = normalizeSupabaseHookSecret(TEST_SUPABASE_HOOK_SECRET);
  assert.equal(normalized, TEST_BASE64_HOOK_SECRET);
  assert.equal(
    normalizeSupabaseHookSecret(`whsec_${TEST_BASE64_HOOK_SECRET}`),
    TEST_BASE64_HOOK_SECRET,
  );
  assert.equal(normalizeSupabaseHookSecret("not-a-valid-secret"), null);
  assert.equal(normalizeSupabaseHookSecret("v1,whsec_short=="), null);
  assert.equal(normalizeSupabaseHookSecret(""), null);

  // Confirm raw unnormalized Supabase format throws in standardwebhooks@1.0.0, justifying normalization.
  assert.throws(() => new RealWebhook(TEST_SUPABASE_HOOK_SECRET));
  // Confirm both raw base64 and whsec_<base64> work with the official SDK.
  assert.doesNotThrow(() => new RealWebhook(normalized!));
  assert.doesNotThrow(() => new RealWebhook(`whsec_${normalized!}`));
});

test("valid real standardwebhooks@1.0.0 signature forwards V2 HMAC-signed payload with verified webhook_id", async () => {
  const captured: Array<{ url: string; init?: RequestInit }> = [];
  const handler = createSendEmailHandler({
    getConfig: makeConfig,
    createWebhookVerifier: createProductionStandardWebhookVerifier,
    fetchFn: okMailerFetch(captured),
    nowMs: () => TEST_NOW_MS,
    generateNonce: () => TEST_NONCE,
    replayGuard: createInMemoryWebhookReplayGuard(),
  });

  const webhookId = "msg_valid_v2_001";
  const req = makeSignedRequest(makePayload({ action: "magiclink" }), { id: webhookId });
  const res = await handler(req);
  const resText = await res.text();

  assert.equal(res.status, 200);
  assert.equal(resText, "{}");
  assert.equal(resText.includes(TEST_OTP), false);
  assert.equal(resText.includes(TEST_EMAIL), false);
  assert.equal(res.headers.get("Content-Type"), "application/json; charset=utf-8");

  assert.equal(captured.length, 1);
  assert.equal(captured[0].url, TEST_MAILER_URL);
  assert.equal(captured[0].init?.method, "POST");
  assert.equal(captured[0].init?.redirect, "manual");

  const wireBody = JSON.parse(String(captured[0].init?.body)) as ForwardingWirePayload;
  assert.deepEqual(
    Object.keys(wireBody).sort(),
    ["action", "email", "nonce", "otp", "signature", "signature_version", "timestamp", "webhook_id"],
  );
  const { signature, signature_version, ...forwardedBody } = wireBody;
  assert.deepEqual(forwardedBody, {
    webhook_id: webhookId,
    email: TEST_EMAIL,
    otp: TEST_OTP,
    action: "magiclink",
    timestamp: String(TEST_NOW_SECONDS),
    nonce: TEST_NONCE,
  });
  assert.equal(signature_version, SIGNATURE_VERSION_HEADER);

  // Confirm no confirmation link / magic link / token_hash leaks into outbound request.
  const rawForwarded = String(captured[0].init?.body);
  assert.equal(rawForwarded.includes("token_hash"), false);
  assert.equal(rawForwarded.includes("redirect_to"), false);
  assert.equal(rawForwarded.includes("magic-link"), false);

  const outboundHeaders = captured[0].init?.headers as Record<string, string>;
  assert.equal(outboundHeaders["X-KeyStack-Signature-Version"], SIGNATURE_VERSION_HEADER);
  assert.equal(outboundHeaders["X-KeyStack-Signature-Version"], "v2");
  assert.equal(signature, outboundHeaders["X-KeyStack-Signature"]);
  assert.equal(outboundHeaders["X-KeyStack-Webhook-Id"], webhookId);
  assert.equal(outboundHeaders["X-KeyStack-Timestamp"], String(TEST_NOW_SECONDS));
  assert.equal(outboundHeaders["X-KeyStack-Nonce"], TEST_NONCE);

  const canonical = buildCanonicalMessage(forwardedBody);
  assert.equal(
    canonical,
    `${CANONICAL_MESSAGE_VERSION}\n${webhookId}\n${TEST_NOW_SECONDS}\n${TEST_NONCE}\nmagiclink\n${TEST_EMAIL}\n${TEST_OTP}`,
  );
  assert.equal(
    await verifyForwardingSignature(
      forwardedBody,
      outboundHeaders["X-KeyStack-Signature"],
      TEST_HMAC_SECRET,
    ),
    true,
  );
  // Tampering with webhook_id, OTP, email, action, timestamp, or nonce invalidates the HMAC.
  assert.equal(
    await verifyForwardingSignature(
      { ...forwardedBody, webhook_id: "msg_tampered" },
      outboundHeaders["X-KeyStack-Signature"],
      TEST_HMAC_SECRET,
    ),
    false,
  );
  assert.equal(
    await verifyForwardingSignature(
      { ...forwardedBody, otp: "999999" },
      outboundHeaders["X-KeyStack-Signature"],
      TEST_HMAC_SECRET,
    ),
    false,
  );
  assert.equal(
    await verifyForwardingSignature(
      { ...forwardedBody, email: "other@example.test" },
      outboundHeaders["X-KeyStack-Signature"],
      TEST_HMAC_SECRET,
    ),
    false,
  );
  assert.equal(
    await verifyForwardingSignature(
      { ...forwardedBody, action: "signup" },
      outboundHeaders["X-KeyStack-Signature"],
      TEST_HMAC_SECRET,
    ),
    false,
  );
  assert.equal(
    await verifyForwardingSignature(
      { ...forwardedBody, timestamp: String(TEST_NOW_SECONDS + 1) },
      outboundHeaders["X-KeyStack-Signature"],
      TEST_HMAC_SECRET,
    ),
    false,
  );
  assert.equal(
    await verifyForwardingSignature(
      { ...forwardedBody, nonce: "fedcba9876543210fedcba9876543210" },
      outboundHeaders["X-KeyStack-Signature"],
      TEST_HMAC_SECRET,
    ),
    false,
  );
});

test("real standardwebhooks@1.0.0 accepts multi-signature rotation headers", async () => {
  const captured: Array<{ url: string; init?: RequestInit }> = [];
  const handler = createSendEmailHandler({
    getConfig: makeConfig,
    createWebhookVerifier: createProductionStandardWebhookVerifier,
    fetchFn: okMailerFetch(captured),
    nowMs: () => TEST_NOW_MS,
    generateNonce: () => TEST_NONCE,
    replayGuard: createInMemoryWebhookReplayGuard(),
  });

  const req = makeSignedRequest(makePayload({ action: "signup" }), {
    id: "msg_rotation_001",
    prependInvalidSignature: true,
  });
  const res = await handler(req);
  assert.equal(res.status, 200);
  assert.equal(captured.length, 1);
});

test("supports only signup and magiclink actions and explicitly rejects email_change", async () => {
  assert.deepEqual([...SUPPORTED_EMAIL_ACTIONS], ["signup", "magiclink"]);

  for (const action of ["signup", "magiclink"] as const) {
    const captured: Array<{ url: string; init?: RequestInit }> = [];
    const handler = createSendEmailHandler({
      getConfig: makeConfig,
      createWebhookVerifier: createProductionStandardWebhookVerifier,
      fetchFn: okMailerFetch(captured),
      nowMs: () => TEST_NOW_MS,
      generateNonce: () => TEST_NONCE,
      replayGuard: createInMemoryWebhookReplayGuard(),
    });
    const req = makeSignedRequest(makePayload({ action }), { id: `msg_act_${action}` });
    const res = await handler(req);
    assert.equal(res.status, 200);
    assert.equal(captured.length, 1);
    const body = JSON.parse(String(captured[0].init?.body)) as ForwardingPayload;
    assert.equal(body.action, action);
  }

  for (const rejectedAction of [
    "email_change",
    "recovery",
    "invite",
    "reauthentication",
    "unknown_action",
  ]) {
    let fetchCalled = false;
    const handler = createSendEmailHandler({
      getConfig: makeConfig,
      createWebhookVerifier: createProductionStandardWebhookVerifier,
      fetchFn: async () => {
        fetchCalled = true;
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      },
      nowMs: () => TEST_NOW_MS,
      replayGuard: createInMemoryWebhookReplayGuard(),
    });
    const req = makeSignedRequest(makePayload({ action: rejectedAction }), {
      id: `msg_reject_${rejectedAction}`,
    });
    const res = await handler(req);
    assert.equal(res.status, 400, rejectedAction);
    assert.equal(fetchCalled, false, rejectedAction);
    const body = (await res.json()) as { error: { code: string } };
    assert.equal(body.error.code, "unsupported_action", rejectedAction);
  }
});

test("unsigned or forged webhook-id is rejected with 401 and never pollutes replay guard", async () => {
  const replayGuard = createInMemoryWebhookReplayGuard();
  let fetchCount = 0;
  const handler = createSendEmailHandler({
    getConfig: makeConfig,
    createWebhookVerifier: createProductionStandardWebhookVerifier,
    fetchFn: async () => {
      fetchCount += 1;
      return new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: { "Content-Type": "application/json; charset=utf-8" },
      });
    },
    nowMs: () => TEST_NOW_MS,
    generateNonce: () => TEST_NONCE,
    replayGuard,
  });

  const targetId = "msg_shared_victim_id";
  const payload = makePayload({ action: "signup" });

  // Attempt 1: completely invalid signature claiming targetId.
  const badSigRes = await handler(
    makeSignedRequest(payload, {
      id: targetId,
      overrideSignature: "v1,AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
    }),
  );
  assert.equal(badSigRes.status, 401);
  assert.equal(fetchCount, 0);

  // Attempt 2: signed with a different secret claiming targetId.
  const wrongSecretRes = await handler(
    makeSignedRequest(payload, {
      id: targetId,
      secretBase64: TEST_OTHER_BASE64_SECRET,
    }),
  );
  assert.equal(wrongSecretRes.status, 401);
  assert.equal(fetchCount, 0);

  // Attempt 3: valid signature computed for another ID, with webhook-id header swapped.
  const swappedIdRes = await handler(
    makeSignedRequest(payload, {
      id: "msg_original_other_id",
      overrideIdHeader: targetId,
    }),
  );
  assert.equal(swappedIdRes.status, 401);
  assert.equal(fetchCount, 0);

  // Attempt 4: legitimate signed webhook with targetId MUST still succeed.
  const legitimateRes = await handler(makeSignedRequest(payload, { id: targetId }));
  assert.equal(legitimateRes.status, 200);
  assert.equal(fetchCount, 1);
});

test("missing headers, invalid webhook-id syntax, and expired timestamp are rejected with 401", async () => {
  let fetchCalled = false;
  const handler = createSendEmailHandler({
    getConfig: makeConfig,
    createWebhookVerifier: createProductionStandardWebhookVerifier,
    fetchFn: async () => {
      fetchCalled = true;
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    },
    nowMs: () => TEST_NOW_MS,
  });

  const missingHeadersRes = await handler(
    new Request("https://example.supabase.co/functions/v1/send-email", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: makePayload(),
    }),
  );
  assert.equal(missingHeadersRes.status, 401);
  assert.equal(
    ((await missingHeadersRes.json()) as { error: { code: string } }).error.code,
    "missing_webhook_headers",
  );

  const invalidIdRes = await handler(
    makeSignedRequest(makePayload(), {
      id: "msg_ok",
      overrideIdHeader: "bad id with spaces",
    }),
  );
  assert.equal(invalidIdRes.status, 401);
  assert.equal(
    ((await invalidIdRes.json()) as { error: { code: string } }).error.code,
    "invalid_webhook_id",
  );

  const staleRes = await handler(
    makeSignedRequest(makePayload(), {
      id: "msg_stale",
      timestampSeconds: TEST_NOW_SECONDS - 301,
    }),
  );
  assert.equal(staleRes.status, 401);
  assert.equal(
    ((await staleRes.json()) as { error: { code: string } }).error.code,
    "stale_webhook_timestamp",
  );
  assert.equal(fetchCalled, false);
});

test("malformed JSON, invalid recipient, and invalid OTP are rejected with 400 after verification", async () => {
  const handler = createSendEmailHandler({
    getConfig: makeConfig,
    createWebhookVerifier: createProductionStandardWebhookVerifier,
    fetchFn: okMailerFetch(),
    nowMs: () => TEST_NOW_MS,
  });

  const badJsonRes = await handler(
    makeSignedRequest("{not-valid-json", { id: "msg_bad_json" }),
  );
  assert.equal(badJsonRes.status, 400);
  assert.equal(
    ((await badJsonRes.json()) as { error: { code: string } }).error.code,
    "malformed_json",
  );

  const unsignedBadJsonRes = await handler(
    makeSignedRequest("{not-valid-json", {
      id: "msg_bad_json_unsigned",
      overrideSignature: "v1,AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
    }),
  );
  assert.equal(unsignedBadJsonRes.status, 401);
  assert.equal(
    ((await unsignedBadJsonRes.json()) as { error: { code: string } }).error.code,
    "invalid_signature",
  );

  const noEmailRes = await handler(
    makeSignedRequest(makePayload({ email: "" }), { id: "msg_no_email" }),
  );
  assert.equal(noEmailRes.status, 400);
  assert.equal(
    ((await noEmailRes.json()) as { error: { code: string } }).error.code,
    "invalid_recipient",
  );

  for (const badOtp of ["", "12ab56", "12345", "1234567", " 123456"]) {
    const res = await handler(
      makeSignedRequest(makePayload({ token: badOtp }), {
        id: `msg_bad_otp_${badOtp.trim() || "empty"}`,
      }),
    );
    assert.equal(res.status, 400, badOtp);
    assert.equal(
      ((await res.json()) as { error: { code: string } }).error.code,
      "invalid_otp",
      badOtp,
    );
  }
});

test("sequential retries: delivered blocks duplicates, definite rejection allows retry, uncertain blocks blind resend", async () => {
  // 1. Confirmed delivery blocks duplicate with 409 duplicate_webhook.
  {
    let calls = 0;
    const handler = createSendEmailHandler({
      getConfig: makeConfig,
      createWebhookVerifier: createProductionStandardWebhookVerifier,
      fetchFn: async () => {
        calls += 1;
        return new Response(JSON.stringify({ ok: true }), {
          status: 200,
          headers: { "Content-Type": "application/json; charset=utf-8" },
        });
      },
      nowMs: () => TEST_NOW_MS,
      generateNonce: () => TEST_NONCE,
      replayGuard: createInMemoryWebhookReplayGuard(),
    });
    const payload = makePayload();
    assert.equal((await handler(makeSignedRequest(payload, { id: "msg_dup_ok" }))).status, 200);
    const dupRes = await handler(makeSignedRequest(payload, { id: "msg_dup_ok" }));
    assert.equal(dupRes.status, 409);
    assert.equal(
      ((await dupRes.json()) as { error: { code: string } }).error.code,
      "duplicate_webhook",
    );
    assert.equal(calls, 1);
  }

  // 2. Definite pre-send rejection (HTTP 429 or explicit { ok: false }) releases reservation so retry succeeds.
  for (const tc of [
    {
      name: "http 429",
      failResponse: () => new Response("rate limited", { status: 429 }),
    },
    {
      name: "explicit ok false",
      failResponse: () =>
        new Response(JSON.stringify({ ok: false, error: "rejected_before_send" }), {
          status: 200,
          headers: { "Content-Type": "application/json; charset=utf-8" },
        }),
    },
  ]) {
    let attempt = 0;
    const handler = createSendEmailHandler({
      getConfig: makeConfig,
      createWebhookVerifier: createProductionStandardWebhookVerifier,
      fetchFn: async () => {
        attempt += 1;
        if (attempt === 1) return tc.failResponse();
        return new Response(JSON.stringify({ ok: true }), {
          status: 200,
          headers: { "Content-Type": "application/json; charset=utf-8" },
        });
      },
      nowMs: () => TEST_NOW_MS,
      generateNonce: () => TEST_NONCE,
      replayGuard: createInMemoryWebhookReplayGuard(),
    });
    const payload = makePayload();
    const id = `msg_retry_${tc.name.replace(/\s+/g, "_")}`;
    assert.equal((await handler(makeSignedRequest(payload, { id }))).status, 502, tc.name);
    assert.equal((await handler(makeSignedRequest(payload, { id }))).status, 200, tc.name);
    assert.equal(attempt, 2, tc.name);
  }

  // 3. Uncertain outcomes keep reservation so blind retries cannot send duplicate OTP emails.
  const uncertainCases: Array<{
    name: string;
    fetchFn: typeof fetch;
    expectedFirstStatus: number;
    expectedFirstCode: string;
  }> = [
    {
      name: "timeout abort",
      fetchFn: async () => {
        const err = new Error("Aborted");
        err.name = "AbortError";
        throw err;
      },
      expectedFirstStatus: 504,
      expectedFirstCode: "downstream_timeout",
    },
    {
      name: "network error",
      fetchFn: async () => {
        throw new TypeError("fetch failed");
      },
      expectedFirstStatus: 502,
      expectedFirstCode: "downstream_network_error",
    },
    {
      name: "http 500",
      fetchFn: async () => new Response("server error", { status: 500 }),
      expectedFirstStatus: 502,
      expectedFirstCode: "downstream_delivery_failed",
    },
    {
      name: "html response",
      fetchFn: async () =>
        new Response("<html>login</html>", {
          status: 200,
          headers: { "Content-Type": "text/html" },
        }),
      expectedFirstStatus: 502,
      expectedFirstCode: "downstream_invalid_response",
    },
    {
      name: "missing boolean ok",
      fetchFn: async () =>
        new Response(JSON.stringify({ status: "maybe" }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        }),
      expectedFirstStatus: 502,
      expectedFirstCode: "downstream_delivery_unconfirmed",
    },
    {
      name: "explicit ok false uncertain true",
      fetchFn: async () =>
        new Response(
          JSON.stringify({ ok: false, error: "mail_delivery_uncertain", uncertain: true }),
          {
            status: 200,
            headers: { "Content-Type": "application/json" },
          },
        ),
      expectedFirstStatus: 502,
      expectedFirstCode: "downstream_delivery_unconfirmed",
    },
    {
      name: "explicit ok false non-boolean uncertain fails closed",
      fetchFn: async () =>
        new Response(
          JSON.stringify({ ok: false, error: "reservation_uncertain", uncertain: "yes" }),
          {
            status: 200,
            headers: { "Content-Type": "application/json" },
          },
        ),
      expectedFirstStatus: 502,
      expectedFirstCode: "downstream_delivery_unconfirmed",
    },
  ];

  for (const tc of uncertainCases) {
    let calls = 0;
    const handler = createSendEmailHandler({
      getConfig: makeConfig,
      createWebhookVerifier: createProductionStandardWebhookVerifier,
      fetchFn: async (input, init) => {
        calls += 1;
        return tc.fetchFn(input, init);
      },
      nowMs: () => TEST_NOW_MS,
      generateNonce: () => TEST_NONCE,
      replayGuard: createInMemoryWebhookReplayGuard(),
    });
    const payload = makePayload();
    const id = `msg_uncertain_${tc.name.replace(/\s+/g, "_")}`;

    const firstRes = await handler(makeSignedRequest(payload, { id }));
    assert.equal(firstRes.status, tc.expectedFirstStatus, tc.name);
    const firstBody = (await firstRes.json()) as { error: { code: string; message: string } };
    assert.equal(firstBody.error.code, tc.expectedFirstCode, tc.name);
    assert.equal(firstBody.error.message.includes(TEST_OTP), false, tc.name);
    assert.equal(firstBody.error.message.includes(TEST_HMAC_SECRET), false, tc.name);

    const retryRes = await handler(makeSignedRequest(payload, { id }));
    assert.equal(retryRes.status, 409, tc.name);
    assert.equal(
      ((await retryRes.json()) as { error: { code: string } }).error.code,
      "webhook_uncertain",
      tc.name,
    );
    assert.equal(calls, 1, tc.name);
  }
});

test("concurrent duplicate deliveries invoke downstream fetch exactly once", async () => {
  let downstreamCalls = 0;
  let releaseDownstream!: () => void;
  let markStarted!: () => void;
  const startedPromise = new Promise<void>((resolve) => {
    markStarted = resolve;
  });
  const gate = new Promise<void>((resolve) => {
    releaseDownstream = resolve;
  });

  const handler = createSendEmailHandler({
    getConfig: makeConfig,
    createWebhookVerifier: createProductionStandardWebhookVerifier,
    fetchFn: async () => {
      downstreamCalls += 1;
      markStarted();
      await gate;
      return new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: { "Content-Type": "application/json; charset=utf-8" },
      });
    },
    nowMs: () => TEST_NOW_MS,
    generateNonce: () => TEST_NONCE,
    replayGuard: createInMemoryWebhookReplayGuard(),
  });

  const payload = makePayload();
  const req1 = makeSignedRequest(payload, { id: "msg_concurrent_001" });
  const req2 = makeSignedRequest(payload, { id: "msg_concurrent_001" });

  const p1 = handler(req1);
  await startedPromise;
  const res2 = await handler(req2);
  releaseDownstream();
  const res1 = await p1;

  assert.equal(downstreamCalls, 1);
  assert.equal(res1.status, 200);
  assert.equal(res2.status, 409);
  assert.equal(
    ((await res2.json()) as { error: { code: string } }).error.code,
    "webhook_in_progress",
  );
});

test("follows single safe GET redirect to script.googleusercontent.com and blocks untrusted redirects as uncertain", async () => {
  const calls: Array<{ url: string; method: string; hasAuthHeader: boolean; hasBody: boolean }> = [];
  const safeRedirectFetch: typeof fetch = async (input, init) => {
    const headers = (init?.headers ?? {}) as Record<string, string>;
    calls.push({
      url: String(input),
      method: init?.method ?? "GET",
      hasAuthHeader: "X-KeyStack-Signature" in headers,
      hasBody: init?.body !== undefined,
    });
    if (calls.length === 1) {
      return new Response(null, {
        status: 302,
        headers: {
          Location: "https://script.googleusercontent.com/macros/echo?user_content_key=abc",
        },
      });
    }
    return new Response(JSON.stringify({ ok: true }), {
      status: 200,
      headers: { "Content-Type": "application/json; charset=utf-8" },
    });
  };

  const okHandler = createSendEmailHandler({
    getConfig: makeConfig,
    createWebhookVerifier: createProductionStandardWebhookVerifier,
    fetchFn: safeRedirectFetch,
    nowMs: () => TEST_NOW_MS,
    generateNonce: () => TEST_NONCE,
    replayGuard: createInMemoryWebhookReplayGuard(),
  });
  const okRes = await okHandler(makeSignedRequest(makePayload(), { id: "msg_redir_ok" }));
  assert.equal(okRes.status, 200);
  assert.equal(calls.length, 2);
  assert.equal(calls[0].method, "POST");
  assert.equal(calls[0].hasAuthHeader, true);
  assert.equal(calls[1].method, "GET");
  assert.equal(calls[1].hasAuthHeader, false);
  assert.equal(calls[1].hasBody, false);

  let badCalls = 0;
  const badHandler = createSendEmailHandler({
    getConfig: makeConfig,
    createWebhookVerifier: createProductionStandardWebhookVerifier,
    fetchFn: async () => {
      badCalls += 1;
      return new Response(null, {
        status: 302,
        headers: { Location: "https://evil.example.invalid/steal" },
      });
    },
    nowMs: () => TEST_NOW_MS,
    generateNonce: () => TEST_NONCE,
    replayGuard: createInMemoryWebhookReplayGuard(),
  });
  const badRes = await badHandler(makeSignedRequest(makePayload(), { id: "msg_redir_bad" }));
  assert.equal(badRes.status, 502);
  const badRetry = await badHandler(makeSignedRequest(makePayload(), { id: "msg_redir_bad" }));
  assert.equal(badRetry.status, 409);
  assert.equal(
    ((await badRetry.json()) as { error: { code: string } }).error.code,
    "webhook_uncertain",
  );
  assert.equal(badCalls, 1);
});

test("rejects non-POST methods, non-JSON Content-Type, oversized bodies, and invalid server config", async () => {
  const handler = createSendEmailHandler({
    getConfig: makeConfig,
    createWebhookVerifier: createProductionStandardWebhookVerifier,
    fetchFn: okMailerFetch(),
    nowMs: () => TEST_NOW_MS,
  });

  const getRes = await handler(
    new Request("https://example.supabase.co/functions/v1/send-email", { method: "GET" }),
  );
  assert.equal(getRes.status, 405);
  assert.equal(getRes.headers.get("Allow"), "POST");

  const textRes = await handler(
    new Request("https://example.supabase.co/functions/v1/send-email", {
      method: "POST",
      headers: { "Content-Type": "text/plain" },
      body: "hello",
    }),
  );
  assert.equal(textRes.status, 415);

  const oversizedBody = "a".repeat(MAX_WEBHOOK_BODY_BYTES + 10);
  const declaredBigRes = await handler(
    new Request("https://example.supabase.co/functions/v1/send-email", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Content-Length": String(oversizedBody.length),
      },
      body: oversizedBody,
    }),
  );
  assert.equal(declaredBigRes.status, 413);

  const streamedBigRes = await handler(
    new Request("https://example.supabase.co/functions/v1/send-email", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "webhook-id": "msg_oversized_stream",
        "webhook-timestamp": String(TEST_NOW_SECONDS),
        "webhook-signature": "v1,AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
      },
      body: oversizedBody,
    }),
  );
  assert.equal(streamedBigRes.status, 413);

  const misconfHandler = createSendEmailHandler({
    getConfig: () => makeConfig({ mailerUrl: "http://insecure.example.invalid/hook" }),
    createWebhookVerifier: createProductionStandardWebhookVerifier,
    fetchFn: okMailerFetch(),
    nowMs: () => TEST_NOW_MS,
  });
  const misconfRes = await misconfHandler(
    makeSignedRequest(makePayload(), { id: "msg_misconf" }),
  );
  assert.equal(misconfRes.status, 500);
});

test("logs minimal, non-sensitive rejection diagnostics without altering responses", async () => {
  const logs: RejectionDiagnosticLog[] = [];
  const replayGuard = createInMemoryWebhookReplayGuard();
  const sensitiveEmail = "private.signup@example.test";
  const sensitiveOtp = "654321";
  const sensitiveAuthHeader = "Bearer super-secret-auth-token";
  const sensitiveWebhookId = "msg_diag_private_001";

  const handler = createSendEmailHandler({
    getConfig: makeConfig,
    createWebhookVerifier: createProductionStandardWebhookVerifier,
    fetchFn: okMailerFetch(),
    nowMs: () => TEST_NOW_MS,
    generateNonce: () => TEST_NONCE,
    replayGuard,
    logRejection: (entry) => logs.push(entry),
  });

  // 1. Success emits no rejection log.
  const okRes = await handler(
    makeSignedRequest(makePayload({ email: sensitiveEmail, token: sensitiveOtp }), {
      id: sensitiveWebhookId,
      extraHeaders: { Authorization: sensitiveAuthHeader },
    }),
  );
  assert.equal(okRes.status, 200);
  assert.equal(logs.length, 0);

  // 2. Deliberate rejections emit strictly { event, status, code }.
  const cases: Array<{ name: string; req: Request; status: number; code: string }> = [
    {
      name: "duplicate webhook",
      req: makeSignedRequest(makePayload({ email: sensitiveEmail, token: sensitiveOtp }), {
        id: sensitiveWebhookId,
        extraHeaders: { Authorization: sensitiveAuthHeader },
      }),
      status: 409,
      code: "duplicate_webhook",
    },
    {
      name: "invalid content length",
      req: new Request("https://example.supabase.co/functions/v1/send-email", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Content-Length": "-5",
          Authorization: sensitiveAuthHeader,
        },
        body: makePayload({ email: sensitiveEmail, token: sensitiveOtp }),
      }),
      status: 400,
      code: "invalid_content_length",
    },
    {
      name: "empty payload",
      req: makeSignedRequest("", {
        id: "msg_diag_empty",
        extraHeaders: { Authorization: sensitiveAuthHeader },
      }),
      status: 400,
      code: "empty_payload",
    },
    {
      name: "malformed json",
      req: makeSignedRequest(`{bad:${sensitiveEmail}:${sensitiveOtp}`, {
        id: "msg_diag_malformed",
        extraHeaders: { Authorization: sensitiveAuthHeader },
      }),
      status: 400,
      code: "malformed_json",
    },
    {
      name: "invalid payload array",
      req: makeSignedRequest("[]", { id: "msg_diag_array" }),
      status: 400,
      code: "invalid_payload",
    },
    {
      name: "missing recipient object",
      req: makeSignedRequest(JSON.stringify({ email_data: { token: sensitiveOtp } }), {
        id: "msg_diag_no_user",
      }),
      status: 400,
      code: "missing_recipient",
    },
    {
      name: "missing email data object",
      req: makeSignedRequest(JSON.stringify({ user: { email: sensitiveEmail } }), {
        id: "msg_diag_no_email_data",
      }),
      status: 400,
      code: "missing_email_data",
    },
    {
      name: "unsupported action",
      req: makeSignedRequest(
        makePayload({ email: sensitiveEmail, token: sensitiveOtp, action: "email_change" }),
        { id: "msg_diag_action" },
      ),
      status: 400,
      code: "unsupported_action",
    },
    {
      name: "invalid recipient",
      req: makeSignedRequest(makePayload({ email: "not-an-email", token: sensitiveOtp }), {
        id: "msg_diag_email",
      }),
      status: 400,
      code: "invalid_recipient",
    },
    {
      name: "invalid otp",
      req: makeSignedRequest(makePayload({ email: sensitiveEmail, token: "12345" }), {
        id: "msg_diag_otp",
      }),
      status: 400,
      code: "invalid_otp",
    },
    {
      name: "invalid signature",
      req: makeSignedRequest(makePayload({ email: sensitiveEmail, token: sensitiveOtp }), {
        id: "msg_diag_badsig",
        overrideSignature: "v1,AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        extraHeaders: { Authorization: sensitiveAuthHeader },
      }),
      status: 401,
      code: "invalid_signature",
    },
    {
      name: "method not allowed",
      req: new Request("https://example.supabase.co/functions/v1/send-email", { method: "GET" }),
      status: 405,
      code: "method_not_allowed",
    },
    {
      name: "unsupported media type",
      req: new Request("https://example.supabase.co/functions/v1/send-email", {
        method: "POST",
        headers: { "Content-Type": "text/plain" },
        body: sensitiveEmail,
      }),
      status: 415,
      code: "unsupported_media_type",
    },
  ];

  for (const tc of cases) {
    logs.length = 0;
    const res = await handler(tc.req);
    assert.equal(res.status, tc.status, tc.name);
    const body = (await res.json()) as { error: { code: string; message: string } };
    assert.equal(body.error.code, tc.code, tc.name);
    assert.equal(logs.length, 1, tc.name);
    if (tc.code === "invalid_otp") {
      assert.deepEqual(
        Object.keys(logs[0]).sort(),
        [
          "code",
          "email_action_type",
          "event",
          "status",
          "token_is_six_ascii_digits",
          "token_length",
          "token_present",
          "token_type",
        ],
        tc.name,
      );
      assert.deepEqual(
        logs[0],
        {
          event: REJECTION_DIAGNOSTIC_EVENT,
          status: 400,
          code: "invalid_otp",
          token_present: true,
          token_type: "string",
          token_length: 5,
          token_is_six_ascii_digits: false,
          email_action_type: "signup",
        },
        tc.name,
      );
    } else {
      assert.deepEqual(Object.keys(logs[0]).sort(), ["code", "event", "status"], tc.name);
      assert.deepEqual(
        logs[0],
        {
          event: REJECTION_DIAGNOSTIC_EVENT,
          status: tc.status,
          code: tc.code,
        },
        tc.name,
      );
    }

    const serialized = JSON.stringify(logs[0]);
    for (const forbidden of [
      sensitiveEmail,
      sensitiveOtp,
      sensitiveAuthHeader,
      sensitiveWebhookId,
      TEST_SUPABASE_HOOK_SECRET,
      TEST_BASE64_HOOK_SECRET,
      TEST_HMAC_SECRET,
      TEST_MAILER_URL,
      "msg_diag_",
      "v1,",
      "Bearer",
      body.error.message,
    ]) {
      assert.equal(serialized.includes(forbidden), false, `${tc.name} leaked ${forbidden}`);
    }
  }

  // 3. Default console.warn emits JSON with the same strict schema.
  const warnLines: string[] = [];
  const origWarn = console.warn;
  console.warn = (msg?: unknown) => {
    warnLines.push(String(msg));
  };
  try {
    const defaultHandler = createSendEmailHandler({
      getConfig: makeConfig,
      createWebhookVerifier: createProductionStandardWebhookVerifier,
      fetchFn: okMailerFetch(),
      nowMs: () => TEST_NOW_MS,
    });
    const res = await defaultHandler(
      makeSignedRequest(makePayload({ email: sensitiveEmail, token: "12ab" }), {
        id: "msg_diag_default",
      }),
    );
    assert.equal(res.status, 400);
    assert.equal(warnLines.length, 1);
    assert.deepEqual(JSON.parse(warnLines[0]), {
      event: REJECTION_DIAGNOSTIC_EVENT,
      status: 400,
      code: "invalid_otp",
      token_present: true,
      token_type: "string",
      token_length: 4,
      token_is_six_ascii_digits: false,
      email_action_type: "signup",
    });
  } finally {
    console.warn = origWarn;
  }

  // 4. A throwing diagnostic logger must never change the HTTP response.
  const throwingLoggerHandler = createSendEmailHandler({
    getConfig: makeConfig,
    createWebhookVerifier: createProductionStandardWebhookVerifier,
    fetchFn: okMailerFetch(),
    nowMs: () => TEST_NOW_MS,
    logRejection: () => {
      throw new Error("logger_failed");
    },
  });
  const resAfterThrow = await throwingLoggerHandler(
    makeSignedRequest(makePayload({ email: sensitiveEmail, token: "bad" }), {
      id: "msg_diag_throw",
    }),
  );
  assert.equal(resAfterThrow.status, 400);
  assert.equal(
    ((await resAfterThrow.json()) as { error: { code: string } }).error.code,
    "invalid_otp",
  );
});

test("invalid_otp logs only safe structural token metadata and never exposes OTP or fragments", async () => {
  const logs: RejectionDiagnosticLog[] = [];
  const sensitiveEmail = "otp.diag.user@example.test";
  const sensitiveAuth = "Bearer secret-otp-diag-token";

  const handler = createSendEmailHandler({
    getConfig: makeConfig,
    createWebhookVerifier: createProductionStandardWebhookVerifier,
    fetchFn: okMailerFetch(),
    nowMs: () => TEST_NOW_MS,
    logRejection: (entry) => logs.push(entry),
  });

  const cases: Array<{
    name: string;
    body: string;
    expected: RejectionDiagnosticLog;
    forbiddenFragments: string[];
  }> = [
    {
      name: "missing token key",
      body: JSON.stringify({
        user: { email: sensitiveEmail },
        email_data: { email_action_type: "signup" },
      }),
      expected: {
        event: REJECTION_DIAGNOSTIC_EVENT,
        status: 400,
        code: "invalid_otp",
        token_present: false,
        token_type: "undefined",
        token_length: null,
        token_is_six_ascii_digits: false,
        email_action_type: "signup",
      },
      forbiddenFragments: [],
    },
    {
      name: "null token",
      body: makePayload({ email: sensitiveEmail, token: null, action: "signup" }),
      expected: {
        event: REJECTION_DIAGNOSTIC_EVENT,
        status: 400,
        code: "invalid_otp",
        token_present: false,
        token_type: "null",
        token_length: null,
        token_is_six_ascii_digits: false,
        email_action_type: "signup",
      },
      forbiddenFragments: [],
    },
    {
      name: "empty string token",
      body: makePayload({ email: sensitiveEmail, token: "", action: "signup" }),
      expected: {
        event: REJECTION_DIAGNOSTIC_EVENT,
        status: 400,
        code: "invalid_otp",
        token_present: true,
        token_type: "string",
        token_length: 0,
        token_is_six_ascii_digits: false,
        email_action_type: "signup",
      },
      forbiddenFragments: [],
    },
    {
      name: "8-digit string token",
      body: makePayload({ email: sensitiveEmail, token: "98765432", action: "signup" }),
      expected: {
        event: REJECTION_DIAGNOSTIC_EVENT,
        status: 400,
        code: "invalid_otp",
        token_present: true,
        token_type: "string",
        token_length: 8,
        token_is_six_ascii_digits: false,
        email_action_type: "signup",
      },
      forbiddenFragments: ["98765432", "9876", "5432", "987", "432"],
    },
    {
      name: "leading whitespace token on magiclink",
      body: makePayload({ email: sensitiveEmail, token: " 654321", action: "magiclink" }),
      expected: {
        event: REJECTION_DIAGNOSTIC_EVENT,
        status: 400,
        code: "invalid_otp",
        token_present: true,
        token_type: "string",
        token_length: 7,
        token_is_six_ascii_digits: false,
        email_action_type: "magiclink",
      },
      forbiddenFragments: ["654321", "654", "321"],
    },
    {
      name: "numeric token",
      body: makePayload({ email: sensitiveEmail, token: 482917, action: "signup" }),
      expected: {
        event: REJECTION_DIAGNOSTIC_EVENT,
        status: 400,
        code: "invalid_otp",
        token_present: true,
        token_type: "number",
        token_length: null,
        token_is_six_ascii_digits: false,
        email_action_type: "signup",
      },
      forbiddenFragments: ["482917", "482", "917"],
    },
    {
      name: "boolean token",
      body: makePayload({ email: sensitiveEmail, token: true, action: "signup" }),
      expected: {
        event: REJECTION_DIAGNOSTIC_EVENT,
        status: 400,
        code: "invalid_otp",
        token_present: true,
        token_type: "boolean",
        token_length: null,
        token_is_six_ascii_digits: false,
        email_action_type: "signup",
      },
      forbiddenFragments: [],
    },
    {
      name: "array token",
      body: makePayload({ email: sensitiveEmail, token: ["739152"], action: "signup" }),
      expected: {
        event: REJECTION_DIAGNOSTIC_EVENT,
        status: 400,
        code: "invalid_otp",
        token_present: true,
        token_type: "array",
        token_length: null,
        token_is_six_ascii_digits: false,
        email_action_type: "signup",
      },
      forbiddenFragments: ["739152", "739", "152"],
    },
    {
      name: "object token",
      body: makePayload({ email: sensitiveEmail, token: { value: "816294" }, action: "magiclink" }),
      expected: {
        event: REJECTION_DIAGNOSTIC_EVENT,
        status: 400,
        code: "invalid_otp",
        token_present: true,
        token_type: "object",
        token_length: null,
        token_is_six_ascii_digits: false,
        email_action_type: "magiclink",
      },
      forbiddenFragments: ["816294", "816", "294"],
    },
  ];

  for (let i = 0; i < cases.length; i++) {
    const tc = cases[i];
    logs.length = 0;
    const webhookId = `msg_otp_diag_${i}`;
    const res = await handler(
      makeSignedRequest(tc.body, {
        id: webhookId,
        extraHeaders: { Authorization: sensitiveAuth },
      }),
    );
    assert.equal(res.status, 400, tc.name);
    const resBody = (await res.json()) as { error: { code: string; message: string } };
    assert.equal(resBody.error.code, "invalid_otp", tc.name);
    assert.equal(logs.length, 1, tc.name);
    assert.deepEqual(logs[0], tc.expected, tc.name);

    const serialized = JSON.stringify(logs[0]);
    for (const forbidden of [
      ...tc.forbiddenFragments,
      sensitiveEmail,
      sensitiveAuth,
      webhookId,
      TEST_SUPABASE_HOOK_SECRET,
      TEST_BASE64_HOOK_SECRET,
      TEST_HMAC_SECRET,
      TEST_MAILER_URL,
      "v1,",
      "Bearer",
      resBody.error.message,
      "token_hash",
      "redirect_to",
    ]) {
      assert.equal(serialized.includes(forbidden), false, `${tc.name} leaked ${forbidden}`);
    }
  }
});

test("resolveDownstreamTimeoutMs clamps strictly inside Supabase 5s hook budget", () => {
  assert.equal(DEFAULT_DOWNSTREAM_TIMEOUT_MS, 4_000);
  assert.equal(MIN_DOWNSTREAM_TIMEOUT_MS, 1_000);
  assert.equal(MAX_DOWNSTREAM_TIMEOUT_MS, 4_500);

  assert.equal(resolveDownstreamTimeoutMs(undefined), 4_000);
  assert.equal(resolveDownstreamTimeoutMs(""), 4_000);
  assert.equal(resolveDownstreamTimeoutMs("not-a-number"), 4_000);
  assert.equal(resolveDownstreamTimeoutMs("-100"), 4_000);
  assert.equal(resolveDownstreamTimeoutMs(0), 4_000);
  assert.equal(resolveDownstreamTimeoutMs(Number.NaN), 4_000);
  assert.equal(resolveDownstreamTimeoutMs(Number.POSITIVE_INFINITY), 4_000);
  assert.equal(resolveDownstreamTimeoutMs(500), 1_000);
  assert.equal(resolveDownstreamTimeoutMs("900"), 1_000);
  assert.equal(resolveDownstreamTimeoutMs("3500"), 3_500);
  assert.equal(resolveDownstreamTimeoutMs(4_200), 4_200);
  assert.equal(resolveDownstreamTimeoutMs(10_000), 4_500);
  assert.equal(resolveDownstreamTimeoutMs("99999"), 4_500);
});

test("uncertain outcomes propagate uncertain:true in HTTP response and logs without leaking secrets", async () => {
  const rejectionLogs: RejectionDiagnosticLog[] = [];
  const lifecycleLogs: LifecycleDiagnosticLog[] = [];
  const replayGuard = createInMemoryWebhookReplayGuard();
  const sensitiveEmail = "uncertain.user@example.test";
  const sensitiveOtp = "482913";

  const handler = createSendEmailHandler({
    getConfig: () => makeConfig({ downstreamTimeoutMs: 40 }),
    createWebhookVerifier: createProductionStandardWebhookVerifier,
    fetchFn: async (_input, init) => {
      return await new Promise<Response>((_resolve, reject) => {
        init?.signal?.addEventListener("abort", () => {
          const err = new Error("The operation was aborted.");
          err.name = "AbortError";
          reject(err);
        });
      });
    },
    nowMs: () => TEST_NOW_MS,
    generateNonce: () => TEST_NONCE,
    replayGuard,
    logRejection: (e) => rejectionLogs.push(e),
    logEvent: (e) => lifecycleLogs.push(e),
  });

  const firstRes = await handler(
    makeSignedRequest(makePayload({ email: sensitiveEmail, token: sensitiveOtp }), {
      id: "msg_m15_timeout",
    }),
  );
  assert.equal(firstRes.status, 504);
  const firstBody = (await firstRes.json()) as {
    error: { code: string; message: string; uncertain?: boolean };
  };
  assert.equal(firstBody.error.code, "downstream_timeout");
  assert.equal(firstBody.error.uncertain, true);

  assert.equal(rejectionLogs.length, 1);
  assert.deepEqual(rejectionLogs[0], {
    event: REJECTION_DIAGNOSTIC_EVENT,
    status: 504,
    code: "downstream_timeout",
    uncertain: true,
  });

  assert.deepEqual(
    lifecycleLogs.map((e) => e.stage),
    [
      "hook_request_received",
      "webhook_validated",
      "mailer_request_started",
      "downstream_timeout",
      "delivery_uncertain",
    ],
  );
  const serializedLogs = JSON.stringify({ rejectionLogs, lifecycleLogs });
  for (const forbidden of [sensitiveEmail, sensitiveOtp, "msg_m15_timeout", TEST_HMAC_SECRET]) {
    assert.equal(serializedLogs.includes(forbidden), false, `leaked ${forbidden}`);
  }

  // Subsequent retry hits replay guard with 409 webhook_uncertain and uncertain: true.
  const retryRes = await handler(
    makeSignedRequest(makePayload({ email: sensitiveEmail, token: sensitiveOtp }), {
      id: "msg_m15_timeout",
    }),
  );
  assert.equal(retryRes.status, 409);
  const retryBody = (await retryRes.json()) as {
    error: { code: string; uncertain?: boolean };
  };
  assert.equal(retryBody.error.code, "webhook_uncertain");
  assert.equal(retryBody.error.uncertain, true);
});

test("TimeoutError DOMException-like object maps to 504 downstream_timeout with uncertain:true", async () => {
  const handler = createSendEmailHandler({
    getConfig: makeConfig,
    createWebhookVerifier: createProductionStandardWebhookVerifier,
    fetchFn: async () => {
      throw { name: "TimeoutError" };
    },
    nowMs: () => TEST_NOW_MS,
    generateNonce: () => TEST_NONCE,
    replayGuard: createInMemoryWebhookReplayGuard(),
  });

  const res = await handler(makeSignedRequest(makePayload(), { id: "msg_m15_dom_timeout" }));
  assert.equal(res.status, 504);
  const body = (await res.json()) as { error: { code: string; uncertain?: boolean } };
  assert.equal(body.error.code, "downstream_timeout");
  assert.equal(body.error.uncertain, true);
});

test("definite pre-send 429 omits uncertain flag and throwing logEvent never alters response", async () => {
  const logs: RejectionDiagnosticLog[] = [];
  const handler = createSendEmailHandler({
    getConfig: makeConfig,
    createWebhookVerifier: createProductionStandardWebhookVerifier,
    fetchFn: async () => new Response("rate limited", { status: 429 }),
    nowMs: () => TEST_NOW_MS,
    generateNonce: () => TEST_NONCE,
    replayGuard: createInMemoryWebhookReplayGuard(),
    logRejection: (entry) => logs.push(entry),
    logEvent: () => {
      throw new Error("lifecycle_logger_exploded");
    },
  });

  const res = await handler(makeSignedRequest(makePayload(), { id: "msg_m15_429" }));
  assert.equal(res.status, 502);
  const body = (await res.json()) as { error: { code: string; uncertain?: boolean } };
  assert.equal(body.error.code, "downstream_delivery_failed");
  assert.equal("uncertain" in body.error, false);
  assert.equal(logs.length, 1);
  assert.equal("uncertain" in logs[0], false);
});

test("successful delivery emits safe non-sensitive lifecycle stages through delivery_confirmed", async () => {
  const lifecycle: LifecycleDiagnosticLog[] = [];
  const handler = createSendEmailHandler({
    getConfig: makeConfig,
    createWebhookVerifier: createProductionStandardWebhookVerifier,
    fetchFn: okMailerFetch(),
    nowMs: () => TEST_NOW_MS,
    generateNonce: () => TEST_NONCE,
    replayGuard: createInMemoryWebhookReplayGuard(),
    logEvent: (entry) => lifecycle.push(entry),
  });

  const res = await handler(makeSignedRequest(makePayload(), { id: "msg_m15_ok_lifecycle" }));
  assert.equal(res.status, 200);
  assert.deepEqual(
    lifecycle.map((e) => e.stage),
    [
      "hook_request_received",
      "webhook_validated",
      "mailer_request_started",
      "mailer_response_received",
      "delivery_confirmed",
    ],
  );
  assert.ok(lifecycle.every((e) => e.event === LIFECYCLE_DIAGNOSTIC_EVENT));
  assert.equal(lifecycle.find((e) => e.stage === "delivery_confirmed")?.status, 200);
  const serialized = JSON.stringify(lifecycle);
  assert.equal(serialized.includes(TEST_EMAIL), false);
  assert.equal(serialized.includes(TEST_OTP), false);
  assert.equal(serialized.includes("msg_m15_ok_lifecycle"), false);
});


