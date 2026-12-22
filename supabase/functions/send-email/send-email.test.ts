import assert from "node:assert/strict";
import test from "node:test";
import {
  CANONICAL_MESSAGE_VERSION,
  MAX_WEBHOOK_BODY_BYTES,
  buildCanonicalMessage,
  createInMemoryWebhookReplayGuard,
  createSendEmailHandler,
  normalizeSupabaseHookSecret,
  verifyForwardingSignature,
  type ForwardingPayload,
  type SendEmailConfig,
  type WebhookHeaders,
  type WebhookVerifier,
} from "./core.ts";

// Strictly test-only constants (never real credentials or real OTPs).
const TEST_RAW_HOOK_BYTES = new Uint8Array(32).fill(0x5a);
const TEST_BASE64_HOOK_SECRET = btoa(String.fromCharCode(...TEST_RAW_HOOK_BYTES));
const TEST_SUPABASE_HOOK_SECRET = `v1,whsec_${TEST_BASE64_HOOK_SECRET}`;
const TEST_MAILER_URL = "https://script.google.com/macros/s/test-deployment-id/exec";
const TEST_HMAC_SECRET = "test-only-hmac-secret-minimum-32-bytes-long-012345";
const TEST_NOW_MS = 1_760_000_000_000;
const TEST_NOW_SECONDS = Math.floor(TEST_NOW_MS / 1000);
const TEST_NONCE = "0123456789abcdef0123456789abcdef";
const TEST_OTP = "000123";
const TEST_EMAIL = "vault.user@example.test";

const textEncoder = new TextEncoder();

function base64ToBytes(b64: string): Uint8Array {
  const binary = atob(b64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

function constantTimeEqualString(a: string, b: string): boolean {
  if (a.length !== b.length || a.length === 0) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

async function computeStandardWebhookSignature(
  base64Secret: string,
  webhookId: string,
  webhookTimestamp: string,
  rawBody: string,
): Promise<string> {
  const keyBytes = base64ToBytes(base64Secret);
  const cryptoKey = await crypto.subtle.importKey(
    "raw",
    keyBytes,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const signedContent = `${webhookId}.${webhookTimestamp}.${rawBody}`;
  const sigBytes = await crypto.subtle.sign(
    "HMAC",
    cryptoKey,
    textEncoder.encode(signedContent),
  );
  return `v1,${bytesToBase64(new Uint8Array(sigBytes))}`;
}

/**
 * Test adapter implementing the exact Standard Webhooks v1 HMAC-SHA256 verification protocol
 * so tests run natively under Node.js 22 without requiring Deno/npm network access.
 * Production (`index.ts`) uses the official `standardwebhooks` package.
 */
function createTestStandardWebhookVerifier(base64Secret: string): WebhookVerifier {
  const secretBytes = base64ToBytes(base64Secret);
  return {
    verify(rawBody: string, headers: WebhookHeaders): void {
      // Node's synchronous check uses precomputed signature expectation attached via Map.
      const expected = verifierPrecomputed.get(
        `${bytesToBase64(secretBytes)}|${headers["webhook-id"]}|${headers["webhook-timestamp"]}|${rawBody}`,
      );
      if (!expected) {
        throw new Error("Invalid signature");
      }
      const candidates = headers["webhook-signature"].split(" ").filter(Boolean);
      const matched = candidates.some((candidate) => constantTimeEqualString(candidate, expected));
      if (!matched) {
        throw new Error("Invalid signature");
      }
    },
  };
}

const verifierPrecomputed = new Map<string, string>();

async function registerSignedWebhook(
  rawBody: string,
  options?: {
    id?: string;
    timestamp?: string;
    secretBase64?: string;
    overrideSignature?: string;
    extraHeaders?: Record<string, string>;
    method?: string;
  },
): Promise<Request> {
  const id = options?.id ?? "msg_test_001";
  const timestamp = options?.timestamp ?? String(TEST_NOW_SECONDS);
  const secretBase64 = options?.secretBase64 ?? TEST_BASE64_HOOK_SECRET;
  const realSig = await computeStandardWebhookSignature(secretBase64, id, timestamp, rawBody);
  verifierPrecomputed.set(`${TEST_BASE64_HOOK_SECRET}|${id}|${timestamp}|${rawBody}`, realSig);

  const headers = new Headers({
    "Content-Type": "application/json; charset=utf-8",
    "webhook-id": id,
    "webhook-timestamp": timestamp,
    "webhook-signature": options?.overrideSignature ?? realSig,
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

test("normalizeSupabaseHookSecret handles v1,whsec_ and rejects malformed secrets", () => {
  assert.equal(normalizeSupabaseHookSecret(TEST_SUPABASE_HOOK_SECRET), TEST_BASE64_HOOK_SECRET);
  assert.equal(normalizeSupabaseHookSecret(`whsec_${TEST_BASE64_HOOK_SECRET}`), TEST_BASE64_HOOK_SECRET);
  assert.equal(normalizeSupabaseHookSecret("not-a-valid-secret"), null);
  assert.equal(normalizeSupabaseHookSecret("v1,whsec_short=="), null);
  assert.equal(normalizeSupabaseHookSecret(""), null);
});

test("valid webhook signature forwards minimal HMAC-signed OTP payload and never returns OTP", async () => {
  const captured: Array<{ url: string; init?: RequestInit }> = [];
  const handler = createSendEmailHandler({
    getConfig: makeConfig,
    createWebhookVerifier: createTestStandardWebhookVerifier,
    fetchFn: okMailerFetch(captured),
    nowMs: () => TEST_NOW_MS,
    generateNonce: () => TEST_NONCE,
  });

  const req = await registerSignedWebhook(makePayload({ action: "magiclink" }), { id: "msg_valid_1" });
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

  const forwardedBody = JSON.parse(String(captured[0].init?.body)) as ForwardingPayload;
  assert.deepEqual(Object.keys(forwardedBody).sort(), ["action", "email", "nonce", "otp", "timestamp"]);
  assert.deepEqual(forwardedBody, {
    email: TEST_EMAIL,
    otp: TEST_OTP,
    action: "magiclink",
    timestamp: String(TEST_NOW_SECONDS),
    nonce: TEST_NONCE,
  });

  // Confirm no confirmation link / magic link / token_hash leaks into outbound request.
  const rawForwarded = String(captured[0].init?.body);
  assert.equal(rawForwarded.includes("token_hash"), false);
  assert.equal(rawForwarded.includes("redirect_to"), false);
  assert.equal(rawForwarded.includes("magic-link"), false);

  const outboundHeaders = captured[0].init?.headers as Record<string, string>;
  assert.equal(outboundHeaders["X-KeyStack-Signature-Version"], "v1");
  assert.equal(outboundHeaders["X-KeyStack-Timestamp"], String(TEST_NOW_SECONDS));
  assert.equal(outboundHeaders["X-KeyStack-Nonce"], TEST_NONCE);

  const canonical = buildCanonicalMessage(forwardedBody);
  assert.equal(
    canonical,
    `${CANONICAL_MESSAGE_VERSION}\n${TEST_NOW_SECONDS}\n${TEST_NONCE}\nmagiclink\n${TEST_EMAIL}\n${TEST_OTP}`,
  );
  assert.equal(
    await verifyForwardingSignature(forwardedBody, outboundHeaders["X-KeyStack-Signature"], TEST_HMAC_SECRET),
    true,
  );
  // Tampering with OTP, email, or action invalidates the HMAC.
  assert.equal(
    await verifyForwardingSignature({ ...forwardedBody, otp: "999999" }, outboundHeaders["X-KeyStack-Signature"], TEST_HMAC_SECRET),
    false,
  );
  assert.equal(
    await verifyForwardingSignature({ ...forwardedBody, action: "signup" }, outboundHeaders["X-KeyStack-Signature"], TEST_HMAC_SECRET),
    false,
  );
});

test("supports signup, magiclink, and email_change actions", async () => {
  for (const action of ["signup", "magiclink", "email_change"] as const) {
    const captured: Array<{ url: string; init?: RequestInit }> = [];
    const handler = createSendEmailHandler({
      getConfig: makeConfig,
      createWebhookVerifier: createTestStandardWebhookVerifier,
      fetchFn: okMailerFetch(captured),
      nowMs: () => TEST_NOW_MS,
      generateNonce: () => TEST_NONCE,
    });
    const req = await registerSignedWebhook(makePayload({ action }), { id: `msg_act_${action}` });
    const res = await handler(req);
    assert.equal(res.status, 200);
    assert.equal(captured.length, 1);
    const body = JSON.parse(String(captured[0].init?.body)) as ForwardingPayload;
    assert.equal(body.action, action);
  }
});

test("invalid webhook signature is rejected with 401 and never forwards", async () => {
  let fetchCalled = false;
  const handler = createSendEmailHandler({
    getConfig: makeConfig,
    createWebhookVerifier: createTestStandardWebhookVerifier,
    fetchFn: async () => {
      fetchCalled = true;
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    },
    nowMs: () => TEST_NOW_MS,
  });

  const req = await registerSignedWebhook(makePayload(), {
    id: "msg_bad_sig",
    overrideSignature: "v1,AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
  });
  const res = await handler(req);
  assert.equal(res.status, 401);
  assert.equal(fetchCalled, false);
});

test("missing signature headers are rejected with 401", async () => {
  const handler = createSendEmailHandler({
    getConfig: makeConfig,
    createWebhookVerifier: createTestStandardWebhookVerifier,
    fetchFn: okMailerFetch(),
    nowMs: () => TEST_NOW_MS,
  });

  const req = new Request("https://example.supabase.co/functions/v1/send-email", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: makePayload(),
  });
  const res = await handler(req);
  assert.equal(res.status, 401);
  const body = await res.json() as { error: { code: string } };
  assert.equal(body.error.code, "missing_webhook_headers");
});

test("expired timestamp is rejected with 401 before forwarding", async () => {
  let fetchCalled = false;
  const handler = createSendEmailHandler({
    getConfig: makeConfig,
    createWebhookVerifier: createTestStandardWebhookVerifier,
    fetchFn: async () => {
      fetchCalled = true;
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    },
    nowMs: () => TEST_NOW_MS,
  });

  const staleTs = String(TEST_NOW_SECONDS - 301);
  const req = await registerSignedWebhook(makePayload(), { id: "msg_stale", timestamp: staleTs });
  const res = await handler(req);
  assert.equal(res.status, 401);
  assert.equal(fetchCalled, false);
  const body = await res.json() as { error: { code: string } };
  assert.equal(body.error.code, "stale_webhook_timestamp");
});

test("malformed JSON is rejected with 400 after valid signature check", async () => {
  const handler = createSendEmailHandler({
    getConfig: makeConfig,
    createWebhookVerifier: createTestStandardWebhookVerifier,
    fetchFn: okMailerFetch(),
    nowMs: () => TEST_NOW_MS,
  });

  const req = await registerSignedWebhook("{not-valid-json", { id: "msg_bad_json" });
  const res = await handler(req);
  assert.equal(res.status, 400);
  const body = await res.json() as { error: { code: string } };
  assert.equal(body.error.code, "malformed_json");
});

test("missing recipient is rejected with 400", async () => {
  const handler = createSendEmailHandler({
    getConfig: makeConfig,
    createWebhookVerifier: createTestStandardWebhookVerifier,
    fetchFn: okMailerFetch(),
    nowMs: () => TEST_NOW_MS,
  });

  const req = await registerSignedWebhook(makePayload({ email: "" }), { id: "msg_no_email" });
  const res = await handler(req);
  assert.equal(res.status, 400);
  const body = await res.json() as { error: { code: string } };
  assert.equal(body.error.code, "invalid_recipient");
});

test("missing OTP is rejected with 400", async () => {
  const handler = createSendEmailHandler({
    getConfig: makeConfig,
    createWebhookVerifier: createTestStandardWebhookVerifier,
    fetchFn: okMailerFetch(),
    nowMs: () => TEST_NOW_MS,
  });

  const req = await registerSignedWebhook(makePayload({ token: "" }), { id: "msg_no_otp" });
  const res = await handler(req);
  assert.equal(res.status, 400);
  const body = await res.json() as { error: { code: string } };
  assert.equal(body.error.code, "invalid_otp");
});

test("non-numeric or wrong-length OTP is rejected with 400", async () => {
  const handler = createSendEmailHandler({
    getConfig: makeConfig,
    createWebhookVerifier: createTestStandardWebhookVerifier,
    fetchFn: okMailerFetch(),
    nowMs: () => TEST_NOW_MS,
  });

  for (const badOtp of ["12ab56", "12345", "1234567", " 123456"]) {
    const req = await registerSignedWebhook(makePayload({ token: badOtp }), {
      id: `msg_bad_otp_${badOtp.trim()}`,
    });
    const res = await handler(req);
    assert.equal(res.status, 400);
    const body = await res.json() as { error: { code: string } };
    assert.equal(body.error.code, "invalid_otp");
  }
});

test("unsupported email action is rejected with 400", async () => {
  const handler = createSendEmailHandler({
    getConfig: makeConfig,
    createWebhookVerifier: createTestStandardWebhookVerifier,
    fetchFn: okMailerFetch(),
    nowMs: () => TEST_NOW_MS,
  });

  for (const action of ["recovery", "invite", "reauthentication", "unknown_action"]) {
    const req = await registerSignedWebhook(makePayload({ action }), { id: `msg_unsup_${action}` });
    const res = await handler(req);
    assert.equal(res.status, 400);
    const body = await res.json() as { error: { code: string } };
    assert.equal(body.error.code, "unsupported_action");
  }
});

test("follows single safe GET redirect to script.googleusercontent.com and rejects untrusted redirects", async () => {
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
        headers: { Location: "https://script.googleusercontent.com/macros/echo?user_content_key=abc" },
      });
    }
    return new Response(JSON.stringify({ ok: true }), {
      status: 200,
      headers: { "Content-Type": "application/json; charset=utf-8" },
    });
  };

  const okHandler = createSendEmailHandler({
    getConfig: makeConfig,
    createWebhookVerifier: createTestStandardWebhookVerifier,
    fetchFn: safeRedirectFetch,
    nowMs: () => TEST_NOW_MS,
    generateNonce: () => TEST_NONCE,
  });
  const okRes = await okHandler(await registerSignedWebhook(makePayload(), { id: "msg_redir_ok" }));
  assert.equal(okRes.status, 200);
  assert.equal(calls.length, 2);
  assert.equal(calls[0].method, "POST");
  assert.equal(calls[0].hasAuthHeader, true);
  assert.equal(calls[1].method, "GET");
  assert.equal(calls[1].hasAuthHeader, false);
  assert.equal(calls[1].hasBody, false);

  const evilRedirectFetch: typeof fetch = async () =>
    new Response(null, {
      status: 302,
      headers: { Location: "https://evil.example.invalid/steal" },
    });
  const badHandler = createSendEmailHandler({
    getConfig: makeConfig,
    createWebhookVerifier: createTestStandardWebhookVerifier,
    fetchFn: evilRedirectFetch,
    nowMs: () => TEST_NOW_MS,
    generateNonce: () => TEST_NONCE,
  });
  const badRes = await badHandler(await registerSignedWebhook(makePayload(), { id: "msg_redir_bad" }));
  assert.equal(badRes.status, 502);
});

test("downstream delivery failures, unconfirmed JSON, network errors, and timeouts fail honestly", async () => {
  const cases: Array<{ name: string; fetchFn: typeof fetch; expectedStatus: number; expectedCode: string }> = [
    {
      name: "http 500",
      fetchFn: async () => new Response("error", { status: 500 }),
      expectedStatus: 502,
      expectedCode: "downstream_delivery_failed",
    },
    {
      name: "ok false",
      fetchFn: async () =>
        new Response(JSON.stringify({ ok: false, error: "test mode" }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        }),
      expectedStatus: 502,
      expectedCode: "downstream_delivery_unconfirmed",
    },
    {
      name: "html response",
      fetchFn: async () =>
        new Response("<html>login</html>", {
          status: 200,
          headers: { "Content-Type": "text/html" },
        }),
      expectedStatus: 502,
      expectedCode: "downstream_invalid_response",
    },
    {
      name: "network error",
      fetchFn: async () => {
        throw new TypeError("fetch failed");
      },
      expectedStatus: 502,
      expectedCode: "downstream_network_error",
    },
    {
      name: "timeout abort",
      fetchFn: async () => {
        const err = new Error("Aborted");
        err.name = "AbortError";
        throw err;
      },
      expectedStatus: 504,
      expectedCode: "downstream_timeout",
    },
  ];

  for (const tc of cases) {
    const handler = createSendEmailHandler({
      getConfig: makeConfig,
      createWebhookVerifier: createTestStandardWebhookVerifier,
      fetchFn: tc.fetchFn,
      nowMs: () => TEST_NOW_MS,
      generateNonce: () => TEST_NONCE,
    });
    const res = await handler(await registerSignedWebhook(makePayload(), { id: `msg_fail_${tc.name.replace(/\s+/g, "_")}` }));
    assert.equal(res.status, tc.expectedStatus, tc.name);
    const body = await res.json() as { error: { code: string; message: string } };
    assert.equal(body.error.code, tc.expectedCode, tc.name);
    assert.equal(body.error.message.includes(TEST_OTP), false, tc.name);
    assert.equal(body.error.message.includes(TEST_HMAC_SECRET), false, tc.name);
  }
});

test("replay guard rejects duplicate webhook-id after confirmed delivery, but allows retry after downstream failure", async () => {
  const replayGuard = createInMemoryWebhookReplayGuard(600);
  let shouldFail = true;
  const handler = createSendEmailHandler({
    getConfig: makeConfig,
    createWebhookVerifier: createTestStandardWebhookVerifier,
    fetchFn: async () =>
      shouldFail
        ? new Response(JSON.stringify({ ok: false }), {
            status: 502,
            headers: { "Content-Type": "application/json" },
          })
        : new Response(JSON.stringify({ ok: true }), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          }),
    nowMs: () => TEST_NOW_MS,
    generateNonce: () => TEST_NONCE,
    isWebhookIdSeen: replayGuard.isWebhookIdSeen,
    recordWebhookId: replayGuard.recordWebhookId,
  });

  const payload = makePayload();
  // First attempt fails downstream -> must NOT poison replay guard.
  const firstRes = await handler(await registerSignedWebhook(payload, { id: "msg_replay_1" }));
  assert.equal(firstRes.status, 502);

  // Retry succeeds -> webhook-id is recorded.
  shouldFail = false;
  const retryRes = await handler(await registerSignedWebhook(payload, { id: "msg_replay_1" }));
  assert.equal(retryRes.status, 200);

  // Third duplicate delivery is rejected as replay.
  const replayRes = await handler(await registerSignedWebhook(payload, { id: "msg_replay_1" }));
  assert.equal(replayRes.status, 409);
  const body = await replayRes.json() as { error: { code: string } };
  assert.equal(body.error.code, "replayed_webhook");
});

test("rejects non-POST methods, non-JSON Content-Type, oversized bodies, and invalid server config", async () => {
  const handler = createSendEmailHandler({
    getConfig: makeConfig,
    createWebhookVerifier: createTestStandardWebhookVerifier,
    fetchFn: okMailerFetch(),
    nowMs: () => TEST_NOW_MS,
  });

  const getRes = await handler(new Request("https://example.supabase.co/functions/v1/send-email", { method: "GET" }));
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
    createWebhookVerifier: createTestStandardWebhookVerifier,
    fetchFn: okMailerFetch(),
    nowMs: () => TEST_NOW_MS,
  });
  const misconfRes = await misconfHandler(await registerSignedWebhook(makePayload(), { id: "msg_misconf" }));
  assert.equal(misconfRes.status, 500);
});
