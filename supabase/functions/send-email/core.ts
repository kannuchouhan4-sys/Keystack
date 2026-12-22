/**
 * Core logic for VAULT's Supabase Send Email Hook Edge Function.
 *
 * Designed using strictly standard Web APIs and erasable TypeScript so it runs identically
 * under Supabase Edge Runtime (Deno) and Node.js 22+ automated tests.
 *
 * SECURITY INVARIANTS:
 * - Never logs or echoes OTP codes, tokens, email addresses, webhook secrets, HMAC secrets,
 *   downstream URLs, or raw request/response bodies.
 * - Accepts only verified Standard Webhooks POST requests with fresh timestamps.
 * - Reads the numeric OTP strictly from `email_data.token` (6 digits, matching VAULT Android's
 *   `FormValidators.validateOtp`). Never constructs or forwards magic links, confirmation URLs,
 *   or token hashes.
 * - Signs server-to-server forwarding requests with HMAC-SHA256 over a fixed LF-delimited
 *   canonical message bound to timestamp, unique CSPRNG nonce, action, normalized email, and OTP.
 */

export const MAX_WEBHOOK_BODY_BYTES = 65_536;
export const MAX_DOWNSTREAM_BODY_BYTES = 16_384;
export const DEFAULT_DOWNSTREAM_TIMEOUT_MS = 4_000;
export const WEBHOOK_TIMESTAMP_TOLERANCE_SECONDS = 300;
export const MIN_HMAC_SECRET_BYTES = 32;
export const MIN_WEBHOOK_SECRET_BYTES = 16;

export const CANONICAL_MESSAGE_VERSION = "KEYSTACK-MAILER-V1";
export const SIGNATURE_VERSION_HEADER = "v1";

/**
 * Email authentication actions supported by VAULT's numeric 6-digit OTP flow:
 * - `signup`: registration via `POST /auth/v1/otp` (`create_user: true`)
 * - `magiclink`: existing-account sign-in via `POST /auth/v1/otp` (`create_user: false`)
 * - `email_change`: account email change confirmation via `POST /auth/v1/verify` (`type: "email_change"`)
 */
export const SUPPORTED_EMAIL_ACTIONS = [
  "signup",
  "magiclink",
  "email_change",
] as const;

export type SupportedEmailAction = (typeof SUPPORTED_EMAIL_ACTIONS)[number];

const SUPPORTED_ACTION_SET: ReadonlySet<string> = new Set(SUPPORTED_EMAIL_ACTIONS);
const NUMERIC_OTP_REGEX = /^\d{6}$/;
const HOOK_SECRET_REGEX = /^(?:v1,)?whsec_([A-Za-z0-9+/]+={0,2})$/;
const NONCE_REGEX = /^[a-f0-9]{32}$/;
const INTEGER_SECONDS_REGEX = /^\d+$/;
const EMAIL_BASIC_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const CONTROL_OR_WHITESPACE_REGEX = /[\s\u0000-\u001F\u007F]/;

const ALLOWED_APPS_SCRIPT_HOST = "script.google.com";
const ALLOWED_APPS_SCRIPT_PATH_PREFIX = "/macros/s/";
const ALLOWED_APPS_SCRIPT_REDIRECT_HOST = "script.googleusercontent.com";

export interface WebhookHeaders {
  "webhook-id": string;
  "webhook-timestamp": string;
  "webhook-signature": string;
}

export interface WebhookVerifier {
  verify(rawBody: string, headers: WebhookHeaders): void;
}

export interface SendEmailConfig {
  webhookSecret: string;
  mailerUrl: string;
  mailerHmacSecret: string;
  downstreamTimeoutMs?: number;
  timestampToleranceSeconds?: number;
}

export interface SendEmailHandlerDeps {
  getConfig: () => SendEmailConfig;
  createWebhookVerifier: (base64HookSecret: string) => WebhookVerifier;
  fetchFn?: typeof fetch;
  nowMs?: () => number;
  generateNonce?: () => string;
  /**
   * Optional best-effort webhook-id replay check.
   * Note: Supabase Edge Functions are ephemeral and horizontally scaled, so an in-memory set only
   * catches duplicate deliveries hitting the same isolate. Durable cross-isolate replay protection
   * must also be enforced by the downstream Apps Script receiver using timestamp + nonce.
   */
  isWebhookIdSeen?: (webhookId: string, nowSeconds: number) => boolean;
  recordWebhookId?: (webhookId: string, nowSeconds: number) => void;
}

export interface ForwardingPayload {
  email: string;
  otp: string;
  action: SupportedEmailAction;
  timestamp: string;
  nonce: string;
}

export interface SignedForwardingRequest {
  payload: ForwardingPayload;
  bodyText: string;
  canonicalMessage: string;
  signatureHex: string;
  headers: Record<string, string>;
}

export type ValidationResult<T> =
  | { ok: true; value: T }
  | { ok: false; status: number; code: string; message: string };

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: true });

function jsonResponse(status: number, body: Record<string, unknown>): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
    },
  });
}

function errorResponse(status: number, code: string, message: string, extraHeaders?: Record<string, string>): Response {
  const headers: Record<string, string> = {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    ...extraHeaders,
  };
  return new Response(JSON.stringify({ error: { code, message } }), {
    status,
    headers,
  });
}

/**
 * Validates and normalizes Supabase's documented `v1,whsec_<base64>` hook secret format into the
 * raw base64 secret expected by `new Webhook(secret)`.
 */
export function normalizeSupabaseHookSecret(rawSecret: string): string | null {
  const trimmed = rawSecret.trim();
  const match = HOOK_SECRET_REGEX.exec(trimmed);
  if (!match) return null;
  const base64Part = match[1];
  try {
    const binary = atob(base64Part);
    if (binary.length < MIN_WEBHOOK_SECRET_BYTES) return null;
    return base64Part;
  } catch {
    return null;
  }
}

export function validateMailerUrl(rawUrl: string): URL | null {
  const trimmed = rawUrl.trim();
  if (!trimmed || CONTROL_OR_WHITESPACE_REGEX.test(trimmed)) return null;
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return null;
  }
  if (parsed.protocol !== "https:") return null;
  if (parsed.username !== "" || parsed.password !== "") return null;
  if (parsed.hash !== "") return null;
  if (parsed.port !== "" && parsed.port !== "443") return null;
  if (parsed.hostname.toLowerCase() !== ALLOWED_APPS_SCRIPT_HOST) return null;
  if (!parsed.pathname.startsWith(ALLOWED_APPS_SCRIPT_PATH_PREFIX)) return null;
  if (!parsed.pathname.endsWith("/exec")) return null;
  return parsed;
}

export function validateHmacSecret(rawSecret: string): string | null {
  const trimmed = rawSecret.trim();
  if (textEncoder.encode(trimmed).length < MIN_HMAC_SECRET_BYTES) return null;
  return trimmed;
}

export function parseAndValidateWebhookTimestamp(
  rawTimestamp: string,
  nowSeconds: number,
  toleranceSeconds: number = WEBHOOK_TIMESTAMP_TOLERANCE_SECONDS,
): ValidationResult<number> {
  if (!rawTimestamp || !INTEGER_SECONDS_REGEX.test(rawTimestamp)) {
    return {
      ok: false,
      status: 401,
      code: "invalid_webhook_timestamp",
      message: "Invalid webhook timestamp header.",
    };
  }
  const timestampSeconds = Number(rawTimestamp);
  if (!Number.isSafeInteger(timestampSeconds) || timestampSeconds <= 0) {
    return {
      ok: false,
      status: 401,
      code: "invalid_webhook_timestamp",
      message: "Invalid webhook timestamp header.",
    };
  }
  const drift = Math.abs(nowSeconds - timestampSeconds);
  if (drift > toleranceSeconds) {
    return {
      ok: false,
      status: 401,
      code: "stale_webhook_timestamp",
      message: "Webhook timestamp is outside the allowed tolerance window.",
    };
  }
  return { ok: true, value: timestampSeconds };
}

export function extractWebhookHeaders(headers: Headers): ValidationResult<WebhookHeaders> {
  const id = headers.get("webhook-id")?.trim() ?? "";
  const timestamp = headers.get("webhook-timestamp")?.trim() ?? "";
  const signature = headers.get("webhook-signature")?.trim() ?? "";

  if (!id || !timestamp || !signature) {
    return {
      ok: false,
      status: 401,
      code: "missing_webhook_headers",
      message: "Required webhook signature headers are missing.",
    };
  }

  if (CONTROL_OR_WHITESPACE_REGEX.test(id) || id.length > 256) {
    return {
      ok: false,
      status: 401,
      code: "invalid_webhook_id",
      message: "Invalid webhook identifier header.",
    };
  }

  return {
    ok: true,
    value: {
      "webhook-id": id,
      "webhook-timestamp": timestamp,
      "webhook-signature": signature,
    },
  };
}

export function validateEmail(rawEmail: unknown): string | null {
  if (typeof rawEmail !== "string") return null;
  const normalized = rawEmail.trim().toLowerCase();
  if (normalized.length < 3 || normalized.length > 254) return null;
  if (CONTROL_OR_WHITESPACE_REGEX.test(normalized)) return null;
  if (!EMAIL_BASIC_REGEX.test(normalized)) return null;
  const parts = normalized.split("@");
  if (parts.length !== 2) return null;
  const [local, domain] = parts;
  if (local.length === 0 || local.length > 64) return null;
  if (domain.length === 0 || domain.length > 253) return null;
  if (domain.startsWith(".") || domain.endsWith(".") || domain.includes("..")) return null;
  return normalized;
}

export function validateNumericOtp(rawOtp: unknown): string | null {
  if (typeof rawOtp !== "string") return null;
  // Require exact 6 ASCII digits with no whitespace or formatting changes.
  if (!NUMERIC_OTP_REGEX.test(rawOtp)) return null;
  return rawOtp;
}

export function validateEmailAction(rawAction: unknown): SupportedEmailAction | null {
  if (typeof rawAction !== "string") return null;
  const normalized = rawAction.trim();
  if (!SUPPORTED_ACTION_SET.has(normalized)) return null;
  return normalized as SupportedEmailAction;
}

export interface ValidatedWebhookEvent {
  email: string;
  otp: string;
  action: SupportedEmailAction;
}

export function extractAndValidateEvent(parsed: unknown): ValidationResult<ValidatedWebhookEvent> {
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    return {
      ok: false,
      status: 400,
      code: "invalid_payload",
      message: "Webhook payload must be a JSON object.",
    };
  }

  const record = parsed as Record<string, unknown>;
  const userObj = record.user;
  const emailDataObj = record.email_data;

  if (userObj === null || typeof userObj !== "object" || Array.isArray(userObj)) {
    return {
      ok: false,
      status: 400,
      code: "missing_recipient",
      message: "Webhook payload is missing recipient details.",
    };
  }

  if (emailDataObj === null || typeof emailDataObj !== "object" || Array.isArray(emailDataObj)) {
    return {
      ok: false,
      status: 400,
      code: "missing_email_data",
      message: "Webhook payload is missing email data.",
    };
  }

  const user = userObj as Record<string, unknown>;
  const emailData = emailDataObj as Record<string, unknown>;

  const action = validateEmailAction(emailData.email_action_type);
  if (!action) {
    return {
      ok: false,
      status: 400,
      code: "unsupported_action",
      message: "Email action type is not supported for numeric OTP delivery.",
    };
  }

  const email = validateEmail(user.email);
  if (!email) {
    return {
      ok: false,
      status: 400,
      code: "invalid_recipient",
      message: "Recipient email address is missing or invalid.",
    };
  }

  const otp = validateNumericOtp(emailData.token);
  if (!otp) {
    return {
      ok: false,
      status: 400,
      code: "invalid_otp",
      message: "Numeric verification code is missing or invalid.",
    };
  }

  return { ok: true, value: { email, otp, action } };
}

/**
 * Generates a 128-bit lowercase hexadecimal CSPRNG nonce (32 chars).
 */
export function defaultGenerateNonce(): string {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return bytesToLowerHex(bytes);
}

export function bytesToLowerHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

/**
 * Exact canonical HMAC-SHA256 message format agreed upon with the Google Apps Script receiver:
 *
 *   KEYSTACK-MAILER-V1\n<timestamp>\n<nonce>\n<action>\n<email>\n<otp>
 *
 * - Fields are strictly separated by LF (`\n`, U+000A) with NO trailing newline.
 * - Encoded as UTF-8 bytes before computing HMAC-SHA256.
 * - None of the fields may contain whitespace or control characters, preventing delimiter injection.
 */
export function buildCanonicalMessage(payload: ForwardingPayload): string {
  if (
    !INTEGER_SECONDS_REGEX.test(payload.timestamp) ||
    !NONCE_REGEX.test(payload.nonce) ||
    !SUPPORTED_ACTION_SET.has(payload.action) ||
    validateEmail(payload.email) === null ||
    validateNumericOtp(payload.otp) === null
  ) {
    throw new Error("Cannot construct canonical message from invalid forwarding payload.");
  }

  return [
    CANONICAL_MESSAGE_VERSION,
    payload.timestamp,
    payload.nonce,
    payload.action,
    payload.email,
    payload.otp,
  ].join("\n");
}

async function computeHmacSha256Hex(secret: string, message: string): Promise<string> {
  const keyBytes = textEncoder.encode(secret);
  const cryptoKey = await crypto.subtle.importKey(
    "raw",
    keyBytes,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const signatureBytes = await crypto.subtle.sign(
    "HMAC",
    cryptoKey,
    textEncoder.encode(message),
  );
  return bytesToLowerHex(new Uint8Array(signatureBytes));
}

export function constantTimeEqualHex(a: string, b: string): boolean {
  if (a.length !== b.length || a.length === 0) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

export async function signForwardingRequest(
  event: ValidatedWebhookEvent,
  hmacSecret: string,
  timestampSeconds: number,
  nonce: string,
): Promise<SignedForwardingRequest> {
  const payload: ForwardingPayload = {
    email: event.email,
    otp: event.otp,
    action: event.action,
    timestamp: String(timestampSeconds),
    nonce,
  };
  const canonicalMessage = buildCanonicalMessage(payload);
  const signatureHex = await computeHmacSha256Hex(hmacSecret, canonicalMessage);
  const bodyText = JSON.stringify(payload);

  return {
    payload,
    bodyText,
    canonicalMessage,
    signatureHex,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Accept": "application/json",
      "X-KeyStack-Signature-Version": SIGNATURE_VERSION_HEADER,
      "X-KeyStack-Timestamp": payload.timestamp,
      "X-KeyStack-Nonce": payload.nonce,
      "X-KeyStack-Signature": signatureHex,
    },
  };
}

export async function verifyForwardingSignature(
  payload: ForwardingPayload,
  signatureHex: string,
  hmacSecret: string,
): Promise<boolean> {
  if (!/^[a-f0-9]{64}$/.test(signatureHex)) return false;
  let canonicalMessage: string;
  try {
    canonicalMessage = buildCanonicalMessage(payload);
  } catch {
    return false;
  }
  const expected = await computeHmacSha256Hex(hmacSecret, canonicalMessage);
  return constantTimeEqualHex(expected, signatureHex);
}

/**
 * Reads a response or request body strictly bounded to [maxBytes] UTF-8 bytes without buffering
 * unbounded input into memory.
 */
export async function readUtf8WithLimit(
  stream: ReadableStream<Uint8Array> | null,
  maxBytes: number,
): Promise<{ ok: true; text: string } | { ok: false; reason: "too_large" | "invalid_utf8" }> {
  if (!stream) {
    return { ok: true, text: "" };
  }
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let totalBytes = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      totalBytes += value.byteLength;
      if (totalBytes > maxBytes) {
        await reader.cancel().catch(() => undefined);
        return { ok: false, reason: "too_large" };
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }

  const combined = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.byteLength;
  }

  try {
    return { ok: true, text: textDecoder.decode(combined) };
  } catch {
    return { ok: false, reason: "invalid_utf8" };
  }
}

function isAllowedAppsScriptRedirect(location: string, baseUrl: URL): URL | null {
  let target: URL;
  try {
    target = new URL(location, baseUrl);
  } catch {
    return null;
  }
  if (target.protocol !== "https:") return null;
  if (target.username !== "" || target.password !== "") return null;
  if (target.hostname.toLowerCase() !== ALLOWED_APPS_SCRIPT_REDIRECT_HOST) return null;
  if (target.port !== "" && target.port !== "443") return null;
  return target;
}

export type ForwardOutcome =
  | { ok: true }
  | { ok: false; status: number; code: string; message: string };

/**
 * Forwards the signed OTP payload to Google Apps Script with a single attempt, strict timeout,
 * safe redirect handling (at most one body-less GET hop to `script.googleusercontent.com`), and
 * fail-closed JSON delivery confirmation (`{ "ok": true }`).
 */
export async function forwardOtpToMailer(
  mailerUrl: URL,
  signed: SignedForwardingRequest,
  timeoutMs: number,
  fetchFn: typeof fetch,
): Promise<ForwardOutcome> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  try {
    let response = await fetchFn(mailerUrl.toString(), {
      method: "POST",
      headers: signed.headers,
      body: signed.bodyText,
      redirect: "manual",
      signal: controller.signal,
    });

    // Google Apps Script Web Apps respond to POST with a 302 redirect to
    // script.googleusercontent.com to deliver the JSON output. Follow at most one hop using GET
    // without re-sending the OTP payload or HMAC headers.
    if (response.status >= 300 && response.status < 400) {
      const location = response.headers.get("location");
      const redirectUrl = location ? isAllowedAppsScriptRedirect(location, mailerUrl) : null;
      if (!redirectUrl) {
        return {
          ok: false,
          status: 502,
          code: "downstream_redirect_rejected",
          message: "Downstream email service returned an unexpected redirect.",
        };
      }
      response = await fetchFn(redirectUrl.toString(), {
        method: "GET",
        headers: { Accept: "application/json" },
        redirect: "manual",
        signal: controller.signal,
      });
    }

    if (!response.ok) {
      return {
        ok: false,
        status: 502,
        code: "downstream_delivery_failed",
        message: "Downstream email service rejected the delivery request.",
      };
    }

    const contentType = (response.headers.get("content-type") ?? "").toLowerCase();
    if (!contentType.startsWith("application/json")) {
      return {
        ok: false,
        status: 502,
        code: "downstream_invalid_response",
        message: "Downstream email service did not confirm delivery.",
      };
    }

    const readResult = await readUtf8WithLimit(response.body, MAX_DOWNSTREAM_BODY_BYTES);
    if (!readResult.ok) {
      return {
        ok: false,
        status: 502,
        code: "downstream_invalid_response",
        message: "Downstream email service returned an unreadable response.",
      };
    }

    let parsedBody: unknown;
    try {
      parsedBody = JSON.parse(readResult.text);
    } catch {
      return {
        ok: false,
        status: 502,
        code: "downstream_invalid_response",
        message: "Downstream email service did not return valid JSON.",
      };
    }

    if (
      parsedBody === null ||
      typeof parsedBody !== "object" ||
      Array.isArray(parsedBody) ||
      (parsedBody as Record<string, unknown>).ok !== true
    ) {
      return {
        ok: false,
        status: 502,
        code: "downstream_delivery_unconfirmed",
        message: "Downstream email service did not confirm successful delivery.",
      };
    }

    return { ok: true };
  } catch (err) {
    if (err instanceof Error && err.name === "AbortError") {
      return {
        ok: false,
        status: 504,
        code: "downstream_timeout",
        message: "Downstream email service timed out before confirming delivery.",
      };
    }
    return {
      ok: false,
      status: 502,
      code: "downstream_network_error",
      message: "Could not reach the downstream email service.",
    };
  } finally {
    clearTimeout(timer);
  }
}

export function createInMemoryWebhookReplayGuard(
  ttlSeconds: number = WEBHOOK_TIMESTAMP_TOLERANCE_SECONDS * 2,
  maxEntries: number = 10_000,
): {
  isWebhookIdSeen: (webhookId: string, nowSeconds: number) => boolean;
  recordWebhookId: (webhookId: string, nowSeconds: number) => void;
} {
  const seen = new Map<string, number>();

  function prune(nowSeconds: number): void {
    for (const [id, expiresAt] of seen.entries()) {
      if (expiresAt <= nowSeconds) {
        seen.delete(id);
      }
    }
    while (seen.size > maxEntries) {
      const oldestKey = seen.keys().next().value;
      if (oldestKey === undefined) break;
      seen.delete(oldestKey);
    }
  }

  return {
    isWebhookIdSeen(webhookId: string, nowSeconds: number): boolean {
      prune(nowSeconds);
      const expiresAt = seen.get(webhookId);
      return expiresAt !== undefined && expiresAt > nowSeconds;
    },
    recordWebhookId(webhookId: string, nowSeconds: number): void {
      prune(nowSeconds);
      seen.set(webhookId, nowSeconds + ttlSeconds);
    },
  };
}

/**
 * Builds the HTTP request handler for Supabase's Send Email Hook.
 */
export function createSendEmailHandler(
  deps: SendEmailHandlerDeps,
): (req: Request) => Promise<Response> {
  const fetchFn = deps.fetchFn ?? fetch;
  const nowMs = deps.nowMs ?? (() => Date.now());
  const generateNonce = deps.generateNonce ?? defaultGenerateNonce;

  return async (req: Request): Promise<Response> => {
    // 1. Accept POST only.
    if (req.method !== "POST") {
      return errorResponse(405, "method_not_allowed", "Only POST requests are allowed.", {
        Allow: "POST",
      });
    }

    // 2. Require JSON Content-Type.
    const contentType = (req.headers.get("content-type") ?? "").trim().toLowerCase();
    if (!contentType.startsWith("application/json")) {
      return errorResponse(415, "unsupported_media_type", "Content-Type must be application/json.");
    }

    // 3. Reject declared oversized bodies immediately before reading.
    const declaredLength = req.headers.get("content-length");
    if (declaredLength !== null) {
      const parsedLength = Number(declaredLength);
      if (!Number.isFinite(parsedLength) || parsedLength < 0) {
        return errorResponse(400, "invalid_content_length", "Invalid Content-Length header.");
      }
      if (parsedLength > MAX_WEBHOOK_BODY_BYTES) {
        return errorResponse(413, "payload_too_large", "Webhook request body exceeds maximum size.");
      }
    }

    // 4. Validate server-side configuration without leaking values.
    let config: SendEmailConfig;
    try {
      config = deps.getConfig();
    } catch {
      return errorResponse(500, "server_misconfigured", "Email hook is not configured.");
    }

    const base64HookSecret = normalizeSupabaseHookSecret(config.webhookSecret);
    const mailerUrl = validateMailerUrl(config.mailerUrl);
    const hmacSecret = validateHmacSecret(config.mailerHmacSecret);
    if (!base64HookSecret || !mailerUrl || !hmacSecret) {
      return errorResponse(500, "server_misconfigured", "Email hook is not configured.");
    }

    // 5. Extract required Standard Webhooks headers and check timestamp freshness.
    const headerResult = extractWebhookHeaders(req.headers);
    if (!headerResult.ok) {
      return errorResponse(headerResult.status, headerResult.code, headerResult.message);
    }
    const webhookHeaders = headerResult.value;
    const nowSeconds = Math.floor(nowMs() / 1000);
    const toleranceSeconds = config.timestampToleranceSeconds ?? WEBHOOK_TIMESTAMP_TOLERANCE_SECONDS;

    const tsResult = parseAndValidateWebhookTimestamp(
      webhookHeaders["webhook-timestamp"],
      nowSeconds,
      toleranceSeconds,
    );
    if (!tsResult.ok) {
      return errorResponse(tsResult.status, tsResult.code, tsResult.message);
    }

    // 6. Read bounded raw request body BEFORE parsing JSON so HMAC verification runs on exact bytes.
    const rawRead = await readUtf8WithLimit(req.body, MAX_WEBHOOK_BODY_BYTES);
    if (!rawRead.ok) {
      if (rawRead.reason === "too_large") {
        return errorResponse(413, "payload_too_large", "Webhook request body exceeds maximum size.");
      }
      return errorResponse(400, "invalid_encoding", "Webhook request body must be valid UTF-8.");
    }
    const rawBody = rawRead.text;
    if (rawBody.length === 0) {
      return errorResponse(400, "empty_payload", "Webhook request body is empty.");
    }

    // 7. Verify incoming request signature using the official Standard Webhooks library.
    try {
      const verifier = deps.createWebhookVerifier(base64HookSecret);
      verifier.verify(rawBody, webhookHeaders);
    } catch {
      return errorResponse(401, "invalid_signature", "Webhook signature verification failed.");
    }

    // 8. Best-effort replay check on verified webhook-id (durable replay checks also run downstream).
    if (deps.isWebhookIdSeen?.(webhookHeaders["webhook-id"], nowSeconds)) {
      return errorResponse(409, "replayed_webhook", "Duplicate webhook delivery rejected.");
    }

    // 9. Parse JSON strictly after signature verification.
    let parsedJson: unknown;
    try {
      parsedJson = JSON.parse(rawBody);
    } catch {
      return errorResponse(400, "malformed_json", "Webhook request body is not valid JSON.");
    }

    // 10. Validate action allowlist, recipient email, and exact 6-digit numeric OTP from email_data.token.
    const eventResult = extractAndValidateEvent(parsedJson);
    if (!eventResult.ok) {
      return errorResponse(eventResult.status, eventResult.code, eventResult.message);
    }

    // 11. Build and sign minimal forwarding request (email, otp, action, timestamp, nonce).
    const nonce = generateNonce();
    if (!NONCE_REGEX.test(nonce)) {
      return errorResponse(500, "nonce_generation_failed", "Could not prepare delivery request.");
    }

    let signedRequest: SignedForwardingRequest;
    try {
      signedRequest = await signForwardingRequest(eventResult.value, hmacSecret, nowSeconds, nonce);
    } catch {
      return errorResponse(500, "signing_failed", "Could not sign delivery request.");
    }

    // 12. Forward once with timeout compatible with Supabase's HTTP Hook limit.
    const timeoutMs = config.downstreamTimeoutMs ?? DEFAULT_DOWNSTREAM_TIMEOUT_MS;
    const forwardOutcome = await forwardOtpToMailer(mailerUrl, signedRequest, timeoutMs, fetchFn);
    if (!forwardOutcome.ok) {
      return errorResponse(forwardOutcome.status, forwardOutcome.code, forwardOutcome.message);
    }

    // Record webhook-id only after downstream confirms successful delivery so transient failures
    // can be retried by Supabase within the timestamp window.
    deps.recordWebhookId?.(webhookHeaders["webhook-id"], nowSeconds);

    // Supabase Send Email Hook expects HTTP 200 with an empty JSON object on success.
    // Never return OTP, email, or downstream metadata in the response.
    return jsonResponse(200, {});
  };
}
