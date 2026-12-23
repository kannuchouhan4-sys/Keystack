/**
 * Core logic for VAULT's Supabase Send Email Hook Edge Function.
 *
 * Designed using strictly standard Web APIs and erasable TypeScript so it runs identically
 * under Supabase Edge Runtime (Deno) and Node.js 22+ automated tests.
 *
 * SECURITY & IDEMPOTENCY INVARIANTS:
 * - Never logs or echoes OTP codes, tokens, email addresses, webhook secrets, HMAC secrets,
 *   downstream URLs, or raw request/response bodies.
 * - Accepts only verified Standard Webhooks POST requests with fresh timestamps.
 * - Never trusts an unsigned `webhook-id`: only after Standard Webhooks verification passes is
 *   `webhook-id` used for replay/idempotency reservation or forwarded inside the HMAC-signed
 *   Apps Script payload.
 * - Reads the numeric OTP strictly from `email_data.token` (6 digits, matching VAULT Android's
 *   `FormValidators.validateOtp`). Never constructs or forwards magic links, confirmation URLs,
 *   or token hashes.
 * - Supports only `signup` and `magiclink` (Supabase's internal event name for passwordless
 *   6-digit numeric OTP sign-in). `email_change` is explicitly rejected until dual-confirmation
 *   field semantics (`user.new_email` / `email_data.token_new`) are implemented unambiguously.
 * - Signs server-to-server forwarding requests with HMAC-SHA256 over the `KEYSTACK-MAILER-V2`
 *   canonical message binding verified `webhook_id`, timestamp, CSPRNG nonce, action,
 *   normalized email, and OTP.
 */

export const MAX_WEBHOOK_BODY_BYTES = 65_536;
export const MAX_DOWNSTREAM_BODY_BYTES = 16_384;
// Official Supabase Auth HTTP hooks enforce a strict 5.0-second deadline.
// Keep downstream forwarding bounded safely below 5 s so webhook verification,
// HMAC signing, and structured JSON error responses complete in time.
export const MIN_DOWNSTREAM_TIMEOUT_MS = 1_000;
export const MAX_DOWNSTREAM_TIMEOUT_MS = 4_500;
export const DEFAULT_DOWNSTREAM_TIMEOUT_MS = 4_000;
export const WEBHOOK_TIMESTAMP_TOLERANCE_SECONDS = 300;
export const DEFAULT_REPLAY_TTL_SECONDS = WEBHOOK_TIMESTAMP_TOLERANCE_SECONDS * 2;
export const DEFAULT_IN_FLIGHT_LEASE_SECONDS = 30;
export const MIN_HMAC_SECRET_BYTES = 32;
export const MIN_WEBHOOK_SECRET_BYTES = 16;

export const CANONICAL_MESSAGE_VERSION = "KEYSTACK-MAILER-V2";
export const SIGNATURE_VERSION_HEADER = "v2";
export const REJECTION_DIAGNOSTIC_EVENT = "send_email_hook_rejected";
export const LIFECYCLE_DIAGNOSTIC_EVENT = "send_email_hook_lifecycle";

/**
 * Email authentication actions supported by VAULT's manual 6-digit numeric OTP flow:
 * - `signup`: new account registration via `POST /auth/v1/otp` (`create_user: true`)
 * - `magiclink`: Supabase's internal label for existing-account passwordless email OTP sign-in
 *   via `POST /auth/v1/otp` (`create_user: false`). This is NOT permission to send a clickable
 *   magic link; only the 6-digit numeric `email_data.token` is extracted and forwarded.
 *
 * `email_change` is intentionally NOT enabled here because when Supabase Secure Email Change is
 * active, dual-confirmation payloads split `user.email`/`user.new_email` and
 * `email_data.token`/`email_data.token_new`. Rejecting it explicitly avoids guessing recipients.
 */
export const SUPPORTED_EMAIL_ACTIONS = [
  "signup",
  "magiclink",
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

export type WebhookReservationStatus =
  | "acquired"
  | "in_flight"
  | "delivered"
  | "uncertain";

/**
 * Atomic event-level idempotency guard interface keyed by the verified Supabase `webhook-id`.
 *
 * Production note: the built-in in-memory implementation protects only a single warm Edge Function
 * isolate against concurrent duplicates and sequential retries. Durable cross-isolate idempotency
 * MUST also be enforced by the Google Apps Script receiver (e.g., `LockService.getScriptLock()`
 * plus `CacheService`/`PropertiesService` keyed by `webhook_id`), atomically reserving
 * `webhook_id` before sending mail and keeping uncertain outcomes reserved rather than resending.
 */
export interface WebhookReplayGuard {
  reserve(webhookId: string, nowSeconds: number): WebhookReservationStatus;
  markDelivered(webhookId: string, nowSeconds: number): void;
  markUncertain(webhookId: string, nowSeconds: number): void;
  release(webhookId: string): void;
}

export type SafeTokenType =
  | "string"
  | "null"
  | "undefined"
  | "number"
  | "boolean"
  | "array"
  | "object"
  | "other";

export interface OtpRejectionDiagnostics {
  token_present: boolean;
  token_type: SafeTokenType;
  token_length: number | null;
  token_is_six_ascii_digits: boolean;
  email_action_type: SupportedEmailAction;
}

export type LifecycleEventName =
  | "hook_request_received"
  | "webhook_validated"
  | "mailer_request_started"
  | "mailer_response_received"
  | "downstream_timeout"
  | "delivery_confirmed"
  | "delivery_uncertain";

export interface LifecycleDiagnosticLog {
  event: typeof LIFECYCLE_DIAGNOSTIC_EVENT;
  stage: LifecycleEventName;
  status?: number;
  duration_ms?: number;
  uncertain?: boolean;
}

export interface RejectionDiagnosticLog {
  event: typeof REJECTION_DIAGNOSTIC_EVENT;
  status: number;
  code: string;
  uncertain?: boolean;
  token_present?: boolean;
  token_type?: SafeTokenType;
  token_length?: number | null;
  token_is_six_ascii_digits?: boolean;
  email_action_type?: SupportedEmailAction;
}

export interface SendEmailHandlerDeps {
  getConfig: () => SendEmailConfig;
  createWebhookVerifier: (base64HookSecret: string) => WebhookVerifier;
  fetchFn?: typeof fetch;
  nowMs?: () => number;
  generateNonce?: () => string;
  replayGuard?: WebhookReplayGuard;
  logRejection?: (entry: RejectionDiagnosticLog) => void;
  logEvent?: (entry: LifecycleDiagnosticLog) => void;
}

export interface ForwardingPayload {
  webhook_id: string;
  email: string;
  otp: string;
  action: SupportedEmailAction;
  timestamp: string;
  nonce: string;
}

/**
 * JSON body sent to Google Apps Script. Mirrors `X-KeyStack-Signature-Version` and
 * `X-KeyStack-Signature` inside the body because Apps Script Web App `doPost(e)` does not
 * expose incoming HTTP request headers (`e.headers` is unavailable).
 */
export interface ForwardingWirePayload extends ForwardingPayload {
  signature_version: typeof SIGNATURE_VERSION_HEADER;
  signature: string;
}

export interface SignedForwardingRequest {
  payload: ForwardingPayload;
  wirePayload: ForwardingWirePayload;
  bodyText: string;
  canonicalMessage: string;
  signatureHex: string;
  headers: Record<string, string>;
}

export type ValidationResult<T> =
  | { ok: true; value: T }
  | {
      ok: false;
      status: number;
      code: string;
      message: string;
      diagnostics?: OtpRejectionDiagnostics;
    };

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

function errorResponse(
  status: number,
  code: string,
  message: string,
  extraHeaders?: Record<string, string>,
  uncertain?: boolean,
): Response {
  const headers: Record<string, string> = {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    ...extraHeaders,
  };
  const errorBody: { code: string; message: string; uncertain?: boolean } = {
    code,
    message,
  };
  if (uncertain === true) {
    errorBody.uncertain = true;
  }
  return new Response(JSON.stringify({ error: errorBody }), {
    status,
    headers,
  });
}

/**
 * Safely parses and clamps a configured downstream timeout strictly inside Supabase Auth's
 * 5.0-second HTTP Hook deadline (`[MIN_DOWNSTREAM_TIMEOUT_MS, MAX_DOWNSTREAM_TIMEOUT_MS]`).
 * Returns `DEFAULT_DOWNSTREAM_TIMEOUT_MS` for missing, non-finite, or non-numeric values.
 */
export function resolveDownstreamTimeoutMs(raw: unknown): number {
  let parsed: number;
  if (typeof raw === "number") {
    parsed = raw;
  } else if (typeof raw === "string") {
    const trimmed = raw.trim();
    if (!/^\d+$/.test(trimmed)) return DEFAULT_DOWNSTREAM_TIMEOUT_MS;
    parsed = Number(trimmed);
  } else {
    return DEFAULT_DOWNSTREAM_TIMEOUT_MS;
  }
  if (!Number.isFinite(parsed) || parsed <= 0) {
    return DEFAULT_DOWNSTREAM_TIMEOUT_MS;
  }
  return Math.min(
    MAX_DOWNSTREAM_TIMEOUT_MS,
    Math.max(MIN_DOWNSTREAM_TIMEOUT_MS, Math.floor(parsed)),
  );
}

function isAbortOrTimeoutError(err: unknown): boolean {
  if (typeof err !== "object" || err === null) return false;
  const name = (err as { name?: unknown }).name;
  return name === "AbortError" || name === "TimeoutError";
}

/**
 * Validates and normalizes Supabase's documented `v1,whsec_<base64>` hook secret format into the
 * raw base64 secret expected by `new Webhook(secret)`.
 *
 * Verified against `standardwebhooks@1.0.0`: passing `"v1,whsec_..."` directly throws
 * `Base64Coder: incorrect characters for decoding`, while raw `<base64>` (and `"whsec_<base64>"`)
 * are accepted and verify `v1,<base64sig>` signatures cleanly.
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

export function validateWebhookId(rawId: unknown): string | null {
  if (typeof rawId !== "string") return null;
  const trimmed = rawId.trim();
  if (trimmed.length === 0 || trimmed.length > 256) return null;
  if (CONTROL_OR_WHITESPACE_REGEX.test(trimmed)) return null;
  return trimmed;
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

  if (validateWebhookId(id) === null) {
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

const SAFE_TOKEN_TYPES: ReadonlySet<string> = new Set([
  "string",
  "null",
  "undefined",
  "number",
  "boolean",
  "array",
  "object",
  "other",
]);

function classifyTokenType(value: unknown): SafeTokenType {
  if (value === null) return "null";
  if (Array.isArray(value)) return "array";
  switch (typeof value) {
    case "string":
      return "string";
    case "undefined":
      return "undefined";
    case "number":
      return "number";
    case "boolean":
      return "boolean";
    case "object":
      return "object";
    default:
      return "other";
  }
}

function buildOtpRejectionDiagnostics(
  emailData: Record<string, unknown>,
  action: SupportedEmailAction,
): OtpRejectionDiagnostics {
  const hasTokenKey = Object.prototype.hasOwnProperty.call(emailData, "token");
  const rawToken = hasTokenKey ? emailData.token : undefined;
  const tokenPresent = hasTokenKey && rawToken !== undefined && rawToken !== null;
  const tokenType = classifyTokenType(rawToken);
  const tokenLength = typeof rawToken === "string" ? rawToken.length : null;
  const tokenIsSixAsciiDigits =
    typeof rawToken === "string" && NUMERIC_OTP_REGEX.test(rawToken);

  return {
    token_present: tokenPresent,
    token_type: tokenType,
    token_length: tokenLength,
    token_is_six_ascii_digits: tokenIsSixAsciiDigits,
    email_action_type: action,
  };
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
      diagnostics: buildOtpRejectionDiagnostics(emailData, action),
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
 *   KEYSTACK-MAILER-V2\n<webhook_id>\n<timestamp>\n<nonce>\n<action>\n<email>\n<otp>
 *
 * - Fields are strictly separated by LF (`\n`, U+000A) with NO trailing newline.
 * - Encoded as UTF-8 bytes before computing HMAC-SHA256.
 * - `webhook_id` is the verified Supabase `webhook-id` header (never an unsigned header).
 * - None of the fields may contain whitespace or control characters, preventing delimiter injection.
 */
export function buildCanonicalMessage(payload: ForwardingPayload): string {
  if (
    validateWebhookId(payload.webhook_id) === null ||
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
    payload.webhook_id,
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
  verifiedWebhookId: string,
  event: ValidatedWebhookEvent,
  hmacSecret: string,
  timestampSeconds: number,
  nonce: string,
): Promise<SignedForwardingRequest> {
  const payload: ForwardingPayload = {
    webhook_id: verifiedWebhookId,
    email: event.email,
    otp: event.otp,
    action: event.action,
    timestamp: String(timestampSeconds),
    nonce,
  };
  const canonicalMessage = buildCanonicalMessage(payload);
  const signatureHex = await computeHmacSha256Hex(hmacSecret, canonicalMessage);
  const wirePayload: ForwardingWirePayload = {
    ...payload,
    signature_version: SIGNATURE_VERSION_HEADER,
    signature: signatureHex,
  };
  const bodyText = JSON.stringify(wirePayload);

  return {
    payload,
    wirePayload,
    bodyText,
    canonicalMessage,
    signatureHex,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Accept": "application/json",
      "X-KeyStack-Signature-Version": SIGNATURE_VERSION_HEADER,
      "X-KeyStack-Webhook-Id": payload.webhook_id,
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
  | { ok: false; status: number; code: string; message: string; uncertain: boolean };

/**
 * Forwards the signed OTP payload to Google Apps Script with a single attempt, strict timeout,
 * safe redirect handling (at most one body-less GET hop to `script.googleusercontent.com`), and
 * fail-closed JSON delivery confirmation (`{ "ok": true }`).
 *
 * Returns `uncertain: true` whenever the POST may already have been processed by Apps Script
 * (timeout, network drop, 5xx, unexpected redirect, unreadable/non-JSON response, or missing
 * boolean `ok` field) so callers do not blindly resend duplicate OTP emails.
 */
export async function forwardOtpToMailer(
  mailerUrl: URL,
  signed: SignedForwardingRequest,
  timeoutMs: number,
  fetchFn: typeof fetch,
  options?: {
    nowMs?: () => number;
    emitEvent?: (entry: LifecycleDiagnosticLog) => void;
  },
): Promise<ForwardOutcome> {
  const effectiveTimeoutMs =
    Number.isFinite(timeoutMs) && timeoutMs > 0
      ? Math.floor(timeoutMs)
      : DEFAULT_DOWNSTREAM_TIMEOUT_MS;
  const clock = options?.nowMs ?? (() => Date.now());
  const emit = options?.emitEvent;
  const startedAt = clock();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), effectiveTimeoutMs);

  emit?.({
    event: LIFECYCLE_DIAGNOSTIC_EVENT,
    stage: "mailer_request_started",
  });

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
          uncertain: true,
        };
      }
      response = await fetchFn(redirectUrl.toString(), {
        method: "GET",
        headers: { Accept: "application/json" },
        redirect: "manual",
        signal: controller.signal,
      });
    }

    emit?.({
      event: LIFECYCLE_DIAGNOSTIC_EVENT,
      stage: "mailer_response_received",
      status: response.status,
      duration_ms: Math.max(0, Math.round(clock() - startedAt)),
    });

    if (!response.ok) {
      const definitePreSendRejection =
        response.status >= 400 && response.status < 500;
      return {
        ok: false,
        status: 502,
        code: "downstream_delivery_failed",
        message: "Downstream email service rejected the delivery request.",
        uncertain: !definitePreSendRejection,
      };
    }

    const contentType = (response.headers.get("content-type") ?? "").toLowerCase();
    if (!contentType.startsWith("application/json")) {
      return {
        ok: false,
        status: 502,
        code: "downstream_invalid_response",
        message: "Downstream email service did not confirm delivery.",
        uncertain: true,
      };
    }

    const readResult = await readUtf8WithLimit(response.body, MAX_DOWNSTREAM_BODY_BYTES);
    if (!readResult.ok) {
      return {
        ok: false,
        status: 502,
        code: "downstream_invalid_response",
        message: "Downstream email service returned an unreadable response.",
        uncertain: true,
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
        uncertain: true,
      };
    }

    if (parsedBody === null || typeof parsedBody !== "object" || Array.isArray(parsedBody)) {
      return {
        ok: false,
        status: 502,
        code: "downstream_delivery_unconfirmed",
        message: "Downstream email service did not confirm successful delivery.",
        uncertain: true,
      };
    }

    const responseRecord = parsedBody as Record<string, unknown>;
    const okField = responseRecord.ok;
    if (okField === false) {
      // Honor explicit `uncertain: true` from downstream (and fail closed if `uncertain` is
      // present with a non-boolean value). Only strict `uncertain === false` or omitted
      // `uncertain` is treated as a definite pre-send rejection.
      const hasUncertain = Object.prototype.hasOwnProperty.call(responseRecord, "uncertain");
      const isUncertain = hasUncertain ? responseRecord.uncertain !== false : false;
      return {
        ok: false,
        status: 502,
        code: "downstream_delivery_unconfirmed",
        message: "Downstream email service did not confirm successful delivery.",
        uncertain: isUncertain,
      };
    }

    if (okField !== true) {
      return {
        ok: false,
        status: 502,
        code: "downstream_delivery_unconfirmed",
        message: "Downstream email service did not confirm successful delivery.",
        uncertain: true,
      };
    }

    return { ok: true };
  } catch (err) {
    const durationMs = Math.max(0, Math.round(clock() - startedAt));
    if (isAbortOrTimeoutError(err)) {
      emit?.({
        event: LIFECYCLE_DIAGNOSTIC_EVENT,
        stage: "downstream_timeout",
        status: 504,
        duration_ms: durationMs,
        uncertain: true,
      });
      return {
        ok: false,
        status: 504,
        code: "downstream_timeout",
        message: "Downstream email service timed out before confirming delivery.",
        uncertain: true,
      };
    }
    return {
      ok: false,
      status: 502,
      code: "downstream_network_error",
      message: "Could not reach the downstream email service.",
      uncertain: true,
    };
  } finally {
    clearTimeout(timer);
  }
}

interface ReplayEntry {
  state: "in_flight" | "delivered" | "uncertain";
  expiresAt: number;
}

/**
 * Isolate-local atomic reservation guard preventing concurrent and sequential duplicate
 * forwarding of the same verified `webhook-id` inside a single warm Edge Function isolate.
 */
export function createInMemoryWebhookReplayGuard(
  ttlSeconds: number = DEFAULT_REPLAY_TTL_SECONDS,
  inFlightLeaseSeconds: number = DEFAULT_IN_FLIGHT_LEASE_SECONDS,
  maxEntries: number = 10_000,
): WebhookReplayGuard {
  const entries = new Map<string, ReplayEntry>();

  function prune(nowSeconds: number): void {
    for (const [id, entry] of entries.entries()) {
      if (entry.expiresAt <= nowSeconds) {
        entries.delete(id);
      }
    }
    while (entries.size > maxEntries) {
      const oldestKey = entries.keys().next().value;
      if (oldestKey === undefined) break;
      entries.delete(oldestKey);
    }
  }

  return {
    reserve(webhookId: string, nowSeconds: number): WebhookReservationStatus {
      prune(nowSeconds);
      const existing = entries.get(webhookId);
      if (existing && existing.expiresAt > nowSeconds) {
        return existing.state;
      }
      entries.set(webhookId, {
        state: "in_flight",
        expiresAt: nowSeconds + inFlightLeaseSeconds,
      });
      return "acquired";
    },
    markDelivered(webhookId: string, nowSeconds: number): void {
      prune(nowSeconds);
      entries.set(webhookId, {
        state: "delivered",
        expiresAt: nowSeconds + ttlSeconds,
      });
    },
    markUncertain(webhookId: string, nowSeconds: number): void {
      prune(nowSeconds);
      entries.set(webhookId, {
        state: "uncertain",
        expiresAt: nowSeconds + ttlSeconds,
      });
    },
    release(webhookId: string): void {
      const existing = entries.get(webhookId);
      if (existing && existing.state === "in_flight") {
        entries.delete(webhookId);
      }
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
  const replayGuard = deps.replayGuard;
  const logRejection =
    deps.logRejection ??
    ((entry: RejectionDiagnosticLog) => {
      console.warn(JSON.stringify(entry));
    });

  const logEvent = deps.logEvent;

  function emitLifecycle(entry: LifecycleDiagnosticLog): void {
    if (!logEvent) return;
    try {
      logEvent(entry);
    } catch {
      // Diagnostic logging must never alter or break the HTTP response.
    }
  }

  // Logs strictly { event, status, code } for definite rejections, plus `uncertain: true`
  // when delivery may already have occurred, and allowlisted structural metadata (no token
  // value/fragment) when code === "invalid_otp".
  function reject(
    status: number,
    code: string,
    message: string,
    extraHeaders?: Record<string, string>,
    diagnostics?: OtpRejectionDiagnostics,
    uncertain?: boolean,
  ): Response {
    const safeCode = /^[a-z0-9_]+$/.test(code) ? code : "unknown";
    const entry: RejectionDiagnosticLog = {
      event: REJECTION_DIAGNOSTIC_EVENT,
      status,
      code: safeCode,
    };
    if (uncertain === true) {
      entry.uncertain = true;
    }
    if (safeCode === "invalid_otp" && diagnostics) {
      entry.token_present = Boolean(diagnostics.token_present);
      entry.token_type = SAFE_TOKEN_TYPES.has(diagnostics.token_type)
        ? diagnostics.token_type
        : "other";
      entry.token_length =
        entry.token_type === "string" &&
        typeof diagnostics.token_length === "number" &&
        Number.isSafeInteger(diagnostics.token_length) &&
        diagnostics.token_length >= 0
          ? diagnostics.token_length
          : null;
      entry.token_is_six_ascii_digits = Boolean(diagnostics.token_is_six_ascii_digits);
      if (SUPPORTED_ACTION_SET.has(diagnostics.email_action_type)) {
        entry.email_action_type = diagnostics.email_action_type;
      }
    }
    try {
      logRejection(entry);
    } catch {
      // Diagnostic logging must never alter or break the HTTP response.
    }
    return errorResponse(status, code, message, extraHeaders, uncertain);
  }

  return async (req: Request): Promise<Response> => {
    emitLifecycle({
      event: LIFECYCLE_DIAGNOSTIC_EVENT,
      stage: "hook_request_received",
    });

    // 1. Accept POST only.
    if (req.method !== "POST") {
      return reject(405, "method_not_allowed", "Only POST requests are allowed.", {
        Allow: "POST",
      });
    }

    // 2. Require JSON Content-Type.
    const contentType = (req.headers.get("content-type") ?? "").trim().toLowerCase();
    if (!contentType.startsWith("application/json")) {
      return reject(415, "unsupported_media_type", "Content-Type must be application/json.");
    }

    // 3. Reject declared oversized bodies immediately before reading.
    const declaredLength = req.headers.get("content-length");
    if (declaredLength !== null) {
      const parsedLength = Number(declaredLength);
      if (!Number.isFinite(parsedLength) || parsedLength < 0) {
        return reject(400, "invalid_content_length", "Invalid Content-Length header.");
      }
      if (parsedLength > MAX_WEBHOOK_BODY_BYTES) {
        return reject(413, "payload_too_large", "Webhook request body exceeds maximum size.");
      }
    }

    // 4. Validate server-side configuration without leaking values.
    let config: SendEmailConfig;
    try {
      config = deps.getConfig();
    } catch {
      return reject(500, "server_misconfigured", "Email hook is not configured.");
    }

    const base64HookSecret = normalizeSupabaseHookSecret(config.webhookSecret);
    const mailerUrl = validateMailerUrl(config.mailerUrl);
    const hmacSecret = validateHmacSecret(config.mailerHmacSecret);
    if (!base64HookSecret || !mailerUrl || !hmacSecret) {
      return reject(500, "server_misconfigured", "Email hook is not configured.");
    }

    // 5. Extract required Standard Webhooks headers and check timestamp freshness.
    const headerResult = extractWebhookHeaders(req.headers);
    if (!headerResult.ok) {
      return reject(headerResult.status, headerResult.code, headerResult.message);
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
      return reject(tsResult.status, tsResult.code, tsResult.message);
    }

    // 6. Read bounded raw request body BEFORE parsing JSON so HMAC verification runs on exact bytes.
    const rawRead = await readUtf8WithLimit(req.body, MAX_WEBHOOK_BODY_BYTES);
    if (!rawRead.ok) {
      if (rawRead.reason === "too_large") {
        return reject(413, "payload_too_large", "Webhook request body exceeds maximum size.");
      }
      return reject(400, "invalid_encoding", "Webhook request body must be valid UTF-8.");
    }
    const rawBody = rawRead.text;
    if (rawBody.length === 0) {
      return reject(400, "empty_payload", "Webhook request body is empty.");
    }

    // 7. Verify incoming request signature using the official Standard Webhooks library.
    //    NEVER trust `webhook-id` before this step succeeds.
    try {
      const verifier = deps.createWebhookVerifier(base64HookSecret);
      verifier.verify(rawBody, webhookHeaders);
    } catch (err) {
      // `standardwebhooks@1.0.0` runs `JSON.parse` only after the HMAC-SHA256 signature matches,
      // so a SyntaxError indicates an authenticated webhook containing malformed JSON.
      if (err instanceof SyntaxError) {
        return reject(400, "malformed_json", "Webhook request body is not valid JSON.");
      }
      return reject(401, "invalid_signature", "Webhook signature verification failed.");
    }

    const verifiedWebhookId = webhookHeaders["webhook-id"];

    // 8. Parse JSON strictly after signature verification.
    let parsedJson: unknown;
    try {
      parsedJson = JSON.parse(rawBody);
    } catch {
      return reject(400, "malformed_json", "Webhook request body is not valid JSON.");
    }

    // 9. Validate action allowlist (`signup`, `magiclink`), recipient email, and exact 6-digit OTP.
    const eventResult = extractAndValidateEvent(parsedJson);
    if (!eventResult.ok) {
      return reject(
        eventResult.status,
        eventResult.code,
        eventResult.message,
        undefined,
        eventResult.diagnostics,
      );
    }

    emitLifecycle({
      event: LIFECYCLE_DIAGNOSTIC_EVENT,
      stage: "webhook_validated",
    });

    // 10. Generate CSPRNG nonce and sign forwarding request (including verified `webhook_id`).
    const nonce = generateNonce();
    if (!NONCE_REGEX.test(nonce)) {
      return reject(500, "nonce_generation_failed", "Could not prepare delivery request.");
    }

    let signedRequest: SignedForwardingRequest;
    try {
      signedRequest = await signForwardingRequest(
        verifiedWebhookId,
        eventResult.value,
        hmacSecret,
        nowSeconds,
        nonce,
      );
    } catch {
      return reject(500, "signing_failed", "Could not sign delivery request.");
    }

    // 11. Atomically reserve verified `webhook_id` before sending so concurrent duplicates cannot
    //     trigger multiple OTP emails within the same isolate.
    if (replayGuard) {
      const status = replayGuard.reserve(verifiedWebhookId, nowSeconds);
      if (status === "delivered") {
        return reject(409, "duplicate_webhook", "Duplicate webhook delivery rejected.");
      }
      if (status === "in_flight") {
        return reject(
          409,
          "webhook_in_progress",
          "Webhook delivery is already in progress.",
          undefined,
          undefined,
          true,
        );
      }
      if (status === "uncertain") {
        return reject(
          409,
          "webhook_uncertain",
          "Previous delivery outcome is uncertain; automatic resend blocked.",
          undefined,
          undefined,
          true,
        );
      }
    }

    // 12. Forward once with timeout compatible with Supabase's 5.0-second HTTP Hook limit.
    const timeoutMs =
      config.downstreamTimeoutMs !== undefined
        ? (Number.isFinite(config.downstreamTimeoutMs) && config.downstreamTimeoutMs > 0
            ? Math.floor(config.downstreamTimeoutMs)
            : DEFAULT_DOWNSTREAM_TIMEOUT_MS)
        : DEFAULT_DOWNSTREAM_TIMEOUT_MS;
    let forwardOutcome: ForwardOutcome;
    try {
      forwardOutcome = await forwardOtpToMailer(mailerUrl, signedRequest, timeoutMs, fetchFn, {
        nowMs,
        emitEvent: emitLifecycle,
      });
    } catch {
      replayGuard?.markUncertain(verifiedWebhookId, nowSeconds);
      emitLifecycle({
        event: LIFECYCLE_DIAGNOSTIC_EVENT,
        stage: "delivery_uncertain",
        status: 502,
        uncertain: true,
      });
      return reject(
        502,
        "downstream_network_error",
        "Could not reach the downstream email service.",
        undefined,
        undefined,
        true,
      );
    }

    if (!forwardOutcome.ok) {
      if (forwardOutcome.uncertain) {
        replayGuard?.markUncertain(verifiedWebhookId, nowSeconds);
        emitLifecycle({
          event: LIFECYCLE_DIAGNOSTIC_EVENT,
          stage: "delivery_uncertain",
          status: forwardOutcome.status,
          uncertain: true,
        });
      } else {
        replayGuard?.release(verifiedWebhookId);
      }
      return reject(
        forwardOutcome.status,
        forwardOutcome.code,
        forwardOutcome.message,
        undefined,
        undefined,
        forwardOutcome.uncertain,
      );
    }

    replayGuard?.markDelivered(verifiedWebhookId, nowSeconds);
    emitLifecycle({
      event: LIFECYCLE_DIAGNOSTIC_EVENT,
      stage: "delivery_confirmed",
      status: 200,
    });

    // Supabase Send Email Hook expects HTTP 200 with an empty JSON object on success.
    // Never return OTP, email, or downstream metadata in the response.
    return jsonResponse(200, {});
  };
}
