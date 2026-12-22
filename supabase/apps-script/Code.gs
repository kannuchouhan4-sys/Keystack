/**
 * VAULT / KeyStack — Google Apps Script V2 Secure OTP Mailer (READY-TO-PASTE REPLACEMENT)
 *
 * IMPORTANT:
 * - This file is a standalone replacement for the external Google Apps Script project's Code.gs.
 *   It has NOT been deployed and does NOT touch the existing TEST-ONLY deployment until you
 *   explicitly update that project and create a new Web App deployment version.
 * - Never hardcode secrets in this file. Configure `KEYSTACK_MAILER_HMAC_SECRET` in
 *   Project Settings -> Script Properties.
 *
 * PROTOCOL (KEYSTACK-MAILER-V2):
 *   Canonical message (LF-separated, UTF-8, NO trailing newline):
 *     KEYSTACK-MAILER-V2\n<webhook_id>\n<timestamp>\n<nonce>\n<action>\n<email>\n<otp>
 *
 *   Signature:
 *     Lowercase hex HMAC-SHA256 using KEYSTACK_MAILER_HMAC_SECRET.
 *
 * CRITICAL GOOGLE APPS SCRIPT PLATFORM CONSTRAINT:
 *   Google Apps Script Web App `doPost(e)` does NOT expose incoming custom HTTP request headers
 *   (`e.headers` is unavailable in the real Apps Script runtime). Therefore, all required
 *   authentication fields (`signature_version`, `webhook_id`, `timestamp`, `nonce`, `signature`)
 *   along with `action`, `email`, and `otp` are verified from the signed JSON body
 *   (`e.postData.contents`). If an upstream proxy or test harness does provide `e.headers`,
 *   this script additionally verifies that every `X-KeyStack-*` header exactly matches the
 *   signed JSON body.
 *
 * DELIVERY SEMANTICS:
 *   Exactly-once email delivery is NOT guaranteed across distributed network failures or hard
 *   Apps Script execution timeouts. This script enforces durable fail-closed deduplication via
 *   ScriptLock + ScriptProperties (`RESERVED` -> `SENDING` -> `DELIVERED` | `UNCERTAIN`) and
 *   refuses to automatically resend any event whose outcome is `SENDING` or `UNCERTAIN`.
 *
 * PRIVACY:
 *   Never logs OTP codes, recipient email addresses, secrets, nonces, or raw payloads.
 *   Script Properties store only truncated SHA-256 digests of webhook IDs, nonces, and emails.
 */

var KEYSTACK_CANONICAL_VERSION_ = "KEYSTACK-MAILER-V2";
var KEYSTACK_SIGNATURE_VERSION_ = "v2";
var KEYSTACK_MAX_BODY_BYTES_ = 16384;
var KEYSTACK_MIN_HMAC_SECRET_BYTES_ = 32;
var KEYSTACK_DEFAULT_TIMESTAMP_TOLERANCE_SEC_ = 300;
var KEYSTACK_DEFAULT_LOCK_TIMEOUT_MS_ = 2500;
var KEYSTACK_DEFAULT_DELIVERED_RETENTION_SEC_ = 604800; // 7 days
var KEYSTACK_DEFAULT_MAX_TRACKED_PROPERTIES_ = 2500;

// Conservative defaults sized for personal consumer Gmail quotas (~100 emails/day).
// Override via optional Script Properties if using a Google Workspace account.
var KEYSTACK_DEFAULT_RECIPIENT_WINDOW_SEC_ = 600; // 10 minutes
var KEYSTACK_DEFAULT_RECIPIENT_MAX_ = 3;
var KEYSTACK_DEFAULT_RECIPIENT_DAY_MAX_ = 10;
var KEYSTACK_DEFAULT_GLOBAL_MINUTE_MAX_ = 10;
var KEYSTACK_DEFAULT_GLOBAL_HOUR_MAX_ = 40;
var KEYSTACK_DEFAULT_GLOBAL_DAY_MAX_ = 80;
var KEYSTACK_DEFAULT_MIN_QUOTA_RESERVE_ = 5;

var KEYSTACK_ALLOWED_ACTIONS_ = {
  signup: true,
  magiclink: true,
};

var KEYSTACK_ALLOWED_PAYLOAD_KEYS_ = {
  webhook_id: true,
  email: true,
  otp: true,
  action: true,
  timestamp: true,
  nonce: true,
  signature_version: true,
  signature: true,
};

var KEYSTACK_STATE_RESERVED_ = "RESERVED";
var KEYSTACK_STATE_SENDING_ = "SENDING";
var KEYSTACK_STATE_DELIVERED_ = "DELIVERED";
var KEYSTACK_STATE_UNCERTAIN_ = "UNCERTAIN";

var KEYSTACK_WEBHOOK_PREFIX_ = "w:";
var KEYSTACK_NONCE_PREFIX_ = "n:";
var KEYSTACK_RECIPIENT_PREFIX_ = "r:";
var KEYSTACK_GLOBAL_RATE_KEY_ = "g:rate";

var KEYSTACK_NUMERIC_OTP_REGEX_ = /^\d{6}$/;
var KEYSTACK_NONCE_REGEX_ = /^[a-f0-9]{32}$/;
var KEYSTACK_HEX_SIG_REGEX_ = /^[a-f0-9]{64}$/;
var KEYSTACK_INT_SECONDS_REGEX_ = /^\d+$/;
var KEYSTACK_EMAIL_BASIC_REGEX_ = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
var KEYSTACK_CONTROL_OR_WS_REGEX_ = /[\s\u0000-\u001F\u007F]/;

var KEYSTACK_DAY_SECONDS_ = 86400;
var KEYSTACK_HOUR_SECONDS_ = 3600;
var KEYSTACK_MINUTE_SECONDS_ = 60;

/**
 * HTTP GET handler. Never sends emails or discloses configuration/secrets.
 */
function doGet(_e) {
  return jsonOutput_({
    ok: false,
    error: "method_not_allowed",
    uncertain: false,
  });
}

/**
 * HTTP POST handler for signed KEYSTACK-MAILER-V2 OTP delivery requests.
 *
 * Google Apps Script returns a 302 redirect to `script.googleusercontent.com` for POST responses
 * built with ContentService. Clients follow that single hop via GET without re-sending the OTP
 * or HMAC headers and receive this exact JSON payload with Content-Type `application/json`.
 */
function doPost(e) {
  var props = PropertiesService.getScriptProperties();
  var config = loadConfig_(props);
  if (!config.ok) {
    return jsonOutput_({
      ok: false,
      error: config.error,
      uncertain: false,
    });
  }

  // 1. Require POST body with application/json MIME type and bounded size.
  if (!e || !e.postData || typeof e.postData.contents !== "string") {
    return jsonOutput_({
      ok: false,
      error: "missing_body",
      uncertain: false,
    });
  }

  var rawContentType = String(e.postData.type || "").trim().toLowerCase();
  var mimeOnly = rawContentType.split(";")[0].trim();
  if (mimeOnly !== "application/json") {
    return jsonOutput_({
      ok: false,
      error: "unsupported_media_type",
      uncertain: false,
    });
  }

  var rawBody = e.postData.contents;
  if (rawBody.length === 0) {
    return jsonOutput_({
      ok: false,
      error: "empty_body",
      uncertain: false,
    });
  }
  if (utf8ByteLength_(rawBody) > KEYSTACK_MAX_BODY_BYTES_) {
    return jsonOutput_({
      ok: false,
      error: "payload_too_large",
      uncertain: false,
    });
  }

  // 2. Parse JSON strictly.
  var parsed;
  try {
    parsed = JSON.parse(rawBody);
  } catch (_parseErr) {
    return jsonOutput_({
      ok: false,
      error: "malformed_json",
      uncertain: false,
    });
  }

  // 3. Validate exact allowlisted payload fields (rejects URLs, token hashes, HTML, extras).
  var nowSeconds = currentEpochSeconds_();
  var payloadResult = validatePayload_(parsed, nowSeconds, config.timestampToleranceSeconds);
  if (!payloadResult.ok) {
    return jsonOutput_({
      ok: false,
      error: payloadResult.error,
      uncertain: false,
    });
  }
  var payload = payloadResult.value;

  // 4. If an intermediary proxy or test harness provides HTTP headers, enforce exact match
  //    against the signed JSON body (especially webhook-id). Real Apps Script Web Apps do not
  //    populate `e.headers`.
  var headerCheck = validateOptionalHeaders_(e.headers, payload);
  if (!headerCheck.ok) {
    return jsonOutput_({
      ok: false,
      error: headerCheck.error,
      uncertain: false,
    });
  }

  // 5. Reconstruct exact KEYSTACK-MAILER-V2 canonical message and verify HMAC-SHA256 in
  //    constant time before touching ScriptLock, quotas, or MailApp.
  var canonicalMessage = buildCanonicalMessage_(payload);
  var expectedSignature = computeHmacSha256Hex_(config.hmacSecret, canonicalMessage);
  if (!constantTimeEqualHex_(expectedSignature, payload.signature)) {
    return jsonOutput_({
      ok: false,
      error: "invalid_signature",
      uncertain: false,
    });
  }

  // 6. Compute privacy-preserving SHA-256 keys (no raw emails, webhook IDs, nonces, or OTPs).
  var webhookKey = KEYSTACK_WEBHOOK_PREFIX_ + sha256Hex32_(payload.webhook_id);
  var nonceKey = KEYSTACK_NONCE_PREFIX_ + sha256Hex32_(payload.nonce);
  var recipientKey = KEYSTACK_RECIPIENT_PREFIX_ + sha256Hex32_(payload.email);

  // 7. Phase 1 (locked): prune strictly expired safe records, enforce idempotency & nonce
  //    uniqueness, enforce MailApp quota reserve & rate limits, then atomically persist
  //    RESERVED -> SENDING BEFORE releasing the lock.
  var reservation = reserveDelivery_(
    props,
    config,
    webhookKey,
    nonceKey,
    recipientKey,
    nowSeconds
  );
  if (!reservation.ok) {
    return jsonOutput_({
      ok: false,
      error: reservation.error,
      uncertain: reservation.uncertain,
    });
  }

  // 8. Phase 2 (unlocked): invoke MailApp.sendEmail once with plain text only.
  //    Releasing ScriptLock during MailApp lets concurrent distinct recipients proceed while
  //    SENDING state strictly blocks duplicate attempts for this webhook_id.
  var mailSucceeded = false;
  try {
    MailApp.sendEmail({
      to: payload.email,
      name: "KeyStack",
      subject: "Your KeyStack verification code",
      body: buildPlainTextEmail_(payload.otp, payload.action),
    });
    mailSucceeded = true;
  } catch (_mailErr) {
    mailSucceeded = false;
  }

  // 9. Phase 3 (locked): finalize state strictly AFTER MailApp.sendEmail finishes.
  //    - If MailApp returned normally: persist DELIVERED, then return `{ ok: true }`.
  //    - If MailApp threw: persist UNCERTAIN (never delete/free automatically, because MailApp
  //      timeouts/transport errors may happen after Gmail already accepted the email).
  var finishSeconds = currentEpochSeconds_();
  var finalized = finalizeDelivery_(
    props,
    config,
    webhookKey,
    reservation.createdAt,
    finishSeconds,
    mailSucceeded
  );

  if (!mailSucceeded) {
    return jsonOutput_({
      ok: false,
      error: "mail_delivery_uncertain",
      uncertain: true,
    });
  }

  if (!finalized.ok) {
    // MailApp returned without error, but DELIVERED could not be persisted. Leave SENDING in
    // place and report `uncertain: true` so automated retries remain blocked.
    return jsonOutput_({
      ok: false,
      error: "post_send_state_persist_failed",
      uncertain: true,
    });
  }

  return jsonOutput_({ ok: true });
}

/**
 * Operator helper (run manually in the Apps Script editor; never exposed via HTTP).
 * Returns non-sensitive status counts and remaining MailApp daily quota.
 */
function getMailerStatus() {
  var props = PropertiesService.getScriptProperties();
  var all = props.getProperties();
  var counts = {
    RESERVED: 0,
    SENDING: 0,
    DELIVERED: 0,
    UNCERTAIN: 0,
    CORRUPT: 0,
    NONCES: 0,
    RECIPIENT_BUCKETS: 0,
    TOTAL_KEYS: 0,
  };

  var keys = Object.keys(all);
  counts.TOTAL_KEYS = keys.length;
  for (var i = 0; i < keys.length; i++) {
    var k = keys[i];
    if (k.indexOf(KEYSTACK_WEBHOOK_PREFIX_) === 0) {
      var rec = parseWebhookRecord_(all[k]);
      if (!rec) {
        counts.CORRUPT += 1;
      } else if (counts.hasOwnProperty(rec.s)) {
        counts[rec.s] += 1;
      } else {
        counts.CORRUPT += 1;
      }
    } else if (k.indexOf(KEYSTACK_NONCE_PREFIX_) === 0) {
      counts.NONCES += 1;
    } else if (k.indexOf(KEYSTACK_RECIPIENT_PREFIX_) === 0) {
      counts.RECIPIENT_BUCKETS += 1;
    }
  }

  var secret = props.getProperty("KEYSTACK_MAILER_HMAC_SECRET") || "";
  return {
    hmacSecretConfigured: utf8ByteLength_(secret) >= KEYSTACK_MIN_HMAC_SECRET_BYTES_,
    hmacSecretByteLength: utf8ByteLength_(secret),
    remainingDailyMailQuota: safeRemainingQuota_(),
    counts: counts,
  };
}

/**
 * Operator helper (can also be bound to a daily time-driven trigger).
 * Safely deletes strictly expired DELIVERED records, expired nonces, and stale rate buckets.
 * NEVER deletes RESERVED, SENDING, or UNCERTAIN records.
 */
function cleanupExpiredRecords() {
  var props = PropertiesService.getScriptProperties();
  var config = loadConfig_(props);
  var retention = config.ok
    ? config.deliveredRetentionSeconds
    : KEYSTACK_DEFAULT_DELIVERED_RETENTION_SEC_;
  var tolerance = config.ok
    ? config.timestampToleranceSeconds
    : KEYSTACK_DEFAULT_TIMESTAMP_TOLERANCE_SEC_;
  var lockTimeout = config.ok
    ? config.lockTimeoutMs
    : KEYSTACK_DEFAULT_LOCK_TIMEOUT_MS_;

  var lock = LockService.getScriptLock();
  if (!lock.tryLock(lockTimeout)) {
    return { ok: false, error: "lock_timeout" };
  }
  try {
    var all = props.getProperties();
    var nowSeconds = currentEpochSeconds_();
    var expiredKeys = findExpiredSafeKeys_(all, nowSeconds, retention, tolerance);
    for (var i = 0; i < expiredKeys.length; i++) {
      props.deleteProperty(expiredKeys[i]);
    }
    return { ok: true, deletedCount: expiredKeys.length };
  } finally {
    lock.releaseLock();
  }
}

/**
 * Operator helper for manually reconciling an UNCERTAIN or interrupted SENDING webhook record
 * AFTER inspecting Gmail Sent Mail. Never exposed over HTTP.
 *
 * @param {string} webhookId Exact original Supabase webhook-id.
 * @param {string} resolution "DELIVERED" (confirm sent; block future retries) or "CLEAR"
 *                            (confirm NOT sent; remove webhook lock while keeping nonce burned).
 */
function reconcileWebhookRecord(webhookId, resolution) {
  if (typeof webhookId !== "string" || !isValidWebhookId_(webhookId)) {
    return { ok: false, error: "invalid_webhook_id" };
  }
  if (resolution !== "DELIVERED" && resolution !== "CLEAR") {
    return { ok: false, error: "invalid_resolution" };
  }

  var props = PropertiesService.getScriptProperties();
  var config = loadConfig_(props);
  var lockTimeout = config.ok ? config.lockTimeoutMs : KEYSTACK_DEFAULT_LOCK_TIMEOUT_MS_;
  var lock = LockService.getScriptLock();
  if (!lock.tryLock(lockTimeout)) {
    return { ok: false, error: "lock_timeout" };
  }

  try {
    var webhookKey = KEYSTACK_WEBHOOK_PREFIX_ + sha256Hex32_(webhookId);
    var raw = props.getProperty(webhookKey);
    if (!raw) {
      return { ok: false, error: "record_not_found" };
    }
    var rec = parseWebhookRecord_(raw);
    if (!rec) {
      return { ok: false, error: "corrupt_record" };
    }
    if (rec.s !== KEYSTACK_STATE_UNCERTAIN_ && rec.s !== KEYSTACK_STATE_SENDING_) {
      return { ok: false, error: "record_not_reconcilable", currentState: rec.s };
    }
    var nowSeconds = currentEpochSeconds_();
    if (resolution === "DELIVERED") {
      props.setProperty(
        webhookKey,
        JSON.stringify({ s: KEYSTACK_STATE_DELIVERED_, t: rec.t, u: nowSeconds })
      );
      return { ok: true, state: KEYSTACK_STATE_DELIVERED_ };
    }
    props.deleteProperty(webhookKey);
    return { ok: true, state: "CLEARED" };
  } finally {
    lock.releaseLock();
  }
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

function loadConfig_(props) {
  var secret = String(props.getProperty("KEYSTACK_MAILER_HMAC_SECRET") || "").trim();
  if (utf8ByteLength_(secret) < KEYSTACK_MIN_HMAC_SECRET_BYTES_) {
    return { ok: false, error: "server_misconfigured" };
  }

  return {
    ok: true,
    hmacSecret: secret,
    timestampToleranceSeconds: readPositiveInt_(
      props,
      "TIMESTAMP_TOLERANCE_SECONDS",
      KEYSTACK_DEFAULT_TIMESTAMP_TOLERANCE_SEC_,
      30,
      900
    ),
    lockTimeoutMs: readPositiveInt_(
      props,
      "LOCK_TIMEOUT_MS",
      KEYSTACK_DEFAULT_LOCK_TIMEOUT_MS_,
      250,
      5000
    ),
    deliveredRetentionSeconds: readPositiveInt_(
      props,
      "DELIVERED_RETENTION_SECONDS",
      KEYSTACK_DEFAULT_DELIVERED_RETENTION_SEC_,
      3600,
      2592000
    ),
    maxTrackedProperties: readPositiveInt_(
      props,
      "MAX_TRACKED_PROPERTIES",
      KEYSTACK_DEFAULT_MAX_TRACKED_PROPERTIES_,
      50,
      10000
    ),
    recipientWindowSeconds: readPositiveInt_(
      props,
      "RATE_LIMIT_PER_RECIPIENT_WINDOW_SEC",
      KEYSTACK_DEFAULT_RECIPIENT_WINDOW_SEC_,
      60,
      KEYSTACK_DAY_SECONDS_
    ),
    recipientWindowMax: readPositiveInt_(
      props,
      "RATE_LIMIT_PER_RECIPIENT_MAX",
      KEYSTACK_DEFAULT_RECIPIENT_MAX_,
      1,
      50
    ),
    recipientDayMax: readPositiveInt_(
      props,
      "RATE_LIMIT_PER_RECIPIENT_DAY_MAX",
      KEYSTACK_DEFAULT_RECIPIENT_DAY_MAX_,
      1,
      200
    ),
    globalMinuteMax: readPositiveInt_(
      props,
      "RATE_LIMIT_GLOBAL_MINUTE_MAX",
      KEYSTACK_DEFAULT_GLOBAL_MINUTE_MAX_,
      1,
      200
    ),
    globalHourMax: readPositiveInt_(
      props,
      "RATE_LIMIT_GLOBAL_HOUR_MAX",
      KEYSTACK_DEFAULT_GLOBAL_HOUR_MAX_,
      1,
      1000
    ),
    globalDayMax: readPositiveInt_(
      props,
      "RATE_LIMIT_GLOBAL_DAY_MAX",
      KEYSTACK_DEFAULT_GLOBAL_DAY_MAX_,
      1,
      2000
    ),
    minQuotaReserve: readNonNegativeInt_(
      props,
      "MIN_REMAINING_QUOTA_RESERVE",
      KEYSTACK_DEFAULT_MIN_QUOTA_RESERVE_,
      0,
      500
    ),
  };
}

function readPositiveInt_(props, key, fallback, minVal, maxVal) {
  var raw = props.getProperty(key);
  if (raw === null || raw === undefined || String(raw).trim() === "") {
    return fallback;
  }
  var parsed = Number(String(raw).trim());
  if (!isFinite(parsed) || Math.floor(parsed) !== parsed) {
    return fallback;
  }
  if (parsed < minVal) return minVal;
  if (parsed > maxVal) return maxVal;
  return parsed;
}

function readNonNegativeInt_(props, key, fallback, minVal, maxVal) {
  return readPositiveInt_(props, key, fallback, minVal, maxVal);
}

function validatePayload_(parsed, nowSeconds, toleranceSeconds) {
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    return { ok: false, error: "invalid_payload" };
  }

  // Strictly enforce exact allowlisted key set so unexpected fields (confirmation_url,
  // magic_link, token_hash, redirect_to, service_role_key, htmlBody, etc.) are rejected.
  var keys = Object.keys(parsed);
  if (keys.length !== 8) {
    return { ok: false, error: "unexpected_payload_fields" };
  }
  for (var i = 0; i < keys.length; i++) {
    if (!KEYSTACK_ALLOWED_PAYLOAD_KEYS_.hasOwnProperty(keys[i])) {
      return { ok: false, error: "unexpected_payload_fields" };
    }
  }

  if (parsed.signature_version !== KEYSTACK_SIGNATURE_VERSION_) {
    return { ok: false, error: "unsupported_signature_version" };
  }

  if (typeof parsed.webhook_id !== "string" || !isValidWebhookId_(parsed.webhook_id)) {
    return { ok: false, error: "invalid_webhook_id" };
  }

  if (typeof parsed.timestamp !== "string" || !KEYSTACK_INT_SECONDS_REGEX_.test(parsed.timestamp)) {
    return { ok: false, error: "invalid_timestamp" };
  }
  var timestampSeconds = Number(parsed.timestamp);
  if (!isFinite(timestampSeconds) || timestampSeconds <= 0 || Math.floor(timestampSeconds) !== timestampSeconds) {
    return { ok: false, error: "invalid_timestamp" };
  }
  if (Math.abs(nowSeconds - timestampSeconds) > toleranceSeconds) {
    return { ok: false, error: "stale_timestamp" };
  }

  if (typeof parsed.nonce !== "string" || !KEYSTACK_NONCE_REGEX_.test(parsed.nonce)) {
    return { ok: false, error: "invalid_nonce" };
  }

  if (typeof parsed.signature !== "string" || !KEYSTACK_HEX_SIG_REGEX_.test(parsed.signature)) {
    return { ok: false, error: "invalid_signature_format" };
  }

  if (typeof parsed.action !== "string" || !KEYSTACK_ALLOWED_ACTIONS_.hasOwnProperty(parsed.action)) {
    return { ok: false, error: "unsupported_action" };
  }

  if (typeof parsed.email !== "string" || !isValidNormalizedEmail_(parsed.email)) {
    return { ok: false, error: "invalid_recipient" };
  }

  if (typeof parsed.otp !== "string" || !KEYSTACK_NUMERIC_OTP_REGEX_.test(parsed.otp)) {
    return { ok: false, error: "invalid_otp" };
  }

  return {
    ok: true,
    value: {
      webhook_id: parsed.webhook_id,
      email: parsed.email,
      otp: parsed.otp,
      action: parsed.action,
      timestamp: parsed.timestamp,
      nonce: parsed.nonce,
      signature_version: parsed.signature_version,
      signature: parsed.signature,
    },
  };
}

function validateOptionalHeaders_(rawHeaders, payload) {
  if (!rawHeaders || typeof rawHeaders !== "object") {
    return { ok: true };
  }
  var normalized = {};
  var keys = Object.keys(rawHeaders);
  for (var i = 0; i < keys.length; i++) {
    normalized[String(keys[i]).toLowerCase()] = String(rawHeaders[keys[i]]);
  }

  var headerPairs = [
    ["x-keystack-signature-version", payload.signature_version, "header_mismatch_version"],
    ["x-keystack-webhook-id", payload.webhook_id, "header_mismatch_webhook_id"],
    ["x-keystack-timestamp", payload.timestamp, "header_mismatch_timestamp"],
    ["x-keystack-nonce", payload.nonce, "header_mismatch_nonce"],
    ["x-keystack-signature", payload.signature, "header_mismatch_signature"],
  ];

  for (var j = 0; j < headerPairs.length; j++) {
    var name = headerPairs[j][0];
    var expected = headerPairs[j][1];
    var errCode = headerPairs[j][2];
    if (!normalized.hasOwnProperty(name)) {
      continue;
    }
    var actual = normalized[name];
    if (name === "x-keystack-signature") {
      if (!constantTimeEqualHex_(actual, expected)) {
        return { ok: false, error: errCode };
      }
    } else if (actual !== expected) {
      return { ok: false, error: errCode };
    }
  }
  return { ok: true };
}

function isValidWebhookId_(value) {
  if (typeof value !== "string") return false;
  if (value.length === 0 || value.length > 256) return false;
  if (KEYSTACK_CONTROL_OR_WS_REGEX_.test(value)) return false;
  return true;
}

function isValidNormalizedEmail_(value) {
  if (typeof value !== "string") return false;
  // Require already-trimmed lowercase email matching the signed canonical message exactly.
  if (value !== value.trim().toLowerCase()) return false;
  if (value.length < 3 || value.length > 254) return false;
  if (KEYSTACK_CONTROL_OR_WS_REGEX_.test(value)) return false;
  if (!KEYSTACK_EMAIL_BASIC_REGEX_.test(value)) return false;
  var parts = value.split("@");
  if (parts.length !== 2) return false;
  var local = parts[0];
  var domain = parts[1];
  if (local.length === 0 || local.length > 64) return false;
  if (domain.length === 0 || domain.length > 253) return false;
  if (domain.charAt(0) === "." || domain.charAt(domain.length - 1) === ".") return false;
  if (domain.indexOf("..") !== -1) return false;
  return true;
}

function buildCanonicalMessage_(payload) {
  return [
    KEYSTACK_CANONICAL_VERSION_,
    payload.webhook_id,
    payload.timestamp,
    payload.nonce,
    payload.action,
    payload.email,
    payload.otp,
  ].join("\n");
}

function buildPlainTextEmail_(otp, action) {
  var purposeLine =
    action === "signup"
      ? "Use the 6-digit verification code below to finish creating your KeyStack account:"
      : "Use the 6-digit verification code below to sign in to your KeyStack account:";

  return [
    "KeyStack Verification Code",
    "",
    purposeLine,
    "",
    "    " + otp,
    "",
    "This code is strictly for account verification and expires shortly.",
    "Never share this code with anyone. KeyStack will never ask you for this code.",
    "If you did not request this code, you can safely ignore this email.",
  ].join("\n");
}

function reserveDelivery_(props, config, webhookKey, nonceKey, recipientKey, nowSeconds) {
  var lock = LockService.getScriptLock();
  if (!lock.tryLock(config.lockTimeoutMs)) {
    return { ok: false, error: "lock_timeout", uncertain: false };
  }

  try {
    var all = props.getProperties();

    // 1. Opportunistic safe cleanup (NEVER touches RESERVED, SENDING, or UNCERTAIN records).
    var expiredKeys = findExpiredSafeKeys_(
      all,
      nowSeconds,
      config.deliveredRetentionSeconds,
      config.timestampToleranceSeconds
    );
    var activeKeyCount = Object.keys(all).length - expiredKeys.length;
    for (var i = 0; i < expiredKeys.length; i++) {
      props.deleteProperty(expiredKeys[i]);
      delete all[expiredKeys[i]];
    }

    // 2. Durable webhook_id deduplication.
    if (all.hasOwnProperty(webhookKey)) {
      var existing = parseWebhookRecord_(all[webhookKey]);
      if (!existing) {
        return { ok: false, error: "webhook_uncertain", uncertain: true };
      }
      if (existing.s === KEYSTACK_STATE_DELIVERED_) {
        return { ok: false, error: "duplicate_webhook", uncertain: true };
      }
      if (
        existing.s === KEYSTACK_STATE_RESERVED_ ||
        existing.s === KEYSTACK_STATE_SENDING_
      ) {
        return { ok: false, error: "webhook_in_progress", uncertain: true };
      }
      return { ok: false, error: "webhook_uncertain", uncertain: true };
    }

    // 3. Durable nonce replay protection.
    if (all.hasOwnProperty(nonceKey)) {
      return { ok: false, error: "replayed_nonce", uncertain: false };
    }

    // 4. MailApp daily quota check before reserving anything.
    var remainingQuota = safeRemainingQuota_();
    if (remainingQuota !== null && remainingQuota <= config.minQuotaReserve) {
      return { ok: false, error: "quota_exhausted", uncertain: false };
    }

    // 5. Per-recipient throttling (checks BEFORE writing reservation or nonce).
    var recipientHistory = parseTimestampList_(all[recipientKey], nowSeconds, KEYSTACK_DAY_SECONDS_);
    var recipientInWindow = countRecent_(recipientHistory, nowSeconds, config.recipientWindowSeconds);
    if (
      recipientInWindow >= config.recipientWindowMax ||
      recipientHistory.length >= config.recipientDayMax
    ) {
      return { ok: false, error: "rate_limited", uncertain: false };
    }

    // 6. Global throttling (minute, hour, UTC day).
    var dayKey = utcDayKey_(nowSeconds);
    var globalState = parseGlobalRateState_(all[KEYSTACK_GLOBAL_RATE_KEY_], nowSeconds, dayKey);
    var globalInMinute = countRecent_(globalState.m, nowSeconds, KEYSTACK_MINUTE_SECONDS_);
    var globalInHour = countRecent_(globalState.h, nowSeconds, KEYSTACK_HOUR_SECONDS_);
    if (
      globalInMinute >= config.globalMinuteMax ||
      globalInHour >= config.globalHourMax ||
      globalState.dc >= config.globalDayMax
    ) {
      return { ok: false, error: "rate_limited", uncertain: false };
    }

    // 7. Fail-closed bounded storage check (never evicts active or UNCERTAIN records).
    var newKeysNeeded = 2 + (all.hasOwnProperty(recipientKey) ? 0 : 1) +
      (all.hasOwnProperty(KEYSTACK_GLOBAL_RATE_KEY_) ? 0 : 1);
    if (activeKeyCount + newKeysNeeded > config.maxTrackedProperties) {
      return { ok: false, error: "storage_capacity_reached", uncertain: false };
    }

    // 8. Record RESERVED atomically with burned nonce and updated throttling buckets.
    recipientHistory.push(nowSeconds);
    globalState.m.push(nowSeconds);
    globalState.h.push(nowSeconds);
    globalState.dc += 1;

    var batch = {};
    batch[webhookKey] = JSON.stringify({
      s: KEYSTACK_STATE_RESERVED_,
      t: nowSeconds,
      u: nowSeconds,
    });
    batch[nonceKey] = String(nowSeconds);
    batch[recipientKey] = JSON.stringify(recipientHistory);
    batch[KEYSTACK_GLOBAL_RATE_KEY_] = JSON.stringify(globalState);
    props.setProperties(batch, false);

    // 9. Advance explicitly to SENDING before releasing ScriptLock.
    props.setProperty(
      webhookKey,
      JSON.stringify({
        s: KEYSTACK_STATE_SENDING_,
        t: nowSeconds,
        u: nowSeconds,
      })
    );

    return { ok: true, createdAt: nowSeconds };
  } catch (_err) {
    return { ok: false, error: "reservation_failed", uncertain: false };
  } finally {
    lock.releaseLock();
  }
}

function finalizeDelivery_(props, config, webhookKey, createdAt, finishSeconds, mailSucceeded) {
  var lock = LockService.getScriptLock();
  if (!lock.tryLock(config.lockTimeoutMs)) {
    return { ok: false, error: "post_send_lock_timeout" };
  }
  try {
    props.setProperty(
      webhookKey,
      JSON.stringify({
        s: mailSucceeded ? KEYSTACK_STATE_DELIVERED_ : KEYSTACK_STATE_UNCERTAIN_,
        t: createdAt,
        u: finishSeconds,
      })
    );
    return { ok: true };
  } catch (_err) {
    return { ok: false, error: "post_send_write_failed" };
  } finally {
    lock.releaseLock();
  }
}

function findExpiredSafeKeys_(allProps, nowSeconds, deliveredRetentionSec, toleranceSec) {
  var expired = [];
  var nonceRetentionSec = Math.max(toleranceSec * 2, 600);
  var keys = Object.keys(allProps);

  for (var i = 0; i < keys.length; i++) {
    var k = keys[i];
    if (k.indexOf(KEYSTACK_WEBHOOK_PREFIX_) === 0) {
      var rec = parseWebhookRecord_(allProps[k]);
      // Only prune confirmed DELIVERED records past retention; NEVER delete RESERVED,
      // SENDING, UNCERTAIN, or unreadable records automatically.
      if (rec && rec.s === KEYSTACK_STATE_DELIVERED_ && nowSeconds - rec.u >= deliveredRetentionSec) {
        expired.push(k);
      }
    } else if (k.indexOf(KEYSTACK_NONCE_PREFIX_) === 0) {
      var ts = Number(allProps[k]);
      if (isFinite(ts) && nowSeconds - ts >= nonceRetentionSec) {
        expired.push(k);
      }
    } else if (k.indexOf(KEYSTACK_RECIPIENT_PREFIX_) === 0) {
      var list = parseTimestampList_(allProps[k], nowSeconds, KEYSTACK_DAY_SECONDS_);
      if (list.length === 0) {
        expired.push(k);
      }
    }
  }
  return expired;
}

function parseWebhookRecord_(raw) {
  if (typeof raw !== "string") return null;
  try {
    var obj = JSON.parse(raw);
    if (!obj || typeof obj !== "object" || Array.isArray(obj)) return null;
    if (
      obj.s !== KEYSTACK_STATE_RESERVED_ &&
      obj.s !== KEYSTACK_STATE_SENDING_ &&
      obj.s !== KEYSTACK_STATE_DELIVERED_ &&
      obj.s !== KEYSTACK_STATE_UNCERTAIN_
    ) {
      return null;
    }
    if (typeof obj.t !== "number" || typeof obj.u !== "number") return null;
    return obj;
  } catch (_err) {
    return null;
  }
}

function parseTimestampList_(raw, nowSeconds, maxAgeSeconds) {
  if (typeof raw !== "string" || raw.length === 0) return [];
  try {
    var arr = JSON.parse(raw);
    if (!Array.isArray(arr)) return [];
    var out = [];
    for (var i = 0; i < arr.length; i++) {
      var ts = Number(arr[i]);
      if (isFinite(ts) && ts > 0 && nowSeconds - ts < maxAgeSeconds) {
        out.push(ts);
      }
    }
    return out;
  } catch (_err) {
    return [];
  }
}

function parseGlobalRateState_(raw, nowSeconds, currentDayKey) {
  var empty = { m: [], h: [], dk: currentDayKey, dc: 0 };
  if (typeof raw !== "string" || raw.length === 0) return empty;
  try {
    var obj = JSON.parse(raw);
    if (!obj || typeof obj !== "object" || Array.isArray(obj)) return empty;
    var mList = filterRecent_(obj.m, nowSeconds, KEYSTACK_MINUTE_SECONDS_);
    var hList = filterRecent_(obj.h, nowSeconds, KEYSTACK_HOUR_SECONDS_);
    var dayCount = obj.dk === currentDayKey && isFinite(Number(obj.dc)) && Number(obj.dc) >= 0
      ? Math.floor(Number(obj.dc))
      : 0;
    return {
      m: mList,
      h: hList,
      dk: currentDayKey,
      dc: dayCount,
    };
  } catch (_err) {
    return empty;
  }
}

function filterRecent_(arr, nowSeconds, windowSeconds) {
  if (!Array.isArray(arr)) return [];
  var out = [];
  for (var i = 0; i < arr.length; i++) {
    var ts = Number(arr[i]);
    if (isFinite(ts) && ts > 0 && nowSeconds - ts < windowSeconds) {
      out.push(ts);
    }
  }
  return out;
}

function countRecent_(timestamps, nowSeconds, windowSeconds) {
  var count = 0;
  for (var i = 0; i < timestamps.length; i++) {
    if (nowSeconds - timestamps[i] < windowSeconds) {
      count += 1;
    }
  }
  return count;
}

function utcDayKey_(epochSeconds) {
  var d = new Date(epochSeconds * 1000);
  var y = d.getUTCFullYear();
  var m = d.getUTCMonth() + 1;
  var day = d.getUTCDate();
  return y + "-" + (m < 10 ? "0" : "") + m + "-" + (day < 10 ? "0" : "") + day;
}

function safeRemainingQuota_() {
  try {
    if (typeof MailApp.getRemainingDailyQuota === "function") {
      return MailApp.getRemainingDailyQuota();
    }
    return null;
  } catch (_err) {
    return null;
  }
}

function computeHmacSha256Hex_(secret, message) {
  var signedBytes = Utilities.computeHmacSha256Signature(
    message,
    secret,
    Utilities.Charset.UTF_8
  );
  return bytesToLowerHex_(signedBytes);
}

function sha256Hex32_(input) {
  var digestBytes = Utilities.computeDigest(
    Utilities.DigestAlgorithm.SHA_256,
    input,
    Utilities.Charset.UTF_8
  );
  return bytesToLowerHex_(digestBytes).slice(0, 32);
}

function bytesToLowerHex_(bytes) {
  var out = "";
  for (var i = 0; i < bytes.length; i++) {
    // Google Apps Script returns signed bytes (-128..127); mask with 0xff.
    var v = bytes[i] & 0xff;
    out += (v < 16 ? "0" : "") + v.toString(16);
  }
  return out;
}

function constantTimeEqualHex_(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  if (a.length !== b.length || a.length === 0) return false;
  var diff = 0;
  for (var i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

function utf8ByteLength_(str) {
  return Utilities.newBlob(str).getBytes().length;
}

function currentEpochSeconds_() {
  return Math.floor(Date.now() / 1000);
}

function jsonOutput_(payload) {
  return ContentService.createTextOutput(JSON.stringify(payload)).setMimeType(
    ContentService.MimeType.JSON
  );
}

// Node.js test-harness export (no-op in Google Apps Script V8 runtime).
if (typeof module !== "undefined" && module.exports) {
  module.exports = {
    doGet: doGet,
    doPost: doPost,
    getMailerStatus: getMailerStatus,
    cleanupExpiredRecords: cleanupExpiredRecords,
    reconcileWebhookRecord: reconcileWebhookRecord,
    buildCanonicalMessage_: buildCanonicalMessage_,
    computeHmacSha256Hex_: computeHmacSha256Hex_,
    constantTimeEqualHex_: constantTimeEqualHex_,
    bytesToLowerHex_: bytesToLowerHex_,
  };
}
