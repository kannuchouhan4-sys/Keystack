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
var KEYSTACK_MAX_INLINE_CLEANUP_ = 5;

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
var KEYSTACK_UTC_DAY_KEY_REGEX_ = /^\d{4}-\d{2}-\d{2}$/;
var KEYSTACK_EMAIL_BASIC_REGEX_ = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
var KEYSTACK_CONTROL_OR_WS_REGEX_ = /[\s\u0000-\u001F\u007F]/;

var KEYSTACK_GLOBAL_RATE_KEYS_ = {
  m: true,
  h: true,
  dk: true,
  dc: true,
};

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
  var config = loadConfig_(props);
  var tolerance = config.ok
    ? config.timestampToleranceSeconds
    : KEYSTACK_DEFAULT_TIMESTAMP_TOLERANCE_SEC_;
  var all = props.getProperties();
  var nowSeconds = currentEpochSeconds_();
  var dayKey = utcDayKey_(nowSeconds);
  var counts = {
    RESERVED: 0,
    SENDING: 0,
    DELIVERED: 0,
    UNCERTAIN: 0,
    CORRUPT: 0,
    NONCES: 0,
    RECIPIENT_BUCKETS: 0,
    CORRUPT_RECIPIENT_BUCKETS: 0,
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
      } else if (hasOwn_(counts, rec.s)) {
        counts[rec.s] += 1;
      } else {
        counts.CORRUPT += 1;
      }
    } else if (k.indexOf(KEYSTACK_NONCE_PREFIX_) === 0) {
      counts.NONCES += 1;
    } else if (k.indexOf(KEYSTACK_RECIPIENT_PREFIX_) === 0) {
      counts.RECIPIENT_BUCKETS += 1;
      var recRate = parseTimestampListResult_(
        true,
        all[k],
        nowSeconds,
        KEYSTACK_DAY_SECONDS_,
        tolerance
      );
      if (!recRate.ok) {
        counts.CORRUPT_RECIPIENT_BUCKETS += 1;
      }
    }
  }

  var globalRate = parseGlobalRateStateResult_(
    hasOwn_(all, KEYSTACK_GLOBAL_RATE_KEY_),
    all[KEYSTACK_GLOBAL_RATE_KEY_],
    nowSeconds,
    dayKey,
    tolerance
  );

  var secret = props.getProperty("KEYSTACK_MAILER_HMAC_SECRET") || "";
  return {
    hmacSecretConfigured: utf8ByteLength_(secret) >= KEYSTACK_MIN_HMAC_SECRET_BYTES_,
    hmacSecretByteLength: utf8ByteLength_(secret),
    remainingDailyMailQuota: safeRemainingQuota_(),
    globalRateStateCorrupt: !globalRate.ok,
    counts: counts,
  };
}

/**
 * Owner-only diagnostic helper for inspecting rate-limit integrity without exposing recipient
 * emails, OTPs, HMAC secrets, hashed keys, or request payloads. Never exposed over HTTP.
 */
function diagnoseRateLimitState() {
  var props = PropertiesService.getScriptProperties();
  var config = loadConfig_(props);
  var tolerance = config.ok
    ? config.timestampToleranceSeconds
    : KEYSTACK_DEFAULT_TIMESTAMP_TOLERANCE_SEC_;
  var all = props.getProperties();
  var nowSeconds = currentEpochSeconds_();
  var dayKey = utcDayKey_(nowSeconds);

  var globalPresent = hasOwn_(all, KEYSTACK_GLOBAL_RATE_KEY_);
  var globalCheck = parseGlobalRateStateResult_(
    globalPresent,
    all[KEYSTACK_GLOBAL_RATE_KEY_],
    nowSeconds,
    dayKey,
    tolerance
  );

  var validRecipients = 0;
  var corruptRecipients = 0;
  var keys = Object.keys(all);
  for (var i = 0; i < keys.length; i++) {
    var k = keys[i];
    if (k.indexOf(KEYSTACK_RECIPIENT_PREFIX_) === 0) {
      var res = parseTimestampListResult_(
        true,
        all[k],
        nowSeconds,
        KEYSTACK_DAY_SECONDS_,
        tolerance
      );
      if (res.ok) {
        validRecipients += 1;
      } else {
        corruptRecipients += 1;
      }
    }
  }

  return {
    globalState: !globalPresent ? "MISSING" : (globalCheck.ok ? "VALID" : "CORRUPT"),
    globalReason: globalCheck.ok ? null : globalCheck.reason,
    validRecipientBuckets: validRecipients,
    corruptRecipientBuckets: corruptRecipients,
  };
}

/**
 * Owner-only recovery helper for clearing ONLY confirmed-corrupt rate-limit entries after
 * manual investigation. Never deletes healthy rate counters, webhook records, or nonces.
 * Never exposed over HTTP.
 *
 * @param {string} target "GLOBAL" or "CORRUPT_RECIPIENTS"
 * @param {string} confirmToken Must be exactly "CONFIRM_RESET_CORRUPT_RATE_LIMITS".
 */
function resetCorruptRateLimitState(target, confirmToken) {
  if (confirmToken !== "CONFIRM_RESET_CORRUPT_RATE_LIMITS") {
    return { ok: false, error: "confirmation_required" };
  }
  if (target !== "GLOBAL" && target !== "CORRUPT_RECIPIENTS") {
    return { ok: false, error: "invalid_target" };
  }

  var props = PropertiesService.getScriptProperties();
  var config = loadConfig_(props);
  var tolerance = config.ok
    ? config.timestampToleranceSeconds
    : KEYSTACK_DEFAULT_TIMESTAMP_TOLERANCE_SEC_;
  var lockTimeout = config.ok ? config.lockTimeoutMs : KEYSTACK_DEFAULT_LOCK_TIMEOUT_MS_;

  var lock = LockService.getScriptLock();
  if (!lock.tryLock(lockTimeout)) {
    return { ok: false, error: "lock_timeout" };
  }

  try {
    var all = props.getProperties();
    var nowSeconds = currentEpochSeconds_();
    var dayKey = utcDayKey_(nowSeconds);
    var clearedGlobal = false;
    var clearedRecipientBuckets = 0;

    if (target === "GLOBAL") {
      if (!hasOwn_(all, KEYSTACK_GLOBAL_RATE_KEY_)) {
        return { ok: false, error: "global_state_missing" };
      }
      var globalCheck = parseGlobalRateStateResult_(
        true,
        all[KEYSTACK_GLOBAL_RATE_KEY_],
        nowSeconds,
        dayKey,
        tolerance
      );
      if (globalCheck.ok) {
        return { ok: false, error: "global_state_not_corrupt" };
      }
      props.deleteProperty(KEYSTACK_GLOBAL_RATE_KEY_);
      clearedGlobal = true;
    } else {
      var keys = Object.keys(all);
      for (var i = 0; i < keys.length; i++) {
        var k = keys[i];
        if (k.indexOf(KEYSTACK_RECIPIENT_PREFIX_) !== 0) continue;
        var res = parseTimestampListResult_(
          true,
          all[k],
          nowSeconds,
          KEYSTACK_DAY_SECONDS_,
          tolerance
        );
        if (!res.ok) {
          props.deleteProperty(k);
          clearedRecipientBuckets += 1;
        }
      }
    }

    return {
      ok: true,
      clearedGlobal: clearedGlobal,
      clearedRecipientBuckets: clearedRecipientBuckets,
    };
  } catch (_err) {
    return { ok: false, error: "rate_limit_recovery_failed" };
  } finally {
    lock.releaseLock();
  }
}

/**
 * Operator helper (can also be bound to a daily time-driven trigger).
 * Safely deletes strictly expired DELIVERED records, expired nonces, and stale VALID rate buckets.
 * NEVER deletes RESERVED, SENDING, UNCERTAIN, or corrupt records.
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
  } catch (_err) {
    return { ok: false, error: "cleanup_failed" };
  } finally {
    lock.releaseLock();
  }
}

/**
 * Operator helper for manually reconciling an UNCERTAIN or interrupted RESERVED/SENDING webhook
 * record AFTER inspecting Gmail Sent Mail. Never exposed over HTTP.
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

  var writeStarted = false;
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
    if (
      rec.s !== KEYSTACK_STATE_RESERVED_ &&
      rec.s !== KEYSTACK_STATE_UNCERTAIN_ &&
      rec.s !== KEYSTACK_STATE_SENDING_
    ) {
      return { ok: false, error: "record_not_reconcilable", currentState: rec.s };
    }
    var nowSeconds = currentEpochSeconds_();
    writeStarted = true;
    if (resolution === "DELIVERED") {
      props.setProperty(
        webhookKey,
        JSON.stringify({ s: KEYSTACK_STATE_DELIVERED_, t: rec.t, u: nowSeconds })
      );
      return { ok: true, state: KEYSTACK_STATE_DELIVERED_ };
    }
    props.deleteProperty(webhookKey);
    return { ok: true, state: "CLEARED" };
  } catch (_err) {
    return {
      ok: false,
      error: writeStarted ? "reconcile_write_uncertain" : "reconcile_failed",
      uncertain: writeStarted,
    };
  } finally {
    lock.releaseLock();
  }
}

/**
 * Safe, non-destructive diagnostic self-test for verifying core Google Apps Script V8 APIs,
 * cryptographic helpers, allowlist validation, and temporary ScriptProperties/ScriptLock behavior
 * inside the Apps Script Editor.
 *
 * SAFETY GUARANTEES:
 * - Never calls MailApp.sendEmail() and never sends any email.
 * - Never calls doPost() and never reads KEYSTACK_MAILER_HMAC_SECRET.
 * - Never modifies, resets, or deletes any production Script Properties or rate-limit state.
 * - Writes only uniquely prefixed temporary keys (`__keystack_selftest_<uuid>_*`) and removes
 *   every recorded temporary key strictly inside `finally`.
 * - Never logs or returns secrets, HMAC digests, email addresses, OTPs, nonces, or webhook IDs.
 *
 * @return {Object} Non-sensitive structured summary of check results.
 */
function runKeyStackRuntimeSelfTest() {
  var checks = [];
  var passed = 0;
  var failed = 0;
  var skipped = 0;
  var tempPropertiesCleaned = true;

  var skippedChecks = [
    "MailApp.sendEmail (not invoked by design)",
    "doPost end-to-end delivery (skipped to preserve production state)",
    "production ScriptProperties and rate-limit state (not read or modified)",
    "live 302 redirect via script.googleusercontent.com (requires external HTTP client)",
  ];

  function recordCheck(name, status, detail) {
    var entry = { name: name, status: status };
    if (detail) {
      entry.detail = String(detail);
    }
    checks.push(entry);
    if (status === "PASS") {
      passed += 1;
    } else if (status === "FAIL") {
      failed += 1;
    } else {
      skipped += 1;
    }
  }

  function runCheck(name, fn) {
    try {
      var detail = fn();
      recordCheck(name, "PASS", detail || "");
    } catch (err) {
      var safeMsg = err && err.message ? String(err.message) : "unexpected_error";
      // Guard against accidental leakage of long hex/value strings in error details.
      if (safeMsg.length > 80) {
        safeMsg = safeMsg.slice(0, 80);
      }
      recordCheck(name, "FAIL", safeMsg);
    }
  }

  // Strictly synthetic test-only fixture constants (never real credentials, OTPs, or recipients).
  var SYNTH_SECRET = "keystack-selftest-only-hmac-key-00000000";
  var SYNTH_WEBHOOK_ID = "msg_selftest_0000000000000001";
  var SYNTH_EMAIL = "selftest@example.invalid";
  var SYNTH_OTP_SIGNUP = "000123";
  var SYNTH_OTP_MAGIC = "042009";
  var SYNTH_NONCE = "00000000000000000000000000000001";
  var SYNTH_TIMESTAMP = "1735689600";
  var SYNTH_EXPECTED_HMAC =
    "bcfdc17d9d3dcc90054d8d2ecdebb073a7a6cca7d4ba84905d5dbe3a15e7fb69";
  var SYNTH_EXPECTED_SHA32 = "a573dbf039e54fcda671120f855f4cde";
  var SYNTH_ALT_HEX = "0000000000000000000000000000000000000000000000000000000000000000";
  var NOW_SEC = currentEpochSeconds_();
  var NOW_TS = String(NOW_SEC);

  function makeSyntheticPayload(overrides) {
    var obj = {
      webhook_id: SYNTH_WEBHOOK_ID,
      email: SYNTH_EMAIL,
      otp: SYNTH_OTP_SIGNUP,
      action: "signup",
      timestamp: NOW_TS,
      nonce: SYNTH_NONCE,
      signature_version: KEYSTACK_SIGNATURE_VERSION_,
      signature: SYNTH_ALT_HEX,
    };
    if (overrides && typeof overrides === "object") {
      var oKeys = Object.keys(overrides);
      for (var i = 0; i < oKeys.length; i++) {
        obj[oKeys[i]] = overrides[oKeys[i]];
      }
    }
    return obj;
  }

  runCheck("signed_byte_hex_conversion", function () {
    var actual = bytesToLowerHex_([-128, -1, 0, 15, 16, 127]);
    if (actual !== "80ff000f107f") {
      throw new Error("signed_byte_mask_mismatch");
    }
    return "matched";
  });

  runCheck("utf8_byte_length", function () {
    if (utf8ByteLength_("") !== 0) throw new Error("empty_string_length_mismatch");
    if (utf8ByteLength_("abc") !== 3) throw new Error("ascii_length_mismatch");
    if (utf8ByteLength_("a\u00e9\ud83d\udd10") !== 7) {
      throw new Error("multibyte_utf8_length_mismatch");
    }
    return "ascii_and_multibyte_ok";
  });

  runCheck("sha256_digest_helper", function () {
    var digest = sha256Hex32_("keystack-selftest-hash-input");
    if (digest !== SYNTH_EXPECTED_SHA32) {
      throw new Error("sha256_vector_mismatch");
    }
    return "vector_matched";
  });

  runCheck("hmac_sha256_v2_canonical", function () {
    var canonical = buildCanonicalMessage_({
      webhook_id: SYNTH_WEBHOOK_ID,
      timestamp: SYNTH_TIMESTAMP,
      nonce: SYNTH_NONCE,
      action: "signup",
      email: SYNTH_EMAIL,
      otp: SYNTH_OTP_SIGNUP,
    });
    var mac = computeHmacSha256Hex_(SYNTH_SECRET, canonical);
    if (!KEYSTACK_HEX_SIG_REGEX_.test(mac)) {
      throw new Error("hmac_format_invalid");
    }
    if (!constantTimeEqualHex_(mac, SYNTH_EXPECTED_HMAC)) {
      throw new Error("hmac_vector_mismatch");
    }
    return "vector_matched";
  });

  runCheck("constant_time_hex_equal", function () {
    if (!constantTimeEqualHex_("abcdef01", "abcdef01")) {
      throw new Error("equal_returned_false");
    }
    if (constantTimeEqualHex_("abcdef01", "abcdef02")) {
      throw new Error("diff_returned_true");
    }
    if (constantTimeEqualHex_("abcdef01", "abcdef")) {
      throw new Error("length_mismatch_returned_true");
    }
    if (constantTimeEqualHex_("", "")) {
      throw new Error("empty_returned_true");
    }
    return "ok";
  });

  runCheck("payload_validation_allowlist", function () {
    var okSignup = validatePayload_(makeSyntheticPayload(), NOW_SEC, 300);
    if (!okSignup.ok || okSignup.value.otp !== SYNTH_OTP_SIGNUP) {
      throw new Error("signup_leading_zero_failed");
    }
    var okMagic = validatePayload_(
      makeSyntheticPayload({ action: "magiclink", otp: SYNTH_OTP_MAGIC }),
      NOW_SEC,
      300
    );
    if (!okMagic.ok || okMagic.value.otp !== SYNTH_OTP_MAGIC) {
      throw new Error("magiclink_failed");
    }
    var badOtps = [123456, "12345", "1234567", "12ab56"];
    for (var i = 0; i < badOtps.length; i++) {
      var otpRes = validatePayload_(makeSyntheticPayload({ otp: badOtps[i] }), NOW_SEC, 300);
      if (otpRes.ok || otpRes.error !== "invalid_otp") {
        throw new Error("invalid_otp_not_rejected");
      }
    }
    var badAction = validatePayload_(makeSyntheticPayload({ action: "email_change" }), NOW_SEC, 300);
    if (badAction.ok || badAction.error !== "unsupported_action") {
      throw new Error("email_change_not_rejected");
    }
    var extra = makeSyntheticPayload();
    extra.confirmation_url = "https://example.invalid/link";
    var extraRes = validatePayload_(extra, NOW_SEC, 300);
    if (extraRes.ok || extraRes.error !== "unexpected_payload_fields") {
      throw new Error("unexpected_field_not_rejected");
    }
    return "allowlist_enforced";
  });

  runCheck("inherited_property_rejection", function () {
    var names = ["hasOwnProperty", "constructor", "__proto__", "toString"];
    for (var i = 0; i < names.length; i++) {
      var badName = names[i];
      var badActionRes = validatePayload_(makeSyntheticPayload({ action: badName }), NOW_SEC, 300);
      if (badActionRes.ok || badActionRes.error !== "unsupported_action") {
        throw new Error("inherited_action_not_rejected");
      }

      var baseEntries = [
        ["webhook_id", SYNTH_WEBHOOK_ID],
        ["email", SYNTH_EMAIL],
        ["otp", SYNTH_OTP_SIGNUP],
        ["action", "signup"],
        ["timestamp", NOW_TS],
        [badName, SYNTH_NONCE],
        ["signature_version", KEYSTACK_SIGNATURE_VERSION_],
        ["signature", SYNTH_ALT_HEX],
      ];
      var replacedJson = "{";
      for (var j = 0; j < baseEntries.length; j++) {
        if (j > 0) replacedJson += ",";
        replacedJson +=
          JSON.stringify(baseEntries[j][0]) + ":" + JSON.stringify(baseEntries[j][1]);
      }
      replacedJson += "}";
      var replacedRes = validatePayload_(JSON.parse(replacedJson), NOW_SEC, 300);
      if (replacedRes.ok || replacedRes.error !== "unexpected_payload_fields") {
        throw new Error("inherited_replaced_key_not_rejected");
      }

      var extraObj = makeSyntheticPayload();
      extraObj = JSON.parse(
        JSON.stringify(extraObj).slice(0, -1) + "," + JSON.stringify(badName) + ':"x"}'
      );
      var extraRes = validatePayload_(extraObj, NOW_SEC, 300);
      if (extraRes.ok || extraRes.error !== "unexpected_payload_fields") {
        throw new Error("inherited_extra_key_not_rejected");
      }
    }
    return "object_create_null_and_hasOwn_ok";
  });

  runCheck("optional_header_validation", function () {
    var validPayload = makeSyntheticPayload();
    var headersOk = {};
    headersOk["X-KeyStack-Signature-Version"] = validPayload.signature_version;
    headersOk["X-KeyStack-Webhook-Id"] = validPayload.webhook_id;
    headersOk["X-KeyStack-Timestamp"] = validPayload.timestamp;
    headersOk["X-KeyStack-Nonce"] = validPayload.nonce;
    headersOk["X-KeyStack-Signature"] = validPayload.signature;
    headersOk.hasOwnProperty = "shadowed";
    headersOk.constructor = "shadowed";
    headersOk.toString = "shadowed";
    var shadowProtoJson =
      JSON.stringify(headersOk).slice(0, -1) + ',"__proto__":"shadowed"}';
    var okRes = validateOptionalHeaders_(JSON.parse(shadowProtoJson), validPayload);
    if (!okRes.ok) {
      throw new Error("valid_or_shadowed_headers_rejected");
    }

    var headersMismatch = { "X-KeyStack-Webhook-Id": "msg_other_0000000000000002" };
    var mismatchRes = validateOptionalHeaders_(headersMismatch, validPayload);
    if (mismatchRes.ok || mismatchRes.error !== "header_mismatch_webhook_id") {
      throw new Error("mismatched_header_not_rejected");
    }
    return "shadowed_and_mismatch_ok";
  });

  runCheck("timestamp_and_nonce_validation", function () {
    var stale = validatePayload_(
      makeSyntheticPayload({ timestamp: String(NOW_SEC - 301) }),
      NOW_SEC,
      300
    );
    if (stale.ok || stale.error !== "stale_timestamp") {
      throw new Error("stale_timestamp_not_rejected");
    }
    var future = validatePayload_(
      makeSyntheticPayload({ timestamp: String(NOW_SEC + 301) }),
      NOW_SEC,
      300
    );
    if (future.ok || future.error !== "stale_timestamp") {
      throw new Error("future_timestamp_not_rejected");
    }
    var badTs = validatePayload_(
      makeSyntheticPayload({ timestamp: "not-a-number" }),
      NOW_SEC,
      300
    );
    if (badTs.ok || badTs.error !== "invalid_timestamp") {
      throw new Error("non_integer_timestamp_not_rejected");
    }
    var badNonces = ["UPPERCASE00000000000000000000000", "short", "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"];
    for (var i = 0; i < badNonces.length; i++) {
      var nRes = validatePayload_(makeSyntheticPayload({ nonce: badNonces[i] }), NOW_SEC, 300);
      if (nRes.ok || nRes.error !== "invalid_nonce") {
        throw new Error("invalid_nonce_not_rejected");
      }
    }
    return "bounds_enforced";
  });

  runCheck("content_service_json_output", function () {
    var out = jsonOutput_({ ok: true, check: "selftest" });
    if (out.getMimeType() !== ContentService.MimeType.JSON) {
      throw new Error("mime_type_not_json");
    }
    var parsed = JSON.parse(out.getContent());
    if (!parsed || parsed.ok !== true || parsed.check !== "selftest") {
      throw new Error("json_roundtrip_mismatch");
    }
    return "json_mime_and_roundtrip_ok";
  });

  // LockService round-trip using a short 500ms timeout; never blocks or mutates production state.
  try {
    var lock = LockService.getScriptLock();
    var acquired = lock.tryLock(500);
    if (!acquired) {
      recordCheck("script_lock_roundtrip", "SKIP", "lock_busy");
    } else {
      try {
        recordCheck("script_lock_roundtrip", "PASS", "acquired_and_released");
      } finally {
        lock.releaseLock();
      }
    }
  } catch (lockErr) {
    recordCheck(
      "script_lock_roundtrip",
      "FAIL",
      lockErr && lockErr.message ? String(lockErr.message).slice(0, 80) : "lock_error"
    );
  }

  // Temporary ScriptProperties round-trip with strict cleanup in finally.
  var tempProps = null;
  var createdTempKeys = [];
  try {
    tempProps = PropertiesService.getScriptProperties();
    var uuid = Utilities.getUuid().replace(/[^a-zA-Z0-9_-]/g, "");
    var tempPrefix = "__keystack_selftest_" + uuid + "_";
    var tempKey = tempPrefix + "probe";
    var tempVal = "ok";
    if (tempProps.getProperty(tempKey) !== null) {
      recordCheck("script_properties_temp_roundtrip", "SKIP", "temp_key_collision");
    } else {
      // Record key only after confirming it does not exist, immediately before attempting write.
      createdTempKeys.push(tempKey);
      tempProps.setProperty(tempKey, tempVal);
      var readBack = tempProps.getProperty(tempKey);
      if (readBack !== tempVal) {
        throw new Error("temp_property_readback_mismatch");
      }
      recordCheck("script_properties_temp_roundtrip", "PASS", "write_read_cleanup_ok");
    }
  } catch (propErr) {
    var propTestError =
      propErr && propErr.message ? String(propErr.message).slice(0, 80) : "prop_error";
    recordCheck("script_properties_temp_roundtrip", "FAIL", propTestError);
  } finally {
    for (var kIdx = 0; kIdx < createdTempKeys.length; kIdx++) {
      var k = createdTempKeys[kIdx];
      try {
        tempProps.deleteProperty(k);
        if (tempProps.getProperty(k) !== null) {
          tempPropertiesCleaned = false;
        }
      } catch (_cleanupErr) {
        tempPropertiesCleaned = false;
      }
    }
  }

  if (!tempPropertiesCleaned) {
    recordCheck("script_properties_temp_cleanup", "FAIL", "temp_key_cleanup_incomplete");
  }

  var result = {
    ok: failed === 0 && tempPropertiesCleaned,
    runtimeChecksPassed: passed,
    runtimeChecksFailed: failed,
    runtimeChecksSkipped: skipped,
    checks: checks,
    skippedChecks: skippedChecks,
    mailAppInvoked: false,
    productionStateModified: false,
    tempPropertiesCleaned: tempPropertiesCleaned,
    timestampUtc: new Date(NOW_SEC * 1000).toISOString(),
  };
  if (typeof Logger !== "undefined" && Logger && typeof Logger.log === "function") {
    Logger.log(JSON.stringify(result));
  }
  return result;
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
    if (!hasOwn_(KEYSTACK_ALLOWED_PAYLOAD_KEYS_, keys[i])) {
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

  if (typeof parsed.action !== "string" || !hasOwn_(KEYSTACK_ALLOWED_ACTIONS_, parsed.action)) {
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
  var normalized = Object.create(null);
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
    if (!hasOwn_(normalized, name)) {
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

  // Tracks whether any persistent reservation mutation has started for THIS delivery attempt.
  // Once true, any thrown error leaves ScriptProperties potentially mutated (partial or full
  // reservation) and MUST fail closed with `uncertain: true` without claiming rollback.
  var reservationWriteStarted = false;

  try {
    var all = props.getProperties();

    // 1. Durable webhook_id deduplication (checked before any opportunistic cleanup so
    //    duplicate/rejected requests never pay hot-path ScriptProperties delete latency).
    if (hasOwn_(all, webhookKey)) {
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
    if (hasOwn_(all, nonceKey)) {
      return { ok: false, error: "replayed_nonce", uncertain: false };
    }

    // 4. MailApp daily quota check before reserving anything.
    var remainingQuota = safeRemainingQuota_();
    if (remainingQuota !== null && remainingQuota <= config.minQuotaReserve) {
      return { ok: false, error: "quota_exhausted", uncertain: false };
    }

    // 5. Per-recipient throttling (strictly fails closed on corrupt state; checks BEFORE writes).
    var recipientResult = parseTimestampListResult_(
      hasOwn_(all, recipientKey),
      all[recipientKey],
      nowSeconds,
      KEYSTACK_DAY_SECONDS_,
      config.timestampToleranceSeconds
    );
    if (!recipientResult.ok) {
      return { ok: false, error: "rate_limit_state_corrupt", uncertain: false };
    }
    var recipientHistory = recipientResult.value;
    var recipientInWindow = countRecent_(recipientHistory, nowSeconds, config.recipientWindowSeconds);
    if (
      recipientInWindow >= config.recipientWindowMax ||
      recipientHistory.length >= config.recipientDayMax
    ) {
      return { ok: false, error: "rate_limited", uncertain: false };
    }

    // 6. Global throttling (minute, hour, UTC day; strictly fails closed on corrupt state).
    var dayKey = utcDayKey_(nowSeconds);
    var globalResult = parseGlobalRateStateResult_(
      hasOwn_(all, KEYSTACK_GLOBAL_RATE_KEY_),
      all[KEYSTACK_GLOBAL_RATE_KEY_],
      nowSeconds,
      dayKey,
      config.timestampToleranceSeconds
    );
    if (!globalResult.ok) {
      return { ok: false, error: "rate_limit_state_corrupt", uncertain: false };
    }
    var globalState = globalResult.value;
    var globalInMinute = countRecent_(globalState.m, nowSeconds, KEYSTACK_MINUTE_SECONDS_);
    var globalInHour = countRecent_(globalState.h, nowSeconds, KEYSTACK_HOUR_SECONDS_);
    if (
      globalInMinute >= config.globalMinuteMax ||
      globalInHour >= config.globalHourMax ||
      globalState.dc >= config.globalDayMax
    ) {
      return { ok: false, error: "rate_limited", uncertain: false };
    }

    // 7. Fail-closed bounded storage check (never evicts active, UNCERTAIN, or corrupt records).
    var expiredKeys = findExpiredSafeKeys_(
      all,
      nowSeconds,
      config.deliveredRetentionSeconds,
      config.timestampToleranceSeconds
    );
    var totalKeyCount = Object.keys(all).length;
    var activeKeyCount = totalKeyCount - expiredKeys.length;
    var newKeysNeeded = 2 + (hasOwn_(all, recipientKey) ? 0 : 1) +
      (hasOwn_(all, KEYSTACK_GLOBAL_RATE_KEY_) ? 0 : 1);
    if (activeKeyCount + newKeysNeeded > config.maxTrackedProperties) {
      return { ok: false, error: "storage_capacity_reached", uncertain: false };
    }

    // Bound opportunistic inline cleanup on the OTP hot path so ScriptProperties delete RPCs
    // cannot push delivery past Supabase's 5-second HTTP Hook deadline. Bulk pruning belongs in
    // `cleanupExpiredRecords()`.
    var neededForCapacity = Math.max(0, totalKeyCount + newKeysNeeded - config.maxTrackedProperties);
    var inlineCleanupLimit = Math.min(
      expiredKeys.length,
      Math.max(KEYSTACK_MAX_INLINE_CLEANUP_, neededForCapacity)
    );
    for (var i = 0; i < inlineCleanupLimit; i++) {
      props.deleteProperty(expiredKeys[i]);
      delete all[expiredKeys[i]];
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

    reservationWriteStarted = true;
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
    // Only failures strictly before `reservationWriteStarted` are safe to classify as definite
    // pre-send rejections. After mutation begins, assume ScriptProperties may hold a partial or
    // full reservation and block automatic retry.
    return {
      ok: false,
      error: reservationWriteStarted ? "reservation_uncertain" : "reservation_failed",
      uncertain: reservationWriteStarted,
    };
  } finally {
    lock.releaseLock();
  }
}

function finalizeDelivery_(props, config, webhookKey, createdAt, finishSeconds, mailSucceeded) {
  var lock = LockService.getScriptLock();
  if (!lock.tryLock(config.lockTimeoutMs)) {
    return { ok: false, error: "post_send_lock_timeout", uncertain: true };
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
    return { ok: false, error: "post_send_write_failed", uncertain: true };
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
      if (isFinite(ts) && ts > 0 && nowSeconds - ts >= nonceRetentionSec) {
        expired.push(k);
      }
    } else if (k.indexOf(KEYSTACK_RECIPIENT_PREFIX_) === 0) {
      // Skip corrupt recipient rate-limit buckets so they are NEVER silently reset by cleanup.
      var listRes = parseTimestampListResult_(
        true,
        allProps[k],
        nowSeconds,
        KEYSTACK_DAY_SECONDS_,
        toleranceSec
      );
      if (listRes.ok && listRes.value.length === 0) {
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

function parseTimestampListResult_(isPresent, raw, nowSeconds, maxAgeSeconds, maxClockSkewSec) {
  if (!isPresent) {
    return { ok: true, value: [] };
  }
  if (typeof raw !== "string" || raw.length === 0) {
    return { ok: false, reason: "empty_or_non_string" };
  }
  var arr;
  try {
    arr = JSON.parse(raw);
  } catch (_err) {
    return { ok: false, reason: "malformed_json" };
  }
  return filterRecentResult_(arr, nowSeconds, maxAgeSeconds, maxClockSkewSec);
}

function parseGlobalRateStateResult_(isPresent, raw, nowSeconds, currentDayKey, maxClockSkewSec) {
  if (!isPresent) {
    return { ok: true, value: { m: [], h: [], dk: currentDayKey, dc: 0 } };
  }
  if (typeof raw !== "string" || raw.length === 0) {
    return { ok: false, reason: "empty_or_non_string" };
  }
  var obj;
  try {
    obj = JSON.parse(raw);
  } catch (_err) {
    return { ok: false, reason: "malformed_json" };
  }
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) {
    return { ok: false, reason: "invalid_type" };
  }

  var keys = Object.keys(obj);
  if (keys.length !== 4) {
    return { ok: false, reason: "unexpected_fields" };
  }
  for (var i = 0; i < keys.length; i++) {
    if (!hasOwn_(KEYSTACK_GLOBAL_RATE_KEYS_, keys[i])) {
      return { ok: false, reason: "unexpected_fields" };
    }
  }

  var mRes = filterRecentResult_(obj.m, nowSeconds, KEYSTACK_MINUTE_SECONDS_, maxClockSkewSec);
  if (!mRes.ok) {
    return { ok: false, reason: "invalid_minute_bucket" };
  }
  var hRes = filterRecentResult_(obj.h, nowSeconds, KEYSTACK_HOUR_SECONDS_, maxClockSkewSec);
  if (!hRes.ok) {
    return { ok: false, reason: "invalid_hour_bucket" };
  }

  var dkStartSec = parseUtcDayKeyStartSeconds_(obj.dk);
  if (dkStartSec === null) {
    return { ok: false, reason: "invalid_day_key" };
  }
  // Reject day keys strictly ahead of permitted clock skew (future-dated global state).
  var maxAllowedDayKey = utcDayKey_(nowSeconds + maxClockSkewSec);
  if (obj.dk > maxAllowedDayKey) {
    return { ok: false, reason: "future_day_key" };
  }

  if (
    typeof obj.dc !== "number" ||
    !isFinite(obj.dc) ||
    Math.floor(obj.dc) !== obj.dc ||
    obj.dc < 0
  ) {
    return { ok: false, reason: "invalid_day_count" };
  }

  var effectiveDayCount = obj.dk === currentDayKey ? obj.dc : 0;
  return {
    ok: true,
    value: {
      m: mRes.value,
      h: hRes.value,
      dk: currentDayKey,
      dc: effectiveDayCount,
    },
  };
}

function filterRecentResult_(arr, nowSeconds, windowSeconds, maxClockSkewSec) {
  if (!Array.isArray(arr)) {
    return { ok: false, reason: "not_an_array" };
  }
  var out = [];
  var maxAllowedTs = nowSeconds + maxClockSkewSec;
  for (var i = 0; i < arr.length; i++) {
    var ts = arr[i];
    if (
      typeof ts !== "number" ||
      !isFinite(ts) ||
      Math.floor(ts) !== ts ||
      ts <= 0
    ) {
      return { ok: false, reason: "invalid_timestamp_entry" };
    }
    if (ts > maxAllowedTs) {
      return { ok: false, reason: "future_timestamp_entry" };
    }
    if (nowSeconds - ts < windowSeconds) {
      out.push(ts);
    }
  }
  return { ok: true, value: out };
}

function parseUtcDayKeyStartSeconds_(dayKey) {
  if (typeof dayKey !== "string" || !KEYSTACK_UTC_DAY_KEY_REGEX_.test(dayKey)) {
    return null;
  }
  var parts = dayKey.split("-");
  var y = Number(parts[0]);
  var m = Number(parts[1]);
  var d = Number(parts[2]);
  if (m < 1 || m > 12 || d < 1 || d > 31) {
    return null;
  }
  var epochMs = Date.UTC(y, m - 1, d);
  if (!isFinite(epochMs)) {
    return null;
  }
  var epochSec = Math.floor(epochMs / 1000);
  if (utcDayKey_(epochSec) !== dayKey) {
    return null;
  }
  return epochSec;
}

function hasOwn_(obj, key) {
  return Object.prototype.hasOwnProperty.call(obj, key);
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
    diagnoseRateLimitState: diagnoseRateLimitState,
    resetCorruptRateLimitState: resetCorruptRateLimitState,
    cleanupExpiredRecords: cleanupExpiredRecords,
    reconcileWebhookRecord: reconcileWebhookRecord,
    runKeyStackRuntimeSelfTest: runKeyStackRuntimeSelfTest,
    buildCanonicalMessage_: buildCanonicalMessage_,
    computeHmacSha256Hex_: computeHmacSha256Hex_,
    constantTimeEqualHex_: constantTimeEqualHex_,
    bytesToLowerHex_: bytesToLowerHex_,
  };
}
