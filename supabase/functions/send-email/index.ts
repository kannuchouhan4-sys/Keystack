import { Webhook } from "standardwebhooks";
import {
  DEFAULT_IN_FLIGHT_LEASE_SECONDS,
  DEFAULT_REPLAY_TTL_SECONDS,
  WEBHOOK_TIMESTAMP_TOLERANCE_SECONDS,
  createInMemoryWebhookReplayGuard,
  createSendEmailHandler,
  resolveDownstreamTimeoutMs,
  type LifecycleDiagnosticLog,
  type RejectionDiagnosticLog,
  type WebhookHeaders,
} from "./core.ts";

// Best-effort isolate-local atomic reservation guard. Because Edge Functions are ephemeral and
// scale horizontally, durable cross-isolate idempotency (atomic reservation keyed by verified
// `webhook_id` plus `timestamp` + `nonce` replay checks) MUST also be enforced by the Google
// Apps Script receiver before invoking MailApp/GmailApp.
const replayGuard = createInMemoryWebhookReplayGuard(
  DEFAULT_REPLAY_TTL_SECONDS,
  DEFAULT_IN_FLIGHT_LEASE_SECONDS,
);

const handler = createSendEmailHandler({
  getConfig: () => ({
    webhookSecret: Deno.env.get("SEND_EMAIL_HOOK_SECRET") ?? "",
    mailerUrl: Deno.env.get("KEYSTACK_MAILER_URL") ?? "",
    mailerHmacSecret: Deno.env.get("KEYSTACK_MAILER_HMAC_SECRET") ?? "",
    downstreamTimeoutMs: resolveDownstreamTimeoutMs(
      Deno.env.get("KEYSTACK_DOWNSTREAM_TIMEOUT_MS"),
    ),
    timestampToleranceSeconds: WEBHOOK_TIMESTAMP_TOLERANCE_SECONDS,
  }),
  createWebhookVerifier: (base64HookSecret: string) => {
    const wh = new Webhook(base64HookSecret);
    return {
      verify(rawBody: string, headers: WebhookHeaders): void {
        // Delegates HMAC verification and Standard Webhooks timestamp checking to the official SDK.
        wh.verify(rawBody, headers);
      },
    };
  },
  replayGuard,
  logRejection: (entry: RejectionDiagnosticLog) => {
    console.warn(JSON.stringify(entry));
  },
  logEvent: (entry: LifecycleDiagnosticLog) => {
    console.log(JSON.stringify(entry));
  },
});

Deno.serve(handler);
