import { Webhook } from "standardwebhooks";
import {
  DEFAULT_DOWNSTREAM_TIMEOUT_MS,
  WEBHOOK_TIMESTAMP_TOLERANCE_SECONDS,
  createInMemoryWebhookReplayGuard,
  createSendEmailHandler,
  type WebhookHeaders,
} from "./core.ts";

// Best-effort isolate-local replay guard. Because Edge Functions are ephemeral and can scale
// horizontally, durable replay protection (timestamp + nonce) must also be enforced by the
// Google Apps Script receiver.
const replayGuard = createInMemoryWebhookReplayGuard(
  WEBHOOK_TIMESTAMP_TOLERANCE_SECONDS * 2,
);

const handler = createSendEmailHandler({
  getConfig: () => ({
    webhookSecret: Deno.env.get("SEND_EMAIL_HOOK_SECRET") ?? "",
    mailerUrl: Deno.env.get("KEYSTACK_MAILER_URL") ?? "",
    mailerHmacSecret: Deno.env.get("KEYSTACK_MAILER_HMAC_SECRET") ?? "",
    downstreamTimeoutMs: DEFAULT_DOWNSTREAM_TIMEOUT_MS,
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
  isWebhookIdSeen: replayGuard.isWebhookIdSeen,
  recordWebhookId: replayGuard.recordWebhookId,
});

Deno.serve(handler);
