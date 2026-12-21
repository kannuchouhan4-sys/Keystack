# SUPABASE_SETUP.md — VAULT / KeyStack Email OTP Configuration

Changing Android source code does **not** automatically configure your Supabase project. Follow every step below in your Supabase Dashboard before testing real email delivery.

---

## 1. Create / Open Your Supabase Project

1. Sign in to [https://supabase.com/dashboard](https://supabase.com/dashboard).
2. Create a project (or open your existing VAULT project).
3. Navigate to **Project Settings → API** and copy **only** these two **public** values:
   - **Project URL** (`https://<project-ref>.supabase.co`)
   - **Publishable / anon key** (`anon` `public` key)

> **CRITICAL SECURITY RULE**
> **NEVER** copy your `service_role` key, database password, SMTP password, or email provider API secret into Android, `.env`, `.env.example`, or Git.

---

## 2. Configure AI Studio Secrets

Open the **Secrets** panel in AI Studio and set:

| Key | Value |
| --- | --- |
| `SUPABASE_URL` | `https://<YOUR_PROJECT_REF>.supabase.co` |
| `SUPABASE_ANON_KEY` | `<YOUR_PUBLISHABLE_OR_ANON_KEY>` |

These values are injected into `BuildConfig.SUPABASE_URL` and `BuildConfig.SUPABASE_ANON_KEY` via the Secrets Gradle Plugin (`.env` / `.env.example`). Placeholder values are automatically detected at runtime and treated as unconfigured.

Do **not** instruct contributors to put secrets into `local.properties`.

---

## 3. Configure Supabase Auth Settings

Open **Authentication → Sign In / Providers → Email**:

1. **Enable Email provider:** `ON`
2. **Confirm email:** `ON`
3. **Secure email change:** `ON` (recommended)
4. **Email OTP Length:** `6` digits
5. **Email OTP Expiration:** `600` seconds (10 minutes) — or `300` seconds (5 minutes) for tighter security.
6. **Allow new users to sign up:** `ON`
   - *Note:* Existing-account login in the Android app always sends `"create_user": false` to `POST /auth/v1/otp`, so login cannot silently create accounts.
   - Registration explicitly sends `"create_user": true` after Terms/Privacy acceptance.

---

## 4. Configure Rate Limits

Open **Authentication → Rate Limits**:

- **Emails sent per hour:** Configure according to your custom SMTP capacity (recommended starting point for production testing: 30–100/hr; keep per-user cooldown enabled).
- **OTP verification attempts:** Keep Supabase's built-in rate limits enabled.
- *Important:* The Android app's resend countdown uses Supabase's `Retry-After` response header (with a 60-second fallback), so rate limiting is enforced **server-side**, not just on the client.

---

## 5. Configure Custom SMTP Provider (Required for Production)

Supabase's built-in email sender is heavily rate-limited and intended only for initial experiments. Configure a real SMTP provider under **Project Settings → Authentication → SMTP Settings**:

1. Enable **Custom SMTP**: `ON`
2. Enter your provider's credentials (examples: Resend, Postmark, Amazon SES, Brevo, SendGrid):
   - **Sender email:** `no-reply@yourdomain.com` (must match a verified domain with SPF, DKIM, and DMARC records)
   - **Sender name:** `VAULT`
   - **Host:** e.g. `smtp.resend.com` / `smtp.postmarkapp.com` / `email-smtp.<region>.amazonaws.com`
   - **Port:** `465` (SSL/TLS) or `587` (STARTTLS)
   - **Username / Password:** Managed **exclusively** inside the Supabase dashboard — never in Android.
3. Send a test email to confirm SPF/DKIM alignment and inbox delivery (not spam).

---

## 6. Configure Redirect URLs (Optional / If Used)

If you also configure magic-link fallbacks, add your app scheme under **Authentication → URL Configuration**:
- **Site URL:** Your verified domain (e.g., `https://yourdomain.com`)
- **Redirect URLs:** Any optional HTTPS/deep-link callbacks you control.

The Milestone 8 Android app uses **six-digit email OTP verification** (`{{ .Token }}`) directly via `POST /auth/v1/verify` with `type: "email"`, so deep links are not required for OTP sign-in.

---

## 7. Email Templates (REQUIRED — Use `{{ .Token }}`)

Open **Authentication → Email Templates** and update **both**:
1. **Confirm signup**
2. **Magic Link** (Supabase uses this template when dispatching email OTP codes via `POST /auth/v1/otp`)

Use the exact branded VAULT HTML template below for both templates (replace the subject as noted):

- **Confirm signup subject:** `Your VAULT verification code`
- **Magic Link (OTP sign-in) subject:** `Your VAULT sign-in code`

```html
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>VAULT Verification Code</title>
</head>
<body style="margin:0;padding:0;background-color:#0B0E17;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;color:#E6EAF2;">
  <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="background-color:#0B0E17;padding:40px 16px;">
    <tr>
      <td align="center">
        <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="max-width:480px;background-color:#121726;border:1px solid #242C42;border-radius:16px;padding:36px 28px;">
          <tr>
            <td align="center" style="padding-bottom:20px;">
              <div style="font-size:20px;font-weight:700;letter-spacing:0.18em;color:#F5F7FB;">VAULT</div>
              <div style="font-size:12px;color:#8E99B3;margin-top:4px;">Your documents. Your privacy.</div>
            </td>
          </tr>
          <tr>
            <td style="padding-bottom:12px;">
              <h1 style="margin:0;font-size:22px;font-weight:600;color:#F5F7FB;text-align:center;">
                Verify your email address
              </h1>
            </td>
          </tr>
          <tr>
            <td style="padding-bottom:24px;font-size:14px;line-height:1.6;color:#B2BCD1;text-align:center;">
              Use the six-digit verification code below to continue in VAULT.
            </td>
          </tr>
          <tr>
            <td align="center" style="padding-bottom:24px;">
              <div style="display:inline-block;padding:16px 28px;background-color:#0B0E17;border:1px solid #3B5BFE;border-radius:12px;font-size:30px;font-weight:700;letter-spacing:0.32em;color:#FFFFFF;font-family:'SFMono-Regular',Consolas,'Liberation Mono',Menlo,monospace;">
                {{ .Token }}
              </div>
            </td>
          </tr>
          <tr>
            <td style="padding-bottom:20px;font-size:13px;line-height:1.5;color:#9AA6BF;text-align:center;">
              This code expires in <strong style="color:#F5F7FB;">10 minutes</strong> and can only be used once.
            </td>
          </tr>
          <tr>
            <td style="padding:14px 16px;background-color:#1A2033;border-radius:10px;border-left:3px solid #E5A84B;font-size:12px;line-height:1.5;color:#D4DCEB;">
              <strong style="color:#F4C87A;">Security notice:</strong> Never share this verification code with anyone. VAULT support will never ask for it. If you did not request this code, you can safely ignore this email.
            </td>
          </tr>
          <tr>
            <td style="padding-top:24px;font-size:11px;line-height:1.5;color:#6E7A94;text-align:center;">
              Account sign-in confirms your email identity only. Your encrypted vault documents, credentials, and recovery keys remain encrypted locally on your device.
            </td>
          </tr>
        </table>
      </td>
    </tr>
  </table>
</body>
</html>
```

> Note: Keep `{{ .Token }}` exact (with spaces inside the braces as expected by Supabase GoTrue templates). Do not remove the expiry or security warning.

---

## 8. Architecture Separation Reminder

- **Supabase Auth** authenticates the user's application account only.
- **Local Vault Encryption** remains strictly independent:
  - AES-256-GCM per-profile DEKs
  - Android Keystore hardware-backed keys
  - Local PIN/password + HKDF recovery key + optional biometric unlock
  - No DEKs are derived from email, OTP, or Supabase tokens
  - No DEKs or vault secrets are uploaded to Supabase
  - Verifying an email OTP **never** automatically unlocks any local vault profile
  - Signing out of Supabase clears only the Keystore-encrypted session tokens and never deletes local vault data or Google Drive backups

---

## 9. Manual Real-Device Verification Checklist

Mocked unit tests do **not** prove real email delivery. After completing the dashboard steps above, verify on a physical Android device:

1. Register a brand-new email address → confirm 6-digit OTP arrives via your custom SMTP domain and verify spam score.
2. Attempt existing-account login with an **unregistered** email → confirm no new account is created in **Authentication → Users**.
3. Enter a wrong code, then an expired code → confirm clear error messages and no local unlock.
4. Trigger resend cooldown → confirm both client timer and server HTTP `429` enforcement.
5. Force-close and reopen the app → confirm encrypted session persists in `filesDir/secure_auth/supabase_session.enc` while the local vault remains locked.
6. Enable Airplane Mode → confirm app does not crash and previously created local vault unlocks offline with PIN/password/biometrics.
7. Sign out of account → confirm session clears from memory/disk while local profiles, documents, credentials, and backups remain untouched.
8. Inspect Logcat → confirm zero raw OTP codes, access tokens, or refresh tokens appear.
