# KeyStack (VAULT)

Offline-first Android personal digital vault built with Kotlin and Jetpack Compose, featuring the **Midnight Luxe** (Dark) and **Soft Luxe** (Light) design themes.

## Overview

KeyStack stores documents, bank accounts, cards, UPI details, and notes locally with per-profile authenticated encryption. Account authentication and encrypted cloud backup are optional and strictly separated from local vault decryption keys.

### Core Architecture

- **Local Vault Encryption (`com.example.security`, `com.example.domain.vault`)**
  - Each profile has an independent 256-bit Data Encryption Key (DEK).
  - PIN/password envelopes use `PBKDF2-HMAC-SHA256` (210,000 iterations, random salt) + `AES-256-GCM` with profile-bound Associated Data (AAD) and optional Android Keystore hardware-binding layer.
  - Offline 256-bit recovery keys (52-character Base32) wrap the DEK using `HKDF-SHA256` + `AES-256-GCM`.
  - Optional biometric unlock uses `BiometricPrompt` + `CryptoObject` bound to a `BIOMETRIC_STRONG` Android Keystore key (`setInvalidatedByBiometricEnrollment(true)`).
  - Sensitive document blobs and metadata are stored in encrypted per-profile directories and Room (`KeyStackDatabase`), with crash-safe recovery journaling and POSIX `fsync` synchronization.
  - Screen-capture protection (`FLAG_SECURE`) is applied on unlock, recovery, security migration, credential details, document viewer, and backup restore screens.
  - Sensitive clipboard copies set `EXTRA_IS_SENSITIVE` and auto-clear after 30 seconds.

- **Optional Account Authentication (`com.example.auth`)**
  - Uses Supabase Auth (GoTrue REST v1) six-digit Email OTP.
  - Sessions are encrypted at rest via `EncryptedSessionStore` (Android Keystore-wrapped random DEK, `AES-256-GCM` with AAD, atomic replacement + `fsync`).
  - Verifying an email OTP never unlocks any local vault profile, and signing out never deletes local vault data or Google Drive backups.
  - See [SUPABASE_SETUP.md](SUPABASE_SETUP.md) for configuring a Supabase project, custom SMTP, rate limits, and email templates.

- **Optional Encrypted Cloud Backup (`com.example.backup`)**
  - Backs up encrypted archives to the user's private Google Drive `appDataFolder` using short-lived, in-memory `drive.appdata` OAuth tokens.
  - Backup archives contain zero plaintext PII, secrets, or raw DEKs and are verified with SHA-256 checksums and strict manifest key filtering.
  - WorkManager handles scheduled background backup runs with hard lock-state gating and validated network constraints.
  - Restore operations use staged directory swaps, SHA-256 snapshots, strict positive Room DB state verification, and automatic rollback/recovery reconciliation.

- **Data Persistence (`com.example.data.local`, `com.example.preferences`)**
  - Room stores encrypted profiles, documents, credentials, and durable backup state.
  - Jetpack DataStore stores only lightweight non-sensitive UI preferences (theme mode).

## Project Structure

```
app/src/main/java/com/example/
├── auth/             # Supabase Email OTP client, repository, encrypted session store
├── backup/           # Encrypted Google Drive backup, restore recovery journal, WorkManager
├── data/local/       # Room entities, DAOs, database & migrations
├── domain/           # Auth/vault models, validators, encrypted document/credential repos
├── navigation/       # Navigation Compose routes & hard app-lock gating
├── preferences/      # DataStore theme preferences
├── security/         # AES-256-GCM, Keystore, PBKDF2/HKDF envelopes, biometrics, clipboard
├── ui/               # Midnight Luxe / Soft Luxe theme, shared components, Compose screens
└── viewmodel/        # Auth, Backup, Registration, Theme, and Vault ViewModels
```

## Configuration

### Secrets & Environment Variables

Copy `.env.example` values into your environment / AI Studio **Secrets** panel (never commit `.env` or secret keys):

- `SUPABASE_URL` — Public HTTPS Supabase project URL (`https://<project-ref>.supabase.co`).
- `SUPABASE_ANON_KEY` — Public Supabase publishable / `anon` key only. **Never** use `service_role`, database passwords, or SMTP credentials in Android code or `.env`.

If `SUPABASE_URL` and `SUPABASE_ANON_KEY` are omitted or left as placeholders, the app gracefully runs offline with local encrypted vaults fully available.

### Google Drive Backup & OAuth

`app/google-services.json` is retained for Google OAuth client configuration (`play-services-auth`) used by Google Drive `appDataFolder` backups. Ensure your Google Cloud OAuth consent screen, SHA-1/SHA-256 certificate fingerprints, and `applicationId` match your distribution build before shipping.

> **Note on Unused Firebase Remnants:** No Firebase/Firestore SDKs are linked in `app/build.gradle.kts` and there are zero Firestore calls in the application source code. Legacy template files (`firebase.json`, `firebase-blueprint.json`, `firestore.rules`, `firestore.test.js`, and `res/values/firebase_applet_config.xml`) remain unused.

## Build & Test Commands

```bash
# Clean build artifacts
./gradlew clean --console=plain

# Run all local JVM & Robolectric unit tests
./gradlew test --console=plain

# Run debug unit tests specifically
./gradlew :app:testDebugUnitTest --console=plain

# Build debug APK
./gradlew :app:assembleDebug --console=plain

# Build release APK (requires external release keystore — see below)
./gradlew :app:assembleRelease --console=plain
```

### Release Signing

Release signing is configured in `app/build.gradle.kts` via environment variables:

- `KEYSTORE_PATH` (defaults to `${rootDir}/my-upload-key.jks`)
- `STORE_PASSWORD`
- `KEY_PASSWORD`
- Key alias: `upload`

Do not commit `.jks`, `.keystore`, `.p12`, `.pfx`, or signing credentials to version control.

## Security Boundaries & Known Limitations

- **JVM String Immutability:** While byte/char buffers are actively zeroed after cryptographic operations, password/recovery inputs passing through Compose `TextField` and Kotlin `String` remain subject to JVM garbage collection.
- **Physical Storage Erasure:** Deleting files or profiles unlinks them and cleans up Keystore keys, but physical flash-storage erasure cannot be guaranteed on modern wear-leveled storage.
- **Root / Physical Device Access:** Local rate-limiting resists repeated guesses across restarts, but cannot prevent offline attacks if an attacker extracts raw encrypted storage from a compromised/rooted device.
- **External Cameras:** Screen-capture protection (`FLAG_SECURE`) blocks OS screenshots and screen recording, not photos taken with another device.
- **Release Hardening:** `isMinifyEnabled` is currently `false` in `app/build.gradle.kts`; enable R8 shrinking and verify keep rules + live Supabase/Drive/biometric flows on physical Android devices before production release.
- **No Mock Backend Guarantee:** Unit tests run on JVM/Robolectric with mocked network/hardware layers where needed; always perform end-to-end testing on physical hardware for Supabase SMTP OTP delivery, Google Drive OAuth consent, `BiometricPrompt`, and `StrongBox`/TEE key behavior.
