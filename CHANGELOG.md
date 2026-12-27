# Changelog

All notable changes to the backend are documented here. Format follows
[Keep a Changelog](https://keepachangelog.com/) and the project uses semantic
versioning.

## [Unreleased]

### Added

- **Passkey PRF Master Key envelope support.** `passkey_credentials` can now be
  paired with a `passkey_key_envelopes` row (Alembic revision `b4c5d6e7f8a9`)
  storing the Master Key wrapped by the credential's PRF-derived KEK. New
  endpoints: `GET|PUT /auth/passkey/credentials/{credential_id}/envelope`.
- `POST /auth/passkey/register/begin` advertises `extensions.prf`;
  `POST /auth/passkey/login/complete` returns `key_envelope` for the credential;
  credential list/rename report `has_key_envelope`; deleting a passkey removes
  its envelope.
- `POST /me/re-key` deletes passkey key envelopes because they wrap the old
  Master Key.
- Passkey tests for envelope validation, ownership, listing, login response,
  cascade delete, and re-key cleanup.

### Fixed

- **Passkey registration stale-challenge bug.** `/auth/passkey/register/begin`
  now purges older pending registrations for the user and returns a
  `challenge_id`; `/auth/passkey/register/complete` accepts that id (legacy
  clients are matched by the challenge in `clientDataJSON`), and consumes the
  pending state on both success and failure. Previously failed/abandoned
  attempts left stale challenges that caused
  `Client data challenge was not expected challenge`, leaving orphan passkeys
  in authenticators and `Passkey not found` on login.

### Changed

- **Removed the prekey system.** The `prekeys` and `prekey_private_keys` tables
  and all `/me/prekeys*` and `/prekeys/*` endpoints are gone, and re-key no longer
  carries prekey private keys. Friend requests use `handshake-v3`, an interactive
  two-pass handshake with no prekey ids.
- Added `GET /identity/{user_id}` to fetch a user's public identity keys.
- `handshake_messages` no longer has `recipient_prekey_id` /
  `recipient_one_time_prekey_id`; the reply payload is optional.
- New Alembic revision `a1b2c3d4e5f6` drops the prekey tables and columns.
- Added cross-device pending-handshake recovery. The initiator may upload its
  ephemeral private key wrapped by the Master Key; `pending_handshake_keys` rows
  are deleted on completion, rejection, friendship removal, or a 30-day TTL.
  New endpoints: `GET /friends/requests/outgoing`,
  `GET|PUT|DELETE /friends/requests/{id}/ephemeral-key`. The `PUT` path lets
  clients upload a wrapped key for a legacy request or retry a failed upload.
  Re-key now re-wraps these keys too (Alembic revision `b3c4d5e6f7a8`).

### Security

- Prekey claims are now atomic (`UPDATE ... WHERE claimed_by IS NULL`) and
  protected by unique `(user_id, prekey_id)` constraints, per-target claim
  limits, and `claimed_at`-based cleanup. This prevents duplicate claims and
  prekey-pool draining/downgrade attacks.
- Prekey uploads require a matching `identity_version`, are capped per batch,
  and are written idempotently.
- Handshake-message endpoints now require the caller to be a participant of the
  friend request. When a handshake names prekey ids, the server verifies they
  belong to the recipient and were claimed by the sender.
- Duplicate pending/active friend requests and non-pending accept/reject calls
  return `409`. Removing a friendship cancels the active request so the pair can
  re-add each other.
- `X-Forwarded-For` / `X-Real-IP` are only trusted when
  `TRUST_PROXY_HEADERS=true`, closing a rate-limit bypass.
- Added unique constraints to `crypto_identities` and `friend_secrets`; friend
  secret upserts are now atomic.

### Added

- `handshake_messages.recipient_one_time_prekey_id` for handshake-v2.
- Settings: `TRUST_PROXY_HEADERS`, `PREKEY_CLAIM_LIMIT_PER_TARGET_PER_HOUR`,
  `PREKEY_CLAIM_GLOBAL_LIMIT_PER_TARGET_PER_HOUR`,
  `PREKEY_CLAIMED_RETENTION_DAYS`, `PREKEY_UNCLAIMED_EXPIRY_DAYS`.
- Alembic revision `d2e3f4a5b6c7` with de-duplication before constraints.

## [1.0.0] - 2026-11-13

First stable release.

### Added

- OAuth login (Google, GitHub, Keycloak), passkeys/WebAuthn, and refresh-token
  rotation.
- End-to-end encrypted entries, S3 presigned uploads/downloads, public and
  friends walls, and client-wrapped entry-key sharing.
- Signal-style friend handshake with one-time prekeys, append-only wrapped
  prekey private keys, and safety-code verification in the web client.
- Master-key verifier, challenge/response proof, re-key flow, and wrapped
  identity/friend-secret recovery.
- Admin API for user management, audit log, Telegram webhook management, and S3
  orphan detection/cleanup.
- Localised email/Telegram notifications (`en`, `zh-TW`), login history, and
  per-IP rate limiting.
- Dedicated `AUDIT_HMAC_KEY` so audit logs survive `SECRET_KEY` rotation.
- Optional `TELEGRAM_WEBHOOK_SECRET` validated against
  `X-Telegram-Bot-Api-Secret-Token`.
- Operations, upgrade, security, and API contract documentation.

### Changed

- **All API errors now use the `{"error": {"code", "message"}}` envelope.**
  Handlers that previously returned `{"detail": "..."}` are normalised.
- Production (`ENV=production`) skips the development-only startup
  `create_all`; Alembic is the only schema path.
- Pagination, field limits, error codes, and date semantics are documented as a
  frozen 1.0 API contract.
- Docker images install from the frozen lockfile for reproducible builds.

### Security

- Telegram webhook requests can be authenticated with a shared secret.
- Audit-log signing can use a key independent of `SECRET_KEY`.
- CI release builds are triggered by version tags and run the test gate.

### Known issues

- A forgotten Master Password cannot be recovered; the server has no plaintext
  or Master Key.
- A `friends`-visibility entry created before a friendship and without a
  `Share` record returns 404 to the friend because the server cannot re-wrap
  the master-key-wrapped entry key.
- The rate limiter is in-memory and per-process; use edge rate limiting when
  running multiple workers or replicas.

## [0.1.0] - 2026-06-09

- Initial development release.
