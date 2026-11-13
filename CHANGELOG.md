# Changelog

All notable changes to the backend are documented here. Format follows
[Keep a Changelog](https://keepachangelog.com/) and the project uses semantic
versioning.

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
