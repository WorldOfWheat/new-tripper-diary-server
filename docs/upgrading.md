# Upgrading

> Current release: **1.0.0**. This guide covers upgrades from `0.1.0` and
> the rollback procedure. See [operations.md](operations.md) for backups and
> secret rotation.

## Before you start

1. Read [CHANGELOG.md](../CHANGELOG.md) for behaviour changes and known issues.
2. Back up PostgreSQL **and** the S3 bucket together. See
   [backup and restore](operations.md#backup-and-restore).
3. Confirm `ENV=production`. Starting with 1.0.0, production skips the
   development-only `create_all`; Alembic is the only schema path.
4. Set `AUDIT_HMAC_KEY` to a stable random value **before** rotating
   `SECRET_KEY`; otherwise existing audit entries will fail HMAC verification.
5. Configure S3 bucket CORS and `TELEGRAM_WEBHOOK_SECRET` if you have not
   already. See the [production checklist](deployment.md#production-checklist).

## Interactive handshake — prekeys removed (revision `a1b2c3d4e5f6`)

This is a breaking protocol change. Deploy the backend and frontend together.

1. Run `alembic upgrade head`. The revision drops the `prekeys` and
   `prekey_private_keys` tables and the two prekey-id columns on
   `handshake_messages`, and makes the reply payload columns nullable.
2. Remove the `PREKEY_*` environment variables; they are no longer read.
3. Clients must be on the version that uses `handshake-v3`. Existing friendships
   keep their stored shared secrets, but **pending friend requests created before
   the upgrade must be sent again**.
4. `GET /prekeys/identity/{id}`, `/prekeys/claim`, `/me/prekeys*`, and
   `/me/prekey-private-keys*` are gone; use `GET /identity/{id}` instead.

Rollback recreates the prekey tables and columns but cannot restore prekey rows
that were dropped.

## Pending handshake recovery (revision `b3c4d5e6f7a8`)

Adds the `pending_handshake_keys` table. Existing clients keep working; clients
that upload a Master-Key-wrapped ephemeral private key can now finish a pending
handshake on another device. Deploy the backend and web together, then run
`alembic upgrade head`. No re-encryption of existing data is required, and
`/me/re-key` now also re-wraps these rows.

## Prekey/handshake hardening (historical, revision `d2e3f4a5b6c7`)

This upgrade adds the following schema changes:

- `prekeys.claimed_at` and a unique `(user_id, prekey_id)` constraint;
- a composite index on `(user_id, claimed_by)`;
- unique constraints on `crypto_identities.user_id` and
  `friend_secrets (user_id, friend_user_id)`;
- `handshake_messages.recipient_one_time_prekey_id` for handshake-v2.

The migration de-duplicates existing rows before adding the constraints, so it
is safe to run on a database that predates the fix.

```bash
cd tripper-diary-server
uv sync --frozen
alembic upgrade head
```

New configuration (defaults shown):

```dotenv
TRUST_PROXY_HEADERS=false
PREKEY_CLAIM_LIMIT_PER_TARGET_PER_HOUR=20
PREKEY_CLAIM_GLOBAL_LIMIT_PER_TARGET_PER_HOUR=200
PREKEY_CLAIMED_RETENTION_DAYS=7
PREKEY_UNCLAIMED_EXPIRY_DAYS=30
```

- Set `TRUST_PROXY_HEADERS=true` only if the app is behind a proxy that
  overwrites `X-Forwarded-For` / `X-Real-IP`. Before this change those headers
  were always trusted, which allowed rate-limit bypass.
- Deploy the web client together with the backend. New handshakes use
  `handshake-v2`; the backend still accepts `handshake-v1` for older clients.
  After upgrading, users should refresh the web app so both sides use v2.
- No data re-encryption is required. Existing shared secrets and handshakes
  remain valid.

## 0.1.0 → 1.0.0

### Backend

```bash
cd tripper-diary-server
git fetch --tags
git checkout v1.0.0

# Reproduce the release environment
uv sync --frozen

# Apply migrations (the Docker image does this automatically)
alembic upgrade head

# Restart the API
uv run uvicorn app.main:app --host 0.0.0.0 --port 8000
```

The 1.0.0 migration set is additive (tables and nullable columns), so a
database created by 0.1.0 can be upgraded in place. Run `alembic current` and
`alembic heads` to confirm a single head before deploying across replicas.

> Alembic migrations target **PostgreSQL**. The default SQLite development
> database uses the non-production startup `create_all` instead; do not run
> `alembic upgrade head` against SQLite.

### Frontend

```bash
cd tripper-diary-web
git fetch --tags
git checkout v1.0.0
pnpm install --frozen-lockfile
pnpm build
pnpm start
```

Clear the browser cache/service worker if an old bundle keeps running. Users
are not forced to re-create identity keys; the client still reads the legacy
identity format and migrates it on the next authenticated load.

## Behaviour changes in 1.0.0

- **Consistent error envelope.** `HTTPException` details that used to return
  `{"detail": "..."}` now return
  `{"error": {"code": "...", "message": "..."}}`. Update any clients that read
  the old `detail` field. The web client already reads `error.message`.
- **Production schema guard.** `ENV=production` no longer runs
  `Base.metadata.create_all`. If you relied on startup table creation, run
  `alembic upgrade head` explicitly.
- **CSP tightened.** The production frontend drops `unsafe-eval` and keeps
  `wasm-unsafe-eval` for libsodium. A custom CSP that overrides the bundled one
  must allow WebAssembly.
- **Telegram webhook secret.** When `TELEGRAM_WEBHOOK_SECRET` is set, calls
  without the matching header are rejected with 403. Re-register the webhook
  after setting it.
- **Audit HMAC key.** `AUDIT_HMAC_KEY` is now the preferred signing key. The
  fallback to `SECRET_KEY` remains for compatibility.

## Rollback

Application rollback is safe at any time: check out the previous tag and
restart. Database rollback is **not** automatically safe — the 1.0.0 migrations
add structures that the older code ignores, but downgrading drops them and any
data stored in them.

```bash
# Application only
git checkout v0.1.0
uv sync --frozen
# restart the API

# Database (only after taking a fresh backup)
alembic downgrade <previous_revision>
```

If a rollback or failed migration leaves the schema unclear, restore the
pre-upgrade database + bucket pair from backup instead of guessing. Record the
incident and verify `/health` plus one encrypted entry round trip after recovery.

## Post-upgrade verification

- [ ] `GET /health` returns `{"status": "ok", ...}`.
- [ ] OAuth and passkey login both work.
- [ ] Master-key verification succeeds for an existing account.
- [ ] Creating, reading, and deleting an entry works, including S3 upload.
- [ ] Friend handshake and safety-code comparison still work.
- [ ] Admin audit log appends new entries and `verify_chain` passes.
- [ ] Telegram webhook returns `200` with the secret header and `403` without it.
