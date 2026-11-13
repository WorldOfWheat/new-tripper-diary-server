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
