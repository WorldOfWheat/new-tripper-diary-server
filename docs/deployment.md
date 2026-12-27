# Deployment

> 繁體中文：[zh-tw/deployment.md](zh-tw/deployment.md)

> Production setup, environment variables, and operational notes.

## Environment variables

Settings are defined in `app/core/config.py` (pydantic-settings, reads `.env`).
Values below are the defaults unless stated otherwise.

### Runtime

| Variable | Default | Notes |
| -------- | ------- | ----- |
| `ENV` | `development` | `development` / `test` / `production`. `test` mounts `/api/v1/testing/*` and relaxes cookie flags — **never use in production** |
| `DATABASE_URL` | `sqlite+aiosqlite:///./test.db` | Use `postgresql+asyncpg://user:pass@host:5432/db` in production |
| `CORS_ORIGINS` | `http://localhost:3000` | Comma-separated allowed origins |
| `REGISTRATION_ENABLED` | `true` | When `false`, only existing users can log in |
| `TRUST_PROXY_HEADERS` | `false` | Trust `X-Forwarded-For` / `X-Real-IP`; enable only behind a proxy that overwrites them |

### JWT / sessions

| Variable | Default | Notes |
| -------- | ------- | ----- |
| `SECRET_KEY` | — (required) | Must be ≥32 characters; validated at startup |
| `ALGORITHM` | `HS256` | |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | `1440` | 24 hours |
| `REFRESH_TOKEN_EXPIRE_DAYS` | `30` | Rotated on refresh; revoked rows are cleaned up |

### Object storage (S3 / MinIO)

| Variable | Default | Notes |
| -------- | ------- | ----- |
| `S3_ENDPOINT_URL` | — | MinIO: `http://minio:9000`; AWS: leave empty for default endpoint |
| `S3_REGION_NAME` | — | |
| `S3_ACCESS_KEY_ID` | — | |
| `S3_SECRET_ACCESS_KEY` | — | |
| `S3_BUCKET_NAME` | — (required) | |

Presigned URLs are generated locally, so no network call is needed to sign.

### OAuth

| Provider | Variables |
| -------- | --------- |
| Google | `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `GOOGLE_REDIRECT_URI` |
| GitHub | `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET`, `GITHUB_REDIRECT_URI` |
| OIDC (e.g. Keycloak) | `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET`, `OIDC_ISSUER_URL`, `OIDC_REDIRECT_URI` |

The OIDC provider is exposed as `oidc` and uses OpenID Connect discovery at
`{OIDC_ISSUER_URL}/.well-known/openid-configuration`; it is only offered when
discovery succeeds. The legacy `KEYCLOAK_*` environment names are accepted as
aliases for the `OIDC_*` variables.

### Passkey / WebAuthn

| Variable | Default | Notes |
| -------- | ------- | ----- |
| `PASSKEY_RP_ID` | `localhost` | Relying Party ID (registrable domain in production) |
| `PASSKEY_RP_ORIGIN` | `http://localhost:3000` | Must match the browser origin exactly |

Passkeys are also offered the WebAuthn PRF extension for optional Master Key
unlock; no server configuration is needed and authenticators without PRF still
work for login with the master-password fallback.

### Notifications

| Variable | Default | Notes |
| -------- | ------- | ----- |
| `SMTP_HOST` | `""` | Empty disables email |
| `SMTP_PORT` | `587` | |
| `SMTP_USE_TLS` | `true` | |
| `SMTP_USERNAME`, `SMTP_PASSWORD` | `""` | Leave empty for unauthenticated relay |
| `SMTP_FROM_ADDRESS` | `""` | |
| `TELEGRAM_BOT_TOKEN` | `""` | Empty disables Telegram and `/me/telegram/request-link` |
| `TELEGRAM_BOT_USERNAME` | `""` | Without `@` |
| `TELEGRAM_WEBHOOK_SECRET` | `""` | Recommended. Telegram sends this in `X-Telegram-Bot-Api-Secret-Token`; unset disables the check |

Notification templates are localised (`en`, `zh-TW`) using each user's
`users.locale`.

### Admin & audit

| Variable | Default | Notes |
| -------- | ------- | ----- |
| `ADMIN_EMAILS` | `""` | Comma-separated list of admin account emails |
| `AUDIT_LOG_PATH` | `""` | Newline-delimited JSON; empty → stderr. The log is HMAC-chained |
| `AUDIT_HMAC_KEY` | `""` | Dedicated audit HMAC key. Keep it stable across `SECRET_KEY` rotations; empty falls back to a key derived from `SECRET_KEY` |

## Docker Compose (full stack)

From the repository root (`FUCK/`):

```bash
docker compose up -d
```

> **SQLite vs Alembic:** the Alembic chain targets PostgreSQL. The default
> SQLite development database relies on the non-production startup
> `create_all`; do not run `alembic upgrade head` against SQLite. Production
> must use PostgreSQL and run the migrations.

Services started: `postgres` (17), `minio` (+ `minio-init` bucket creation),
`server`, `web`. The server container runs `alembic upgrade head` before
uvicorn. Ports: server `8000`, web `3000`, Postgres `5432`, MinIO `9000/9001`.

The compose file uses development credentials. Replace every secret
(`POSTGRES_PASSWORD`, `SECRET_KEY`, `S3_*`, OAuth client secrets) before
exposing the stack.

## Integration setup

### OAuth providers

Create an OAuth application in each provider's console and use the web app's
`/auth/login` URL as the redirect URI:

| Provider | Redirect URI | Notes |
| -------- | ------------ | ----- |
| Google | `https://diary.example.com/auth/login` | Web application client |
| GitHub | `https://diary.example.com/auth/login` | OAuth App callback |
| OIDC (e.g. Keycloak) | `https://diary.example.com/auth/login` | OIDC client; issuer must expose `/.well-known/openid-configuration`. Set `OIDC_*` (legacy `KEYCLOAK_*` also accepted) |

Set the matching `*_CLIENT_ID`, `*_CLIENT_SECRET`, and `*_REDIRECT_URI` values.
The provider list endpoint only offers providers that are fully configured.

### Telegram bot

1. Create a bot with BotFather and copy its token.
2. Set `TELEGRAM_BOT_TOKEN` and `TELEGRAM_BOT_USERNAME` (without `@`).
3. Optionally set `TELEGRAM_WEBHOOK_SECRET` to a random value.
4. Deploy, sign in as an admin, and call `POST /admin/telegram/set-webhook`
   with the public `https://.../api/v1/telegram/webhook` URL.
5. Send `/link <code>` from the target Telegram account and confirm the
   webhook receives updates (with the secret header when configured).

## Production checklist

- [ ] `DATABASE_URL` uses PostgreSQL (`postgresql+asyncpg://`), not SQLite.
- [ ] `SECRET_KEY` is a fresh ≥32-character random value.
- [ ] `ENV` is explicitly `production`; it must **not** be `test` or unset. Production
      skips the startup `create_all`, so `alembic upgrade head` must run.
- [ ] `CORS_ORIGINS` lists only your real frontend origins (HTTPS).
- [ ] TLS terminates at a reverse proxy (nginx/Caddy) and `Strict-Transport-Security` is served.
- [ ] `PASSKEY_RP_ID` / `PASSKEY_RP_ORIGIN` match the public domain and scheme.
- [ ] S3 bucket access is private except for presigned URLs; `minio-init` sets
      the bucket to private (`mc anonymous set private`).
- [ ] S3 bucket **CORS** allows `PUT`/`GET` from the web origin (required for
      browser presigned uploads/downloads). See [operations.md](operations.md#s3-bucket-cors).
- [ ] Run `alembic upgrade head` as part of deploy (the compose command does).
- [ ] `REGISTRATION_ENABLED=false` if the instance is invite-only.
- [ ] SMTP and/or Telegram configured if login notifications are desired.
- [ ] `TELEGRAM_WEBHOOK_SECRET` set and registered with `setWebhook` (the admin
      endpoint sends it automatically when configured).
- [ ] `ADMIN_EMAILS` set to real admin accounts.
- [ ] `AUDIT_LOG_PATH` points at persistent storage, or ship stderr to your log
      collector. Set a stable `AUDIT_HMAC_KEY`.
- [ ] Reverse proxy overwrites `X-Forwarded-For` / `X-Real-IP`; set
      `TRUST_PROXY_HEADERS=true` only if it does, and configure sane body-size
      limits.
- [ ] Back up Postgres and the S3 bucket together. See the
      [backup and restore runbook](operations.md#backup-and-restore).
- [ ] Read the [0.1.0 → 1.0.0 upgrade guide](upgrading.md) before deploying.

## Operational notes

### Rate limiting

The limiter is **in-memory and per-process**, keyed by client IP + full request
path (the limit value is chosen by path prefix). Running multiple uvicorn
workers or replicas multiplies the effective limit; put a shared limiter
(edge/proxy) in front if you need global enforcement. Set
`TRUST_PROXY_HEADERS=true` only behind a proxy that overwrites forwarding
headers.

### Background cleanup

An hourly task deletes expired challenges, expired/revoked refresh tokens,
expired Telegram link codes, expired pending-handshake keys (TTL), and trims
login history to 200 rows per user. It runs inside the app process — with
multiple replicas each runs its own (the statements are idempotent).

### Health check

`GET /health` returns `{"status": "ok", "version": "<commit>"}`. Use it for
container and load-balancer probes. The version is `GIT_COMMIT` when injected by
CI, otherwise the short git hash, otherwise `unknown`.

### Security headers

The API sets HSTS, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`,
a restrictive CSP, `Referrer-Policy`, `Permissions-Policy`,
`Cross-Origin-Resource-Policy: same-origin`, and
`Cache-Control: no-store, no-cache, must-revalidate`.

### Audit log key rotation

Audit entries are chained with SHA-256 and signed with HMAC-SHA256. Set a
dedicated `AUDIT_HMAC_KEY` and keep it stable: rotating `SECRET_KEY` while the
fallback key is in use makes older entries fail verification. To rotate
`AUDIT_HMAC_KEY` itself, archive and verify the existing log first, then start a
new log file with the new key. See
[operations.md](operations.md#rotating-secrets-and-keys).
