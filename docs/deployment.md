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
| Keycloak | `KEYCLOAK_CLIENT_ID`, `KEYCLOAK_CLIENT_SECRET`, `KEYCLOAK_ISSUER_URL`, `KEYCLOAK_REDIRECT_URI` |

Keycloak uses OpenID Connect discovery at
`{KEYCLOAK_ISSUER_URL}/.well-known/openid-configuration`; the provider is only
offered when discovery succeeds.

### Passkey / WebAuthn

| Variable | Default | Notes |
| -------- | ------- | ----- |
| `PASSKEY_RP_ID` | `localhost` | Relying Party ID (registrable domain in production) |
| `PASSKEY_RP_ORIGIN` | `http://localhost:3000` | Must match the browser origin exactly |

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

Notification templates are localised (`en`, `zh-TW`) using each user's
`users.locale`.

### Admin & audit

| Variable | Default | Notes |
| -------- | ------- | ----- |
| `ADMIN_EMAILS` | `""` | Comma-separated list of admin account emails |
| `AUDIT_LOG_PATH` | `""` | Newline-delimited JSON; empty → stderr. The log is HMAC-chained |

## Docker Compose (full stack)

From the repository root (`FUCK/`):

```bash
docker compose up -d
```

Services started: `postgres` (17), `minio` (+ `minio-init` bucket creation),
`server`, `web`. The server container runs `alembic upgrade head` before
uvicorn. Ports: server `8000`, web `3000`, Postgres `5432`, MinIO `9000/9001`.

The compose file uses development credentials. Replace every secret
(`POSTGRES_PASSWORD`, `SECRET_KEY`, `S3_*`, OAuth client secrets) before
exposing the stack.

## Production checklist

- [ ] `DATABASE_URL` uses PostgreSQL (`postgresql+asyncpg://`), not SQLite.
- [ ] `SECRET_KEY` is a fresh ≥32-character random value.
- [ ] `ENV` is `production` (or unset); it must **not** be `test`.
- [ ] `CORS_ORIGINS` lists only your real frontend origins (HTTPS).
- [ ] TLS terminates at a reverse proxy (nginx/Caddy) and `Strict-Transport-Security` is served.
- [ ] `PASSKEY_RP_ID` / `PASSKEY_RP_ORIGIN` match the public domain and scheme.
- [ ] S3 bucket access is private except for presigned URLs; `minio-init`'s
      `mc anonymous set public` is for local dev only.
- [ ] Run `alembic upgrade head` as part of deploy (the compose command does).
- [ ] `REGISTRATION_ENABLED=false` if the instance is invite-only.
- [ ] SMTP and/or Telegram configured if login notifications are desired.
- [ ] `ADMIN_EMAILS` set to real admin accounts.
- [ ] `AUDIT_LOG_PATH` points at persistent storage, or ship stderr to your log
      collector.
- [ ] Reverse proxy forwards `X-Forwarded-For` (used for rate limiting and login
      records) and sets sane body-size limits.
- [ ] Back up Postgres. Encrypted payloads are in S3 — back up the bucket too.

## Operational notes

### Rate limiting

The limiter is **in-memory and per-process**. Running multiple uvicorn workers
or replicas multiplies the effective limit; put a shared limiter (edge/proxy)
in front if you need global enforcement.

### Background cleanup

An hourly task deletes expired challenges, expired/revoked refresh tokens,
expired Telegram link codes, trims login history to 200 rows per user, and drops
claimed prekeys older than 7 days. It runs inside the app process — with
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
