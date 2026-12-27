# Testing

> 繁體中文：[zh-tw/testing.md](zh-tw/testing.md)

> The suite runs on in-memory SQLite with no external services — no Postgres,
> no S3, no OAuth provider, no SMTP, no Telegram. Tests call the app in-process
> through `httpx.ASGITransport`.

## Quick start

```bash
./test.sh
```

`test.sh` exports dummy values for the settings that `app/core/config.py`
requires, then runs pytest with `--cov=app --cov-report=term-missing`. Each dummy
variable is only applied when not already set, so a real `.env` or shell export
always wins.

## Options

| Command | Effect |
| ------- | ------ |
| `./test.sh` | Tests + terminal coverage summary |
| `./test.sh --html` | Also write `htmlcov/index.html` |
| `./test.sh --xml` | Also write `coverage.xml` (for CI) |
| `./test.sh --no-cov` | Plain pytest, no coverage overhead |
| `./test.sh -k entries` | Extra args are forwarded to pytest |

## Dummy environment

| Variable | Why it is needed |
| -------- | ---------------- |
| `SECRET_KEY` | Required, no default; must be ≥32 characters |
| `S3_BUCKET_NAME` | Required, no default |
| `S3_ENDPOINT_URL` | Non-empty credentials needed for presigned-URL signing |
| `S3_REGION_NAME` | ″ |
| `S3_ACCESS_KEY_ID` | ″ (signing is local — no network call is made) |
| `S3_SECRET_ACCESS_KEY` | ″ |
| `TELEGRAM_BOT_TOKEN` | `/me/telegram/request-link` returns 503 without it |
| `TELEGRAM_BOT_USERNAME` | ″ |
| `AUDIT_LOG_PATH` | Empty overrides `.env` so tests never write the operator audit log |

## Layout

| File | Covers |
| ---- | ------ |
| `tests/conftest.py` | Engine/session fixtures, in-process client, users, auth cookies, OAuth mocks |
| `tests/test_auth*.py` | OAuth providers/callbacks (Google, GitHub, OIDC), refresh rotation, logout |
| `tests/test_passkey.py` | WebAuthn registration/login, one-time registration challenge (`challenge_id`, stale cleanup, legacy clientDataJSON matching), credential list/rename/delete, PRF envelope CRUD/ownership/validation, login `key_envelope`, re-key cleanup |
| `tests/test_me*.py` | Profile, master-key verify/verifier/change, re-key, login history, Telegram link |
| `tests/test_deps.py` | Token parsing, IP resolution, auth dependency edge cases |
| `tests/test_friends_and_shares.py` | Identity lookup, `handshake-v3` relay, friend accept, entry sharing |
| `tests/test_entries*.py` | CRUD, cursor pagination, filters, dates, public/friends listings, share keys |
| `tests/test_objects*.py` | Presign upload/commit/download, authorization matrix |
| `tests/test_friends*.py` | Search, requests, handshake, safety codes, signatures |
| `tests/test_entry_tags.py` | Tag normalization/dedupe, per-user tag listing, tag filtering, orphan-tag cleanup |
| `tests/test_database.py` | `get_db` async session dependency |
| `tests/test_friend_secrets.py` | Wrapped shared-secret CRUD |
| `tests/test_pending_handshake_keys.py` | Wrapped `EK_A` upload, outgoing list, completion/reject/expiry deletion, re-key |
| `tests/test_shares.py` | Share creation and incoming listing |
| `tests/test_admin.py` | User deletion cascade, audit log, Telegram webhook admin, S3 orphans |
| `tests/test_audit_logger.py` | Hash chain, HMAC verification, tailing |
| `tests/test_email.py` | Login/admin/failed-login notifications in `en` and `zh-TW` |
| `tests/test_telegram_bot.py` | Webhook commands, `/link` flow |
| `tests/test_cleanup.py` | Expired-record cleanup and periodic loop |
| `tests/test_testing_router.py` | `/testing/*` is 404 outside `ENV=TEST` |

## Fixtures at a glance

- `client` — `httpx.AsyncClient` with `ASGITransport(app=app)`.
- `db_session` — async SQLAlchemy session against in-memory SQLite.
- `test_user` — a committed `User`.
- `auth_cookies` — `{"access_token": ...}` for `test_user`; the API reads JWTs
  from cookies, not headers.
- `admin_cookies`, `normal_cookies` — admin/non-admin variants used by
  `test_admin.py`.

## Running pytest directly

```bash
uv run pytest -q
uv run pytest --cov=app --cov-report=term-missing
```

You can also call the venv binary directly (`./.venv/bin/pytest`) if `uv`
cannot reach its cache directory.

## CI

`.github/workflows/tests.yml` runs the same suite on every push/PR with the
identical dummy environment variables. A second job, `migrations`, starts a
PostgreSQL 17 service and runs `alembic upgrade head` plus `alembic current` to
verify the production migration path. `release.yml` runs the test suite on
version tags before publishing a GitHub release.

## Adding tests

1. Put API tests in a `test_<domain>*.py` under `tests/`.
2. Use the `client` / `auth_cookies` fixtures instead of building tokens by hand.
3. For crypto features, assert what the *server* can guarantee: ciphertext is
   relayed byte-for-byte, authorization boundaries hold, and tampering is
   rejected — not that plaintext is recoverable.
4. Run `./test.sh -k your_new_test` while iterating, then the full suite.
