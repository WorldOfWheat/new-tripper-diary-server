# Server Architecture

> 繁體中文：[zh-tw/architecture.md](zh-tw/architecture.md)

> How the Tripper Diary backend is put together. See the [README](../README.md)
> for setup and the [API reference](api.md) for endpoints.

## Overview

The backend is a stateless FastAPI application. It is intentionally **crypto-blind**:
every field that could reveal diary content, identity private keys, prekeys,
shared secrets, or entry keys reaches the server already encrypted by the client.
The server stores envelopes (ciphertext + algorithm + nonce + optional AAD +
version) and never holds the Master Key.

What the server *does* know: account identity (OAuth subject, email, display
name), entry metadata (title, date, visibility, word count, starred flag),
object metadata (size, content type, checksum), social graph (friendships,
requests), and audit/login history. Titles and dates are metadata, not payload.

## Request life cycle

```
client ─▶ CORS ─▶ SecurityHeaders ─▶ RateLimit ─▶ RequestLog ─▶ FastAPI router
                                                                   │
                                            Depends(get_db) / Depends(get_current_user)
                                                                   │
                                                              SQLAlchemy (async)
                                                                   │
                                                      PostgreSQL / SQLite   S3 / MinIO
```

Middleware ordering (outermost first). Starlette inserts each new middleware at
the front, so the **last** `add_middleware` call is the outermost layer:

| Order | Middleware | Responsibility |
| ----- | ---------- | -------------- |
| 1 | `CORSMiddleware` | Credentialed CORS against `CORS_ORIGINS`; answers preflight |
| 2 | `SecurityHeadersMiddleware` | HSTS, CSP, `X-Frame-Options`, `nosniff`, `Cache-Control: no-store`, … |
| 3 | `RateLimitMiddleware` | In-memory sliding-window limits per client IP + path prefix |
| 4 | `RequestLogMiddleware` | Structured request/response logging |
| — | Router / handlers | Auth, business logic, DB, presigning |

Global exception handlers normalise every error into the same envelope:

```json
{ "error": { "code": "validation_error", "message": "human readable" } }
```

`RequestValidationError` is converted from FastAPI's default 422 list shape into
this envelope, stripping Pydantic's `"Value error, "` prefixes. Plain-string
`HTTPException` details are wrapped with a status-derived code; domain handlers
that raise an explicit `{"error": {...}}` dict keep their code.

## Application lifespan

`app/main.py` defines an `asynccontextmanager` lifespan:

1. `perform_startup_checks()` — logs commit hash and which integrations
   (OAuth providers, S3, SMTP, Telegram, Keycloak) are configured.
2. `Base.metadata.create_all` — development convenience only. It is skipped
   when `ENV=production`; production schema changes go through **Alembic**, and
   the Docker command runs `alembic upgrade head` before uvicorn.
3. Starts `run_periodic_cleanup()` as a background asyncio task (hourly).
4. On shutdown, cancels the cleanup task.

The cleanup task deletes expired `master_key_challenges`, expired/revoked
`refresh_tokens`, expired `telegram_link_codes`, trims `login_records` to the
most recent 200 per user, drops claimed prekeys after
`PREKEY_CLAIMED_RETENTION_DAYS`, and drops never-claimed prekeys after
`PREKEY_UNCLAIMED_EXPIRY_DAYS`.

## Layers

| Path | Role |
| ---- | ---- |
| `app/main.py` | App factory, middleware stack, router registration, `/health` |
| `app/api/` | One router per domain (see [api.md](api.md)) |
| `app/core/` | Config, security, cookies, S3, email, i18n, rate limiting, logging, audit, cleanup, startup checks, error handlers |
| `app/db/` | Async engine + session dependency (`get_db`) |
| `app/models/` | SQLAlchemy 2.0 ORM models |
| `app/schemas/` | Pydantic request/response models |
| `alembic/` | Database migrations |
| `tests/` | pytest suite (in-memory SQLite) |
| `scripts/` | Seed/utility scripts |

## Data model

Core relationships (simplified; encrypted payload objects are linked by the
plaintext object ids stored on `entries`):

```mermaid
erDiagram
    users ||--o{ oauth_accounts : "links"
    users ||--o{ passkey_credentials : "owns"
    users ||--o{ refresh_tokens : "issues"
    users ||--o{ login_records : "produces"
    users ||--o{ crypto_identities : "publishes"
    users ||--o{ prekeys : "uploads"
    users ||--o{ friend_secrets : "wraps"
    users ||--o{ entries : "owns"
    users ||--o{ friend_requests : "sends/receives"
    users ||--o{ friendships : "participates"
    entries ||--o{ shares : "shared as"
    friend_requests ||--o{ handshake_messages : "relays"
```

### Accounts & authentication

| Table | Purpose |
| ----- | ------- |
| `users` | Account, display name, avatar, `token_version`, `telegram_chat_id`, `locale` (`en` / `zh-TW`) |
| `oauth_accounts` | `(provider, sub) → user` mapping for Google / GitHub / Keycloak |
| `passkey_credentials` | WebAuthn credential id, public key, sign counter, display name |
| `refresh_tokens` | Refresh JWT `jti`, expiry, revocation timestamp |
| `login_records` | IP + auth method + success flag (drives login history & notifications) |
| `master_key_verifiers` | Argon2id KDF params, salt, verifier (never the Master Key) |
| `master_key_challenges` | Short-lived challenges for master-key verification |
| `telegram_link_codes` | One-time codes for `/link <code>` |

### Cryptography (ciphertext only)

| Table | Purpose |
| ----- | ------- |
| `crypto_identities` | `identity_version`, plaintext Ed25519/X25519 **public** keys, and the master-key-wrapped private-key bundle |
| `prekeys` | Public one-time prekey + signature, `claimed_by`, `claimed_at`; unique `(user_id, prekey_id)` |
| `prekey_private_keys` | Append-only, individually wrapped prekey private keys (unique per `user_id, prekey_id`) |
| `friend_secrets` | Shared secrets wrapped by the owner's Master Key (survive IndexedDB clears) |

### Entries, objects & sharing

| Table | Purpose |
| ----- | ------- |
| `entries` | Metadata + wrapped entry key + wrapped payload manifest. Crypto columns nullable so public entries can be plaintext |
| `object_meta` | S3 object metadata: kind, content type, size, SHA-256, `presigned`/`committed` |
| `shares` | Entry key wrapped for a recipient, optional wrapped note, revocation timestamp |

### Social graph & handshake

| Table | Purpose |
| ----- | ------- |
| `friend_requests` | `pending` / `active` / `rejected` / `cancelled` |
| `handshake_messages` | Relayed handshake payload (`handshake-v1`/`handshake-v2`, ephemeral public key, wrapped payload, signature, signed-prekey id, optional one-time-prekey id) |
| `friendships` | Accepted pair (`user1_id`, `user2_id`) |

## Encryption model in one paragraph

The client derives a **Master Key** from the user's master password with
Argon2id and uses it to wrap all private keys (Ed25519 signing, X25519 key
agreement, prekey private keys). Public keys and wrapped private bundles are
stored server-side. Each diary entry gets a random symmetric **entry key**, which
wraps the payload; the entry key itself is wrapped by the Master Key (for the
owner) or by a per-friend shared secret (for shares). Friend handshakes are
X3DH-style: the sender claims a signed-prekey slot and an optional one-time
prekey slot, verifies both Ed25519 prekey signatures, performs DH, signs a full
transcript (identities, prekey ids, ephemeral key, payload cipher) with its
Ed25519 identity key, and relays ciphertext through the server. The KDF is
domain-separated (`F`) and binds both identities and prekey ids. Safety codes are
derived client-side from both identity keys and the shared secret.

The current client keeps a long-lived per-friend shared secret and does not
implement a Double Ratchet; a leaked shared secret or Master Key exposes past
and future shares with that friend. That limitation is documented in the web
crypto design.

Because the server only relays ciphertext, a malicious server is limited to
denial of service, metadata analysis, and key substitution — the latter is what
prekey-signature verification and safety-code comparison detect.

## Configuration

All settings live in `app/core/config.py` (pydantic-settings) and are read from
the environment / `.env`. `SECRET_KEY` must be ≥32 characters; `S3_BUCKET_NAME`
is required. `ENV=test` is special: it mounts `/api/v1/testing/*` and relaxes
cookie flags (`Secure` off, `SameSite=Lax`) so HTTP integration tests work.
Never run with `ENV=TEST` in production.

See [deployment.md](deployment.md) for the full environment variable reference.
