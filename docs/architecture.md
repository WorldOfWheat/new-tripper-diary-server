# Server Architecture

> 繁體中文：[zh-tw/architecture.md](zh-tw/architecture.md)

> How the Tripper Diary backend is put together. See the [README](../README.md)
> for setup and the [API reference](api.md) for endpoints.

## Overview

The backend is a stateless FastAPI application. It is intentionally **crypto-blind**:
every field that could reveal diary content, identity private keys, shared
secrets, or entry keys reaches the server already encrypted by the client.
The server stores envelopes (ciphertext + algorithm + nonce + AAD + version) and
never holds the Master Key. New client envelopes are `version: 2` and bind
contextual identifiers through AAD; the server persists and relays `aad_b64`
without interpreting it, while legacy `version: 1` envelopes remain readable.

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
| 3 | `RateLimitMiddleware` | In-memory sliding-window limits keyed by client IP + full request path (limit selected by path prefix) |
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
   (OAuth providers including OIDC, S3, SMTP, Telegram) are configured.
2. `Base.metadata.create_all` — development convenience only. It is skipped
   when `ENV=production`; production schema changes go through **Alembic**, and
   the Docker command runs `alembic upgrade head` before uvicorn.
3. Starts `run_periodic_cleanup()` as a background asyncio task (hourly).
4. On shutdown, cancels the cleanup task.

The cleanup task deletes expired `master_key_challenges`, expired/revoked
`refresh_tokens`, expired `telegram_link_codes`, expired
`pending_handshake_keys` (TTL), and trims `login_records` to the most recent 200
per user.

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
    passkey_credentials ||--o| passkey_key_envelopes : "wraps master key"
    users ||--o{ refresh_tokens : "issues"
    users ||--o{ login_records : "produces"
    users ||--o{ crypto_identities : "publishes"
    users ||--o{ friend_secrets : "wraps"
    users ||--o{ entries : "owns"
    users ||--o{ friend_requests : "sends/receives"
    users ||--o{ friendships : "participates"
    users ||--o{ tags : "owns"
    entries }o--o{ tags : "entry_tags"
    friend_requests ||--o{ handshake_messages : "relays"
    friend_requests ||--o| pending_handshake_keys : "wrapped ephemeral key"
```

### Accounts & authentication

| Table | Purpose |
| ----- | ------- |
| `users` | Account, display name, avatar, `token_version`, `telegram_chat_id`, `locale` (`en` / `zh-TW`) |
| `oauth_accounts` | `(provider, sub) → user` mapping for Google / GitHub / OIDC (e.g. Keycloak) |
| `passkey_credentials` | WebAuthn credential id, public key, sign counter, display name |
| `passkey_key_envelopes` | Per-credential XChaCha20-Poly1305 envelope wrapping the Master Key with a WebAuthn PRF-derived KEK (AAD bound to user + credential; ciphertext only) |
| `recovery_key_envelopes` | Single per-user XChaCha20-Poly1305 envelope wrapping the Master Key with an Argon2id recovery-passphrase-derived KEK (AAD bound to user + version; ciphertext + KDF params only) |
| `refresh_tokens` | Refresh JWT `jti`, expiry, revocation timestamp |
| `login_records` | IP + auth method + success flag (drives login history & notifications) |
| `master_key_verifiers` | Argon2id KDF params, salt, verifier (never the Master Key) |
| `master_key_challenges` | Short-lived challenges for master-key verification |
| `telegram_link_codes` | One-time codes for `/link <code>` |

### Cryptography (ciphertext only)

| Table | Purpose |
| ----- | ------- |
| `crypto_identities` | `identity_version`, plaintext Ed25519/X25519 **public** keys, and the master-key-wrapped private-key bundle |
| `friend_secrets` | Shared secrets wrapped by the owner's Master Key (survive IndexedDB clears) |

### Entries, objects & sharing

| Table | Purpose |
| ----- | ------- |
| `entries` | Metadata + wrapped entry key + wrapped payload manifest. Crypto columns nullable so public entries can be plaintext |
| `tags` / `entry_tags` | User-scoped plaintext tag names (normalized/casefolded) and their entry associations |
| `object_meta` | S3 object metadata: kind, content type, size, SHA-256, `presigned`/`committed` |
| `shares` | Entry key wrapped for a recipient, optional wrapped note, revocation timestamp |

### Social graph & handshake

| Table | Purpose |
| ----- | ------- |
| `friend_requests` | `pending` / `active` / `rejected` / `cancelled` |
| `handshake_messages` | Relayed handshake payload (`handshake-v3`: sender identity version, ephemeral public key, optional wrapped reply payload, signature) |
| `pending_handshake_keys` | Initiator's ephemeral private key wrapped by the Master Key, for cross-device handshake recovery; deleted on completion/reject/TTL |
| `friendships` | Accepted pair (`user1_id`, `user2_id`) |

## Encryption model in one paragraph

The client derives a **Master Key** from the user's master password with
Argon2id and uses it to wrap all private keys (Ed25519 signing, X25519 key
agreement). Public keys and wrapped private bundles are stored server-side. Each
diary entry gets a random symmetric **entry key**, which wraps the payload; the
entry key itself is wrapped by the Master Key (for the owner) or by a per-friend
shared secret (for shares). Friend handshakes are interactive (`handshake-v3`):
the initiator sends an ephemeral key and a signed transcript, the responder
verifies it, replies with its own ephemeral key, derives a triple-DH shared
secret, and signs the response transcript. There are no prekeys. The KDF is
domain-separated and binds both identities and both ephemeral keys. The initiator
may upload its ephemeral private key wrapped by the Master Key so a pending
handshake can be completed on another device; the server only sees ciphertext.
Safety codes are derived client-side from both identity keys and the shared
secret.

The current client keeps a long-lived per-friend shared secret and does not
implement a Double Ratchet; a leaked shared secret or Master Key exposes past
and future shares with that friend. That limitation is documented in the web
crypto design.

Because the server only relays ciphertext, a malicious server is limited to
denial of service, metadata analysis, and key substitution — the latter is what
handshake signature verification and safety-code comparison detect.

## Configuration

All settings live in `app/core/config.py` (pydantic-settings) and are read from
the environment / `.env`. `SECRET_KEY` must be ≥32 characters; `S3_BUCKET_NAME`
is required. `ENV=test` is special: it mounts `/api/v1/testing/*` and relaxes
cookie flags (`Secure` off, `SameSite=Lax`) so HTTP integration tests work.
Never run with `ENV=TEST` in production.

See [deployment.md](deployment.md) for the full environment variable reference.
