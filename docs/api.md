# API Reference

> 繁體中文：[zh-tw/api.md](zh-tw/api.md)

> Base path: `/api/v1`. Interactive OpenAPI docs are served at `/docs` and
> `/openapi.json` while the server is running.

## Conventions

### Authentication

- Sessions are carried in **httpOnly cookies**: `access_token` (JWT, default
  1440 min) and `refresh_token` (default 30 days). The client does not send an
  `Authorization` header; send the cookies with `credentials: "include"`.
- In production the cookies are `Secure` + `SameSite=Strict`. With `ENV=TEST`
  they are `Secure=false` + `SameSite=Lax` so HTTP localhost tests work.
- Unless marked *public*, every endpoint requires a valid `access_token`.
  Admin endpoints additionally require the caller's email to be listed in
  `ADMIN_EMAILS`.

### Errors

Every error uses one envelope:

```json
{ "error": { "code": "rate_limit_exceeded", "message": "Too many requests. Please try again later." } }
```

Handlers that raise a plain message are normalised to this shape, with a
status-derived code. Validation failures return HTTP 422 with
`code: "validation_error"` and a human-readable `message` (Pydantic prefixes
stripped).

| `code` | Typical status | Meaning |
| ------ | -------------- | ------- |
| `validation_error` | 422 | Request body/query failed validation |
| `bad_request` | 400 | Invalid cursor or otherwise malformed request |
| `unauthorized` | 401 | Missing, invalid, or expired access token |
| `invalid_token` | 401 | Refresh token is malformed, wrong type, or its user no longer exists |
| `token_expired` | 401 | Access token is stale because `token_version` changed (session invalidated) |
| `token_revoked` | 401 | Refresh token was revoked (logout/rotation) |
| `forbidden` | 403 | Authenticated but not allowed (admin or ownership check) |
| `not_found` | 404 | Resource does not exist or is not visible to the caller |
| `invalid_oauth_state` | 403 | OAuth state missing/expired/mismatched |
| `registration_disabled` | 403 | New-user registration is disabled |
| `master_key_not_setup` | 404 | Master-key verifier missing for the account |
| `crypto_identity_not_found` | 404 | No crypto identity uploaded yet |
| `telegram_not_linked` | 404 | Telegram account is not linked |
| `rate_limit_exceeded` | 429 | Per-IP/path limit exceeded |
| `service_unavailable` | 503 | Integration (e.g. Telegram) not configured |
| `internal_error` | 500 | Unexpected server error (details are logged, not returned) |
| `http_error` | other 4xx/5xx | Fallback for a plain HTTPException without a mapped status |

### Pagination and limits

`GET /entries` uses opaque cursor pagination. Pass the previous response's
`next_cursor` as `cursor`; `null` means the end of the list. Do not parse or
construct cursors yourself. Other list endpoints accept `limit` and return up
to that many rows; their `next_cursor` field is currently always `null` and
does not provide stable pagination.

| Endpoint | Default `limit` | Maximum |
| -------- | --------------- | ------- |
| `GET /entries` (cursor) | 20 | 200 |
| `GET /entries/public` | 50 | 200 |
| `GET /entries/friends` | 50 | 200 |
| `GET /shares/incoming` | 20 | 200 |
| `GET /friends/requests/incoming` | 20 | 200 |
| `GET /friends/requests/{id}/handshake-messages` | 50 | 200 |

`GET /entries` also accepts `from`, `to`, `starred`, `tag`, and `sort`
(`occurred_on_desc` by default, or `occurred_on_asc`). `occurred_on` is a date
without a time or timezone; `created_at`/`updated_at` are UTC ISO-8601
timestamps. The API schema does not enforce explicit maximum lengths: the
`title` column holds 1024 characters and tag names hold 50, while ciphertext
fields are unbounded text — set body-size limits at the reverse proxy.

### Cipher envelopes

Encrypted values are transported as:

```json
{
  "ciphertext_b64": "...",
  "alg": "XChaCha20-Poly1305",
  "nonce_b64": "...",
  "aad_b64": "...",
  "version": 1
}
```

The server treats these as opaque strings. It validates shape, never decrypts.

### Rate limits

Sliding window, keyed by client IP **and** full request path (1-minute
windows). The limit is selected by the path prefixes below, but each distinct
request path — including paths that differ only by a `{id}` segment — gets its
own counter.

| Prefix | Limit |
| ------ | ----- |
| `/auth/oauth/providers` | 10 |
| `/auth/oauth/callback`, `/auth/refresh` | 20 |
| `/auth/logout` | 30 |
| `/me/master-key/challenge` | 30 |
| `/me/master-key/verify` | 20 |
| `/me/re-key` | 10 |
| `/me/telegram`, `/me` | 20 / 60 |
| `/telegram` (webhook) | 300 |
| `/admin` | 30 |
| `/entries`, `/objects`, `/friends`, `/identity`, `/shares` | 60 |
| anything else under `/api/v1` | 120 |

`X-Forwarded-For` and `X-Real-IP` are only trusted when
`TRUST_PROXY_HEADERS=true`. Enable it only behind a proxy that overwrites those
headers; otherwise clients can spoof their IP and bypass rate limits.

---

## Health

| Method | Path | Auth | Description |
| ------ | ---- | ---- | ----------- |
| GET | `/health` | public | `{ "status": "ok", "version": "<commit>" }` |

## Auth — `/auth`

| Method | Path | Auth | Description |
| ------ | ---- | ---- | ----------- |
| GET | `/auth/oauth/providers` | public | List configured providers (`google`, `github`, `oidc`) with authorization URLs. `oidc` is included only when its OIDC discovery succeeds |
| POST | `/auth/oauth/callback` | public | Exchange an OAuth code, upsert the user, set auth cookies, record a login |
| POST | `/auth/refresh` | refresh cookie | Rotate the refresh token (old `jti` is revoked) and issue a new access token |
| POST | `/auth/logout` | cookie | Revoke the refresh token and clear auth cookies |

Login notifications (email / Telegram) are sent from the callback and passkey
login paths, rendered in the user's stored `locale`.

## Passkey / WebAuthn — `/auth/passkey`

| Method | Path | Auth | Description |
| ------ | ---- | ---- | ----------- |
| GET | `/auth/passkey/status` | public | `{ "passkey_enabled": bool }` |
| POST | `/auth/passkey/register/begin` | user | Return `challenge_id` + `PublicKeyCredentialCreationOptions` (including `extensions.prf`); replaces older pending registrations for the user |
| POST | `/auth/passkey/register/complete` | user | Accept `{credential, challenge_id?}`; the one-time challenge is consumed on success or failure (legacy clients matched by `clientDataJSON` challenge), verify attestation, store credential |
| POST | `/auth/passkey/login/begin` | public | Return `PublicKeyCredentialRequestOptions` + `challenge_id` |
| POST | `/auth/passkey/login/complete` | public | Verify assertion, set cookies, update sign count; includes `key_envelope` for the credential if present |
| GET | `/auth/passkey/credentials` | user | List the caller's passkeys (each with `has_key_envelope`) |
| PATCH | `/auth/passkey/credentials/{credential_id}` | user | Rename a passkey |
| DELETE | `/auth/passkey/credentials/{credential_id}` | user | Delete a passkey and its key envelope |
| PUT | `/auth/passkey/credentials/{credential_id}/envelope` | user | Upsert the Master Key envelope (`CipherEnvelope`, XChaCha20-Poly1305, version ≥ 2 with AAD) wrapped by this passkey's PRF-derived KEK |
| GET | `/auth/passkey/credentials/{credential_id}/envelope` | user | Fetch the wrapped Master Key envelope for a passkey |

Passkey envelope endpoints only store/return AEAD ciphertext. PRF output and the
derived KEK stay in the browser and are never accepted by the API. Re-key
(`POST /me/re-key`) deletes all passkey key envelopes for the user because they
wrap the old Master Key.

## Profile & crypto identity — `/me`

| Method | Path | Auth | Description |
| ------ | ---- | ---- | ----------- |
| GET | `/me` | user | Profile, onboarding flags, master-key verifier presence |
| GET | `/me/login-history` | user | Recent `login_records` (IP, method, success) |
| GET | `/me/master-key/challenge` | user | Issue a short-lived challenge for master-key proof |
| POST | `/me/master-key/verify` | user | Verify proof of the Master Key |
| POST | `/me/master-key/verifier` | user | Create/update the Argon2id verifier (KDF params, salt, verifier) |
| POST | `/me/re-key` | user | Change Master Key: re-wrap identity, entry keys, friend secrets, and pending-handshake keys in one transaction; deletes passkey key envelopes |
| GET | `/me/crypto-identity` | user | Public identity keys + wrapped private bundle |
| PUT | `/me/crypto-identity` | user | Upsert identity (versioned, public keys plaintext) |
| POST | `/me/telegram/request-link` | user | Create a one-time link code (503 if bot unconfigured) |
| GET | `/me/telegram/status` | user | Link status / chat id |
| POST | `/me/telegram/unlink` | user | Unlink Telegram |

## Identity — `/identity`

| Method | Path | Auth | Description |
| ------ | ---- | ---- | ----------- |
| GET | `/identity/{user_id}` | user | Fetch a user's public identity: `identity_version`, Ed25519 signing key, X25519 agreement key, display name |

There are no prekeys in the interactive handshake design. The client fetches this
record for the other party, then exchanges ephemeral keys through
`/friends/requests/{id}/handshake-messages`.

## Objects / S3 — `/objects`

| Method | Path | Auth | Description |
| ------ | ---- | ---- | ----------- |
| POST | `/objects/presign-upload` | user | Create `object_meta` rows and return presigned `PUT` URLs (`kind`: `text_json` or `image`) |
| POST | `/objects/commit` | user | Mark uploaded objects `committed` for an upload batch |
| POST | `/objects/presign-download` | user | Return presigned `GET` URLs; authorises own objects, public entries, and shares |

Objects are authorised at download time by ownership, public visibility, or an
active share.

## Entries — `/entries`

| Method | Path | Auth | Description |
| ------ | ---- | ---- | ----------- |
| POST | `/entries` | user | Create an entry (metadata + tags + wrapped key + wrapped manifest + object ids) |
| GET | `/entries` | user | List own entries; `from`, `to`, `starred`, `tag`, `sort`, `limit`, `cursor` |
| GET | `/entries/friends` | user | List friends-visible/public entries from friends created after the friendship started |
| GET | `/entries/public` | public | List public entries |
| GET | `/entries/dates` | user | Entry dates for calendar highlighting |
| GET | `/entries/tags` | user | List the caller's tags with usage counts |
| GET | `/entries/share-key/{entry_id}` | user | Return the entry key wrapped for the caller (share recipient) |
| GET | `/entries/{entry_id}` | user | Entry detail (owner, metadata, tags, wrapped key/manifest, object ids) |
| PATCH | `/entries/{entry_id}` | user | Update metadata (`title`, `starred`, `occurred_on`, `visibility`, `tags`); switching to `public` clears the encrypted key/manifest fields |
| PUT | `/entries/{entry_id}/payload` | user | Replace wrapped entry key + manifest + object ids |
| DELETE | `/entries/{entry_id}` | user | Delete an entry |

`visibility` is `private`, `friends`, or `public`. Public entries may omit the
crypto fields; the server stores their payload as-is. Tags are user-scoped
plaintext metadata; updating them bumps `updated_at` so clients can refresh
their local search index. For `friends` entries the owner must have created a
`Share` record (wrapped entry key) for the recipient — the server cannot
re-wrap a master-key-wrapped key.

## Friends — `/friends`

| Method | Path | Auth | Description |
| ------ | ---- | ---- | ----------- |
| POST | `/friends/search` | user | Case-insensitive partial email search (max 10, excludes self) |
| GET | `/friends` | user | List accepted friends |
| POST | `/friends/requests` | user | Create a friend request; may include a Master-Key-wrapped ephemeral private key |
| GET | `/friends/requests/incoming` | user | Pending incoming requests |
| GET | `/friends/requests/outgoing` | user | Pending/active outgoing requests, for cross-device handshake recovery |
| POST | `/friends/requests/{id}/accept` | user | Accept a request, create the friendship |
| POST | `/friends/requests/{id}/reject` | user | Reject a request |
| GET | `/friends/requests/{id}/handshake-messages` | user | Fetch relayed handshake messages (participants only) |
| POST | `/friends/requests/{id}/handshake-messages` | user | Post a handshake message (participants only) |
| GET | `/friends/requests/{id}/ephemeral-key` | user | Fetch the initiator's wrapped pending ephemeral key (initiator only) |
| PUT | `/friends/requests/{id}/ephemeral-key` | user | Upload or replace the wrapped ephemeral key (initiator only; used for legacy/retry) |
| DELETE | `/friends/requests/{id}/ephemeral-key` | user | Delete the wrapped ephemeral key after completing the handshake (initiator only) |
| DELETE | `/friends/{friendship_id}` | user | Remove a friend |

Handshake messages carry `type` (`handshake-v3`),
`sender_identity_version`, `sender_ephemeral_public_key_b64`, an optional wrapped
`payload_cipher` (the responder's reply only), and an Ed25519 `signature_b64`.

- The server relays the cryptographic payload verbatim; it cannot verify the
  transcript signature. Clients must do that.
- A duplicate pending/active request between the same pair returns `409`.
  `accept`/`reject` on a non-pending request also returns `409`.
- `GET`/`POST` handshake-messages require the caller to be the sender or
  recipient; otherwise they return `404` to avoid leaking request existence.
- Clients create the friend request first, wrap the initiator's ephemeral
  private key with the Master Key using AAD bound to the request id and
  recipient, and upload it with `PUT /friends/requests/{id}/ephemeral-key`.
  `POST /friends/requests` still accepts an optional
  `wrapped_ephemeral_private_key` for older clients. The server stores the
  envelope in `pending_handshake_keys` for 30 days so the initiator can complete
  the handshake on another device. It is deleted when the initiator completes
  the handshake, when the recipient rejects the request, when the friendship is
  removed, or when the TTL expires. Only the initiator can fetch it.

## Friend secrets — `/friend-secrets`

| Method | Path | Auth | Description |
| ------ | ---- | ---- | ----------- |
| GET | `/friend-secrets` | user | List wrapped shared secrets keyed by friend user id |
| PUT | `/friend-secrets` | user | Upsert a wrapped shared secret for a friend (204) |
| DELETE | `/friend-secrets/{friend_user_id}` | user | Delete a friend's wrapped secret (204) |

These are the shared secrets wrapped by the owner's Master Key, so they survive
IndexedDB clears and can be restored on a new device. Each wrapped envelope
carries optional `aad_b64` and `version`; v2 envelopes bind the owner and friend
user id through AAD, and the server stores `aad_b64` alongside the ciphertext.

## Shares — `/shares`

| Method | Path | Auth | Description |
| ------ | ---- | ---- | ----------- |
| POST | `/shares` | user | Share an entry: store the entry key wrapped for the recipient (+ optional note) |
| GET | `/shares/incoming` | user | List shares addressed to the caller |

## Admin — `/admin`

Requires an authenticated user whose email is in `ADMIN_EMAILS`.

| Method | Path | Description |
| ------ | ---- | ----------- |
| GET | `/admin/check` | `{ "is_admin": bool }` |
| GET | `/admin/users` | List users (includes passkey counts) |
| DELETE | `/admin/users/{user_id}` | Delete a user and all related rows (including S3 objects) |
| GET | `/admin/users/{user_id}/entries` | List a user's entries |
| GET | `/admin/users/{user_id}/login-records` | Login history for a user |
| DELETE | `/admin/entries/{entry_id}` | Delete a public entry |
| GET | `/admin/audit-log` | Tail the hash-chained audit log (`limit`, `offset`) |
| GET | `/admin/telegram/webhook-status` | Telegram `getWebhookInfo` |
| POST | `/admin/telegram/set-webhook` | Register the Telegram webhook |
| POST | `/admin/telegram/delete-webhook` | Remove the Telegram webhook |
| GET | `/admin/s3-orphans` | Detect committed/expired objects with no referenced entry |
| POST | `/admin/s3-orphans/cleanup` | Delete detected orphans from S3 and the DB |

Admin actions are recorded in the append-only audit log (newline-delimited JSON
with an HMAC chain; `AUDIT_LOG_PATH` or stderr) and can trigger email/Telegram
notifications. When `TELEGRAM_WEBHOOK_SECRET` is set,
`POST /admin/telegram/set-webhook` registers it as Telegram's `secret_token`.

## Telegram — `/telegram`

| Method | Path | Auth | Description |
| ------ | ---- | ---- | ----------- |
| POST | `/telegram/webhook` | public | Telegram update receiver. Handles `/link <code>`. When `TELEGRAM_WEBHOOK_SECRET` is set, requires `X-Telegram-Bot-Api-Secret-Token` (403 otherwise). Returns `{"ok": true}` when the bot is unconfigured |

## Testing — `/testing`

Mounted publicly but **self-guarded**: every handler returns 404 unless
`ENV=TEST`.

| Method | Path | Auth | Description |
| ------ | ---- | ---- | ----------- |
| POST | `/testing/login?email=...` | public* | Create-or-get a user by email and issue real auth cookies |

> Never deploy with `ENV=TEST`. It bypasses OAuth and relaxes cookie flags.
