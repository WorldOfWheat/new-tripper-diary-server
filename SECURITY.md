# Security Policy

## Supported versions

| Version | Supported |
| ------- | --------- |
| 1.0.x   | Yes       |
| < 1.0   | No        |

## Reporting a vulnerability

Do **not** open a public issue for a suspected vulnerability. Report it
privately to the maintainers (for example through a GitHub private security
advisory on the repository) with:

- affected version/commit,
- a reproduction or proof of concept,
- impact and any known preconditions,
- whether the issue is already public.

We aim to acknowledge reports within 3 business days, agree on a disclosure
timeline, and credit reporters unless they ask to stay anonymous. Please give us
a reasonable window to ship a fix before publishing details.

## Security model

The server is **crypto-blind**: it stores ciphertext, wrapped keys, and public
keys. It never receives the Master Key, plaintext diary content, or unwrapped
private keys. See [docs/architecture.md](docs/architecture.md) and the
cryptography design in the companion `tripper-diary-web` repository
(`docs/crypto.md`).

The server can still observe metadata (account identity, entry titles/dates,
object sizes, friendships, login IPs), drop or delay messages, deny service, and
serve a malicious frontend if the web deployment is compromised. Safety-code
comparison is the defence against identity-key substitution during a friend
handshake.

## Handshake hardening

- The interactive handshake (`handshake-v3`) has no prekey pool. Each party
  contributes an ephemeral X25519 key and signs the transcript with its Ed25519
  identity key.
- `GET /identity/{user_id}` returns only public keys; private halves never leave
  the device.
- Handshake-message reads/writes require the caller to be a participant of the
  friend request. The server relays ciphertext verbatim and cannot verify the
  transcript signature, so clients must verify it.
- `X-Forwarded-For` / `X-Real-IP` are only trusted when
  `TRUST_PROXY_HEADERS=true`. Set it only behind a proxy that overwrites those
  headers.

## Known limitations

- A forgotten Master Password cannot be recovered. Losing it means losing
  access to encrypted entries and identity keys.
- A stolen signed-in browser exposes the in-memory Master Key for up to 30
  minutes. Device security and logout are the mitigations; there is no
  server-side remote wipe.
- A `friends`-visibility entry created before the friendship (no `Share`
  record) cannot be re-wrapped by the server and returns 404 to the friend.
- The rate limiter is in-memory and per-process; deploy edge rate limiting for
  global enforcement.
- Entry titles, dates, word counts, visibility, object sizes, and the social
  graph are not encrypted. Treat database access as sensitive.
- The client handshake derives a long-lived per-friend shared secret and does
  not implement a Double Ratchet. A leaked shared secret or Master Key exposes
  past and future shares with that friend.
- Identity substitution by a malicious server is only detectable through
  out-of-band safety-code comparison; there is no key transparency log yet.
- **Passkey PRF unlock envelopes are client-verified.** The server stores only
  AEAD ciphertext wrapped by a KEK derived from WebAuthn PRF output. It cannot
  compute the KEK or verify PRF output truthfulness; AAD binds each envelope to
  the user id and credential id. Losing all passkeys and forgetting the Master
  Password still loses access, and re-keying clears all passkey envelopes.
  Passkeys without PRF support can still log in but fall back to the master
  password.

## Operator responsibilities

- Run `ENV=production` and keep `ENV=TEST` out of production.
- Use PostgreSQL, TLS, strong `SECRET_KEY`, and a dedicated stable
  `AUDIT_HMAC_KEY`.
- Keep the S3 bucket private, configure CORS narrowly, and rotate credentials.
- Set `TELEGRAM_WEBHOOK_SECRET` and register it with Telegram.
- Enable `TRUST_PROXY_HEADERS` only behind a proxy that overwrites
  `X-Forwarded-For` / `X-Real-IP`; otherwise leave it off.
- Keep the periodic cleanup task running for expired challenges and tokens.
- Restrict `ADMIN_EMAILS`, protect the audit log, and back up the database and
  bucket together.
- Patch dependencies promptly; the backend and frontend ship lockfiles.

## Out of scope

- Attacks requiring a compromised user device or malicious browser extension.
- Denial of service, spam, and resource exhaustion without a confidentiality or
  integrity impact.
- Vulnerabilities in third-party OAuth providers, S3 providers, or Telegram.
- Reports that only demonstrate missing security headers without a concrete
  exploit path.
