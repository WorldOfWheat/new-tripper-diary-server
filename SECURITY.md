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

## Prekey and handshake hardening

- Prekey uploads require a matching `identity_version` and are written
  idempotently under a unique `(user_id, prekey_id)` constraint.
- Claims use a conditional update (`claimed_by IS NULL`) so concurrent callers
  cannot receive the same prekey. Claimed rows record `claimed_at`.
- Claim counts are limited per `(claimer, target)` and per target per rolling
  hour. This prevents one account from draining another user's prekey pool and
  forcing a weaker legacy handshake.
- Handshake-message reads/writes require the caller to be a participant of the
  friend request. When a handshake names prekey ids, the server checks they
  belong to the recipient and were claimed by the sender.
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

## Operator responsibilities

- Run `ENV=production` and keep `ENV=TEST` out of production.
- Use PostgreSQL, TLS, strong `SECRET_KEY`, and a dedicated stable
  `AUDIT_HMAC_KEY`.
- Keep the S3 bucket private, configure CORS narrowly, and rotate credentials.
- Set `TELEGRAM_WEBHOOK_SECRET` and register it with Telegram.
- Enable `TRUST_PROXY_HEADERS` only behind a proxy that overwrites
  `X-Forwarded-For` / `X-Real-IP`; otherwise leave it off.
- Keep the periodic cleanup task running so claimed/unclaimed prekeys do not
  accumulate, and monitor `prekey_claim_limit` 429s for abuse.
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
