# Operations Runbook

> Production operations for the Tripper Diary backend. For first-time setup see
> [deployment.md](deployment.md); for the 1.0.0 upgrade see
> [upgrading.md](upgrading.md).

## S3 bucket CORS

The browser uploads and downloads objects directly with presigned URLs, so the
bucket must allow cross-origin `PUT` and `GET` from the web origin. A minimal
CORS configuration:

```json
[
  {
    "AllowedOrigins": ["https://diary.example.com"],
    "AllowedMethods": ["GET", "PUT", "HEAD"],
    "AllowedHeaders": ["*"],
    "ExposeHeaders": ["ETag"],
    "MaxAgeSeconds": 3000
  }
]
```

Keep `AllowedOrigins` to the exact production origin. For MinIO, apply the same
rules with `mc cors set` (or the console) instead of the AWS console. Without
this, uploads fail with a browser CORS error even though the presigned URL is
valid.

## Backup and restore

PostgreSQL holds metadata, wrapped keys, and the social graph; S3 holds the
encrypted payloads. **Back them up as a pair** — a database without the matching
bucket cannot restore entries, and a bucket without the database has no keys or
ownership records.

### Backup

```bash
# Database (daily; keep at least 14 days)
pg_dump --format=custom --no-owner \
  "postgresql://tripper:***@db:5432/tripper_diary" \
  > backup/tripper-$(date +%F).dump

# Objects (versioned bucket preferred)
mc mirror --overwrite myminio/tripper-diary backup/s3/tripper-diary

# Audit log (if AUDIT_LOG_PATH is a file)
cp /var/log/tripper/audit.ndjson backup/audit-$(date +%F).ndjson
```

Encrypt backups at rest and store them in a separate account/project. The
encrypted objects are useless without the database's wrapped keys, but the
metadata is still sensitive.

### Restore

1. Stop the server so no writes occur.
2. Restore the database into an empty database.
3. Restore the bucket (or point the server at the restored bucket).
4. Run `alembic upgrade head` and start the server.
5. Verify `/health`, then sign in and decrypt one entry end-to-end.

```bash
pg_restore --clean --if-exists --no-owner \
  --dbname "postgresql://tripper:***@db:5432/tripper_diary" \
  backup/tripper-2026-11-13.dump
```

Record the restore time and the backup timestamp in the incident log. Test a
restore into a staging environment at least once per release cycle.

## Rotating secrets and keys

| Secret | Effect of rotation | Procedure |
| ------ | ------------------ | --------- |
| `SECRET_KEY` | Invalidates all access/refresh JWTs; users must sign in again. If `AUDIT_HMAC_KEY` is unset, old audit entries also fail HMAC verification. | Set `AUDIT_HMAC_KEY` first (below), then deploy the new `SECRET_KEY`. Expect a global re-login. |
| `AUDIT_HMAC_KEY` | New audit entries use the new key; old entries keep their old signature. | Verify and archive the current log, start a fresh `AUDIT_LOG_PATH`, then deploy the new key. |
| `S3_ACCESS_KEY_ID` / `S3_SECRET_ACCESS_KEY` | Presigned URLs still work; new URLs use the new credentials. | Rotate in the object store, update the environment, restart. |
| OAuth client secrets | Existing sessions survive; new OAuth logins fail until updated. | Rotate in the provider console and update the environment. |
| `TELEGRAM_BOT_TOKEN` | Bot API calls fail until updated. | Revoke via BotFather, update the token, re-register the webhook. |
| `TELEGRAM_WEBHOOK_SECRET` | Telegram requests without the new token are rejected with 403. | Update the environment, then call `POST /admin/telegram/set-webhook` so Telegram stores the new `secret_token`. |

Master Keys are client-side and cannot be rotated by operators. A user who
changes their master password triggers the client-side re-key flow; the server
only swaps the wrapped blobs atomically. Optional passkey unlock envelopes
(`passkey_key_envelopes`) are also ciphertext: operators cannot decrypt them,
they are covered by database backups, and they are deleted on re-key and when
their passkey credential is removed.

## Monitoring and alerting

At minimum, alert on:

- `GET /health` failing or returning non-200 for more than two probes.
- HTTP 5xx rate above baseline, and any sustained 429 spike (possible attack or
  a misconfigured client).
- Periodic cleanup failures (`Periodic cleanup failed` in logs).
- Audit-log write failures or a broken HMAC chain.
- S3 orphan count growth (`GET /admin/s3-orphans`).
- Database connection pool exhaustion and disk usage.
- Backup job failure or missing daily backup.

The app emits structured request logs and audit logs but no Prometheus metrics.
Scrape the reverse proxy/container runtime for latency and error counts, or add
a metrics exporter before scaling beyond a single instance.

## Rate limiting behind a proxy

The limiter is in-memory and keyed by client IP + full request path (the limit
value is selected by path prefix). Forwarding headers are only trusted when
`TRUST_PROXY_HEADERS=true`, so enable it only behind a proxy that overwrites
`X-Forwarded-For` / `X-Real-IP`; otherwise clients can spoof the header. With
multiple workers or replicas, enforce global limits at the edge (nginx
`limit_req`, Cloudflare, or an API gateway).

## Data lifecycle and deletion

- Deleting a user through `DELETE /admin/users/{user_id}` removes the user row
  and related database rows, and deletes referenced S3 objects.
- Backups retain deleted data until they expire. Document this in the privacy
  notice and honour deletion requests against backups where legally required.
- The web client can export all entries as a ZIP. That archive is **plaintext**;
  users must protect it. Do not enable automatic export to shared storage.
- Login records are trimmed to the most recent 200 per user; audit logs follow
  the retention policy of `AUDIT_LOG_PATH`.

## Disaster recovery

1. Declare an incident and freeze deploys.
2. Restore the most recent verified database + bucket pair in an isolated
   environment.
3. Rotate `SECRET_KEY`, S3 credentials, OAuth secrets, and the Telegram token
   if compromise is suspected.
4. Validate audit-log integrity before accepting new writes.
5. Reopen traffic, then write a post-incident review with timeline, impact, and
   follow-up actions.

## Related documents

- [deployment.md](deployment.md) — environment variables and production checklist
- [upgrading.md](upgrading.md) — version upgrades and rollback
- [../SECURITY.md](../SECURITY.md) — reporting and security boundaries
