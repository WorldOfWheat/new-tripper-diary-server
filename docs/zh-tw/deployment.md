# 部署

> English: [deployment.md](../deployment.md)

> 正式環境設定、環境變數與維運注意事項。

## 環境變數

設定定義在 `app/core/config.py`（pydantic-settings，會讀取 `.env`）。以下為預設值
（另有標示者除外）。

### 執行環境

| 變數 | 預設 | 說明 |
| ---- | ---- | ---- |
| `ENV` | `development` | `development` / `test` / `production`。`test` 會掛載 `/api/v1/testing/*` 並放寬 cookie 旗標——**正式環境絕不可使用** |
| `DATABASE_URL` | `sqlite+aiosqlite:///./test.db` | 正式環境請用 `postgresql+asyncpg://user:pass@host:5432/db` |
| `CORS_ORIGINS` | `http://localhost:3000` | 逗號分隔的允許來源 |
| `REGISTRATION_ENABLED` | `true` | 設為 `false` 時只有既有使用者能登入 |

### JWT / session

| 變數 | 預設 | 說明 |
| ---- | ---- | ---- |
| `SECRET_KEY` | —（必填） | 至少 32 字元；啟動時驗證 |
| `ALGORITHM` | `HS256` | |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | `1440` | 24 小時 |
| `REFRESH_TOKEN_EXPIRE_DAYS` | `30` | refresh 時輪換；撤銷的資料會被清理 |

### 物件儲存（S3 / MinIO）

| 變數 | 預設 | 說明 |
| ---- | ---- | ---- |
| `S3_ENDPOINT_URL` | — | MinIO：`http://minio:9000`；AWS：留空使用預設端點 |
| `S3_REGION_NAME` | — | |
| `S3_ACCESS_KEY_ID` | — | |
| `S3_SECRET_ACCESS_KEY` | — | |
| `S3_BUCKET_NAME` | —（必填） | |

Presigned URL 在本機產生，簽章不需要網路請求。

### OAuth

| Provider | 變數 |
| -------- | ---- |
| Google | `GOOGLE_CLIENT_ID`、`GOOGLE_CLIENT_SECRET`、`GOOGLE_REDIRECT_URI` |
| GitHub | `GITHUB_CLIENT_ID`、`GITHUB_CLIENT_SECRET`、`GITHUB_REDIRECT_URI` |
| Keycloak | `KEYCLOAK_CLIENT_ID`、`KEYCLOAK_CLIENT_SECRET`、`KEYCLOAK_ISSUER_URL`、`KEYCLOAK_REDIRECT_URI` |

Keycloak 使用 OpenID Connect discovery：
`{KEYCLOAK_ISSUER_URL}/.well-known/openid-configuration`；只有 discovery 成功時
才會提供該 provider。

### Passkey / WebAuthn

| 變數 | 預設 | 說明 |
| ---- | ---- | ---- |
| `PASSKEY_RP_ID` | `localhost` | Relying Party ID（正式環境為可註冊網域） |
| `PASSKEY_RP_ORIGIN` | `http://localhost:3000` | 必須與瀏覽器 origin 完全一致 |

### 通知

| 變數 | 預設 | 說明 |
| ---- | ---- | ---- |
| `SMTP_HOST` | `""` | 留空停用 email |
| `SMTP_PORT` | `587` | |
| `SMTP_USE_TLS` | `true` | |
| `SMTP_USERNAME`、`SMTP_PASSWORD` | `""` | 留空表示不認證的 relay |
| `SMTP_FROM_ADDRESS` | `""` | |
| `TELEGRAM_BOT_TOKEN` | `""` | 留空停用 Telegram 與 `/me/telegram/request-link` |
| `TELEGRAM_BOT_USERNAME` | `""` | 不含 `@` |

通知模板會依使用者的 `users.locale` 本地化（`en`、`zh-TW`）。

### 管理與審計

| 變數 | 預設 | 說明 |
| ---- | ---- | ---- |
| `ADMIN_EMAILS` | `""` | 逗號分隔的管理者 email |
| `AUDIT_LOG_PATH` | `""` | Newline-delimited JSON；留空寫到 stderr。日誌有 HMAC chain |

## Docker Compose（完整堆疊）

在專案根目錄（`FUCK/`）：

```bash
docker compose up -d
```

啟動的服務：`postgres`（17）、`minio`（含 `minio-init` 建立 bucket）、`server`、
`web`。server 容器會在 uvicorn 前執行 `alembic upgrade head`。連接埠：server
`8000`、web `3000`、Postgres `5432`、MinIO `9000/9001`。

compose 檔使用開發用憑證。對外開放前請更換所有密鑰（`POSTGRES_PASSWORD`、
`SECRET_KEY`、`S3_*`、OAuth client secret）。

## 正式環境檢查清單

- [ ] `DATABASE_URL` 使用 PostgreSQL（`postgresql+asyncpg://`），不是 SQLite。
- [ ] `SECRET_KEY` 是全新的 ≥32 字元隨機值。
- [ ] `ENV` 為 `production`（或未設定）；**不可**為 `test`。
- [ ] `CORS_ORIGINS` 只列出真實前端來源（HTTPS）。
- [ ] TLS 在反向代理（nginx/Caddy）終結，並送出 `Strict-Transport-Security`。
- [ ] `PASSKEY_RP_ID` / `PASSKEY_RP_ORIGIN` 與公開網域、scheme 相符。
- [ ] S3 bucket 除 presigned URL 外不公開；`minio-init` 的
      `mc anonymous set public` 僅供本機開發。
- [ ] 部署時執行 `alembic upgrade head`（compose 指令已包含）。
- [ ] 若為邀請制，設 `REGISTRATION_ENABLED=false`。
- [ ] 若需要登入通知，設定 SMTP 和/或 Telegram。
- [ ] `ADMIN_EMAILS` 設為真實管理者帳號。
- [ ] `AUDIT_LOG_PATH` 指向持久儲存，或將 stderr 送到日誌收集器。
- [ ] 反向代理轉送 `X-Forwarded-For`（限流與登入紀錄用）並設定合理 body 大小上限。
- [ ] 備份 Postgres。加密 payload 在 S3——bucket 也要備份。

## 維運注意事項

### 限流

限流器是**行程內記憶體**且**每程序獨立**。跑多個 uvicorn worker 或多個 replica 會
放大有效上限；若需要全域限制，請在前端（edge/proxy）加共享限流器。

### 背景清理

每小時的 task 會刪除過期 challenge、過期/撤銷的 refresh token、過期 Telegram
連結碼，把登入紀錄每人精簡到 200 筆，並移除已領取超過 7 天的 prekey。它跑在應用程式
行程內——多個 replica 時各自執行（語句本身是幂等的）。

### 健康檢查

`GET /health` 回傳 `{"status": "ok", "version": "<commit>"}`。可用於容器與
load-balancer probe。version 在有 CI 注入 `GIT_COMMIT` 時為該值，否則為短 git
hash，再否則為 `unknown`。

### 安全標頭

API 會送出 HSTS、`X-Frame-Options: DENY`、`X-Content-Type-Options: nosniff`、嚴格
CSP、`Referrer-Policy`、`Permissions-Policy`、
`Cross-Origin-Resource-Policy: same-origin`，以及
`Cache-Control: no-store, no-cache, must-revalidate`。
