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
| `TRUST_PROXY_HEADERS` | `false` | 信任 `X-Forwarded-For` / `X-Real-IP`；只在會覆寫這些標頭的代理後方啟用 |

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
| OIDC（例如 Keycloak） | `OIDC_CLIENT_ID`、`OIDC_CLIENT_SECRET`、`OIDC_ISSUER_URL`、`OIDC_REDIRECT_URI` |

OIDC provider 以 `oidc` 名稱提供，使用 OpenID Connect discovery：
`{OIDC_ISSUER_URL}/.well-known/openid-configuration`；只有 discovery 成功時才會
提供該 provider。舊的 `KEYCLOAK_*` 環境變數名稱可作為 `OIDC_*` 的別名。

### Passkey / WebAuthn

| 變數 | 預設 | 說明 |
| ---- | ---- | ---- |
| `PASSKEY_RP_ID` | `localhost` | Relying Party ID（正式環境為可註冊網域） |
| `PASSKEY_RP_ORIGIN` | `http://localhost:3000` | 必須與瀏覽器 origin 完全一致 |

Passkey 也會被要求提供 WebAuthn PRF extension 以選用 Master Key 解鎖；伺服器端
不需要額外設定，不支援 PRF 的認證器仍可登入並退回主密碼流程。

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
| `TELEGRAM_WEBHOOK_SECRET` | `""` | 建議設定。Telegram 會以 `X-Telegram-Bot-Api-Secret-Token` 傳送；留空停用檢查 |

通知模板會依使用者的 `users.locale` 本地化（`en`、`zh-TW`）。

### 管理與審計

| 變數 | 預設 | 說明 |
| ---- | ---- | ---- |
| `ADMIN_EMAILS` | `""` | 逗號分隔的管理者 email |
| `AUDIT_LOG_PATH` | `""` | Newline-delimited JSON；留空寫到 stderr。日誌有 HMAC chain |
| `AUDIT_HMAC_KEY` | `""` | 專用審計 HMAC 金鑰；輪替 `SECRET_KEY` 時保持不變。留空則由 `SECRET_KEY` 衍生 |

## Docker Compose（完整堆疊）

在專案根目錄（`FUCK/`）：

```bash
docker compose up -d
```

> **SQLite 與 Alembic：** Alembic migration 鏈以 PostgreSQL 為目標。預設的
> SQLite 開發資料庫依賴非正式環境啟動時的 `create_all`；不要對 SQLite 執行
> `alembic upgrade head`。正式環境必須使用 PostgreSQL 並執行 migration。

啟動的服務：`postgres`（17）、`minio`（含 `minio-init` 建立 bucket）、`server`、
`web`。server 容器會在 uvicorn 前執行 `alembic upgrade head`。連接埠：server
`8000`、web `3000`、Postgres `5432`、MinIO `9000/9001`。

compose 檔使用開發用憑證。對外開放前請更換所有密鑰（`POSTGRES_PASSWORD`、
`SECRET_KEY`、`S3_*`、OAuth client secret）。

## 整合設定

### OAuth provider

在每個 provider 的 console 建立 OAuth 應用，並將前端 `/auth/login` 設為
redirect URI：

| Provider | Redirect URI | 備註 |
| -------- | ------------ | ---- |
| Google | `https://diary.example.com/auth/login` | Web application client |
| GitHub | `https://diary.example.com/auth/login` | OAuth App callback |
| OIDC（例如 Keycloak） | `https://diary.example.com/auth/login` | OIDC client；issuer 需提供 `/.well-known/openid-configuration`。設定 `OIDC_*`（舊 `KEYCLOAK_*` 仍相容） |

設定對應的 `*_CLIENT_ID`、`*_CLIENT_SECRET`、`*_REDIRECT_URI`。只有完整設定的
provider 會出現在 provider 列表端點。

### Telegram bot

1. 用 BotFather 建立 bot，取得 token。
2. 設定 `TELEGRAM_BOT_TOKEN` 與 `TELEGRAM_BOT_USERNAME`（不含 `@`）。
3. 可選：將 `TELEGRAM_WEBHOOK_SECRET` 設為隨機值。
4. 部署後以管理員登入，呼叫 `POST /admin/telegram/set-webhook`，帶入公開的
   `https://.../api/v1/telegram/webhook` URL。
5. 從目標 Telegram 帳號傳送 `/link <code>`，確認 webhook 收到更新（設定 secret
   時需帶對應 header）。

## 正式環境檢查清單

- [ ] `DATABASE_URL` 使用 PostgreSQL（`postgresql+asyncpg://`），不是 SQLite。
- [ ] `SECRET_KEY` 是全新的 ≥32 字元隨機值。
- [ ] `ENV` 明確設為 `production`；**不可**為 `test` 或未設定。正式環境會跳過
      `create_all`，因此必須執行 `alembic upgrade head`。
- [ ] `CORS_ORIGINS` 只列出真實前端來源（HTTPS）。
- [ ] TLS 在反向代理（nginx/Caddy）終結，並送出 `Strict-Transport-Security`。
- [ ] `PASSKEY_RP_ID` / `PASSKEY_RP_ORIGIN` 與公開網域、scheme 相符。
- [ ] S3 bucket 除 presigned URL 外不公開；`minio-init` 會將 bucket 設為
      private（`mc anonymous set private`）。
- [ ] S3 bucket **CORS** 允許前端來源的 `PUT`/`GET`（瀏覽器 presigned 上傳/下載必需）。
- [ ] 部署時執行 `alembic upgrade head`（compose 指令已包含）。
- [ ] 若為邀請制，設 `REGISTRATION_ENABLED=false`。
- [ ] 若需要登入通知，設定 SMTP 和/或 Telegram。
- [ ] 設定 `TELEGRAM_WEBHOOK_SECRET`，並以 `setWebhook` 註冊相同值。
- [ ] `ADMIN_EMAILS` 設為真實管理者帳號。
- [ ] `AUDIT_LOG_PATH` 指向持久儲存，或將 stderr 送到日誌收集器；設定穩定的
      `AUDIT_HMAC_KEY`。
- [ ] 反向代理覆寫 `X-Forwarded-For` / `X-Real-IP`；僅在確實覆寫時設定
      `TRUST_PROXY_HEADERS=true`，並設定合理 body 大小上限。
- [ ] 一併備份 Postgres 與 S3 bucket。
- [ ] 部署前閱讀 0.1.0 → 1.0.0 升級指南。

## 維運注意事項

### 限流

限流器是**行程內記憶體**且**每程序獨立**，以 client IP + 完整請求路徑為 key
（限制值依路徑前綴選擇）。跑多個 uvicorn worker 或多個 replica 會放大有效上限；
若需要全域限制，請在前端（edge/proxy）加共享限流器。只在會覆寫轉送標頭的代理後方
設定 `TRUST_PROXY_HEADERS=true`。

### 背景清理

每小時的 task 會刪除過期 challenge、過期/撤銷的 refresh token、過期 Telegram
連結碼、過期的 pending-handshake 金鑰（TTL），並把登入紀錄每人精簡到 200 筆。
它跑在應用程式行程內——多個 replica 時各自執行（語句本身是冪等的）。

### 健康檢查

`GET /health` 回傳 `{"status": "ok", "version": "<commit>"}`。可用於容器與
load-balancer probe。version 在有 CI 注入 `GIT_COMMIT` 時為該值，否則為短 git
hash，再否則為 `unknown`。

### 安全標頭

API 會送出 HSTS、`X-Frame-Options: DENY`、`X-Content-Type-Options: nosniff`、嚴格
CSP、`Referrer-Policy`、`Permissions-Policy`、
`Cross-Origin-Resource-Policy: same-origin`，以及
`Cache-Control: no-store, no-cache, must-revalidate`。

### 審計金鑰輪替

審計日誌以 SHA-256 串鏈並以 HMAC-SHA256 簽署。請設定專用的
`AUDIT_HMAC_KEY` 並保持穩定；若仍使用由 `SECRET_KEY` 衍生的備援金鑰，輪替
`SECRET_KEY` 會讓舊日誌無法通過驗證。要輪替 `AUDIT_HMAC_KEY` 時，先驗證並歸檔
現有日誌，再用新金鑰開始新的日誌檔。
