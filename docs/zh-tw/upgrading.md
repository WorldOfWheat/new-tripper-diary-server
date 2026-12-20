# 升級指南

> 目前版本：**1.0.0**。本文說明從 `0.1.0` 升級與回滾。備份與金鑰輪替見
> [operations.md](operations.md)。

## 開始前

1. 閱讀 [CHANGELOG.md](../../CHANGELOG.md) 的行為變更與已知問題。
2. 一併備份 PostgreSQL **與** S3 bucket。
3. 確認 `ENV=production`。1.0.0 起正式環境會跳過開發用的 `create_all`，
   只允許 Alembic 變更 schema。
4. 在輪替 `SECRET_KEY` **之前**先設定穩定的 `AUDIT_HMAC_KEY`，否則舊審計日誌
   會無法通過 HMAC 驗證。
5. 若尚未設定，補上 S3 bucket CORS 與 `TELEGRAM_WEBHOOK_SECRET`。

## 互動式交握 — 移除 prekey（revision `a1b2c3d4e5f6`）

這是破壞性協議變更，後端與前端必須一起部署。

1. 執行 `alembic upgrade head`。此 revision 會刪除 `prekeys` 與
   `prekey_private_keys` 兩張表、`handshake_messages` 的兩個 prekey id 欄位，
   並把回覆 payload 欄位改為可為 NULL。
2. 移除 `PREKEY_*` 環境變數；它們已不再被讀取。
3. 用戶端必須升級到使用 `handshake-v3` 的版本。既有好友會保留已儲存的共享密鑰，
   但**升級前建立的 pending 好友邀請必須重新送出**。
4. `GET /prekeys/identity/{id}`、`/prekeys/claim`、`/me/prekeys*`、
   `/me/prekey-private-keys*` 已移除；請改用 `GET /identity/{id}`。

回滾會重建 prekey 資料表與欄位，但無法還原已被刪除的 prekey 資料。

## Pending 交握恢復（revision `b3c4d5e6f7a8`）

新增 `pending_handshake_keys` 資料表。舊用戶端仍可運作；上傳以 Master Key
包裝之臨時私鑰的新用戶端，可在另一台裝置完成 pending 交握。請一起部署後端與
前端，然後執行 `alembic upgrade head`。既有資料不需要重新加密；`/me/re-key`
現在也會重新包裝這些資料列。

## Prekey / handshake 強化（歷史，revision `d2e3f4a5b6c7`）

這次升級包含以下 schema 變更：

- `prekeys.claimed_at` 與 `(user_id, prekey_id)` 唯一約束；
- `(user_id, claimed_by)` 複合索引；
- `crypto_identities.user_id` 與
  `friend_secrets (user_id, friend_user_id)` 唯一約束；
- `handshake_messages.recipient_one_time_prekey_id`（handshake-v2 用）。

Migration 會先去除重複資料再加入約束，因此可安全套用在舊資料庫。

```bash
cd tripper-diary-server
uv sync --frozen
alembic upgrade head
```

新增設定（括號為預設值）：

```dotenv
TRUST_PROXY_HEADERS=false
PREKEY_CLAIM_LIMIT_PER_TARGET_PER_HOUR=20
PREKEY_CLAIM_GLOBAL_LIMIT_PER_TARGET_PER_HOUR=200
PREKEY_CLAIMED_RETENTION_DAYS=7
PREKEY_UNCLAIMED_EXPIRY_DAYS=30
```

- 只有在應用程式位於會覆寫 `X-Forwarded-For` / `X-Real-IP` 的代理後面時，才將
  `TRUST_PROXY_HEADERS=true`。在這次變更前，這些標頭一律被信任，攻擊者可藉此
  繞過速率限制。
- 後端與前端請一起部署。新的 handshake 使用 `handshake-v2`；後端仍接受舊用戶端的
  `handshake-v1`。升級後請使用者重新整理前端，讓雙方都使用 v2。
- 不需要重新加密資料；既有的 shared secret 與 handshake 仍然有效。

## 0.1.0 → 1.0.0

### 後端

```bash
cd tripper-diary-server
git fetch --tags
git checkout v1.0.0
uv sync --frozen
alembic upgrade head
uv run uvicorn app.main:app --host 0.0.0.0 --port 8000
```

1.0.0 的 migration 是增量的（新增 table 與 nullable 欄位），0.1.0 建立的資料庫
可原地升級。部署多個 replica 前，先以 `alembic current` 與 `alembic heads`
確認只有一個 head。

> Alembic migration 以 **PostgreSQL** 為目標。預設 SQLite 開發資料庫改用非正式
> 環境的 `create_all`，請勿對 SQLite 執行 `alembic upgrade head`。

### 前端

```bash
cd tripper-diary-web
git fetch --tags
git checkout v1.0.0
pnpm install --frozen-lockfile
pnpm build
pnpm start
```

若舊 bundle 持續運行，請清除瀏覽器快取/service worker。使用者不需要重新建立
身分金鑰；用戶端仍可讀取舊格式，並在下次認證載入時遷移。

## 1.0.0 行為變更

- **統一錯誤信封。** 過去回傳 `{"detail": "..."}` 的 `HTTPException` 現在改為
  `{"error": {"code": "...", "message": "..."}}`。讀舊 `detail` 欄位的 client
  需更新；web client 已讀 `error.message`。
- **正式環境 schema 保護。** `ENV=production` 不再執行
  `Base.metadata.create_all`；請明確執行 `alembic upgrade head`。
- **CSP 收緊。** 正式前端移除 `unsafe-eval`，保留 libsodium 所需的
  `wasm-unsafe-eval`。
- **Telegram webhook secret。** 設定 `TELEGRAM_WEBHOOK_SECRET` 後，缺少對應
  header 的請求會回 403；設定後需重新註冊 webhook。
- **審計 HMAC 金鑰。** 優先使用 `AUDIT_HMAC_KEY`，仍保留 `SECRET_KEY` 備援。

## 回滾

應用程式可隨時 checkout 前一版 tag 重啟。資料庫回滾**不會自動安全**：1.0.0 的
migration 新增的結構會被舊程式忽略，但 downgrade 會刪除它們與其中資料。

```bash
git checkout v0.1.0
uv sync --frozen
# 重啟 API

# 只在完成新備份後執行
alembic downgrade <previous_revision>
```

若回滾或 migration 失敗導致 schema 狀態不明，請還原升級前的資料庫 + bucket，
不要猜測。恢復後驗證 `/health` 與一則加密日記的完整讀寫。

## 升級後驗證

- [ ] `GET /health` 回傳 `{"status": "ok", ...}`。
- [ ] OAuth 與 passkey 登入都正常。
- [ ] 既有帳號可通過 Master Key 驗證。
- [ ] 新增、讀取、刪除日記正常，含 S3 上傳。
- [ ] 好友 handshake 與安全碼比對正常。
- [ ] 管理員審計日誌可新增，`verify_chain` 通過。
- [ ] Telegram webhook 帶 secret header 回 200，未帶回 403。
