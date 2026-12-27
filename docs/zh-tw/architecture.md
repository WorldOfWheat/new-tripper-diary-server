# 伺服器架構

> English: [architecture.md](../architecture.md)

> Tripper Diary 後端的組成方式。安裝步驟請見 [README](../../README.md)，端點請見
> [API 參考](api.md)。

## 總覽

後端是無狀態的 FastAPI 應用程式，刻意設計成**看不見明文**：任何可能洩漏日記內容、
身分私鑰、共享密鑰或日記金鑰的欄位，送到伺服器前都已被用戶端加密。伺服器
只儲存信封（ciphertext + algorithm + nonce + AAD + version），從不持有 Master
Key。新的用戶端信封為 `version: 2`，以 AAD 綁定上下文識別資料；伺服器只保存並
轉送 `aad_b64` 而不解讀，舊的 `version: 1` 信封仍可讀取。

伺服器**知道**的只有：帳號身分（OAuth subject、email、顯示名稱）、日記中介資料
（標題、日期、可見性、字數、星號）、物件中介資料（大小、content type、checksum）、
社交關係（friendship、request)，以及登入/審計紀錄。標題與日期屬於中介資料，不是
payload。

## 請求生命週期

```
client ─▶ CORS ─▶ SecurityHeaders ─▶ RateLimit ─▶ RequestLog ─▶ FastAPI router
                                                                   │
                                            Depends(get_db) / Depends(get_current_user)
                                                                   │
                                                              SQLAlchemy (async)
                                                                   │
                                                      PostgreSQL / SQLite   S3 / MinIO
```

中介層順序（由外到內）。Starlette 會把每個新中介層插到最前面，因此**最後**呼叫的
`add_middleware` 才是最外層：

| 順序 | 中介層 | 職責 |
| ---- | ------ | ---- |
| 1 | `CORSMiddleware` | 依 `CORS_ORIGINS` 處理帶憑證的 CORS，回應 preflight |
| 2 | `SecurityHeadersMiddleware` | HSTS、CSP、`X-Frame-Options`、`nosniff`、`Cache-Control: no-store` 等 |
| 3 | `RateLimitMiddleware` | 以 client IP + 完整請求路徑為 key 的記憶體滑動視窗限流（限制值依路徑前綴選擇） |
| 4 | `RequestLogMiddleware` | 結構化請求/回應日誌 |
| — | Router / handlers | 認證、商業邏輯、DB、presigning |

全域例外處理器把所有錯誤統一成同一種信封：

```json
{ "error": { "code": "validation_error", "message": "human readable" } }
```

`RequestValidationError` 會從 FastAPI 預設的 422 列表格式轉成上述信封，並移除
Pydantic 的 `"Value error, "` 前綴。只帶字串的 `HTTPException` detail 會以 HTTP
狀態衍生的 code 包裝；明確拋出 `{"error": {...}}` 的 handler 則保留其 code。

## 應用程式生命週期

`app/main.py` 定義了 `asynccontextmanager` 形式的 lifespan：

1. `perform_startup_checks()` — 記錄 commit hash，以及哪些整合（OAuth provider
   含 OIDC、S3、SMTP、Telegram）已設定。
2. `Base.metadata.create_all` — 僅供開發使用；`ENV=production` 時會跳過。
   **正式環境使用 Alembic**，Docker 指令會在 uvicorn 前先執行
   `alembic upgrade head`。
3. 以背景 asyncio task 啟動 `run_periodic_cleanup()`（每小時）。
4. 關閉時取消 cleanup task。

Cleanup task 會刪除過期的 `master_key_challenges`、過期/已撤銷的
`refresh_tokens`、過期的 `telegram_link_codes`、過期的 `pending_handshake_keys`
（TTL），並把 `login_records` 每人精簡到最近 200 筆。

## 分層

| 路徑 | 角色 |
| ---- | ---- |
| `app/main.py` | 應用程式建立、中介層堆疊、router 註冊、`/health` |
| `app/api/` | 每個網域一個 router（見 [api.md](api.md)） |
| `app/core/` | 設定、安全、cookie、S3、email、i18n、限流、日誌、審計、cleanup、啟動檢查、錯誤處理 |
| `app/db/` | 非同步 engine 與 session 依賴（`get_db`） |
| `app/models/` | SQLAlchemy 2.0 ORM 模型 |
| `app/schemas/` | Pydantic 請求/回應模型 |
| `alembic/` | 資料庫 migration |
| `tests/` | pytest 測試套件（in-memory SQLite） |
| `scripts/` | 種子/工具腳本 |

## 資料模型

核心關聯（簡化；加密 payload 物件透過 `entries` 上明文的 object id 連結）：

```mermaid
erDiagram
    users ||--o{ oauth_accounts : "連結"
    users ||--o{ passkey_credentials : "擁有"
    passkey_credentials ||--o| passkey_key_envelopes : "包裝 Master Key"
    users ||--o{ refresh_tokens : "簽發"
    users ||--o{ login_records : "產生"
    users ||--o{ crypto_identities : "發布"
    users ||--o{ friend_secrets : "包裝"
    users ||--o{ entries : "擁有"
    users ||--o{ friend_requests : "收送"
    users ||--o{ friendships : "參與"
    entries ||--o{ shares : "分享為"
    users ||--o{ tags : "擁有"
    entries }o--o{ tags : "entry_tags"
    friend_requests ||--o{ handshake_messages : "轉送"
    friend_requests ||--o| pending_handshake_keys : "包裝臨時私鑰"
```

### 帳號與認證

| 資料表 | 用途 |
| ------ | ---- |
| `users` | 帳號、顯示名稱、頭像、`token_version`、`telegram_chat_id`、`locale`（`en` / `zh-TW`） |
| `oauth_accounts` | `(provider, sub) → user` 對應（Google / GitHub / OIDC，例如 Keycloak） |
| `passkey_credentials` | WebAuthn credential id、公鑰、sign counter、顯示名稱 |
| `passkey_key_envelopes` | 以 WebAuthn PRF 推導 KEK 包裝 Master Key 的每 credential XChaCha20-Poly1305 envelope（AAD 綁定 user + credential；僅密文） |
| `recovery_key_envelopes` | 每位使用者一份，以 Argon2id 復原通行碼推導 KEK 包裝 Master Key 的 XChaCha20-Poly1305 envelope（AAD 綁定 user + version；僅密文與 KDF 參數） |
| `refresh_tokens` | Refresh JWT 的 `jti`、到期時間、撤銷時間 |
| `login_records` | IP + 認證方式 + 成功旗標（登入紀錄與通知用） |
| `master_key_verifiers` | Argon2id KDF 參數、salt、verifier（絕不存 Master Key） |
| `master_key_challenges` | Master Key 驗證用的短期 challenge |
| `telegram_link_codes` | `/link <code>` 用的一次性驗證碼 |

### 密碼學（僅密文）

| 資料表 | 用途 |
| ------ | ---- |
| `crypto_identities` | `identity_version`、明文 Ed25519/X25519 **公鑰**，以及以 Master Key 包裝的私鑰 bundle |
| `friend_secrets` | 以擁有者 Master Key 包裝的共享密鑰（可在 IndexedDB 被清除後復原） |

### 日記、物件與分享

| 資料表 | 用途 |
| ------ | ---- |
| `entries` | 中介資料 + 包裝後的 entry key + 包裝後的 payload manifest。密碼欄位可為 NULL，讓公開日記能以明文存在 |
| `tags` / `entry_tags` | 以使用者為範圍的明文標籤名稱（正規化/casefold）與其日記關聯 |
| `object_meta` | S3 物件中介資料：kind、content type、大小、SHA-256、`presigned`/`committed` |
| `shares` | 為收件者包裝的 entry key、選用包裝註記、撤銷時間 |

### 社交關係與 handshake

| 資料表 | 用途 |
| ------ | ---- |
| `friend_requests` | `pending` / `active` / `rejected` / `cancelled` |
| `handshake_messages` | 轉送的 handshake payload（`handshake-v3`：sender identity version、ephemeral 公鑰、可選的包裝回覆 payload、簽章） |
| `pending_handshake_keys` | 發起方以 Master Key 包裝的 ephemeral 私鑰，供跨裝置恢復；完成／拒絕／TTL 到期時刪除 |
| `friendships` | 已接受的配對（`user1_id`、`user2_id`） |

## 一段話說明加密模型

用戶端以 Argon2id 從 master password 衍生 **Master Key**，再用它包裝所有私鑰
（Ed25519 簽章、X25519 金鑰協議）。公鑰與包裝後的私鑰 bundle 存在伺服器。每篇日記
有隨機的對稱 **entry key** 用來加密 payload；entry key 本身則由 Master Key 包裝
（擁有者）或每位朋友的共享密鑰包裝（分享）。好友 handshake 是互動式的
（`handshake-v3`）：發起方送出 ephemeral 金鑰與簽章後的 transcript，回覆方驗簽、
回覆自己的 ephemeral 金鑰、推導三重 DH 共享密鑰，並簽署回覆 transcript。沒有
prekey。KDF 有 domain separation，並綁定雙方身分與兩把 ephemeral 金鑰。發起方
可選擇把 ephemeral 私鑰以 Master Key 包裝後上傳，讓 pending 交握在清除本機資料
或換裝置後仍能完成；伺服器只看到密文。安全碼由
雙方身分金鑰與共享密鑰在用戶端推導。

目前用戶端會長期重複使用 per-friend 共享密鑰，尚未實作 Double Ratchet；若共享密鑰
或 Master Key 外洩，與該好友的過去與未來分享都會曝險。此限制記錄在 web 的 crypto
設計文件中。

由於伺服器只轉送密文，惡意伺服器能做的僅限於阻斷服務、中介資料分析與金鑰替換；
後者正是 handshake 簽章驗證與安全碼比對要偵測的攻擊。

## 設定

所有設定都在 `app/core/config.py`（pydantic-settings），從環境變數 / `.env` 讀取。
`SECRET_KEY` 必須至少 32 字元；`S3_BUCKET_NAME` 為必填。`ENV=test` 很特殊：會掛載
`/api/v1/testing/*` 並放寬 cookie 旗標（關閉 `Secure`、改為 `SameSite=Lax`），讓
HTTP 整合測試可運作。正式環境絕不可使用 `ENV=TEST`。

完整環境變數參考請見 [deployment.md](deployment.md)。
