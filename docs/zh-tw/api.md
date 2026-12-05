# API 參考

> English: [api.md](../api.md)

> 基礎路徑：`/api/v1`。伺服器執行時，互動式 OpenAPI 文件位於 `/docs` 與
> `/openapi.json`。

## 慣例

### 認證

- Session 透過 **httpOnly cookie** 傳遞：`access_token`（JWT，預設 1440 分鐘）與
  `refresh_token`（預設 30 天）。用戶端不傳 `Authorization` header；請帶上 cookie
  （`credentials: "include"`）。
- 正式環境 cookie 為 `Secure` + `SameSite=Strict`。`ENV=TEST` 時改為
  `Secure=false` + `SameSite=Lax`，讓 localhost 的 HTTP 測試可運作。
- 除非標示*公開*，所有端點都需要有效的 `access_token`。Admin 端點另外要求呼叫者
  email 列在 `ADMIN_EMAILS` 中。

### 錯誤

所有錯誤共用同一種信封：

```json
{ "error": { "code": "rate_limit_exceeded", "message": "Too many requests. Please try again later." } }
```

只帶字串的 `HTTPException` 會自動正規化為此形狀，code 由 HTTP 狀態衍生。
驗證失敗回傳 HTTP 422，`code: "validation_error"`，並附上人類可讀的 `message`
（已移除 Pydantic 前綴）。

| `code` | 常見狀態 | 意義 |
| ------ | -------- | ---- |
| `validation_error` | 422 | 請求 body/query 驗證失敗 |
| `bad_request` | 400 | cursor 格式錯誤或其他 malformed 請求 |
| `unauthorized` | 401 | 缺少或無效的 access token |
| `invalid_token` | 401 | token 無法解碼，或使用者已不存在 |
| `token_expired` | 401 | access token 過期，需 refresh 或重新登入 |
| `token_revoked` | 401 | refresh token 已撤銷（登出/輪替） |
| `forbidden` | 403 | 已認證但無權限（admin 或 ownership） |
| `not_found` | 404 | 資源不存在或呼叫者不可見 |
| `invalid_oauth_state` | 403 | OAuth state 缺少/過期/不符 |
| `registration_disabled` | 403 | 已停用新使用者註冊 |
| `master_key_not_setup` | 404 | 帳號尚未建立 Master Key verifier |
| `crypto_identity_not_found` | 404 | 尚未上傳密碼身分 |
| `telegram_not_linked` | 404 | Telegram 帳號尚未連結 |
| `rate_limit_exceeded` | 429 | 超過 IP/路徑限流 |
| `service_unavailable` | 503 | 整合服務（如 Telegram）未設定 |
| `internal_error` | 500 | 未預期的伺服器錯誤（細節只寫入日誌） |
| `http_error` | 其他 4xx/5xx | 未對應狀態的 HTTPException 備援 code |

### 分頁與上限

`GET /entries` 使用不透明 cursor 分頁：把上一回應的 `next_cursor` 作為
`cursor` 傳入；`null` 表示已到結尾。請勿自行解析或建構 cursor。其他列表端點
接受 `limit`，最多回傳該數量；其 `next_cursor` 目前固定為 `null`，不提供穩定分頁。

| 端點 | 預設 `limit` | 上限 |
| ---- | ------------ | ---- |
| `GET /entries`（cursor） | 20 | 200 |
| `GET /entries/public` | 50 | 200 |
| `GET /entries/friends` | 50 | 200 |
| `GET /shares/incoming` | 20 | 200 |
| `GET /friends/requests/incoming` | 20 | 200 |
| `GET /friends/requests/{id}/handshake-messages` | 50 | 200 |

`GET /entries` 也接受 `from`、`to`、`starred`、`sort`（預設
`occurred_on_desc`）。`occurred_on` 是不含時間與時區的日期；
`created_at`/`updated_at` 是 UTC ISO-8601 時間。API 對 title 或密文字段沒有
明確長度上限——請在反向代理設定 body 大小限制。

### 密文信封

加密值以下列格式傳輸：

```json
{
  "ciphertext_b64": "...",
  "alg": "XChaCha20-Poly1305",
  "nonce_b64": "...",
  "aad_b64": "...",
  "version": 1
}
```

伺服器把它們視為不透明字串，只驗證形狀，從不解密。

### 限流

滑動視窗，以 client IP **與**路徑前綴為單位（1 分鐘視窗）：

| 前綴 | 上限 |
| ---- | ---- |
| `/auth/oauth/providers` | 10 |
| `/auth/oauth/callback`、`/auth/refresh` | 20 |
| `/auth/logout` | 30 |
| `/me/master-key/challenge` | 30 |
| `/me/master-key/verify` | 20 |
| `/me/re-key` | 10 |
| `/me/telegram`、`/me` | 20 / 60 |
| `/telegram`（webhook） | 300 |
| `/admin` | 30 |
| `/prekeys/claim` | 30 |
| `/entries`、`/objects`、`/friends`、`/prekeys`、`/shares` | 60 |
| 其他 `/api/v1` 路徑 | 120 |

只有在 `TRUST_PROXY_HEADERS=true` 時才會信任 `X-Forwarded-For` 與 `X-Real-IP`。
請只在會覆寫這些標頭的反向代理後面啟用；否則用戶端可以偽造 IP 繞過速率限制。

---

## 健康檢查

| Method | Path | Auth | 說明 |
| ------ | ---- | ---- | ---- |
| GET | `/health` | 公開 | `{ "status": "ok", "version": "<commit>" }` |

## 認證 — `/auth`

| Method | Path | Auth | 說明 |
| ------ | ---- | ---- | ---- |
| GET | `/auth/oauth/providers` | 公開 | 列出已設定的 provider（`google`、`github`、`keycloak`）與授權 URL。Keycloak 只有在 OIDC discovery 成功時才會出現 |
| POST | `/auth/oauth/callback` | 公開 | 交換 OAuth code、建立/更新使用者、設定認證 cookie、記錄登入 |
| POST | `/auth/refresh` | refresh cookie | 輪換 refresh token（舊 `jti` 撤銷）並簽發新的 access token |
| POST | `/auth/logout` | cookie | 撤銷 refresh token 並清除認證 cookie |

登入通知（email / Telegram）由 callback 與 passkey 登入流程發送，並依使用者儲存的
`locale` 呈現。

## Passkey / WebAuthn — `/auth/passkey`

| Method | Path | Auth | 說明 |
| ------ | ---- | ---- | ---- |
| GET | `/auth/passkey/status` | 公開 | `{ "passkey_enabled": bool }` |
| POST | `/auth/passkey/register/begin` | 使用者 | 回傳 `PublicKeyCredentialCreationOptions` |
| POST | `/auth/passkey/register/complete` | 使用者 | 驗證 attestation、儲存 credential |
| POST | `/auth/passkey/login/begin` | 公開 | 回傳 `PublicKeyCredentialRequestOptions` + `challenge_id` |
| POST | `/auth/passkey/login/complete` | 公開 | 驗證 assertion、設定 cookie、更新 sign count |
| GET | `/auth/passkey/credentials` | 使用者 | 列出呼叫者的 passkey |
| PATCH | `/auth/passkey/credentials/{credential_id}` | 使用者 | 重新命名 passkey |
| DELETE | `/auth/passkey/credentials/{credential_id}` | 使用者 | 刪除 passkey |

## 個人資料與密碼身分 — `/me`

| Method | Path | Auth | 說明 |
| ------ | ---- | ---- | ---- |
| GET | `/me` | 使用者 | 個人資料、onboarding 旗標、是否已有 master-key verifier |
| GET | `/me/login-history` | 使用者 | 最近的 `login_records`（IP、方式、成功與否） |
| GET | `/me/master-key/challenge` | 使用者 | 簽發短期 challenge 以證明 Master Key |
| POST | `/me/master-key/verify` | 使用者 | 驗證 Master Key 證明 |
| POST | `/me/master-key/verifier` | 使用者 | 建立/更新 Argon2id verifier（KDF 參數、salt、verifier） |
| POST | `/me/re-key` | 使用者 | 變更 Master Key：在同一交易中重新包裝身分與 prekey 私鑰 |
| GET | `/me/crypto-identity` | 使用者 | 公開身分金鑰 + 包裝後的私鑰 bundle |
| PUT | `/me/crypto-identity` | 使用者 | 建立/更新身分（版本化，公鑰為明文） |
| POST | `/me/telegram/request-link` | 使用者 | 建立一次性連結碼（bot 未設定時回 503） |
| GET | `/me/telegram/status` | 使用者 | 連結狀態 / chat id |
| POST | `/me/telegram/unlink` | 使用者 | 解除 Telegram 連結 |

## Prekeys

| Method | Path | Auth | 說明 |
| ------ | ---- | ---- | ---- |
| POST | `/me/prekeys` | 使用者 | 上傳公開 prekey（id、公鑰、簽章） |
| GET | `/me/prekeys/status` | 使用者 | 剩餘/未領取的 prekey 數量 |
| GET | `/prekeys/identity/{user_id}` | 使用者 | 取得使用者的公開身分（僅供預覽；不要把預覽 prekey 用於 handshake） |
| POST | `/prekeys/claim` | 使用者 | 原子地領取目標使用者的一個未領取 prekey |
| POST | `/me/prekey-private-keys` | 使用者 | **只追加**上傳包裝後的 prekey 私鑰（`ON CONFLICT DO NOTHING`） |
| GET | `/me/prekey-private-keys` | 使用者 | 列出所有包裝後的 prekey 私鑰（支援 re-key） |
| GET | `/me/prekey-private-keys/{prekey_id}` | 使用者 | 取得單一包裝後的 prekey 私鑰 |

強化規則：

- `POST /me/prekeys` 要求已存在 `crypto_identity`，且上傳的 `identity_version`
  必須相符。單一批次上限 200 把。`(user_id, prekey_id)` 有唯一約束，寫入使用
  `ON CONFLICT DO NOTHING`，因此重複 id 與並行補充都是冪等的。
- `POST /prekeys/claim` 先選候選，再執行條件式
  `UPDATE ... WHERE claimed_by IS NULL`。若被其他請求搶先，會重試下一個候選，因此
  兩個呼叫者不會拿到同一把 prekey。已領取的資料列會記錄 `claimed_at`。
- 領取上限為每個 `(claimer, target)` 每小時
  `PREKEY_CLAIM_LIMIT_PER_TARGET_PER_HOUR`，以及每個 target 每小時
  `PREKEY_CLAIM_GLOBAL_LIMIT_PER_TARGET_PER_HOUR`。超過時回傳 `429`，錯誤碼為
  `prekey_claim_limit`。這可避免單一帳號耗盡他人 pool、迫使對方降級。
- 清理會依 `PREKEY_CLAIMED_RETENTION_DAYS` 刪除已領取的 prekey，並依
  `PREKEY_UNCLAIMED_EXPIRY_DAYS` 刪除未領取的 prekey。

只追加語意代表狀態過期的裝置永遠不會覆蓋另一台裝置的 prekey 私鑰。

## 物件 / S3 — `/objects`

| Method | Path | Auth | 說明 |
| ------ | ---- | ---- | ---- |
| POST | `/objects/presign-upload` | 使用者 | 建立 `object_meta` 並回傳 presigned `PUT` URL（`kind`：`text_json` 或 `image`） |
| POST | `/objects/commit` | 使用者 | 將上傳批次中的物件標記為 `committed` |
| POST | `/objects/presign-download` | 使用者 | 回傳 presigned `GET` URL；授權自己的物件、公開日記與分享 |

下載授權分三種：擁有者、公開可見、有效分享。

## 日記 — `/entries`

| Method | Path | Auth | 說明 |
| ------ | ---- | ---- | ---- |
| POST | `/entries` | 使用者 | 建立日記（中介資料 + 包裝 key + 包裝 manifest + 物件 id） |
| GET | `/entries` | 使用者 | 列出自己的日記；`from`、`to`、`starred`、`sort`、`limit`、`cursor` |
| GET | `/entries/friends` | 使用者 | 列出朋友可見、來自朋友的日記 |
| GET | `/entries/public` | 公開 | 列出公開日記 |
| GET | `/entries/dates` | 使用者 | 供行事曆標記的日記日期 |
| GET | `/entries/share-key/{entry_id}` | 使用者 | 回傳為呼叫者包裝的 entry key（分享收件者） |
| GET | `/entries/{entry_id}` | 使用者 | 日記詳情（擁有者、中介資料、包裝 key/manifest、物件 id） |
| PATCH | `/entries/{entry_id}` | 使用者 | 僅更新中介資料（`title`、`starred`、`occurred_on`、`visibility`） |
| PUT | `/entries/{entry_id}/payload` | 使用者 | 替換包裝後的 entry key + manifest + 物件 id |
| DELETE | `/entries/{entry_id}` | 使用者 | 刪除日記 |

`visibility` 為 `private`、`friends` 或 `public`。公開日記可省略密碼欄位，伺服器
會原樣儲存其 payload。對於 `friends` 日記，擁有者必須已為收件者建立 `Share`
紀錄（包裝後的 entry key）——伺服器無法重新包裝以 Master Key 包裝的 key。

## 朋友 — `/friends`

| Method | Path | Auth | 說明 |
| ------ | ---- | ---- | ---- |
| POST | `/friends/search` | 使用者 | email 不分大小寫的部分比對搜尋（最多 10 筆，排除自己） |
| GET | `/friends` | 使用者 | 列出已接受的朋友 |
| POST | `/friends/requests` | 使用者 | 建立好友邀請 |
| GET | `/friends/requests/incoming` | 使用者 | 待處理的收到的邀請 |
| POST | `/friends/requests/{id}/accept` | 使用者 | 接受邀請並建立 friendship |
| POST | `/friends/requests/{id}/reject` | 使用者 | 拒絕邀請 |
| GET | `/friends/requests/{id}/handshake-messages` | 使用者 | 取得轉送的 handshake 訊息（僅限參與者） |
| POST | `/friends/requests/{id}/handshake-messages` | 使用者 | 張貼 handshake 訊息（僅限參與者） |
| DELETE | `/friends/{friendship_id}` | 使用者 | 移除朋友 |

Handshake 訊息包含 `type`（`handshake-v1` 或 `handshake-v2`）、
`sender_identity_version`、`sender_ephemeral_public_key_b64`、包裝後的
`payload_cipher`，以及 Ed25519 `signature_b64`。

- `recipient_prekey_id` 在 v2 是 signed-prekey 槽位，在 v1 則是單一 prekey。
  `recipient_one_time_prekey_id` 是 v2 的可選 one-time-prekey 槽位。
- 當這些 id 存在時，`POST /friends/requests` 會驗證每把 prekey 都屬於收件者、
  且由發送者領取，並確認 `using_prekey.prekey_id` 與 `recipient_prekey_id` 一致。
- 伺服器原樣轉送密碼學 payload，無法驗證 transcript 簽章；用戶端必須自行驗證。
- 同一對使用者若有 pending/active 邀請，再次建立會回 `409`。
  對非 pending 的邀請做 `accept`/`reject` 也會回 `409`。
- `GET`/`POST` handshake-messages 要求呼叫者是發送者或收件者，否則回 `404`，
  避免洩漏邀請是否存在。

## 朋友共享密鑰 — `/friend-secrets`

| Method | Path | Auth | 說明 |
| ------ | ---- | ---- | ---- |
| GET | `/friend-secrets` | 使用者 | 列出以朋友 user id 為鍵的包裝共享密鑰 |
| PUT | `/friend-secrets` | 使用者 | 為朋友建立/更新包裝共享密鑰（204） |
| DELETE | `/friend-secrets/{friend_user_id}` | 使用者 | 刪除某位朋友的包裝密鑰（204） |

這些是由擁有者 Master Key 包裝的共享密鑰，因此可在 IndexedDB 被清除或換裝置後
復原。

## 分享 — `/shares`

| Method | Path | Auth | 說明 |
| ------ | ---- | ---- | ---- |
| POST | `/shares` | 使用者 | 分享日記：儲存為收件者包裝的 entry key（+ 選用註記） |
| GET | `/shares/incoming` | 使用者 | 列出寄給呼叫者的分享 |

## 管理 — `/admin`

需要已認證且 email 列在 `ADMIN_EMAILS` 的使用者。

| Method | Path | 說明 |
| ------ | ---- | ---- |
| GET | `/admin/check` | `{ "is_admin": bool }` |
| GET | `/admin/users` | 列出使用者（含 passkey 數量） |
| DELETE | `/admin/users/{user_id}` | 刪除使用者與所有相關資料（含 S3 物件） |
| GET | `/admin/users/{user_id}/entries` | 列出某使用者的日記 |
| GET | `/admin/users/{user_id}/login-records` | 某使用者的登入紀錄 |
| DELETE | `/admin/entries/{entry_id}` | 刪除公開日記 |
| GET | `/admin/audit-log` | 讀取 hash chain 審計日誌（`limit`、`offset`） |
| GET | `/admin/telegram/webhook-status` | Telegram `getWebhookInfo` |
| POST | `/admin/telegram/set-webhook` | 註冊 Telegram webhook |
| POST | `/admin/telegram/delete-webhook` | 移除 Telegram webhook |
| GET | `/admin/s3-orphans` | 偵測沒有被日記引用的 committed/過期物件 |
| POST | `/admin/s3-orphans/cleanup` | 從 S3 與 DB 刪除偵測到的孤兒物件 |

管理操作會寫入只追加的審計日誌（newline-delimited JSON 搭配 HMAC chain；
`AUDIT_LOG_PATH` 或 stderr），並可觸發 email/Telegram 通知。設定
`TELEGRAM_WEBHOOK_SECRET` 時，`POST /admin/telegram/set-webhook` 會將其註冊為
Telegram 的 `secret_token`。

## Telegram — `/telegram`

| Method | Path | Auth | 說明 |
| ------ | ---- | ---- | ---- |
| POST | `/telegram/webhook` | 公開 | 接收 Telegram update，處理 `/link <code>`。設定 `TELEGRAM_WEBHOOK_SECRET` 時必須帶 `X-Telegram-Bot-Api-Secret-Token`（否則 403）。bot 未設定時回傳 `{"ok": true}` |

## 測試 — `/testing`

公開掛載但**自我保護**：除非 `ENV=TEST`，每個 handler 都回傳 404。

| Method | Path | Auth | 說明 |
| ------ | ---- | ---- | ---- |
| POST | `/testing/login?email=...` | 公開* | 依 email 建立或取得使用者，並簽發真實的認證 cookie |

> 絕不可在正式環境使用 `ENV=TEST`，它會繞過 OAuth 並放寬 cookie 旗標。
