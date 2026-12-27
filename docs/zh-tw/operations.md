# 維運手冊

> 正式環境的日常維運。首次部署見 [deployment.md](deployment.md)，版本升級見
> [upgrading.md](upgrading.md)。

## S3 bucket CORS

瀏覽器會用 presigned URL 直接上傳/下載物件，因此 bucket 必須允許前端來源的
`PUT` 與 `GET`。最小設定：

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

`AllowedOrigins` 只放正式前端 origin。MinIO 請用 `mc cors set` 或 console 設定。
沒有 CORS 時，即使 presigned URL 有效，瀏覽器仍會擋下上傳。

## 備份與還原

PostgreSQL 存中介資料、包裝後的金鑰與社交關係；S3 存加密 payload。**兩者必須
成對備份**：只有資料庫無法還原日記內容，只有 bucket 則缺少金鑰與 ownership。

### 備份

```bash
pg_dump --format=custom --no-owner \
  "postgresql://tripper:***@db:5432/tripper_diary" \
  > backup/tripper-$(date +%F).dump

mc mirror --overwrite myminio/tripper-diary backup/s3/tripper-diary

cp /var/log/tripper/audit.ndjson backup/audit-$(date +%F).ndjson
```

備份要加密，並存到不同帳號/專案。加密物件少了資料庫中的包裝金鑰也無法使用，但
中介資料仍屬敏感。

### 還原

1. 停止 server，避免寫入。
2. 將資料庫還原到空資料庫。
3. 還原 bucket，或讓 server 指向還原後的 bucket。
4. 執行 `alembic upgrade head`，啟動 server。
5. 驗證 `/health`，登入並實際解密一則日記。

```bash
pg_restore --clean --if-exists --no-owner \
  --dbname "postgresql://tripper:***@db:5432/tripper_diary" \
  backup/tripper-2026-11-13.dump
```

每輪 release 至少要在 staging 測試一次還原。

## 金鑰與機密輪替

| 機密 | 輪替影響 | 做法 |
| ---- | -------- | ---- |
| `SECRET_KEY` | 所有 JWT 失效，使用者需重新登入；若未設 `AUDIT_HMAC_KEY`，舊審計日誌也無法驗證 | 先設好 `AUDIT_HMAC_KEY`，再換 `SECRET_KEY` |
| `AUDIT_HMAC_KEY` | 新日誌用新金鑰，舊日誌保留舊簽章 | 先驗證/歸檔現有日誌，換新 `AUDIT_LOG_PATH` 後再部署 |
| S3 存取金鑰 | 新 presigned URL 使用新憑證 | 在物件儲存輪替後更新環境並重啟 |
| OAuth client secret | 既有 session 不受影響，新登入失敗 | 在 provider console 輪替後更新環境 |
| `TELEGRAM_BOT_TOKEN` | Bot API 失敗 | 用 BotFather 撤銷、更新 token、重設 webhook |
| `TELEGRAM_WEBHOOK_SECRET` | 沒有新 token 的請求會被 403 | 更新環境後呼叫 `POST /admin/telegram/set-webhook` |

Master Key 在使用者端，營運者無法輪替。使用者變更 master password 時由用戶端
重新包裝，server 只原子性地替換 wrapped blobs。選用的 passkey 解鎖 envelope
（`passkey_key_envelopes`）同樣只是密文：營運者無法解密、會隨資料庫備份保存，
並在 re-key 或刪除對應 passkey credential 時刪除。

## 監控與告警

至少監控：

- `/health` 連續失敗或非 200。
- 5xx 比例異常、429 持續飆高。
- `Periodic cleanup failed` 日誌。
- 審計日誌寫入失敗或 HMAC chain 中斷。
- `GET /admin/s3-orphans` 的 orphan 數量成長。
- 資料庫連線池耗盡與磁碟用量。
- 備份失敗或當日備份缺失。

應用目前只輸出結構化 request/audit log，沒有 Prometheus metrics。可從反向代理/
容器 runtime 收集延遲與錯誤率，或在擴充到多個 instance 前加上 metrics exporter。

## 反向代理與限流

限流器是行程內記憶體，以 client IP + 完整請求路徑為 key（限制值依路徑前綴選擇）。
轉送標頭只在 `TRUST_PROXY_HEADERS=true` 時被信任；請只在會覆寫
`X-Forwarded-For` / `X-Real-IP` 的代理後方啟用，否則 client 可偽造。多個
worker/replica 時，請在 edge（nginx `limit_req`、Cloudflare、API gateway）做
全域限流。

## 資料生命週期與刪除

- `DELETE /admin/users/{user_id}` 會刪除使用者與相關資料列，並刪除關聯的 S3 物件。
- 備份會保留已刪除資料直到到期；隱私政策需說明，並在必要時處理備份中的刪除請求。
- 前端可將所有日記匯出為 ZIP，該壓縮檔是**明文**；請提醒使用者妥善保管。
- 登入紀錄每人只保留最近 200 筆；審計日誌依 `AUDIT_LOG_PATH` 的保存政策處理。

## 災難復原

1. 宣告事件並凍結部署。
2. 在隔離環境還原最近一次驗證過的資料庫 + bucket。
3. 若懷疑遭入侵，輪替 `SECRET_KEY`、S3、OAuth、Telegram 機密。
4. 接受新寫入前先驗證審計日誌完整性。
5. 恢復流量，並撰寫事後檢討（時間線、影響、後續行動）。
