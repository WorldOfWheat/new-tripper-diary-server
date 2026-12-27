# 測試

> English: [testing.md](../testing.md)

> 測試套件跑在 in-memory SQLite，不需要任何外部服務——不需要 Postgres、S3、
> OAuth provider、SMTP 或 Telegram。測試透過 `httpx.ASGITransport` 在行程內呼叫
> 應用程式。

## 快速開始

```bash
./test.sh
```

`test.sh` 會為 `app/core/config.py` 需要的設定匯出假值，然後以
`--cov=app --cov-report=term-missing` 執行 pytest。每個假變數只有在尚未設定時才會
套用，因此真實的 `.env` 或 shell export 永遠優先。

## 選項

| 指令 | 效果 |
| ---- | ---- |
| `./test.sh` | 測試 + 終端覆蓋率摘要 |
| `./test.sh --html` | 另存 `htmlcov/index.html` |
| `./test.sh --xml` | 另存 `coverage.xml`（CI 用） |
| `./test.sh --no-cov` | 純 pytest，不計算覆蓋率 |
| `./test.sh -k entries` | 額外參數會轉給 pytest |

## 假環境變數

| 變數 | 為何需要 |
| ---- | -------- |
| `SECRET_KEY` | 必填、無預設；至少 32 字元 |
| `S3_BUCKET_NAME` | 必填、無預設 |
| `S3_ENDPOINT_URL` | presigned URL 簽章需要非空憑證 |
| `S3_REGION_NAME` | 同上 |
| `S3_ACCESS_KEY_ID` | 同上（簽章在本機完成，不會發出網路請求） |
| `S3_SECRET_ACCESS_KEY` | 同上 |
| `TELEGRAM_BOT_TOKEN` | 未設定時 `/me/telegram/request-link` 回 503 |
| `TELEGRAM_BOT_USERNAME` | 同上 |
| `AUDIT_LOG_PATH` | 設為空以覆蓋 `.env`，避免測試寫入正式審計日誌 |

## 檔案佈局

| 檔案 | 涵蓋範圍 |
| ---- | -------- |
| `tests/conftest.py` | Engine/session fixture、in-process client、使用者、認證 cookie、OAuth mock |
| `tests/test_auth*.py` | OAuth provider/callback（Google、GitHub、OIDC）、refresh 輪換、登出 |
| `tests/test_passkey.py` | WebAuthn 註冊/登入、一次性註冊 challenge（`challenge_id`、舊狀態清理、舊用戶端 clientDataJSON 比對）、credential 列出/改名/刪除、PRF envelope CRUD/所有權/驗證、登入回傳 `key_envelope`、re-key 清理 |
| `tests/test_me*.py` | 個人資料、master-key 驗證/verifier/變更、re-key、登入紀錄、Telegram 連結 |
| `tests/test_deps.py` | Token 解析、IP 解析、認證依賴邊界案例 |
| `tests/test_friends_and_shares.py` | 身分查詢、`handshake-v3` 轉送、好友接受、日記分享 |
| `tests/test_entries*.py` | CRUD、cursor 分頁、篩選、日期、公開/朋友列表、share key |
| `tests/test_objects*.py` | Presign 上傳/commit/下載、授權矩陣 |
| `tests/test_friends*.py` | 搜尋、邀請、handshake、安全碼、簽章 |
| `tests/test_entry_tags.py` | 標籤正規化/去重、每位使用者的標籤列表、標籤篩選、孤立標籤清理 |
| `tests/test_database.py` | `get_db` 非同步 session 依賴 |
| `tests/test_friend_secrets.py` | 包裝共享密鑰 CRUD |
| `tests/test_pending_handshake_keys.py` | 包裝 `EK_A` 上傳、outgoing 列表、完成／拒絕／到期刪除、re-key |
| `tests/test_shares.py` | 分享建立與收件列表 |
| `tests/test_admin.py` | 使用者刪除連鎖、審計日誌、Telegram webhook 管理、S3 孤兒 |
| `tests/test_audit_logger.py` | Hash chain、HMAC 驗證、讀取 |
| `tests/test_email.py` | 登入/管理/登入失敗通知，`en` 與 `zh-TW` |
| `tests/test_telegram_bot.py` | Webhook 指令、`/link` 流程 |
| `tests/test_cleanup.py` | 過期資料清理與週期性迴圈 |
| `tests/test_testing_router.py` | `ENV=TEST` 以外 `/testing/*` 回 404 |

## Fixture 一覽

- `client` — 搭配 `ASGITransport(app=app)` 的 `httpx.AsyncClient`。
- `db_session` — 對 in-memory SQLite 的非同步 SQLAlchemy session。
- `test_user` — 已 commit 的 `User`。
- `auth_cookies` — `test_user` 的 `{"access_token": ...}`；API 從 cookie 讀 JWT，
  不是 header。
- `admin_cookies`、`normal_cookies` — `test_admin.py` 使用的 admin/非 admin 變體。

## 直接執行 pytest

```bash
uv run pytest -q
uv run pytest --cov=app --cov-report=term-missing
```

若 `uv` 無法存取其快取目錄，也可以直接呼叫 venv 內的執行檔
（`./.venv/bin/pytest`）。

## CI

`.github/workflows/tests.yml` 在每次 push/PR 以相同的假環境變數執行同一套測試。
另一個 `migrations` job 會啟動 PostgreSQL 17 service，執行
`alembic upgrade head` 與 `alembic current`，驗證正式環境 migration 路徑。
`release.yml` 會在版本 tag 上先跑測試，再建立 GitHub release。

## 新增測試

1. 把 API 測試放在 `tests/test_<domain>*.py`。
2. 使用 `client` / `auth_cookies` fixture，不要手動建 token。
3. 密碼學功能要斷言*伺服器*能保證的事：密文原樣轉送、授權邊界成立、竄改被拒絕，
   而不是明文可被復原。
4. 迭代時先跑 `./test.sh -k your_new_test`，再跑完整套件。
