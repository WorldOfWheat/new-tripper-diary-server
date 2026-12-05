# Tripper Diary — 後端（Server）

> 端對端加密日記的後端，使用 [FastAPI](https://fastapi.tiangolo.com/) 打造。

伺服器只儲存**密文與公鑰**，不會接觸日記明文、Master Key 或私鑰。加密全部在客戶端完成。技術細節請見 [`docs/`](docs/)。

## 需求

- Python ≥3.14
- [uv](https://docs.astral.sh/uv/)（套件管理）

## 快速啟動

```bash
cd tripper-diary-server

# 建立虛擬環境並安裝依賴
uv venv
source .venv/bin/activate
uv sync

# 建立環境變數檔
cp .env.example .env
```

編輯 `.env`。本機開發（SQLite + MinIO）最小設定：

```env
DATABASE_URL=sqlite+aiosqlite:///./data.db
SECRET_KEY=change-me-to-a-long-random-string
CORS_ORIGINS=http://localhost:3000
REGISTRATION_ENABLED=true
S3_BUCKET_NAME=tripper-diary
S3_ENDPOINT_URL=http://localhost:9000
S3_REGION_NAME=us-east-1
S3_ACCESS_KEY_ID=minioadmin
S3_SECRET_ACCESS_KEY=minioadmin
```

### 資料庫遷移（僅 PostgreSQL）

預設的 SQLite 開發環境會在啟動時自動建表，可跳過此步。若 `DATABASE_URL` 指向 PostgreSQL：

```bash
alembic upgrade head
```

### 啟動

```bash
uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload
```

- API：<http://localhost:8000>
- 互動式文件：<http://localhost:8000/docs>

## 測試

```bash
./test.sh
```

測試使用記憶體 SQLite，不需要 Postgres、S3 或 OAuth provider。

## 文件

| 文件                                         | 內容                                         |
| -------------------------------------------- | -------------------------------------------- |
| [docs/architecture.md](docs/architecture.md) | 元件、請求生命週期、資料模型、加密模型       |
| [docs/api.md](docs/api.md)                   | API 端點、認證規則、錯誤格式、分頁、速率限制 |
| [docs/deployment.md](docs/deployment.md)     | 環境變數、Docker Compose、生產檢查清單       |
| [docs/operations.md](docs/operations.md)     | S3 CORS、備份還原、金鑰輪替、監控            |
| [docs/testing.md](docs/testing.md)           | 測試結構、fixtures、`test.sh` 選項           |
| [docs/zh-tw/](docs/zh-tw/architecture.md)    | 繁體中文文件                                 |
| [SECURITY.md](SECURITY.md)                   | 安全邊界與漏洞回報                           |
| [CHANGELOG.md](CHANGELOG.md)                 | 版本紀錄                                     |

## 授權

Proprietary — 僅供內部使用。請見 [LICENSE](LICENSE)。
