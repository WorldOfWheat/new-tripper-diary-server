# Tripper Diary — Backend Server

> End-to-end encrypted diary backend built with [FastAPI](https://fastapi.tiangolo.com/).

The server stores **only encrypted data** — it never has access to plaintext diary entries, master keys, or private keys. All encryption happens client-side.

## Tech Stack

| Layer        | Technology                                                 |
| ------------ | ---------------------------------------------------------- |
| Framework    | [FastAPI](https://fastapi.tiangolo.com/) (Python ≥3.14)    |
| ORM          | [SQLAlchemy 2.0](https://www.sqlalchemy.org/) (async)      |
| Migrations   | [Alembic](https://alembic.sqlalchemy.org/)                 |
| Database     | PostgreSQL (production) / SQLite (development)             |
| Auth         | OAuth 2.0 (Google, GitHub), JWT, WebAuthn / Passkey        |
| Object Store | S3-compatible (MinIO for local dev, AWS S3 for production) |
| Encryption   | Argon2id, Ed25519, X25519, NaCl secretbox                  |

## Features

- **OAuth login** — Google, GitHub, and Keycloak
- **Passkey / WebAuthn** — passwordless authentication
- **Master key** — Argon2id-based master password verification (offline-capable)
- **Crypto identity** — Ed25519 signing + X25519 key agreement (Signal-like)
- **Prekeys** — one-time prekey bundles for asynchronous friend handshake
- **Entries** — create, read, update, delete encrypted diary entries
- **Object storage** — presigned S3 URLs for encrypted payload upload/download
- **Friends** — search users, send/receive friend requests with E2EE handshake
- **Shares** — share encrypted entry keys with friends
- **Friend secrets** — store wrapped shared secrets (for friend-specific encryption)
- **Admin API** — user management, audit log, Telegram webhook config
- **Telegram bot** — login notifications and bot integration
- **Rate limiting** — per-IP rate limiting middleware
- **Request logging** — structured request/response logging

## Quick Start (Development)

### Prerequisites

- Python ≥3.14
- [uv](https://docs.astral.sh/uv/) (package manager)

### 1. Setup

```bash
# Clone the repository
cd tripper-diary-server

# Create virtual environment and install dependencies
uv venv
source .venv/bin/activate
uv sync

# Copy environment variables
cp .env.example .env
```

### 2. Configure `.env`

Edit `.env` with your settings. For local development with SQLite and MinIO:

```env
DATABASE_URL=sqlite+aiosqlite:///./data.db
SECRET_KEY=change-me-to-a-long-random-string
CORS_ORIGINS=http://localhost:3000
REGISTRATION_ENABLED=true
```

### 3. Run database migrations

```bash
alembic upgrade head
```

### 4. Start the server

```bash
uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload
```

The API will be available at [http://localhost:8000](http://localhost:8000).  
Interactive docs at [http://localhost:8000/docs](http://localhost:8000/docs).

## Run with Docker Compose (Full Stack)

From the project root (`FUCK/`):

```bash
docker compose up -d
```

This starts:

| Service       | URL                           |
| ------------- | ----------------------------- |
| Server        | http://localhost:8000         |
| Web           | http://localhost:3000         |
| PostgreSQL    | localhost:5432                |
| MinIO S3      | http://localhost:9000 (API)   |
| MinIO Console | http://localhost:9001 (admin) |

## Project Structure

```
tripper-diary-server/
├── app/
│   ├── api/            # Route handlers
│   │   ├── auth.py     # OAuth, JWT, passkey
│   │   ├── me.py       # User profile, master key, crypto identity
│   │   ├── entries.py  # Diary entries CRUD
│   │   ├── objects.py  # S3 presigned URLs
│   │   ├── friends.py  # Friend requests, handshake messages
│   │   ├── prekeys.py  # Prekey management & claiming
│   │   ├── shares.py   # Entry sharing
│   │   ├── admin.py    # Admin operations
│   │   ├── passkey.py  # WebAuthn endpoints
│   │   └── telegram_bot.py
│   ├── core/           # Config, security, middleware
│   │   ├── config.py   # Pydantic settings
│   │   ├── security.py # JWT, password hashing
│   │   ├── s3.py       # S3 client
│   │   ├── email.py    # SMTP email notifications
│   │   ├── ratelimit.py
│   │   └── request_logger.py
│   ├── db/             # Database session & engine
│   ├── models/         # SQLAlchemy ORM models
│   └── schemas/        # Pydantic request/response schemas
├── alembic/            # Database migrations
├── tests/              # pytest test suite
├── scripts/            # Seed scripts
├── Dockerfile
├── pyproject.toml
└── README.md
```

## API Endpoints

| Prefix            | Description                                   |
| ----------------- | --------------------------------------------- |
| `GET /health`     | Health check                                  |
| `/api/v1/auth`    | OAuth providers, login, refresh, logout       |
| `/api/v1/me`      | Profile, master key, crypto identity, prekeys |
| `/api/v1/entries` | Diary entries CRUD + friends/public listings  |
| `/api/v1/objects` | S3 presigned upload/download URLs             |
| `/api/v1/friends` | Friend requests, handshake, search            |
| `/api/v1/prekeys` | Claim one-time prekeys, lookup identities     |
| `/api/v1/shares`  | Incoming/outgoing entry shares                |
| `/api/v1/admin`   | User management, audit log                    |
| `/api/v1/passkey` | WebAuthn registration & login                 |

## Testing

The suite runs on in-memory SQLite and needs **no external services** — no
Postgres, no S3, no OAuth provider. 263 tests complete in ~6 seconds.

### Quick start

```bash
./test.sh
```

This runs the full suite with a coverage summary:

```
TOTAL                         2802    369    87%
261 passed, 2 skipped in 6.33s
```

### Options

| Command                | Effect                             |
| ---------------------- | ---------------------------------- |
| `./test.sh`            | Tests + terminal coverage summary  |
| `./test.sh --html`     | Also write `htmlcov/index.html`    |
| `./test.sh --xml`      | Also write `coverage.xml` (for CI) |
| `./test.sh --no-cov`   | Plain pytest, no coverage overhead |
| `./test.sh -k entries` | Extra args are forwarded to pytest |

### Environment variables

`test.sh` exports dummy values for the variables that
[`app/core/config.py`](app/core/config.py) requires, so it works out of the box
with no `.env` file. Each is applied only when not already set, so a real
`.env` or shell export always takes precedence.

| Variable                | Why it is needed                                       |
| ----------------------- | ------------------------------------------------------ |
| `SECRET_KEY`            | Required, no default; must be ≥32 characters           |
| `S3_BUCKET_NAME`        | Required, no default                                   |
| `S3_ENDPOINT_URL`       | Non-empty credentials needed for presigned-URL signing |
| `S3_REGION_NAME`        | ″                                                      |
| `S3_ACCESS_KEY_ID`      | ″ (signing is local — no network call is made)         |
| `S3_SECRET_ACCESS_KEY`  | ″                                                      |
| `TELEGRAM_BOT_TOKEN`    | `/me/telegram/request-link` returns 503 without it     |
| `TELEGRAM_BOT_USERNAME` | ″                                                      |

### Running pytest directly

```bash
uv run pytest -q
uv run pytest --cov=app --cov-report=term-missing
```

### CI

[`.github/workflows/tests.yml`](.github/workflows/tests.yml) runs the same
suite on every push/PR, with the identical dummy env vars.

## Production Considerations

- Use **PostgreSQL** (not SQLite) — configure `DATABASE_URL` with `postgresql+asyncpg://`
- Set a strong `SECRET_KEY` (≥32 random characters)
- Configure S3 credentials for object storage
- Set `REGISTRATION_ENABLED=false` after initial user setup if desired
- Configure SMTP for email notifications
- Set up proper CORS origins in production
- Use `uvicorn` behind a reverse proxy (nginx, Caddy) for production

## License

Private — internal project.
