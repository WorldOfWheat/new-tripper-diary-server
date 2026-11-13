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
- **Admin API** — user management, audit log, Telegram webhook config, S3 orphan cleanup
- **Telegram bot** — login notifications, account linking, bot integration
- **Localised notifications** — email and Telegram messages in English and Traditional Chinese (`zh-TW`), per-user locale
- **Rate limiting** — per-IP sliding-window rate limiting middleware
- **Request logging** — structured request/response logging
- **Audit log** — append-only, HMAC-chained JSON log of admin actions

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
│   ├── api/                  # Route handlers
│   │   ├── auth.py           # OAuth (Google/GitHub/Keycloak), refresh, logout
│   │   ├── passkey.py        # WebAuthn registration, login, credential management
│   │   ├── me.py             # Profile, master key, re-key, crypto identity
│   │   ├── entries.py        # Diary entries CRUD, public/friends listings, share keys
│   │   ├── objects.py        # S3 presigned upload/download
│   │   ├── friends.py        # Friend requests, search, handshake messages
│   │   ├── friend_secrets.py # Wrapped shared secrets
│   │   ├── prekeys.py        # Public prekeys, private-key storage, claiming
│   │   ├── shares.py         # Entry sharing
│   │   ├── admin.py          # Admin operations, audit log, S3 orphans
│   │   ├── telegram_bot.py   # Telegram webhook (/link)
│   │   ├── deps.py           # Auth/DB dependencies, client IP
│   │   └── testing.py        # Test-only router (ENV=TEST only)
│   ├── core/                 # Config, security, middleware
│   │   ├── config.py         # Pydantic settings
│   │   ├── security.py       # JWT creation/verification
│   │   ├── cookies.py        # Auth cookie flags
│   │   ├── s3.py             # S3 client & presigning
│   │   ├── email.py          # SMTP + Telegram notifications
│   │   ├── i18n.py           # en / zh-TW message templates
│   │   ├── audit_logger.py   # HMAC-chained audit log
│   │   ├── cleanup.py        # Periodic expired-record cleanup
│   │   ├── startup_check.py  # Startup self-checks
│   │   ├── error_handler.py  # Unified error envelope
│   │   ├── ratelimit.py
│   │   └── request_logger.py
│   ├── db/                   # Database session & engine
│   ├── models/               # SQLAlchemy ORM models
│   └── schemas/              # Pydantic request/response schemas
├── alembic/                  # Database migrations
├── docs/                     # Detailed documentation (see below)
├── tests/                    # pytest test suite
├── scripts/                  # Seed scripts
├── Dockerfile
├── pyproject.toml
├── test.sh
└── README.md
```

## Documentation

| Document | Contents |
| -------- | -------- |
| [docs/architecture.md](docs/architecture.md) | Components, request life cycle, middleware order, data model, encryption model |
| [docs/api.md](docs/api.md) | Full endpoint reference, auth rules, error shape, rate limits |
| [docs/testing.md](docs/testing.md) | Test suite layout, fixtures, `test.sh` options, CI |
| [docs/deployment.md](docs/deployment.md) | Environment variables, Docker Compose, production checklist |
| [docs/zh-tw/](docs/zh-tw/architecture.md) | 繁體中文（zh-TW）：[架構](docs/zh-tw/architecture.md)、[API](docs/zh-tw/api.md)、[測試](docs/zh-tw/testing.md)、[部署](docs/zh-tw/deployment.md) |

## API Endpoints

| Prefix                    | Description                                        |
| ------------------------- | -------------------------------------------------- |
| `GET /health`             | Health check                                       |
| `/api/v1/auth`            | OAuth providers, login, refresh, logout            |
| `/api/v1/auth/passkey`    | WebAuthn registration, login, credential management |
| `/api/v1/me`              | Profile, master key, re-key, crypto identity, Telegram link |
| `/api/v1/entries`         | Diary entries CRUD + friends/public listings       |
| `/api/v1/objects`         | S3 presigned upload/download URLs                  |
| `/api/v1/friends`         | Friend requests, handshake, search                 |
| `/api/v1/friend-secrets`  | Wrapped shared secrets for friends                 |
| `/api/v1/prekeys`         | Claim one-time prekeys, lookup identities          |
| `/api/v1/me/prekey-private-keys` | Append-only wrapped prekey private keys     |
| `/api/v1/shares`          | Incoming/outgoing entry shares                     |
| `/api/v1/admin`           | User management, audit log, S3 orphans             |
| `/api/v1/telegram`        | Telegram bot webhook                               |
| `/api/v1/testing`         | Test-only login (mounted only when `ENV=TEST`)     |

See [docs/api.md](docs/api.md) for the complete endpoint reference.

## Testing

The suite runs on in-memory SQLite and needs **no external services** — no
Postgres, no S3, no OAuth provider. 310 tests complete in ~7 seconds.

### Quick start

```bash
./test.sh
```

This runs the full suite with a coverage summary:

```
TOTAL                         2871    293    90%
308 passed, 2 skipped in 7.03s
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

See [docs/deployment.md](docs/deployment.md) for the full environment variable
reference and production checklist.

## License

Private — internal project.
