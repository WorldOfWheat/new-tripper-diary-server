import uuid
from typing import AsyncGenerator
from unittest.mock import AsyncMock, patch

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import (
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from app.main import app
from app.db.database import get_db
from app.models.base import Base
from app.models.user import User
from app.core.security import create_access_token

# Make JSONB work with SQLite by registering a type override.
# This is needed because the Entry model uses JSONB (PostgreSQL-specific)
# and tests run on SQLite in-memory.
from sqlalchemy import event, text
from sqlalchemy.engine import Engine
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.sqlite import base as sqlite_dialect
from sqlalchemy.ext.compiler import compiles


@compiles(JSONB, "sqlite")
def _compile_jsonb_sqlite(element, compiler, **kw):
    """Render JSONB columns as JSON when using SQLite."""
    return compiler.visit_JSON(element, **kw)


@event.listens_for(Engine, "connect")
def _set_sqlite_pragma(dbapi_connection, connection_record):
    """Enable WAL mode for SQLite."""
    cursor = dbapi_connection.cursor()
    cursor.execute("PRAGMA journal_mode=WAL")
    cursor.execute("PRAGMA foreign_keys=ON")
    cursor.close()


# Disable rate limiting in tests to avoid intermittent 429 failures
from app.core.ratelimit import RATE_LIMITS as _rl

for _k in list(_rl):
    _rl[_k] = (100000, 1)
_rl["/"] = (100000, 1)

# Use an in-memory SQLite database for testing
SQLALCHEMY_DATABASE_URL = "sqlite+aiosqlite:///:memory:"

engine = create_async_engine(
    SQLALCHEMY_DATABASE_URL,
    connect_args={"check_same_thread": False},
)
TestingSessionLocal = async_sessionmaker(
    autocommit=False,
    autoflush=False,
    bind=engine,
    class_=AsyncSession,
    expire_on_commit=False,
)


async def override_get_db() -> AsyncGenerator[AsyncSession, None]:
    async with TestingSessionLocal() as session:
        yield session


app.dependency_overrides[get_db] = override_get_db


@pytest_asyncio.fixture(autouse=True)
async def create_tables():
    """Create and drop all tables for each test."""
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)


@pytest_asyncio.fixture
async def db_session() -> AsyncGenerator[AsyncSession, None]:
    """Fixture to get a direct database session for tests."""
    async with TestingSessionLocal() as session:
        yield session


@pytest_asyncio.fixture
async def foreign_keys_off(
    db_session: AsyncSession,
) -> AsyncGenerator[AsyncSession, None]:
    """Temporarily disable SQLite FK checks to create legacy orphan rows."""
    await db_session.execute(text("PRAGMA foreign_keys=OFF"))
    try:
        yield db_session
    finally:
        await db_session.rollback()
        await db_session.execute(text("PRAGMA foreign_keys=ON"))
        await db_session.commit()


@pytest_asyncio.fixture
async def client() -> AsyncGenerator[AsyncClient, None]:
    """Fixture to get an HTTPX client for making API requests."""
    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://testserver"
    ) as ac:
        yield ac


@pytest_asyncio.fixture
async def test_user(db_session: AsyncSession) -> User:
    """Creates a test user in the database."""
    user = User(display_name="testuser@example.com")
    db_session.add(user)
    await db_session.commit()
    await db_session.refresh(user)
    return user


@pytest_asyncio.fixture
def auth_cookies(test_user: User) -> dict[str, str]:
    """Returns cookies with a valid JWT token for the test user.
    The API reads JWT from httpOnly cookies (access_token), not Authorization header.
    """
    access_token = create_access_token(subject=str(test_user.id))
    return {"access_token": access_token}


def _mock_google_exchange(code: str, redirect_uri: str) -> dict:
    """Mock Google OAuth token exchange for tests."""
    # Use code as unique sub identifier so different mock codes create different users
    return {
        "sub": f"google_{code}",
        "email": f"google_{code}@mock.example.com",
        "display_name": f"Google User ({code[:8]})",
        "avatar_url": "https://mock.example.com/google-avatar.png",
    }


def _mock_github_exchange(code: str, redirect_uri: str) -> dict:
    """Mock GitHub OAuth token exchange for tests."""
    return {
        "sub": f"github_{code}",
        "email": f"github_{code}@mock.example.com",
        "display_name": f"GitHub User ({code[:8]})",
        "avatar_url": "https://mock.example.com/github-avatar.png",
    }


@pytest.fixture(autouse=True)
def _patch_global_settings():
    """Automatically patch settings and functions so tests don't hit real services."""
    from app.core import audit_logger as _audit_logger

    # Never write to the operator audit log configured in a developer .env.
    _audit_logger._logger = None
    _audit_logger._last_hash = None

    with (
        patch("app.core.config.settings.AUDIT_LOG_PATH", ""),
        patch(
            "app.core.config.settings.TELEGRAM_BOT_TOKEN",
            "123456:ci-dummy-token",
        ),
        patch("app.core.config.settings.TELEGRAM_BOT_USERNAME", "ci_test_bot"),
        patch("app.core.config.settings.TELEGRAM_WEBHOOK_SECRET", ""),
        patch("app.core.config.settings.GOOGLE_CLIENT_ID", "test-google-client-id"),
        patch(
            "app.core.config.settings.GOOGLE_CLIENT_SECRET", "test-google-client-secret"
        ),
        patch(
            "app.core.config.settings.GOOGLE_REDIRECT_URI", "http://localhost/callback"
        ),
        patch("app.core.config.settings.GITHUB_CLIENT_ID", "test-github-client-id"),
        patch(
            "app.core.config.settings.GITHUB_CLIENT_SECRET", "test-github-client-secret"
        ),
        patch(
            "app.core.config.settings.GITHUB_REDIRECT_URI", "http://localhost/callback"
        ),
        patch(
            "app.api.auth._exchange_google_token",
            side_effect=_mock_google_exchange,
        ),
        patch(
            "app.api.auth._exchange_github_token",
            side_effect=_mock_github_exchange,
        ),
        patch(
            "app.api.auth._validate_oauth_state",
            return_value=True,
        ),
    ):
        yield

    _audit_logger._logger = None
    _audit_logger._last_hash = None
