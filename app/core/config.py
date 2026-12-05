from pydantic_settings import BaseSettings, SettingsConfigDict
from typing import List
from pydantic import AliasChoices, Field, field_validator


def _oidc_env(suffix: str) -> AliasChoices:
    """Accept OIDC_* env names, falling back to the legacy provider-prefixed names."""
    return AliasChoices(f"OIDC_{suffix}", f"KEYCLOAK_{suffix}")


class Settings(BaseSettings):
    # Runtime environment: "development" | "test" | "production".
    # Defaults to "development" so an unset ENV never enables test-only code.
    ENV: str = "development"

    DATABASE_URL: str = "sqlite+aiosqlite:///./test.db"

    SECRET_KEY: str

    @field_validator("SECRET_KEY")
    @classmethod
    def secret_key_min_length(cls, v: str) -> str:
        if len(v) < 32:
            raise ValueError("SECRET_KEY must be at least 32 characters long")
        return v

    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 1440
    REFRESH_TOKEN_EXPIRE_DAYS: int = 30

    S3_ENDPOINT_URL: str | None = None
    S3_REGION_NAME: str | None = None
    S3_ACCESS_KEY_ID: str | None = None
    S3_SECRET_ACCESS_KEY: str | None = None
    S3_BUCKET_NAME: str

    GOOGLE_CLIENT_ID: str | None = None
    GOOGLE_CLIENT_SECRET: str | None = None
    GOOGLE_REDIRECT_URI: str | None = None
    GITHUB_CLIENT_ID: str | None = None
    GITHUB_CLIENT_SECRET: str | None = None
    GITHUB_REDIRECT_URI: str | None = None

    # Generic third-party OAuth via OpenID Connect discovery.
    OIDC_CLIENT_ID: str | None = Field(
        default=None, validation_alias=_oidc_env("CLIENT_ID")
    )
    OIDC_CLIENT_SECRET: str | None = Field(
        default=None, validation_alias=_oidc_env("CLIENT_SECRET")
    )
    OIDC_ISSUER_URL: str | None = Field(
        default=None,  # e.g. https://idp.example.com/realms/myrealm
        validation_alias=_oidc_env("ISSUER_URL"),
    )
    OIDC_REDIRECT_URI: str | None = Field(
        default=None, validation_alias=_oidc_env("REDIRECT_URI")
    )

    ADMIN_EMAILS: str = ""

    # Path to the audit log file (newline-delimited JSON). If empty, audit logs go to stderr.
    AUDIT_LOG_PATH: str = ""
    # Dedicated HMAC key for the audit log. Keep this stable across SECRET_KEY
    # rotations so existing audit entries remain verifiable. If empty, the key
    # is derived from SECRET_KEY (legacy behaviour).
    AUDIT_HMAC_KEY: str = ""

    # Passkey / WebAuthn settings (used for frontend RP ID validation)
    PASSKEY_RP_ID: str = "localhost"
    PASSKEY_RP_ORIGIN: str = "http://localhost:3000"

    # CORS: comma-separated list of allowed origins (e.g. "http://localhost:3000,https://example.com")
    CORS_ORIGINS: str = "http://localhost:3000"

    # When False, only existing users can log in; new user registration is disabled.
    REGISTRATION_ENABLED: bool = True

    # Trust X-Forwarded-For / X-Real-IP. Only enable this when the app is behind
    # a proxy that overwrites those headers; otherwise clients can spoof their IP
    # and bypass rate limits.
    TRUST_PROXY_HEADERS: bool = False

    # Prekey claim limits (per rolling hour). These prevent one account from
    # draining another user's one-time-prekey pool, which would force the weaker
    # legacy single-DH handshake.
    PREKEY_CLAIM_LIMIT_PER_TARGET_PER_HOUR: int = 20
    PREKEY_CLAIM_GLOBAL_LIMIT_PER_TARGET_PER_HOUR: int = 200
    # Cleanup retention for claimed prekeys and unclaimed prekeys.
    PREKEY_CLAIMED_RETENTION_DAYS: int = 7
    PREKEY_UNCLAIMED_EXPIRY_DAYS: int = 30

    # ── SMTP / Email notifications ────────────────────────────────────────
    SMTP_HOST: str = ""
    SMTP_PORT: int = 587
    SMTP_USE_TLS: bool = True
    SMTP_USERNAME: str = ""
    SMTP_PASSWORD: str = ""
    SMTP_FROM_ADDRESS: str = ""

    # ── Telegram Bot ──────────────────────────────────────────────────────
    TELEGRAM_BOT_TOKEN: str = ""
    # The bot's username (without @) – used to display to users during linking
    TELEGRAM_BOT_USERNAME: str = ""
    # Optional secret_token registered with Telegram. When set, incoming
    # webhook calls must carry the matching X-Telegram-Bot-Api-Secret-Token.
    TELEGRAM_WEBHOOK_SECRET: str = ""

    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8")

    @property
    def is_test(self) -> bool:
        """True only when ENV is explicitly set to TEST.

        Used to gate test-only endpoints and to relax cookie flags so that
        integration tests can run over plain HTTP on localhost.
        """
        return self.ENV.strip().upper() == "TEST"

    @property
    def is_production(self) -> bool:
        """True only when ENV is explicitly set to production.

        Production deployments must run Alembic migrations; the startup
        ``create_all`` convenience is skipped so schema changes always go
        through a reviewed migration.
        """
        return self.ENV.strip().lower() == "production"

    @property
    def cors_origin_list(self) -> List[str]:
        """Parse CORS_ORIGINS into a list of allowed origin strings."""
        return [
            origin.strip() for origin in self.CORS_ORIGINS.split(",") if origin.strip()
        ]


settings = Settings()
