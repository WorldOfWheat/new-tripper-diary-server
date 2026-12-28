import uuid
from datetime import datetime, timezone
from sqlalchemy import String, Integer, DateTime, ForeignKey, Uuid, Boolean, LargeBinary
from sqlalchemy.orm import Mapped, mapped_column, relationship
from .base import Base


class User(Base):
    __tablename__ = "users"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    email: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    display_name: Mapped[str] = mapped_column(String(255))
    avatar_url: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    token_version: Mapped[int] = mapped_column(Integer, default=0)
    telegram_chat_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    locale: Mapped[str] = mapped_column(String(10), default="en")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )


class OAuthAccount(Base):
    __tablename__ = "oauth_accounts"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    provider: Mapped[str] = mapped_column(String(50))
    sub: Mapped[str] = mapped_column(String(255))
    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE")
    )


class PasskeyCredential(Base):
    __tablename__ = "passkey_credentials"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE")
    )
    credential_id: Mapped[str] = mapped_column(String(512), unique=True, index=True)
    public_key_b64: Mapped[str] = mapped_column(String(1024))
    sign_count: Mapped[int] = mapped_column(Integer, default=0)
    display_name: Mapped[str] = mapped_column(String(255))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )


class PasskeyKeyEnvelope(Base):
    """Master Key wrapped by a WebAuthn PRF-derived passkey KEK.

    The server only stores the AEAD envelope. The PRF output and the KEK never
    leave the browser, so a stolen database still cannot decrypt diary content.
    """

    __tablename__ = "passkey_key_envelopes"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE")
    )
    credential_id: Mapped[str] = mapped_column(
        String(512), unique=True, index=True
    )
    ciphertext_b64: Mapped[str] = mapped_column(String)
    alg: Mapped[str] = mapped_column(String(50))
    nonce_b64: Mapped[str] = mapped_column(String)
    aad_b64: Mapped[str | None] = mapped_column(String, nullable=True)
    version: Mapped[int] = mapped_column(Integer)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
    )


class RecoveryKeyEnvelope(Base):
    """Master Key wrapped by an Argon2id recovery-passphrase-derived KEK.

    The server stores only the AEAD envelope and KDF parameters. The recovery
    passphrase and the KEK never leave the browser, so a stolen database still
    cannot decrypt diary content.
    """

    __tablename__ = "recovery_key_envelopes"

    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), primary_key=True
    )
    kdf_name: Mapped[str] = mapped_column(String(50))
    m: Mapped[int] = mapped_column(Integer)
    t: Mapped[int] = mapped_column(Integer)
    p: Mapped[int] = mapped_column(Integer)
    salt_b64: Mapped[str] = mapped_column(String)
    ciphertext_b64: Mapped[str] = mapped_column(String)
    alg: Mapped[str] = mapped_column(String(50))
    nonce_b64: Mapped[str] = mapped_column(String)
    aad_b64: Mapped[str | None] = mapped_column(String, nullable=True)
    version: Mapped[int] = mapped_column(Integer)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
    )


class MasterKeyChallenge(Base):
    __tablename__ = "master_key_challenges"

    challenge_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, primary_key=True, default=uuid.uuid4
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE")
    )
    challenge_b64: Mapped[str] = mapped_column(String)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class MasterKeyVerifier(Base):
    __tablename__ = "master_key_verifiers"

    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), primary_key=True
    )
    version: Mapped[int] = mapped_column(Integer)
    kdf_name: Mapped[str] = mapped_column(String(50))
    m: Mapped[int] = mapped_column(Integer)
    t: Mapped[int] = mapped_column(Integer)
    p: Mapped[int] = mapped_column(Integer)
    salt_b64: Mapped[str] = mapped_column(String)
    verifier_b64: Mapped[str] = mapped_column(String)
    hint: Mapped[str | None] = mapped_column(String, nullable=True)


class LoginRecord(Base):
    __tablename__ = "login_records"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), index=True, nullable=True
    )
    ip_address: Mapped[str] = mapped_column(String(45))
    auth_method: Mapped[str] = mapped_column(
        String(50)
    )  # e.g. "oauth:google", "oauth:github", "passkey"
    success: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )


class RefreshToken(Base):
    __tablename__ = "refresh_tokens"

    jti: Mapped[str] = mapped_column(String(36), primary_key=True)
    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE")
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    revoked_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )


class TelegramLinkCode(Base):
    """One-time verification code for linking a Telegram account to a user."""

    __tablename__ = "telegram_link_codes"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), index=True
    )
    code: Mapped[str] = mapped_column(String(32), unique=True, index=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    used: Mapped[bool] = mapped_column(Boolean, default=False)
