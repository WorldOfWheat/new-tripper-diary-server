import uuid
from datetime import datetime, timezone
from sqlalchemy import String, Integer, DateTime, ForeignKey, Uuid, Text
from sqlalchemy.orm import Mapped, mapped_column
from .base import Base


class CryptoIdentity(Base):
    __tablename__ = "crypto_identities"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"))
    identity_version: Mapped[int] = mapped_column(Integer)
    signing_public_key_b64: Mapped[str] = mapped_column(String)
    key_agreement_public_key_b64: Mapped[str] = mapped_column(String)
    pk_ciphertext: Mapped[str] = mapped_column(String)
    pk_alg: Mapped[str] = mapped_column(String(50))
    pk_nonce: Mapped[str] = mapped_column(String)
    pk_aad: Mapped[str | None] = mapped_column(String, nullable=True)
    pk_version: Mapped[int] = mapped_column(Integer)
    device_label: Mapped[str] = mapped_column(String(255))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )


class Prekey(Base):
    __tablename__ = "prekeys"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"))
    prekey_id: Mapped[int] = mapped_column(Integer)
    identity_version: Mapped[int] = mapped_column(Integer)
    public_key_b64: Mapped[str] = mapped_column(String)
    signature_b64: Mapped[str] = mapped_column(String)
    uploaded_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )
    claimed_by: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id"), nullable=True
    )


class FriendSecret(Base):
    """Stores shared secrets wrapped by master key, so they survive IndexedDB clears."""

    __tablename__ = "friend_secrets"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"))
    friend_user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"))
    # Wrapped shared secret envelope fields
    ciphertext_b64: Mapped[str] = mapped_column(Text)
    alg: Mapped[str] = mapped_column(String(50))
    nonce_b64: Mapped[str] = mapped_column(String)
    version: Mapped[int] = mapped_column(Integer)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )


class FriendRequest(Base):
    __tablename__ = "friend_requests"

    friend_request_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, primary_key=True, default=uuid.uuid4
    )
    from_user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"))
    to_user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"))
    status: Mapped[str] = mapped_column(
        String(50)
    )  # pending, active, rejected, cancelled
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )


class HandshakeMessage(Base):
    __tablename__ = "handshake_messages"

    message_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, primary_key=True, default=uuid.uuid4
    )
    friend_request_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("friend_requests.friend_request_id")
    )
    sender_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"))
    type: Mapped[str] = mapped_column(String(50))
    sender_identity_version: Mapped[int] = mapped_column(Integer)
    sender_ephemeral_public_key_b64: Mapped[str] = mapped_column(String)
    payload_ciphertext: Mapped[str] = mapped_column(String)
    payload_alg: Mapped[str] = mapped_column(String(50))
    payload_nonce: Mapped[str] = mapped_column(String)
    payload_aad: Mapped[str | None] = mapped_column(String, nullable=True)
    payload_version: Mapped[int] = mapped_column(Integer)
    signature_b64: Mapped[str] = mapped_column(String)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )


class Friendship(Base):
    __tablename__ = "friendships"

    friendship_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, primary_key=True, default=uuid.uuid4
    )
    user1_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"))
    user2_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )
