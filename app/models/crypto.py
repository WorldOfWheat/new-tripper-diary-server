import uuid
from datetime import datetime, timezone
from sqlalchemy import (
    String,
    Integer,
    DateTime,
    ForeignKey,
    Uuid,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column
from .base import Base


class CryptoIdentity(Base):
    __tablename__ = "crypto_identities"
    __table_args__ = (UniqueConstraint("user_id", name="uq_crypto_identity_user"),)

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE")
    )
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


class FriendSecret(Base):
    """Stores shared secrets wrapped by master key, so they survive IndexedDB clears."""

    __tablename__ = "friend_secrets"
    __table_args__ = (
        UniqueConstraint(
            "user_id", "friend_user_id", name="uq_friend_secret_user_friend"
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE")
    )
    friend_user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE")
    )
    # Wrapped shared secret envelope fields
    ciphertext_b64: Mapped[str] = mapped_column(Text)
    alg: Mapped[str] = mapped_column(String(50))
    nonce_b64: Mapped[str] = mapped_column(String)
    aad_b64: Mapped[str | None] = mapped_column(String, nullable=True)
    version: Mapped[int] = mapped_column(Integer)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )


class FriendRequest(Base):
    __tablename__ = "friend_requests"

    friend_request_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, primary_key=True, default=uuid.uuid4
    )
    from_user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE")
    )
    to_user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE")
    )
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
        ForeignKey("friend_requests.friend_request_id", ondelete="CASCADE")
    )
    sender_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE")
    )
    type: Mapped[str] = mapped_column(String(50))
    sender_identity_version: Mapped[int] = mapped_column(Integer)
    # The sender's ephemeral X25519 public key. In handshake-v3 the initiator
    # sends one in the friend request and the responder sends one in the reply.
    sender_ephemeral_public_key_b64: Mapped[str] = mapped_column(String)
    # The reply carries an AEAD payload encrypted with the derived shared secret.
    # The initial request has no shared secret yet, so these fields are nullable.
    payload_ciphertext: Mapped[str | None] = mapped_column(String, nullable=True)
    payload_alg: Mapped[str | None] = mapped_column(String(50), nullable=True)
    payload_nonce: Mapped[str | None] = mapped_column(String, nullable=True)
    payload_aad: Mapped[str | None] = mapped_column(String, nullable=True)
    payload_version: Mapped[int | None] = mapped_column(Integer, nullable=True)
    signature_b64: Mapped[str] = mapped_column(String)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )


class PendingHandshakeKey(Base):
    """Initiator's ephemeral private key, wrapped by the Master Key.

    The server only sees ciphertext. Keeping this row lets the initiator finish
    a pending handshake after clearing IndexedDB or switching devices; it is
    deleted when the handshake completes, is rejected, or expires.
    """

    __tablename__ = "pending_handshake_keys"
    __table_args__ = (
        UniqueConstraint(
            "friend_request_id", name="uq_pending_handshake_request"
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    friend_request_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("friend_requests.friend_request_id", ondelete="CASCADE")
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE")
    )
    ciphertext_b64: Mapped[str] = mapped_column(Text)
    alg: Mapped[str] = mapped_column(String(50))
    nonce_b64: Mapped[str] = mapped_column(String)
    aad_b64: Mapped[str | None] = mapped_column(String, nullable=True)
    version: Mapped[int] = mapped_column(Integer)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )


class Friendship(Base):
    __tablename__ = "friendships"

    friendship_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, primary_key=True, default=uuid.uuid4
    )
    user1_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE")
    )
    user2_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE")
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )
