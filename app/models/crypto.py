import uuid
from datetime import datetime, timezone
from sqlalchemy import (
    String,
    Integer,
    DateTime,
    ForeignKey,
    Index,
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
    __table_args__ = (
        UniqueConstraint("user_id", "prekey_id", name="uq_prekey_user_prekey"),
        Index("ix_prekeys_user_claimed", "user_id", "claimed_by"),
    )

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
    claimed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )


class PrekeyPrivateKey(Base):
    """Append-only storage for the PRIVATE half of a one-time prekey.

    Each row holds ONE prekey private key, individually wrapped by the owner's
    Master Key. Storing them as separate rows (instead of inside the single
    `CryptoIdentity` bundle) makes writes idempotent and conflict-free:

      * `INSERT ... ON CONFLICT (user_id, prekey_id) DO NOTHING` never overwrites
        an existing key, so two devices refilling concurrently cannot clobber
        each other's prekey private keys (the previous "last write wins" bug).
      * The receiver fetches exactly the one prekey it needs, by `prekey_id`.

    The server only ever sees ciphertext; it cannot unwrap these values.
    """

    __tablename__ = "prekey_private_keys"
    __table_args__ = (
        UniqueConstraint("user_id", "prekey_id", name="uq_prekey_private_user_prekey"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), index=True
    )
    prekey_id: Mapped[int] = mapped_column(Integer)
    # Wrapped (XChaCha20-Poly1305) private key envelope fields
    ciphertext_b64: Mapped[str] = mapped_column(Text)
    alg: Mapped[str] = mapped_column(String(50))
    nonce_b64: Mapped[str] = mapped_column(String)
    version: Mapped[int] = mapped_column(Integer)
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
    # Which of the recipient's prekeys the sender claimed. In handshake-v2
    # `recipient_prekey_id` is the signed-prekey slot and
    # `recipient_one_time_prekey_id` is the optional one-time-prekey slot.
    # Both NULL for legacy handshakes that used the identity key directly.
    recipient_prekey_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    recipient_one_time_prekey_id: Mapped[int | None] = mapped_column(
        Integer, nullable=True
    )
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
