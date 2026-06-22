import uuid
from datetime import datetime, date, timezone
from sqlalchemy import String, Integer, DateTime, Date, ForeignKey, Uuid, Boolean
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column
from .base import Base

# Register SQLite JSONB compiler so the app works with SQLite (e.g. for testing)
from sqlalchemy.ext.compiler import compiles


@compiles(JSONB, "sqlite")
def _compile_jsonb_sqlite(element, compiler, **kw):
    """Render JSONB columns as JSON when using SQLite."""
    return compiler.visit_JSON(element, **kw)


class ObjectMeta(Base):
    __tablename__ = "object_meta"

    object_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, primary_key=True, default=uuid.uuid4
    )
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"))
    kind: Mapped[str] = mapped_column(String(50))  # text_json, image
    content_type: Mapped[str] = mapped_column(String(100))
    byte_size: Mapped[int] = mapped_column(Integer)
    checksum_sha256_b64: Mapped[str] = mapped_column(String)
    status: Mapped[str] = mapped_column(
        String(50), default="presigned"
    )  # presigned, committed
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )


class Entry(Base):
    __tablename__ = "entries"

    entry_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, primary_key=True, default=uuid.uuid4
    )
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"))
    title: Mapped[str] = mapped_column(String(1024))
    starred: Mapped[bool] = mapped_column(Boolean, default=False)
    occurred_on: Mapped[date] = mapped_column(Date)
    visibility: Mapped[str] = mapped_column(
        String(50), default="private"
    )  # private, friends, public

    # Encryption fields — nullable for public entries
    entry_key_ciphertext: Mapped[str | None] = mapped_column(String, nullable=True)
    entry_key_alg: Mapped[str | None] = mapped_column(String(50), nullable=True)
    entry_key_nonce: Mapped[str | None] = mapped_column(String, nullable=True)
    entry_key_aad: Mapped[str | None] = mapped_column(String, nullable=True)
    entry_key_version: Mapped[int | None] = mapped_column(Integer, nullable=True)

    payload_manifest_ciphertext: Mapped[str | None] = mapped_column(
        String, nullable=True
    )
    payload_manifest_alg: Mapped[str | None] = mapped_column(String(50), nullable=True)
    payload_manifest_nonce: Mapped[str | None] = mapped_column(String, nullable=True)
    payload_manifest_aad: Mapped[str | None] = mapped_column(String, nullable=True)
    payload_manifest_version: Mapped[int | None] = mapped_column(Integer, nullable=True)

    word_count: Mapped[int] = mapped_column(Integer, default=0)

    text_object_id: Mapped[uuid.UUID] = mapped_column(Uuid)
    image_object_ids: Mapped[list] = mapped_column(JSONB)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
    )


class Share(Base):
    __tablename__ = "shares"

    share_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, primary_key=True, default=uuid.uuid4
    )
    entry_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("entries.entry_id"))
    from_user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"))
    to_user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"))

    key_ciphertext: Mapped[str] = mapped_column(String)
    key_alg: Mapped[str] = mapped_column(String(50))
    key_nonce: Mapped[str] = mapped_column(String)
    key_aad: Mapped[str | None] = mapped_column(String, nullable=True)
    key_version: Mapped[int] = mapped_column(Integer)

    note_ciphertext: Mapped[str | None] = mapped_column(String, nullable=True)
    note_alg: Mapped[str | None] = mapped_column(String(50), nullable=True)
    note_nonce: Mapped[str | None] = mapped_column(String, nullable=True)
    note_aad: Mapped[str | None] = mapped_column(String, nullable=True)
    note_version: Mapped[int | None] = mapped_column(Integer, nullable=True)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )
    revoked_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
