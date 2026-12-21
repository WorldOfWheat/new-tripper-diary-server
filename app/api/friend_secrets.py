"""API for persisting wrapped shared secrets on the server.

This allows shared secrets to survive IndexedDB clears
(like clearing browser data or switching devices).
"""

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, and_
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from uuid import UUID

from app.db.database import get_db
from app.models.user import User
from app.models.crypto import FriendSecret
from app.api.deps import get_current_user
from pydantic import BaseModel, Field
from typing import Literal

router = APIRouter(prefix="/friend-secrets", tags=["Friend Secrets"])


class WrappedSecret(BaseModel):
    ciphertext_b64: str
    alg: str = Field(max_length=50)
    nonce_b64: str
    aad_b64: str | None = None
    version: int = Field(ge=1)


class UpsertFriendSecretRequest(BaseModel):
    friend_user_id: UUID
    wrapped_secret: WrappedSecret


class FriendSecretItem(BaseModel):
    friend_user_id: UUID
    wrapped_secret: WrappedSecret
    created_at: str


class ListFriendSecretsResponse(BaseModel):
    secrets: list[FriendSecretItem]


@router.get("", response_model=ListFriendSecretsResponse)
async def list_friend_secrets(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Get all wrapped shared secrets for the current user."""
    stmt = select(FriendSecret).where(FriendSecret.user_id == current_user.id)
    result = await db.execute(stmt)
    rows = result.scalars().all()

    secrets = []
    for fs in rows:
        secrets.append(
            FriendSecretItem(
                friend_user_id=fs.friend_user_id,
                wrapped_secret=WrappedSecret(
                    ciphertext_b64=fs.ciphertext_b64,
                    alg=fs.alg,
                    nonce_b64=fs.nonce_b64,
                    aad_b64=fs.aad_b64,
                    version=fs.version,
                ),
                created_at=fs.created_at.isoformat(),
            )
        )

    return ListFriendSecretsResponse(secrets=secrets)


@router.put("", status_code=status.HTTP_204_NO_CONTENT)
async def upsert_friend_secret(
    request: UpsertFriendSecretRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Upload or update a wrapped shared secret for a friend."""
    # Atomic upsert on the unique (user_id, friend_user_id) key. A
    # delete-then-insert would race with a concurrent upload from another device.
    dialect = db.bind.dialect.name if db.bind is not None else "postgresql"
    insert = sqlite_insert if dialect == "sqlite" else pg_insert
    stmt = (
        insert(FriendSecret)
        .values(
            user_id=current_user.id,
            friend_user_id=request.friend_user_id,
            ciphertext_b64=request.wrapped_secret.ciphertext_b64,
            alg=request.wrapped_secret.alg,
            nonce_b64=request.wrapped_secret.nonce_b64,
            aad_b64=request.wrapped_secret.aad_b64,
            version=request.wrapped_secret.version,
        )
        .on_conflict_do_update(
            index_elements=["user_id", "friend_user_id"],
            set_={
                "ciphertext_b64": request.wrapped_secret.ciphertext_b64,
                "alg": request.wrapped_secret.alg,
                "nonce_b64": request.wrapped_secret.nonce_b64,
                "aad_b64": request.wrapped_secret.aad_b64,
                "version": request.wrapped_secret.version,
            },
        )
    )
    await db.execute(stmt)
    await db.commit()


@router.delete("/{friend_user_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_friend_secret(
    friend_user_id: UUID,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Delete a wrapped shared secret (e.g. when removing a friend)."""
    stmt = select(FriendSecret).where(
        and_(
            FriendSecret.user_id == current_user.id,
            FriendSecret.friend_user_id == friend_user_id,
        )
    )
    result = await db.execute(stmt)
    fs = result.scalar_one_or_none()

    if not fs:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Friend secret not found",
        )

    await db.delete(fs)
    await db.commit()
