from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, or_, and_
from datetime import datetime, timezone, timedelta
import uuid

from app.schemas import objects as schemas
from app.schemas.core import StatusOk
from app.db.database import get_db
from app.models.user import User
from app.models.entry import ObjectMeta, Entry, Share
from app.models.crypto import Friendship
from app.api.deps import get_current_user
from app.core.s3 import generate_presigned_url
from app.core.config import settings

router = APIRouter(prefix="/objects", tags=["Objects"])


def _object_key(user_id: uuid.UUID, object_id: uuid.UUID) -> str:
    return f"{user_id}/{object_id}"


@router.post("/presign-upload", response_model=schemas.PresignUploadResponse)
async def presign_upload(
    request: schemas.PresignUploadRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    upload_batch_id = uuid.uuid4()
    objects_response = []

    for item in request.items:
        object_id = uuid.uuid4()

        # Save metadata to DB
        meta = ObjectMeta(
            object_id=object_id,
            user_id=current_user.id,
            kind=item.kind,
            content_type=item.content_type,
            byte_size=item.byte_size,
            checksum_sha256_b64=item.checksum_sha256_b64,
            status="presigned",
        )
        db.add(meta)

        # Generate Presigned URL
        object_key = _object_key(current_user.id, object_id)
        presigned_url = generate_presigned_url(
            client_method="put_object",
            params={
                "Bucket": settings.S3_BUCKET_NAME,
                "Key": object_key,
                "ContentType": item.content_type,
            },
            expires_in=3600,
        )

        objects_response.append(
            schemas.PresignedUploadObject(
                object_id=object_id,
                kind=item.kind,
                method="PUT",
                upload_url=presigned_url,
                headers={"Content-Type": item.content_type},
                expires_at=datetime.now(timezone.utc) + timedelta(seconds=3600),
            )
        )

    await db.commit()

    return schemas.PresignUploadResponse(
        upload_batch_id=upload_batch_id, objects=objects_response
    )


@router.post("/commit", response_model=StatusOk)
async def commit_objects(
    request: schemas.CommitObjectsRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    object_ids = [obj.object_id for obj in request.objects]

    result = await db.execute(
        select(ObjectMeta).where(
            ObjectMeta.object_id.in_(object_ids), ObjectMeta.user_id == current_user.id
        )
    )
    metas = result.scalars().all()

    for meta in metas:
        meta.status = "committed"

    await db.commit()
    return StatusOk()


async def _can_access_entry(
    entry: Entry, current_user_id: uuid.UUID, db: AsyncSession
) -> bool:
    """Check if a user can access an entry's objects based on visibility and sharing."""
    if entry.user_id == current_user_id:
        return True
    if entry.visibility == "public":
        return True
    if entry.visibility == "friends":
        result = await db.execute(
            select(Friendship).where(
                or_(
                    and_(
                        Friendship.user1_id == entry.user_id,
                        Friendship.user2_id == current_user_id,
                    ),
                    and_(
                        Friendship.user1_id == current_user_id,
                        Friendship.user2_id == entry.user_id,
                    ),
                )
            )
        )
        if result.scalars().first():
            return True
    result = await db.execute(
        select(Share.share_id)
        .where(
            Share.entry_id == entry.entry_id,
            Share.to_user_id == current_user_id,
            Share.revoked_at.is_(None),
        )
        .limit(1)
    )
    if result.first() is not None:
        return True
    return False


@router.post("/presign-download", response_model=schemas.PresignDownloadResponse)
async def presign_download(
    request: schemas.PresignDownloadRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    object_ids = [obj.object_id for obj in request.objects]

    # Fetch all requested object metadata that belongs to the current user
    result = await db.execute(
        select(ObjectMeta).where(
            ObjectMeta.object_id.in_(object_ids),
            ObjectMeta.user_id == current_user.id,
        )
    )
    owned_metas = result.scalars().all()

    # For remaining object_ids, check if they are accessible via entries/shares
    found_owned = {m.object_id for m in owned_metas}
    remaining = [oid for oid in object_ids if oid not in found_owned]

    shared_metas: list[ObjectMeta] = []
    if remaining:
        result = await db.execute(
            select(ObjectMeta).where(ObjectMeta.object_id.in_(remaining))
        )
        all_meta = result.scalars().all()
        meta_dict = {m.object_id: m for m in all_meta}

        for oid in remaining:
            meta = meta_dict.get(oid)
            if not meta:
                continue

            # Find entries referencing this object
            allowed = False

            # Check text_object_id
            entry_result = await db.execute(
                select(Entry).where(Entry.text_object_id == meta.object_id)
            )
            for e in entry_result.scalars().all():
                if await _can_access_entry(e, current_user.id, db):
                    allowed = True
                    break

            if not allowed:
                # Check image_object_ids
                entry_result = await db.execute(
                    select(Entry).where(
                        or_(
                            Entry.user_id == meta.user_id,
                            Entry.visibility == "public",
                            Entry.visibility == "friends",
                        )
                    )
                )
                meta_id_str = str(meta.object_id)
                for e in entry_result.scalars().all():
                    if not await _can_access_entry(e, current_user.id, db):
                        continue
                    img_ids = e.image_object_ids or []
                    if meta_id_str in [str(i) for i in img_ids]:
                        allowed = True
                        break

            if allowed:
                shared_metas.append(meta)

    downloads = [_make_download(m) for m in owned_metas] + [
        _make_download(m) for m in shared_metas
    ]

    return schemas.PresignDownloadResponse(downloads=downloads)


def _make_download(meta: ObjectMeta) -> schemas.PresignedDownload:
    """Generate a presigned download URL for an object."""
    object_key = _object_key(meta.user_id, meta.object_id)
    presigned_url = generate_presigned_url(
        client_method="get_object",
        params={"Bucket": settings.S3_BUCKET_NAME, "Key": object_key},
        expires_in=3600,
    )
    return schemas.PresignedDownload(
        object_id=meta.object_id,
        method="GET",
        download_url=presigned_url,
        expires_at=datetime.now(timezone.utc) + timedelta(seconds=3600),
    )
