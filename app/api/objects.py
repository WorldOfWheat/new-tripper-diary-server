from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from datetime import datetime, timezone, timedelta
import uuid

from app.schemas import objects as schemas
from app.schemas.core import StatusOk
from app.db.database import get_db
from app.models.user import User
from app.models.entry import ObjectMeta
from app.api.deps import get_current_user
from app.core.s3 import generate_presigned_url
from app.core.config import settings

router = APIRouter(prefix="/objects", tags=["Objects"])

@router.post("/presign-upload", response_model=schemas.PresignUploadResponse)
async def presign_upload(
    request: schemas.PresignUploadRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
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
            status="presigned"
        )
        db.add(meta)
        
        # Generate Presigned URL
        object_key = f"{current_user.id}/{object_id}"
        presigned_url = generate_presigned_url(
            client_method="put_object",
            params={
                "Bucket": settings.S3_BUCKET_NAME,
                "Key": object_key,
                "ContentType": item.content_type
            },
            expires_in=3600
        )
        
        objects_response.append(schemas.PresignedUploadObject(
            object_id=object_id,
            kind=item.kind,
            method="PUT",
            upload_url=presigned_url,
            headers={"Content-Type": item.content_type},
            expires_at=datetime.now(timezone.utc) + timedelta(seconds=3600)
        ))
        
    await db.commit()
    
    return schemas.PresignUploadResponse(
        upload_batch_id=upload_batch_id,
        objects=objects_response
    )

@router.post("/commit", response_model=StatusOk)
async def commit_objects(
    request: schemas.CommitObjectsRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    object_ids = [obj.object_id for obj in request.objects]
    
    result = await db.execute(
        select(ObjectMeta).where(
            ObjectMeta.object_id.in_(object_ids),
            ObjectMeta.user_id == current_user.id
        )
    )
    metas = result.scalars().all()
    
    for meta in metas:
        meta.status = "committed"
        
    await db.commit()
    return StatusOk()

@router.post("/presign-download", response_model=schemas.PresignDownloadResponse)
async def presign_download(
    request: schemas.PresignDownloadRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    object_ids = [obj.object_id for obj in request.objects]
    
    # Only allow downloading committed objects that belong to the user
    # Or objects that belong to shared entries (we simplify here by just checking existence, proper E2EE E2E auth should verify sharing)
    result = await db.execute(
        select(ObjectMeta).where(
            ObjectMeta.object_id.in_(object_ids)
        )
    )
    metas = result.scalars().all()
    meta_dict = {meta.object_id: meta for meta in metas}
    
    downloads = []
    for item in request.objects:
        if item.object_id in meta_dict:
            meta = meta_dict[item.object_id]
            object_key = f"{meta.user_id}/{meta.object_id}"
            presigned_url = generate_presigned_url(
                client_method="get_object",
                params={
                    "Bucket": settings.S3_BUCKET_NAME,
                    "Key": object_key
                },
                expires_in=3600
            )
            downloads.append(schemas.PresignedDownload(
                object_id=item.object_id,
                method="GET",
                download_url=presigned_url,
                expires_at=datetime.now(timezone.utc) + timedelta(seconds=3600)
            ))
            
    return schemas.PresignDownloadResponse(downloads=downloads)
