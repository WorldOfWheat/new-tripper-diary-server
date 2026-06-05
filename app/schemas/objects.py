from pydantic import BaseModel, Field, ConfigDict
from uuid import UUID
from datetime import datetime
from typing import Literal

ObjectKind = Literal["text_json", "image"]

class PresignUploadItem(BaseModel):
    kind: ObjectKind
    content_type: str
    byte_size: int = Field(ge=1)
    checksum_sha256_b64: str

class PresignUploadRequest(BaseModel):
    purpose: Literal["entry_payload"]
    items: list[PresignUploadItem] = Field(min_length=1)

class PresignedUploadObject(BaseModel):
    object_id: UUID
    kind: ObjectKind
    method: Literal["PUT"]
    upload_url: str
    headers: dict[str, str] = Field(default_factory=dict)
    expires_at: datetime

class PresignUploadResponse(BaseModel):
    upload_batch_id: UUID
    objects: list[PresignedUploadObject]

class CommitObjectItem(BaseModel):
    object_id: UUID

class CommitObjectsRequest(BaseModel):
    upload_batch_id: UUID
    objects: list[CommitObjectItem] = Field(min_length=1)

class PresignDownloadItem(BaseModel):
    object_id: UUID

class PresignDownloadRequest(BaseModel):
    objects: list[PresignDownloadItem] = Field(min_length=1)

class PresignedDownload(BaseModel):
    object_id: UUID
    method: Literal["GET"]
    download_url: str
    expires_at: datetime

class PresignDownloadResponse(BaseModel):
    downloads: list[PresignedDownload]
