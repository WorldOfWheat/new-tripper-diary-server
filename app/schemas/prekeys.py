from pydantic import BaseModel, Field, ConfigDict
from uuid import UUID
from datetime import datetime

class Prekey(BaseModel):
    prekey_id: int = Field(ge=1)
    public_key_b64: str
    signature_b64: str
    model_config = ConfigDict(from_attributes=True)

class UploadPrekeysRequest(BaseModel):
    identity_version: int = Field(ge=1)
    prekeys: list[Prekey] = Field(min_length=1)

class UploadPrekeysResponse(BaseModel):
    accepted: int = Field(ge=0)

class PrekeyStatusResponse(BaseModel):
    remaining_one_time_prekeys: int = Field(ge=0)
    last_uploaded_at: datetime | None = None

class ClaimPrekeyRequest(BaseModel):
    user_id: UUID

class ClaimPrekeyResponse(BaseModel):
    user_id: UUID
    identity_version: int
    signing_public_key_b64: str
    key_agreement_public_key_b64: str
    one_time_prekey: Prekey
