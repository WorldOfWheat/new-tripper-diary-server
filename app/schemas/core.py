from typing import Any
from pydantic import BaseModel, ConfigDict, Field
from uuid import UUID
from datetime import datetime


class ErrorDetail(BaseModel):
    code: str
    message: str
    details: dict[str, Any] | None = None


class ErrorResponse(BaseModel):
    error: ErrorDetail


class CipherEnvelope(BaseModel):
    ciphertext_b64: str
    alg: str
    nonce_b64: str
    aad_b64: str | None = None
    version: int


class UserSummary(BaseModel):
    user_id: UUID = Field(validation_alias="id")
    display_name: str
    email: str | None = None
    avatar_url: str | None = None
    model_config = ConfigDict(from_attributes=True, populate_by_name=True)


class StatusOk(BaseModel):
    status: str = "ok"
