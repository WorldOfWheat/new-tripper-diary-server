from pydantic import BaseModel, Field, ConfigDict
from uuid import UUID
from datetime import datetime
from typing import Literal
from .core import UserSummary, CipherEnvelope


class MeResponse(UserSummary):
    created_at: datetime


class MasterKeyChallengeResponse(BaseModel):
    challenge_id: UUID
    challenge_b64: str
    created_at: datetime
    expires_at: datetime
    salt_b64: str | None = None
    kdf_m: int | None = None
    kdf_t: int | None = None
    kdf_p: int | None = None
    model_config = ConfigDict(from_attributes=True)


class KDFParams(BaseModel):
    name: Literal["argon2id"]
    m: int = Field(ge=1)
    t: int = Field(ge=1)
    p: int = Field(ge=1)


class MasterKeyVerifierUpsertRequest(BaseModel):
    verifier_version: int = Field(ge=1)
    kdf_params: KDFParams
    salt_b64: str
    verifier_b64: str
    hint: str | None = None


class MasterKeyVerifyRequest(BaseModel):
    challenge_id: UUID
    proof_b64: str


class MasterKeyVerifyResponse(BaseModel):
    valid: bool


class CryptoIdentityUpsertRequest(BaseModel):
    identity_version: int = Field(ge=1)
    signing_public_key_b64: str
    key_agreement_public_key_b64: str
    private_keys_wrapped_by_master: CipherEnvelope
    device_label: str
