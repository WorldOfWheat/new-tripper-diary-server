from pydantic import BaseModel, Field, ConfigDict
from uuid import UUID
from datetime import datetime


class Prekey(BaseModel):
    prekey_id: int = Field(ge=1)
    public_key_b64: str
    signature_b64: str
    model_config = ConfigDict(from_attributes=True)


class WrappedPrekeyPrivateKey(BaseModel):
    """A single prekey private key, wrapped by the owner's Master Key.

    The server stores this as opaque ciphertext and can never unwrap it.
    """

    prekey_id: int = Field(ge=1)
    ciphertext_b64: str
    alg: str
    nonce_b64: str
    version: int = Field(ge=1)


class UploadPrekeyPrivateKeysRequest(BaseModel):
    """Append-only upload of wrapped prekey private keys.

    Re-uploading an existing `prekey_id` is a no-op (never overwrites), so this
    endpoint is safe to call concurrently from multiple devices.
    """

    prekeys: list[WrappedPrekeyPrivateKey] = Field(min_length=1)


class UploadPrekeyPrivateKeysResponse(BaseModel):
    accepted: int = Field(ge=0)
    skipped: int = Field(ge=0)


class PrekeyPrivateKeyResponse(BaseModel):
    prekey_id: int
    ciphertext_b64: str
    alg: str
    nonce_b64: str
    version: int


class ListPrekeyPrivateKeysResponse(BaseModel):
    """All wrapped prekey private keys owned by the caller.

    Used by the client during a re-key to re-wrap every stored prekey private
    key with the new Master Key.
    """

    prekeys: list[PrekeyPrivateKeyResponse]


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
