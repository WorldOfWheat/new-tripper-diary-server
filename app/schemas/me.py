from pydantic import BaseModel, Field, ConfigDict
from uuid import UUID
from datetime import datetime
from .core import CipherEnvelope


class MeResponse(BaseModel):
    user_id: UUID = Field(validation_alias="id")
    display_name: str
    avatar_url: str | None = None
    created_at: datetime

    model_config = ConfigDict(from_attributes=True, populate_by_name=True)


class MasterKeyChallengeResponse(BaseModel):
    challenge_id: UUID
    challenge_b64: str
    created_at: datetime
    expires_at: datetime
    salt_b64: str | None = None
    kdf_m: int | None = None
    kdf_t: int | None = None
    kdf_p: int | None = None

    model_config = ConfigDict(from_attributes=True, populate_by_name=True)


class KDFParamsIn(BaseModel):
    name: str
    m: int
    t: int
    p: int


class MasterKeyVerifierUpsertRequest(BaseModel):
    verifier_version: int
    kdf_params: KDFParamsIn
    salt_b64: str
    verifier_b64: str
    hint: str | None = None


class MasterKeyVerifyRequest(BaseModel):
    challenge_id: str
    proof_b64: str


class MasterKeyVerifyResponse(BaseModel):
    valid: bool


# ─── Recovery passphrase ───────────────────────────────────────────────


class RecoveryKeyData(BaseModel):
    """Master Key envelope wrapped by an Argon2id recovery-passphrase KEK."""

    kdf_params: KDFParamsIn
    salt_b64: str
    envelope: CipherEnvelope


class RecoveryKeyUpsertRequest(RecoveryKeyData):
    challenge_id: str
    proof_b64: str


class RecoveryKeyDeleteRequest(BaseModel):
    challenge_id: str
    proof_b64: str


class RecoveryKeyResponse(BaseModel):
    configured: bool
    kdf_params: KDFParamsIn | None = None
    salt_b64: str | None = None
    envelope: CipherEnvelope | None = None
    created_at: datetime | None = None
    updated_at: datetime | None = None


class CryptoIdentityUpsertRequest(BaseModel):
    identity_version: int
    signing_public_key_b64: str
    key_agreement_public_key_b64: str
    private_keys_wrapped_by_master: CipherEnvelope
    device_label: str


class CryptoIdentityResponse(BaseModel):
    identity_version: int
    signing_public_key_b64: str
    key_agreement_public_key_b64: str
    private_keys_wrapped_by_master: CipherEnvelope
    device_label: str


class StatusOk(BaseModel):
    status: str = "ok"


# ─── Login History ─────────────────────────────────────────────────────


class LoginRecordItem(BaseModel):
    id: UUID
    ip_address: str
    auth_method: str
    success: bool = True
    created_at: datetime

    model_config = {"from_attributes": True}


class LoginHistoryResponse(BaseModel):
    records: list[LoginRecordItem]


# ─── Telegram Link ─────────────────────────────────────────────────────


class TelegramLinkRequestResponse(BaseModel):
    code: str
    bot_username: str
    expires_at: datetime


class TelegramLinkStatusResponse(BaseModel):
    linked: bool
    chat_id: str | None = None


class TelegramUnlinkResponse(BaseModel):
    status: str = "ok"
    message: str = "Telegram account unlinked successfully"


# ─── Re-key (change master key + re-wrap all keys atomically) ─────────


class EntryKeyReWrap(BaseModel):
    """Re-wrapped entry key using new master key."""

    entry_id: UUID
    entry_key_ciphertext: str
    entry_key_alg: str
    entry_key_nonce: str
    entry_key_aad: str | None = None
    entry_key_version: int


class FriendSecretReWrap(BaseModel):
    """Re-wrapped friend secret using new master key."""

    friend_user_id: UUID
    ciphertext_b64: str
    alg: str
    nonce_b64: str
    aad_b64: str | None = None
    version: int


class PendingHandshakeKeyReWrap(BaseModel):
    """Re-wrapped initiator ephemeral private key using the new master key."""

    friend_request_id: UUID
    ciphertext_b64: str
    alg: str
    nonce_b64: str
    aad_b64: str | None = None
    version: int


class MasterKeyChangeRequest(BaseModel):
    """Legacy master key change request (only updates verifier + private keys)."""

    old_challenge_id: str
    old_proof_b64: str
    new_verifier: MasterKeyVerifierUpsertRequest
    new_private_keys_wrapped_by_master: CipherEnvelope


class ReKeyRequest(BaseModel):
    """Single atomic request to change master key and re-wrap all encrypted data.
    All updates happen in a single database transaction.
    """

    old_challenge_id: str
    old_proof_b64: str
    new_verifier: MasterKeyVerifierUpsertRequest
    new_private_keys_wrapped_by_master: CipherEnvelope
    entries: list[EntryKeyReWrap] = []
    friend_secrets: list[FriendSecretReWrap] = []
    pending_handshake_keys: list[PendingHandshakeKeyReWrap] = []
    # Optional replacement recovery envelope wrapping the NEW Master Key.
    # When omitted, any existing recovery envelope is deleted by the re-key.
    new_recovery_key: RecoveryKeyData | None = None
