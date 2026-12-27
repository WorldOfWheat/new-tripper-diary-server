from datetime import datetime
from pydantic import BaseModel
from typing import Literal
from .core import CipherEnvelope, UserSummary


class OAuthProvider(BaseModel):
    provider: Literal["google", "github", "oidc"]
    auth_url: str


class OAuthProvidersResponse(BaseModel):
    providers: list[OAuthProvider]
    registration_enabled: bool = True


class OAuthCallbackRequest(BaseModel):
    provider: Literal["google", "github", "oidc"]
    code: str
    redirect_uri: str
    state: str


class OAuthCallbackResponse(BaseModel):
    access_token: str
    refresh_token: str
    expires_in: int
    user: UserSummary
    onboarding_required: bool


class RefreshTokenRequest(BaseModel):
    refresh_token: str


class RefreshTokenResponse(BaseModel):
    access_token: str
    refresh_token: str
    expires_in: int


class LogoutRequest(BaseModel):
    refresh_token: str | None = None


# ─── Passkey ────────────────────────────────────────────────────────────


class PasskeyRegisterBeginRequest(BaseModel):
    display_name: str = "My Passkey"


class PasskeyRegisterBeginResponse(BaseModel):
    challenge_id: str
    creation_options: dict  # PublicKeyCredentialCreationOptions serialized


class PasskeyRegisterCompleteRequest(BaseModel):
    credential: dict  # The browser's credential response
    # Identifies the pending registration state created by /register/begin.
    # Optional for backwards compatibility; when omitted the server matches the
    # challenge embedded in clientDataJSON.
    challenge_id: str | None = None


class PasskeyRegisterCompleteResponse(BaseModel):
    status: str = "ok"


class PasskeyLoginBeginResponse(BaseModel):
    challenge_id: str
    request_options: dict  # PublicKeyCredentialRequestOptions serialized


class PasskeyLoginCompleteRequest(BaseModel):
    credential: dict  # The browser's credential response


class PasskeyLoginCompleteResponse(BaseModel):
    access_token: str
    refresh_token: str
    expires_in: int
    user: UserSummary
    onboarding_required: bool
    # Master Key envelope wrapped by this credential's PRF-derived KEK, if set up.
    key_envelope: CipherEnvelope | None = None


class PasskeyKeyEnvelopeUpsertRequest(BaseModel):
    ciphertext_b64: str
    alg: str = "XChaCha20-Poly1305"
    nonce_b64: str
    aad_b64: str | None = None
    version: int = 2


class PasskeyCredentialItem(BaseModel):
    credential_id: str
    display_name: str
    created_at: datetime
    has_key_envelope: bool = False


class PasskeyCredentialListResponse(BaseModel):
    credentials: list[PasskeyCredentialItem]


class PasskeyRenameRequest(BaseModel):
    display_name: str


class PasskeyDeleteResponse(BaseModel):
    status: str = "ok"


class PasskeyProvidersResponse(BaseModel):
    passkey_enabled: bool
