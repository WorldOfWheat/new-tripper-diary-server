from datetime import datetime
from pydantic import BaseModel
from typing import Literal
from .core import UserSummary


class OAuthProvider(BaseModel):
    provider: Literal["google", "github", "keycloak"]
    auth_url: str


class OAuthProvidersResponse(BaseModel):
    providers: list[OAuthProvider]
    registration_enabled: bool = True


class OAuthCallbackRequest(BaseModel):
    provider: Literal["google", "github", "keycloak"]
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
    creation_options: dict  # PublicKeyCredentialCreationOptions serialized


class PasskeyRegisterCompleteRequest(BaseModel):
    credential: dict  # The browser's credential response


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


class PasskeyCredentialItem(BaseModel):
    credential_id: str
    display_name: str
    created_at: datetime


class PasskeyCredentialListResponse(BaseModel):
    credentials: list[PasskeyCredentialItem]


class PasskeyRenameRequest(BaseModel):
    display_name: str


class PasskeyDeleteResponse(BaseModel):
    status: str = "ok"


class PasskeyProvidersResponse(BaseModel):
    passkey_enabled: bool
