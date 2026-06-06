from pydantic import BaseModel
from typing import Literal
from .core import UserSummary


class OAuthProvider(BaseModel):
    provider: Literal["google", "github"]
    auth_url: str


class OAuthProvidersResponse(BaseModel):
    providers: list[OAuthProvider]


class OAuthCallbackRequest(BaseModel):
    provider: Literal["google", "github"]
    code: str
    redirect_uri: str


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
