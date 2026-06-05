from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select

from app.schemas import auth as schemas
from app.schemas.core import StatusOk
from app.db.database import get_db
from app.core.config import settings
from app.core.security import create_access_token, create_refresh_token
from app.models.user import User, OAuthAccount
from app.api.deps import get_current_user

router = APIRouter(prefix="/auth", tags=["Auth"])

@router.get("/oauth/providers", response_model=schemas.OAuthProvidersResponse)
async def get_oauth_providers():
    providers = []
    if settings.GOOGLE_CLIENT_ID:
        providers.append(schemas.OAuthProvider(provider="google", auth_url="https://accounts.google.com/o/oauth2/v2/auth?...")) # Mock URL
    if settings.GITHUB_CLIENT_ID:
        providers.append(schemas.OAuthProvider(provider="github", auth_url="https://github.com/login/oauth/authorize?...")) # Mock URL
    return schemas.OAuthProvidersResponse(providers=providers)

@router.post("/oauth/callback", response_model=schemas.OAuthCallbackResponse)
async def oauth_callback(
    request: schemas.OAuthCallbackRequest,
    db: AsyncSession = Depends(get_db)
):
    # In a real app, you would exchange the code for an access token with Google/GitHub
    # and fetch the user profile. Here we will mock it for development purposes.
    mock_email = f"mockuser@{request.provider}.com"
    mock_sub = f"mock_{request.provider}_{request.code}"
    
    # Check if oauth account exists
    result = await db.execute(select(OAuthAccount).where(OAuthAccount.provider == request.provider, OAuthAccount.sub == mock_sub))
    oauth_acc = result.scalar_one_or_none()
    
    onboarding_required = False
    if not oauth_acc:
        # Create user
        user = User(display_name=mock_email, avatar_url=None)
        db.add(user)
        await db.flush()
        
        oauth_acc = OAuthAccount(provider=request.provider, sub=mock_sub, user_id=user.id)
        db.add(oauth_acc)
        await db.commit()
        await db.refresh(user)
        onboarding_required = True
    else:
        # Get user
        result = await db.execute(select(User).where(User.id == oauth_acc.user_id))
        user = result.scalar_one()

    access_token = create_access_token(subject=str(user.id))
    refresh_token = create_refresh_token(subject=str(user.id))
    
    return schemas.OAuthCallbackResponse(
        access_token=access_token,
        refresh_token=refresh_token,
        expires_in=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        user=user,
        onboarding_required=onboarding_required
    )

@router.post("/refresh", response_model=schemas.RefreshTokenResponse)
async def refresh_token(request: schemas.RefreshTokenRequest):
    # In reality, verify the refresh token. For now, this is a mock.
    access_token = create_access_token(subject="mock_subject")
    return schemas.RefreshTokenResponse(
        access_token=access_token,
        expires_in=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60
    )

@router.post("/logout", response_model=StatusOk)
async def logout(current_user: User = Depends(get_current_user)):
    # Invalidate refresh token logic would go here
    return StatusOk()
