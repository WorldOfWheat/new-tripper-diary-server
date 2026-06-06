from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
import uvicorn

from app.api import auth, me, prekeys, objects, entries, friends, shares, admin
from app.core.config import settings
from app.db.database import engine
from app.models.base import Base
import app.models  # ensure all models are registered


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Create all tables on startup (development only — use alembic in production)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield


app = FastAPI(
    title="E2EE Journal API",
    version="0.1.0",
    lifespan=lifespan,
)

# CORS configuration — restricted to origins from CORS_ORIGINS env var
cors_origins = settings.cors_origin_list
app.add_middleware(
    CORSMiddleware,
    allow_origins=cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Include Routers
app.include_router(auth.router, prefix="/api/v1")
app.include_router(me.router, prefix="/api/v1")
app.include_router(prekeys.router, prefix="/api/v1")
app.include_router(objects.router, prefix="/api/v1")
app.include_router(entries.router, prefix="/api/v1")
app.include_router(friends.router, prefix="/api/v1")
app.include_router(shares.router, prefix="/api/v1")
app.include_router(admin.router, prefix="/api/v1")


@app.get("/health")
def health_check():
    return {"status": "ok"}


if __name__ == "__main__":
    uvicorn.run("app.main:app", host="0.0.0.0", port=8000, reload=True)
