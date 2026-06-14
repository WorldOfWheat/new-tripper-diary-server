# Build-time arguments
ARG GIT_COMMIT=unknown

# ===== Stage 1: Base =====
FROM python:3.14-slim-bookworm AS base

RUN pip install --no-cache-dir uv

WORKDIR /app

# Copy dependency files
COPY pyproject.toml uv.lock ./

# Install project dependencies (including dev for alembic)
RUN uv sync --frozen --no-cache

# Copy application code
COPY . .

# ===== Stage 2: Production =====
FROM python:3.14-slim-bookworm AS production

ARG GIT_COMMIT

# Install ca-certificates for HTTPS / S3 calls
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

RUN pip install --no-cache-dir uv

WORKDIR /app

# Copy venv from base stage
COPY --from=base /app/.venv /app/.venv
# Copy application code only (exclude source-only dev files)
COPY --from=base /app/app /app/app
COPY --from=base /app/alembic /app/alembic
COPY --from=base /app/alembic.ini /app/alembic.ini
COPY --from=base /app/pyproject.toml /app/pyproject.toml

# Inject commit hash as env var for the app to read at runtime
ENV GIT_COMMIT=$GIT_COMMIT

# Ensure the virtual env is active by default
ENV PATH="/app/.venv/bin:$PATH"

EXPOSE 8000

CMD sh -c "alembic upgrade head && uvicorn app.main:app --host 0.0.0.0 --port 8000"
