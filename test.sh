#!/usr/bin/env bash
#
# Run the backend test suite with coverage.
#
# The suite uses in-memory SQLite (see tests/conftest.py) and needs no external
# services. The dummy env vars below satisfy pydantic-settings validation and
# the S3 / Telegram code paths — they are NOT secrets and are only applied when
# the corresponding variable is not already set, so a real .env still wins.
#
# Usage:
#   ./test.sh              # run tests + coverage summary
#   ./test.sh --html       # also write an HTML report to htmlcov/
#   ./test.sh --xml        # also write coverage.xml (for CI)
#   ./test.sh --no-cov     # plain pytest, no coverage
#   ./test.sh -k entries   # extra args are forwarded to pytest
#
set -euo pipefail

cd "$(dirname "$0")"

# ── Dummy environment (only if not already provided) ──────────────────────
export SECRET_KEY="${SECRET_KEY:-ci-test-secret-key-that-is-at-least-32-chars-long}"
export S3_BUCKET_NAME="${S3_BUCKET_NAME:-ci-test-bucket}"
export S3_ENDPOINT_URL="${S3_ENDPOINT_URL:-https://s3.example.com}"
export S3_REGION_NAME="${S3_REGION_NAME:-auto}"
export S3_ACCESS_KEY_ID="${S3_ACCESS_KEY_ID:-ci-dummy-key}"
export S3_SECRET_ACCESS_KEY="${S3_SECRET_ACCESS_KEY:-ci-dummy-secret}"
export TELEGRAM_BOT_TOKEN="${TELEGRAM_BOT_TOKEN:-123456:ci-dummy-token}"
export TELEGRAM_BOT_USERNAME="${TELEGRAM_BOT_USERNAME:-ci_test_bot}"
# Tests must never write the operator audit log. An empty env var overrides a
# real AUDIT_LOG_PATH from .env, so audit assertions use stderr instead.
export AUDIT_LOG_PATH="${AUDIT_LOG_PATH:-}"

# ── Parse our own flags, forward everything else to pytest ────────────────
COV_ARGS=(--cov=app --cov-report=term-missing)
PYTEST_ARGS=()

for arg in "$@"; do
    case "$arg" in
        --html)
            COV_ARGS+=(--cov-report=html)
            ;;
        --xml)
            COV_ARGS+=(--cov-report=xml)
            ;;
        --no-cov)
            COV_ARGS=()
            ;;
        *)
            PYTEST_ARGS+=("$arg")
            ;;
    esac
done

# ── Run ───────────────────────────────────────────────────────────────────
if [ ${#COV_ARGS[@]} -eq 0 ]; then
    echo "▶ pytest (no coverage)"
    exec uv run pytest -q "${PYTEST_ARGS[@]+"${PYTEST_ARGS[@]}"}"
fi

echo "▶ pytest with coverage"
uv run pytest -q "${COV_ARGS[@]}" "${PYTEST_ARGS[@]+"${PYTEST_ARGS[@]}"}"

echo ""
echo "✔ Coverage summary above."
for arg in "$@"; do
    case "$arg" in
        --html) echo "  HTML report → htmlcov/index.html" ;;
        --xml)  echo "  XML report  → coverage.xml" ;;
    esac
done
