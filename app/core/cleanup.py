"""
Periodic database cleanup for expired records.

Runs as a background asyncio task started during the FastAPI lifespan.
Deletes rows whose `expires_at` has passed, preventing unbounded table growth.
"""

import asyncio
import logging
from datetime import datetime, timedelta, timezone

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from app.core.config import settings

logger = logging.getLogger(__name__)

# Interval between cleanup runs
_CLEANUP_INTERVAL_SECONDS = 3600  # 1 hour

# SQL statements for each table that has expiry
_CLEANUP_STATEMENTS: list[str] = [
    # Master key challenges — keep for 1h after expiry for debugging
    "DELETE FROM master_key_challenges WHERE expires_at < :cutoff",
    # Refresh tokens — delete if expired AND revoked (revoked = logged out or rotated)
    "DELETE FROM refresh_tokens WHERE expires_at < :cutoff AND revoked_at IS NOT NULL",
    # Refresh tokens — delete if expired for > 7 days even if not revoked (stale sessions)
    "DELETE FROM refresh_tokens WHERE expires_at < :old_cutoff",
    # Telegram link codes — delete if expired (regardless of used/unused)
    "DELETE FROM telegram_link_codes WHERE expires_at < :cutoff",
    # Login records — keep only the most recent 200 per user (delete everything older)
    "DELETE FROM login_records WHERE id NOT IN (SELECT id FROM (SELECT id, ROW_NUMBER() OVER (PARTITION BY user_id ORDER BY created_at DESC) AS rn FROM login_records) ranked WHERE rn <= 200)",
    # Prekeys — delete claimed prekeys after the retention window. Use
    # claimed_at, not uploaded_at: a prekey may have been uploaded long ago and
    # claimed recently.
    "DELETE FROM prekeys WHERE claimed_by IS NOT NULL AND claimed_at < :claimed_cutoff",
    # Prekeys — delete unclaimed prekeys that were never used (stale pool).
    "DELETE FROM prekeys WHERE claimed_by IS NULL AND uploaded_at < :unclaimed_cutoff",
]


async def cleanup_expired_records(engine: AsyncEngine) -> None:
    """Run all cleanup statements against the database."""
    now = datetime.now(timezone.utc)
    old_cutoff_dt = now - timedelta(days=7)
    claimed_cutoff_dt = now - timedelta(days=settings.PREKEY_CLAIMED_RETENTION_DAYS)
    unclaimed_cutoff_dt = now - timedelta(days=settings.PREKEY_UNCLAIMED_EXPIRY_DAYS)

    params = {
        "cutoff": now,
        "old_cutoff": old_cutoff_dt,
        "claimed_cutoff": claimed_cutoff_dt,
        "unclaimed_cutoff": unclaimed_cutoff_dt,
    }

    async with engine.connect() as conn:
        for sql in _CLEANUP_STATEMENTS:
            try:
                result = await conn.execute(text(sql), params)
                deleted = result.rowcount
                if deleted:
                    logger.info("Cleanup: deleted %d rows (%s)", deleted, sql[:60])
            except Exception as e:
                logger.warning("Cleanup statement failed (%s): %s", sql[:60], e)

        await conn.commit()


async def run_periodic_cleanup(engine: AsyncEngine) -> None:
    """Background task that runs cleanup forever at the configured interval."""
    logger.info(
        "Periodic cleanup task started (interval=%ds)", _CLEANUP_INTERVAL_SECONDS
    )
    while True:
        try:
            await cleanup_expired_records(engine)
        except Exception as e:
            logger.error("Periodic cleanup failed: %s", e)
        await asyncio.sleep(_CLEANUP_INTERVAL_SECONDS)
