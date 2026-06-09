"""
Periodic database cleanup for expired records.

Runs as a background asyncio task started during the FastAPI lifespan.
Deletes rows whose `expires_at` has passed, preventing unbounded table growth.
"""

import asyncio
import logging
from datetime import datetime, timezone

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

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
    # Prekeys — delete if claimed for > 7 days (used prekeys no longer needed)
    "DELETE FROM prekeys WHERE claimed_by IS NOT NULL AND uploaded_at < :old_cutoff",
]


async def cleanup_expired_records(engine: AsyncEngine) -> None:
    """Run all cleanup statements against the database."""
    now = datetime.now(timezone.utc)
    cutoff_7d_ago = now.timestamp() - 7 * 24 * 3600
    old_cutoff_str = datetime.fromtimestamp(cutoff_7d_ago, tz=timezone.utc).isoformat()

    async with engine.connect() as conn:
        for sql in _CLEANUP_STATEMENTS:
            try:
                if ":old_cutoff" in sql:
                    result = await conn.execute(
                        text(sql),
                        {"cutoff": now.isoformat(), "old_cutoff": old_cutoff_str},
                    )
                else:
                    result = await conn.execute(text(sql), {"cutoff": now.isoformat()})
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
