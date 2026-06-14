"""Tests for cleanup.py: expired record cleanup."""

import asyncio
import pytest
from unittest.mock import AsyncMock, patch, MagicMock
from datetime import datetime, timezone, timedelta


@pytest.mark.asyncio
async def test_cleanup_expired_records_deletes():
    """Test that cleanup_expired_records executes SQL statements."""
    from app.core.cleanup import cleanup_expired_records

    mock_conn = AsyncMock()
    mock_conn.execute.return_value = MagicMock(rowcount=5)
    mock_conn.__aenter__.return_value = mock_conn
    mock_conn.__aexit__.return_value = None

    mock_engine = MagicMock()
    mock_engine.connect.return_value = mock_conn

    await cleanup_expired_records(mock_engine)

    # Should have executed multiple SQL statements
    assert mock_conn.execute.call_count >= 6
    assert mock_conn.commit.called


@pytest.mark.asyncio
async def test_cleanup_expired_records_no_rows():
    """Test cleanup when no rows match (rowcount=0)."""
    from app.core.cleanup import cleanup_expired_records

    mock_conn = AsyncMock()
    mock_conn.execute.return_value = MagicMock(rowcount=0)
    mock_conn.__aenter__.return_value = mock_conn
    mock_conn.__aexit__.return_value = None

    mock_engine = MagicMock()
    mock_engine.connect.return_value = mock_conn

    await cleanup_expired_records(mock_engine)

    assert mock_conn.execute.call_count >= 6
    assert mock_conn.commit.called


@pytest.mark.asyncio
async def test_cleanup_expired_records_sql_error():
    """Test that a SQL error is caught and logged."""
    from app.core.cleanup import cleanup_expired_records

    mock_conn = AsyncMock()
    mock_conn.execute.side_effect = Exception("SQL error")
    mock_conn.__aenter__.return_value = mock_conn
    mock_conn.__aexit__.return_value = None

    mock_engine = MagicMock()
    mock_engine.connect.return_value = mock_conn

    # Should not raise
    await cleanup_expired_records(mock_engine)

    assert mock_conn.execute.called
    # commit should still be called even if individual statements fail
    assert mock_conn.commit.called


@pytest.mark.asyncio
async def test_run_periodic_cleanup_single_iteration():
    """Test run_periodic_cleanup runs one iteration."""
    from app.core.cleanup import run_periodic_cleanup

    mock_engine = MagicMock()

    with patch("app.core.cleanup._CLEANUP_INTERVAL_SECONDS", 0.01):
        with patch(
            "app.core.cleanup.cleanup_expired_records", new_callable=AsyncMock
        ) as mock_cleanup:
            task = asyncio.create_task(run_periodic_cleanup(mock_engine))
            await asyncio.sleep(0.05)
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass

            # cleanup_expired_records should have been called at least once
            assert mock_cleanup.call_count >= 1
            mock_cleanup.assert_called_with(mock_engine)


@pytest.mark.asyncio
async def test_run_periodic_cleanup_error_handling():
    """Test that run_periodic_cleanup continues even if cleanup fails."""
    from app.core.cleanup import run_periodic_cleanup

    mock_engine = MagicMock()

    with patch("app.core.cleanup._CLEANUP_INTERVAL_SECONDS", 0.01):
        with patch(
            "app.core.cleanup.cleanup_expired_records",
            side_effect=Exception("DB error"),
        ):
            task = asyncio.create_task(run_periodic_cleanup(mock_engine))
            await asyncio.sleep(0.05)
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass

    # If we got here without exception, error handling works
    assert True
