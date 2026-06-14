"""Tests for database.py: get_db dependency."""

import pytest
from sqlalchemy import select


@pytest.mark.asyncio
async def test_get_db():
    """Test that get_db yields a working async session (covers lines 15-16)."""
    from app.db.database import get_db
    from sqlalchemy.ext.asyncio import AsyncSession

    gen = get_db()
    session = await gen.__anext__()
    assert isinstance(session, AsyncSession)

    # Execute a simple query to verify the session works
    result = await session.execute(select(1))
    assert result.scalar_one() == 1

    # Should cleanly stop
    with pytest.raises(StopAsyncIteration):
        await gen.__anext__()
