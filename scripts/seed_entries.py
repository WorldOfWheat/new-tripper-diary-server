"""
Seed script to quickly generate many test diary entries.

Usage:
  cd tripper-diary-server
  python scripts/seed_entries.py <count> [user_email]

Examples:
  # Generate 10000 entries for the first user found
  python scripts/seed_entries.py 10000

  # Generate entries for a specific user
  python scripts/seed_entries.py 10000 admin@example.com

Requirements:
  pip install python-dateutil  # for relativedelta
"""

import sys
import asyncio
import uuid
from datetime import date, timedelta, datetime, timezone


async def main():
    count = int(sys.argv[1]) if len(sys.argv) > 1 else 100
    target_email = sys.argv[2] if len(sys.argv) > 2 else None

    # Add project root to path so 'from app import ...' works
    import os

    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

    from sqlalchemy.ext.asyncio import create_async_engine, AsyncSession
    from sqlalchemy.orm import sessionmaker
    from sqlalchemy import select
    from app.core.config import settings
    from app.models.base import Base
    from app.models.user import User
    from app.models.entry import Entry
    import app.models  # ensure all models registered

    engine = create_async_engine(settings.DATABASE_URL)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    Session = sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    db = Session()

    # Find the target user
    if target_email:
        result = await db.execute(select(User).where(User.email == target_email))
        user = result.scalar_one_or_none()
        if not user:
            print(f"User with email '{target_email}' not found!")
            return
    else:
        result = await db.execute(select(User))
        user = result.scalars().first()
        if not user:
            print("No users found in database! Create a user first.")
            return

    print(
        f"Seeding {count} entries for user: {user.display_name} ({user.email or 'no email'})"
    )

    batch_size = 100
    created = 0
    now = datetime.now(timezone.utc)

    for batch_start in range(0, count, batch_size):
        batch_end = min(batch_start + batch_size, count)
        entries = []
        for i in range(batch_start, batch_end):
            entry_date = date.today() - timedelta(days=(count - i) % 365)
            entries.append(
                Entry(
                    user_id=user.id,
                    title=f"Test Entry #{i + 1}",
                    starred=(i % 10 == 0),  # Every 10th entry is starred
                    occurred_on=entry_date,
                    visibility="private",
                    word_count=(i % 1000) + 1,
                    text_object_id=uuid.uuid4(),
                    image_object_ids=[],
                    created_at=now,
                    updated_at=now,
                )
            )
        db.add_all(entries)
        await db.commit()
        created += len(entries)
        print(f"  Created {created}/{count} entries...")

    await db.close()
    await engine.dispose()
    print(f"\nDone! Created {created} entries for {user.display_name}.")


if __name__ == "__main__":
    asyncio.run(main())
