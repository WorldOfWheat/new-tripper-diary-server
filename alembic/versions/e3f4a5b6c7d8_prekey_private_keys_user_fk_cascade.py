"""cascade delete prekey_private_keys when a user is removed

Revision ID: e3f4a5b6c7d8
Revises: d2e3f4a5b6c7
Create Date: 2026-12-05

`prekey_private_keys.user_id` referenced `users.id` without ON DELETE CASCADE.
Deleting a user that had uploaded one-time prekey private keys therefore failed
with a ForeignKeyViolationError. Recreate the FK with ON DELETE CASCADE so the
rows are removed automatically with their owner.
"""

from typing import Sequence, Union

from alembic import op

# revision identifiers, used by Alembic.
revision: str = "e3f4a5b6c7d8"
down_revision: Union[str, None] = "d2e3f4a5b6c7"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

_FK_NAME = "prekey_private_keys_user_id_fkey"
_TABLE = "prekey_private_keys"


def upgrade() -> None:
    # SQLite (local/test databases) does not enforce foreign keys and has no
    # named constraint to drop, so the change only applies to PostgreSQL.
    if op.get_bind().dialect.name != "postgresql":
        return

    op.drop_constraint(_FK_NAME, _TABLE, type_="foreignkey")
    op.create_foreign_key(
        _FK_NAME,
        _TABLE,
        "users",
        ["user_id"],
        ["id"],
        ondelete="CASCADE",
    )


def downgrade() -> None:
    if op.get_bind().dialect.name != "postgresql":
        return

    op.drop_constraint(_FK_NAME, _TABLE, type_="foreignkey")
    op.create_foreign_key(
        _FK_NAME,
        _TABLE,
        "users",
        ["user_id"],
        ["id"],
    )
