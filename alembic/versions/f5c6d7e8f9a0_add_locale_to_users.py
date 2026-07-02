"""add locale column to users

Revision ID: f5c6d7e8f9a0
Revises: f4c5d6e7f8a0
Create Date: 2026-07-02 03:02:00.000000

"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = "f5c6d7e8f9a0"
down_revision: Union[str, Sequence[str], None] = "f4c5d6e7f8a0"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    op.add_column(
        "users",
        sa.Column(
            "locale",
            sa.String(length=10),
            nullable=False,
            server_default=sa.text("'en'"),
        ),
    )


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_column("users", "locale")
