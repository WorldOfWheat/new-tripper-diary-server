"""add visibility and word_count columns to entries

Revision ID: f2c3d4e5f6a8
Revises: f1a2b3c4d5e6
Create Date: 2026-06-10 16:58:00.000000

"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = "f2c3d4e5f6a8"
down_revision: Union[str, Sequence[str], None] = "f1a2b3c4d5e6"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    op.add_column(
        "entries",
        sa.Column(
            "visibility", sa.String(length=50), nullable=False, server_default="private"
        ),
    )
    op.add_column(
        "entries",
        sa.Column("word_count", sa.Integer(), nullable=False, server_default="0"),
    )
    op.alter_column("entries", "visibility", server_default=None)
    op.alter_column("entries", "word_count", server_default=None)


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_column("entries", "word_count")
    op.drop_column("entries", "visibility")
