"""change image_object_ids from JSON to JSONB

Revision ID: f3c4d5e6f7a9
Revises: f2c3d4e5f6a8
Create Date: 2026-06-14 20:45:00.000000

"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = "f3c4d5e6f7a9"
down_revision: Union[str, Sequence[str], None] = "f2c3d4e5f6a8"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    op.alter_column(
        "entries",
        "image_object_ids",
        type_=postgresql.JSONB(astext_type=sa.Text()),
        existing_type=sa.JSON(),
        postgresql_using="image_object_ids::jsonb",
    )


def downgrade() -> None:
    """Downgrade schema."""
    op.alter_column(
        "entries",
        "image_object_ids",
        type_=sa.JSON(),
        existing_type=postgresql.JSONB(astext_type=sa.Text()),
        postgresql_using="image_object_ids::json",
    )
