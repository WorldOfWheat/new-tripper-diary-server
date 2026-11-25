"""add tags and entry_tags tables

Revision ID: b9f0a1b2c3d4
Revises: a8e9f0a1b2c3
Create Date: 2026-11-24

Tags are plaintext entry metadata (like `title`), scoped per user. They let the
API filter and aggregate entries without touching encrypted payloads.
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "b9f0a1b2c3d4"
down_revision: Union[str, None] = "a8e9f0a1b2c3"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "tags",
        sa.Column("tag_id", sa.Uuid(), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("name", sa.String(length=50), nullable=False),
        sa.Column("normalized_name", sa.String(length=50), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"]),
        sa.PrimaryKeyConstraint("tag_id"),
        sa.UniqueConstraint(
            "user_id", "normalized_name", name="uq_tags_user_normalized_name"
        ),
    )
    op.create_index(op.f("ix_tags_user_id"), "tags", ["user_id"], unique=False)

    op.create_table(
        "entry_tags",
        sa.Column("entry_id", sa.Uuid(), nullable=False),
        sa.Column("tag_id", sa.Uuid(), nullable=False),
        sa.ForeignKeyConstraint(
            ["entry_id"], ["entries.entry_id"], ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(["tag_id"], ["tags.tag_id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("entry_id", "tag_id"),
    )
    op.create_index(
        "ix_entry_tags_entry_id", "entry_tags", ["entry_id"], unique=False
    )
    op.create_index("ix_entry_tags_tag_id", "entry_tags", ["tag_id"], unique=False)


def downgrade() -> None:
    op.drop_index("ix_entry_tags_tag_id", table_name="entry_tags")
    op.drop_index("ix_entry_tags_entry_id", table_name="entry_tags")
    op.drop_table("entry_tags")

    op.drop_index(op.f("ix_tags_user_id"), table_name="tags")
    op.drop_table("tags")
