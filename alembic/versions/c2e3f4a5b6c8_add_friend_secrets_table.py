"""add friend_secrets table

The `friend_secrets` model was introduced without a matching migration. Databases
created through Alembic never had the table, so the hardening migration
`d2e3f4a5b6c7` failed while de-duplicating rows. Non-production startup and the
test fixture create tables from metadata directly, which hid the gap.

Revision ID: c2e3f4a5b6c8
Revises: c1d2e3f4a5b6
Create Date: 2026-12-20
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "c2e3f4a5b6c8"
down_revision: Union[str, None] = "c1d2e3f4a5b6"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def _has_table(name: str) -> bool:
    return name in sa.inspect(op.get_bind()).get_table_names()


def upgrade() -> None:
    if _has_table("friend_secrets"):
        return

    op.create_table(
        "friend_secrets",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("friend_user_id", sa.Uuid(), nullable=False),
        sa.Column("ciphertext_b64", sa.Text(), nullable=False),
        sa.Column("alg", sa.String(length=50), nullable=False),
        sa.Column("nonce_b64", sa.String(), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"]),
        sa.ForeignKeyConstraint(["friend_user_id"], ["users.id"]),
        sa.PrimaryKeyConstraint("id"),
    )


def downgrade() -> None:
    if _has_table("friend_secrets"):
        op.drop_table("friend_secrets")
