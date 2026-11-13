"""add prekey_private_keys table

Revision ID: a8e9f0a1b2c3
Revises: f7d8e9f0a1b2
Create Date: 2026-09-17

Append-only storage for the PRIVATE half of one-time prekeys.

Previously the prekey private keys lived inside the single master-key-wrapped
`crypto_identities` bundle, which is overwritten wholesale on every write. Two
devices refilling concurrently could therefore clobber each other's prekey
private keys ("last write wins"). Storing each key as its own row with a
UNIQUE (user_id, prekey_id) constraint makes writes idempotent and safe.
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "a8e9f0a1b2c3"
down_revision: Union[str, None] = "f7d8e9f0a1b2"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "prekey_private_keys",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("prekey_id", sa.Integer(), nullable=False),
        sa.Column("ciphertext_b64", sa.Text(), nullable=False),
        sa.Column("alg", sa.String(length=50), nullable=False),
        sa.Column("nonce_b64", sa.String(), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"]),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "user_id", "prekey_id", name="uq_prekey_private_user_prekey"
        ),
    )
    op.create_index(
        op.f("ix_prekey_private_keys_user_id"),
        "prekey_private_keys",
        ["user_id"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_index(
        op.f("ix_prekey_private_keys_user_id"), table_name="prekey_private_keys"
    )
    op.drop_table("prekey_private_keys")
