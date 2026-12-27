"""add passkey key envelopes table

Revision ID: b4c5d6e7f8a9
Revises: a2b3c4d5e6f7
Create Date: 2026-12-27 09:00:00.000000

"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "b4c5d6e7f8a9"
down_revision: Union[str, Sequence[str], None] = "a2b3c4d5e6f7"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "passkey_key_envelopes",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("credential_id", sa.String(length=512), nullable=False),
        sa.Column("ciphertext_b64", sa.String(), nullable=False),
        sa.Column("alg", sa.String(length=50), nullable=False),
        sa.Column("nonce_b64", sa.String(), nullable=False),
        sa.Column("aad_b64", sa.String(), nullable=True),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        op.f("ix_passkey_key_envelopes_credential_id"),
        "passkey_key_envelopes",
        ["credential_id"],
        unique=True,
    )


def downgrade() -> None:
    op.drop_index(
        op.f("ix_passkey_key_envelopes_credential_id"),
        table_name="passkey_key_envelopes",
    )
    op.drop_table("passkey_key_envelopes")
