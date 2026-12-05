"""add wrapped pending-handshake ephemeral keys

Stores the initiator's ephemeral private key wrapped by the Master Key so a
pending handshake can be completed on another device. The server only sees
ciphertext.

Revision ID: b3c4d5e6f7a8
Revises: a1b2c3d4e5f6
Create Date: 2026-12-05
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "b3c4d5e6f7a8"
down_revision: Union[str, None] = "a1b2c3d4e5f6"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "pending_handshake_keys",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column(
            "friend_request_id",
            sa.Uuid(),
            sa.ForeignKey(
                "friend_requests.friend_request_id", ondelete="CASCADE"
            ),
            nullable=False,
        ),
        sa.Column(
            "user_id",
            sa.Uuid(),
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("ciphertext_b64", sa.Text(), nullable=False),
        sa.Column("alg", sa.String(50), nullable=False),
        sa.Column("nonce_b64", sa.String(), nullable=False),
        sa.Column("aad_b64", sa.String(), nullable=True),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint(
            "friend_request_id", name="uq_pending_handshake_request"
        ),
    )
    op.create_index(
        "ix_pending_handshake_keys_user_id",
        "pending_handshake_keys",
        ["user_id"],
    )


def downgrade() -> None:
    op.drop_index(
        "ix_pending_handshake_keys_user_id",
        table_name="pending_handshake_keys",
    )
    op.drop_table("pending_handshake_keys")
