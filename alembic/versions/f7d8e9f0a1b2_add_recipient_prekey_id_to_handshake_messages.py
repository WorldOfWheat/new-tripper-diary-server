"""add recipient_prekey_id to handshake_messages

Records which of the recipient's one-time prekeys the sender claimed, so the
receiver can look up the matching private key and complete the X3DH DH.

Revision ID: f7d8e9f0a1b2
Revises: f6c7d8e9f0a1
Create Date: 2026-09-17

"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = "f7d8e9f0a1b2"
down_revision: Union[str, None] = "f6c7d8e9f0a1"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        "handshake_messages",
        sa.Column("recipient_prekey_id", sa.Integer(), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("handshake_messages", "recipient_prekey_id")
