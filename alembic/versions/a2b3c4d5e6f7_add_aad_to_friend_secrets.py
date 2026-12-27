"""add aad_b64 to friend_secrets

Persist the AEAD additional-authenticated-data bytes for master-key-wrapped
friend secrets so AAD-bound envelopes round-trip across devices.

Revision ID: a2b3c4d5e6f7
Revises: b3c4d5e6f7a8
Create Date: 2026-12-21
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "a2b3c4d5e6f7"
down_revision: Union[str, None] = "b3c4d5e6f7a8"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()
    columns = {col["name"] for col in sa.inspect(bind).get_columns("friend_secrets")}
    if "aad_b64" not in columns:
        op.add_column(
            "friend_secrets",
            sa.Column("aad_b64", sa.String(), nullable=True),
        )


def downgrade() -> None:
    bind = op.get_bind()
    columns = {col["name"] for col in sa.inspect(bind).get_columns("friend_secrets")}
    if "aad_b64" in columns:
        op.drop_column("friend_secrets", "aad_b64")
