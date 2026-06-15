"""make entry encryption fields nullable for public entries

Revision ID: f4c5d6e7f8a0
Revises: f3c4d5e6f7a9
Create Date: 2026-06-15 10:07:00.000000

"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = "f4c5d6e7f8a0"
down_revision: Union[str, Sequence[str], None] = "f3c4d5e6f7a9"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    # Make encryption fields nullable so public entries can have NULL values
    op.alter_column("entries", "entry_key_ciphertext", nullable=True)
    op.alter_column("entries", "entry_key_alg", nullable=True)
    op.alter_column("entries", "entry_key_nonce", nullable=True)
    # entry_key_aad is already nullable — skip
    op.alter_column("entries", "entry_key_version", nullable=True)
    op.alter_column("entries", "payload_manifest_ciphertext", nullable=True)
    op.alter_column("entries", "payload_manifest_alg", nullable=True)
    op.alter_column("entries", "payload_manifest_nonce", nullable=True)
    # payload_manifest_aad is already nullable — skip
    op.alter_column("entries", "payload_manifest_version", nullable=True)


def downgrade() -> None:
    """Downgrade schema."""
    op.alter_column("entries", "payload_manifest_version", nullable=False)
    op.alter_column("entries", "payload_manifest_nonce", nullable=False)
    op.alter_column("entries", "payload_manifest_alg", nullable=False)
    op.alter_column("entries", "payload_manifest_ciphertext", nullable=False)
    op.alter_column("entries", "entry_key_version", nullable=False)
    op.alter_column("entries", "entry_key_nonce", nullable=False)
    op.alter_column("entries", "entry_key_alg", nullable=False)
    op.alter_column("entries", "entry_key_ciphertext", nullable=False)
