"""remove prekeys for the interactive handshake

Replaces the prekey-based X3DH handshake with an interactive two-pass exchange.
The `prekeys` and `prekey_private_keys` tables are no longer needed, and handshake
messages no longer reference prekey ids.

Revision ID: a1b2c3d4e5f6
Revises: e3f4a5b6c7d8
Create Date: 2026-12-05
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "a1b2c3d4e5f6"
down_revision: Union[str, None] = "e3f4a5b6c7d8"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def _has_table(inspector: sa.Inspector, name: str) -> bool:
    return name in inspector.get_table_names()


def _column_names(inspector: sa.Inspector, table: str) -> set[str]:
    return {col["name"] for col in inspector.get_columns(table)}


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)

    if "handshake_messages" in inspector.get_table_names():
        columns = _column_names(inspector, "handshake_messages")
        with op.batch_alter_table("handshake_messages") as batch:
            if "recipient_prekey_id" in columns:
                batch.drop_column("recipient_prekey_id")
            if "recipient_one_time_prekey_id" in columns:
                batch.drop_column("recipient_one_time_prekey_id")
            # The initial request no longer has a payload; only the reply does.
            batch.alter_column(
                "payload_ciphertext", existing_type=sa.String(), nullable=True
            )
            batch.alter_column(
                "payload_alg", existing_type=sa.String(50), nullable=True
            )
            batch.alter_column(
                "payload_nonce", existing_type=sa.String(), nullable=True
            )
            batch.alter_column(
                "payload_version", existing_type=sa.Integer(), nullable=True
            )

    inspector = sa.inspect(bind)
    if _has_table(inspector, "prekey_private_keys"):
        op.drop_table("prekey_private_keys")
    if _has_table(inspector, "prekeys"):
        op.drop_table("prekeys")


def downgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)

    if "handshake_messages" in inspector.get_table_names():
        columns = _column_names(inspector, "handshake_messages")
        with op.batch_alter_table("handshake_messages") as batch:
            if "recipient_prekey_id" not in columns:
                batch.add_column(sa.Column("recipient_prekey_id", sa.Integer()))
            if "recipient_one_time_prekey_id" not in columns:
                batch.add_column(
                    sa.Column("recipient_one_time_prekey_id", sa.Integer())
                )

    inspector = sa.inspect(bind)
    if not _has_table(inspector, "prekeys"):
        op.create_table(
            "prekeys",
            sa.Column("id", sa.Uuid(), primary_key=True),
            sa.Column(
                "user_id", sa.Uuid(), sa.ForeignKey("users.id"), nullable=False
            ),
            sa.Column("prekey_id", sa.Integer(), nullable=False),
            sa.Column("identity_version", sa.Integer(), nullable=False),
            sa.Column("public_key_b64", sa.String(), nullable=False),
            sa.Column("signature_b64", sa.String(), nullable=False),
            sa.Column("uploaded_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column(
                "claimed_by", sa.Uuid(), sa.ForeignKey("users.id"), nullable=True
            ),
            sa.Column("claimed_at", sa.DateTime(timezone=True), nullable=True),
            sa.UniqueConstraint(
                "user_id", "prekey_id", name="uq_prekey_user_prekey"
            ),
        )
        op.create_index(
            "ix_prekeys_user_claimed", "prekeys", ["user_id", "claimed_by"]
        )

    inspector = sa.inspect(bind)
    if not _has_table(inspector, "prekey_private_keys"):
        op.create_table(
            "prekey_private_keys",
            sa.Column("id", sa.Uuid(), primary_key=True),
            sa.Column(
                "user_id",
                sa.Uuid(),
                sa.ForeignKey("users.id", ondelete="CASCADE"),
                nullable=False,
            ),
            sa.Column("prekey_id", sa.Integer(), nullable=False),
            sa.Column("ciphertext_b64", sa.Text(), nullable=False),
            sa.Column("alg", sa.String(50), nullable=False),
            sa.Column("nonce_b64", sa.String(), nullable=False),
            sa.Column("version", sa.Integer(), nullable=False),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.UniqueConstraint(
                "user_id", "prekey_id", name="uq_prekey_private_user_prekey"
            ),
        )
        op.create_index(
            "ix_prekey_private_keys_user_id",
            "prekey_private_keys",
            ["user_id"],
        )
