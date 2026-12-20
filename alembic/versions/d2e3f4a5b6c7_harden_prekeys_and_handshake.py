"""harden prekey storage and handshake metadata

Revision ID: d2e3f4a5b6c7
Revises: c1d2e3f4a5b6
Create Date: 2026-12-05

Security hardening:

* `prekeys` gains a UNIQUE (user_id, prekey_id) constraint so the same prekey id
  cannot be stored twice. Duplicate rows made the one-time-prekey claim path
  ambiguous and allowed the same key to be handed out more than once.
* `prekeys.claimed_at` records when a prekey was claimed. Cleanup now uses it
  instead of `uploaded_at`, and the claim endpoint uses it for anti-drain limits.
* `crypto_identities` and `friend_secrets` gain unique constraints so concurrent
  writes cannot create duplicate rows.
* `handshake_messages` records the optional one-time prekey used by
  handshake-v2 in addition to the signed-prekey slot.
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "d2e3f4a5b6c7"
down_revision: Union[str, None] = "c2e3f4a5b6c8"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def _dedupe(table: str, partition: str, order: str) -> None:
    """Delete duplicate rows, keeping the first row per partition.

    Uses a window function so the statement works on both PostgreSQL and SQLite.
    The migration must not fail when a database already contains duplicates from
    the previous check-then-insert upload path.
    """
    op.execute(
        f"""
        DELETE FROM {table}
        WHERE id IN (
            SELECT id FROM (
                SELECT id,
                       ROW_NUMBER() OVER (
                           PARTITION BY {partition}
                           ORDER BY {order}
                       ) AS rn
                FROM {table}
            ) ranked
            WHERE ranked.rn > 1
        )
        """
    )


def upgrade() -> None:
    # --- deduplicate before adding UNIQUE constraints -------------------
    _dedupe("prekeys", "user_id, prekey_id", "uploaded_at ASC, id ASC")
    _dedupe("crypto_identities", "user_id", "created_at DESC, id DESC")
    _dedupe("friend_secrets", "user_id, friend_user_id", "created_at DESC, id DESC")

    # --- prekeys ---------------------------------------------------------
    op.add_column(
        "prekeys",
        sa.Column("claimed_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index(
        "ix_prekeys_user_claimed",
        "prekeys",
        ["user_id", "claimed_by"],
        unique=False,
    )
    with op.batch_alter_table("prekeys") as batch_op:
        batch_op.create_unique_constraint(
            "uq_prekey_user_prekey", ["user_id", "prekey_id"]
        )

    # --- crypto_identities ----------------------------------------------
    with op.batch_alter_table("crypto_identities") as batch_op:
        batch_op.create_unique_constraint(
            "uq_crypto_identity_user", ["user_id"]
        )

    # --- friend_secrets --------------------------------------------------
    inspector = sa.inspect(op.get_bind())
    existing_unique_constraints = {
        constraint.get("name")
        for constraint in inspector.get_unique_constraints("friend_secrets")
    }
    if "uq_friend_secret_user_friend" not in existing_unique_constraints:
        with op.batch_alter_table("friend_secrets") as batch_op:
            batch_op.create_unique_constraint(
                "uq_friend_secret_user_friend", ["user_id", "friend_user_id"]
            )

    # --- handshake_messages ---------------------------------------------
    op.add_column(
        "handshake_messages",
        sa.Column("recipient_one_time_prekey_id", sa.Integer(), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("handshake_messages", "recipient_one_time_prekey_id")

    with op.batch_alter_table("friend_secrets") as batch_op:
        batch_op.drop_constraint(
            "uq_friend_secret_user_friend", type_="unique"
        )

    with op.batch_alter_table("crypto_identities") as batch_op:
        batch_op.drop_constraint("uq_crypto_identity_user", type_="unique")

    with op.batch_alter_table("prekeys") as batch_op:
        batch_op.drop_constraint("uq_prekey_user_prekey", type_="unique")

    op.drop_index("ix_prekeys_user_claimed", table_name="prekeys")
    op.drop_column("prekeys", "claimed_at")
