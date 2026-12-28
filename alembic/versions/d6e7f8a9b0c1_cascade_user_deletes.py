"""cascade deletes for user-owned rows

Revision ID: d6e7f8a9b0c1
Revises: c5d6e7f8a9b0
Create Date: 2026-12-28 06:20:00.000000

Deleting a user failed with ForeignKeyViolationError because most tables
referencing users.id (entries, tags, object_meta, friend_requests, shares, ...)
used the default NO ACTION behaviour. The admin delete endpoint relied on
ORM deletes being flushed in a particular order, which SQLAlchemy does not
guarantee without relationships. Recreate those foreign keys with
ON DELETE CASCADE so deleting the user removes all dependent rows atomically.

SQLite (local/test databases) does not enforce foreign keys and cannot alter
constraints in place, so this migration only applies to PostgreSQL.
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "d6e7f8a9b0c1"
down_revision: Union[str, Sequence[str], None] = "c5d6e7f8a9b0"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

_USER_FOREIGN_KEYS = (
    ("oauth_accounts", ("user_id",)),
    ("passkey_credentials", ("user_id",)),
    ("master_key_challenges", ("user_id",)),
    ("master_key_verifiers", ("user_id",)),
    ("login_records", ("user_id",)),
    ("refresh_tokens", ("user_id",)),
    ("telegram_link_codes", ("user_id",)),
    ("crypto_identities", ("user_id",)),
    ("friend_secrets", ("user_id",)),
    ("friend_secrets", ("friend_user_id",)),
    ("friend_requests", ("from_user_id",)),
    ("friend_requests", ("to_user_id",)),
    ("handshake_messages", ("sender_id",)),
    ("friendships", ("user1_id",)),
    ("friendships", ("user2_id",)),
    ("object_meta", ("user_id",)),
    ("tags", ("user_id",)),
    ("entries", ("user_id",)),
    ("shares", ("from_user_id",)),
    ("shares", ("to_user_id",)),
)

_OTHER_FOREIGN_KEYS = (
    (
        "handshake_messages",
        ("friend_request_id",),
        "friend_requests",
        ("friend_request_id",),
    ),
    ("shares", ("entry_id",), "entries", ("entry_id",)),
)


def _replace_foreign_key(
    table: str,
    columns: tuple[str, ...],
    referred_table: str,
    referred_columns: tuple[str, ...],
    ondelete: str | None,
) -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    if table not in inspector.get_table_names():
        return

    for fk in inspector.get_foreign_keys(table):
        if (
            tuple(fk.get("constrained_columns") or ()) == columns
            and fk.get("referred_table") == referred_table
            and tuple(fk.get("referred_columns") or ()) == referred_columns
        ):
            name = fk.get("name")
            if name:
                op.drop_constraint(name, table, type_="foreignkey")
            break

    op.create_foreign_key(
        None,
        table,
        referred_table,
        list(columns),
        list(referred_columns),
        ondelete=ondelete,
    )


def upgrade() -> None:
    if op.get_bind().dialect.name != "postgresql":
        return

    for table, columns in _USER_FOREIGN_KEYS:
        _replace_foreign_key(table, columns, "users", ("id",), "CASCADE")
    for table, columns, referred_table, referred_columns in _OTHER_FOREIGN_KEYS:
        _replace_foreign_key(
            table, columns, referred_table, referred_columns, "CASCADE"
        )


def downgrade() -> None:
    if op.get_bind().dialect.name != "postgresql":
        return

    for table, columns, referred_table, referred_columns in _OTHER_FOREIGN_KEYS:
        _replace_foreign_key(table, columns, referred_table, referred_columns, None)
    for table, columns in _USER_FOREIGN_KEYS:
        _replace_foreign_key(table, columns, "users", ("id",), None)
