"""generalize the third-party OAuth provider id to oidc

Revision ID: c1d2e3f4a5b6
Revises: b9f0a1b2c3d4
Create Date: 2026-11-25

The provider was previously identified by a vendor-specific name. Rewrite
existing OAuth accounts and login history rows to the generic provider id used
by the API.
"""

from typing import Sequence, Union

from alembic import op

# revision identifiers, used by Alembic.
revision: str = "c1d2e3f4a5b6"
down_revision: Union[str, None] = "b9f0a1b2c3d4"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

LEGACY_PROVIDER = "keycloak"
PROVIDER = "oidc"


def upgrade() -> None:
    op.execute(
        f"UPDATE oauth_accounts SET provider = '{PROVIDER}' "
        f"WHERE provider = '{LEGACY_PROVIDER}'"
    )
    op.execute(
        f"UPDATE login_records SET auth_method = 'oauth:{PROVIDER}' "
        f"WHERE auth_method = 'oauth:{LEGACY_PROVIDER}'"
    )


def downgrade() -> None:
    op.execute(
        f"UPDATE oauth_accounts SET provider = '{LEGACY_PROVIDER}' "
        f"WHERE provider = '{PROVIDER}'"
    )
    op.execute(
        f"UPDATE login_records SET auth_method = 'oauth:{LEGACY_PROVIDER}' "
        f"WHERE auth_method = 'oauth:{PROVIDER}'"
    )
