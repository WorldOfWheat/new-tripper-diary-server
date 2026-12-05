from pydantic import BaseModel
from uuid import UUID


class UserIdentityResponse(BaseModel):
    """A user's long-lived public identity keys.

    There are no prekeys in the interactive handshake design: callers fetch this
    record, then exchange ephemeral keys through the friend-request messages.
    """

    user_id: UUID
    identity_version: int
    signing_public_key_b64: str
    key_agreement_public_key_b64: str
    display_name: str | None = None
