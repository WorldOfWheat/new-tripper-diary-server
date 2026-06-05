from pydantic import BaseModel, ConfigDict
from uuid import UUID
from datetime import datetime, date
from typing import Literal
from .core import CipherEnvelope, UserSummary
from .entries import EntryPayloadObjects

class CreateShareRequest(BaseModel):
    entry_id: UUID
    to_user_id: UUID
    entry_key_wrapped_for_recipient: CipherEnvelope
    note_cipher: CipherEnvelope | None = None

class CreateShareResponse(BaseModel):
    share_id: UUID
    status: Literal["sent"]
    created_at: datetime

class ShareIncomingListItem(BaseModel):
    share_id: UUID
    from_user: UserSummary
    entry_id: UUID
    created_at: datetime

class ListIncomingSharesResponse(BaseModel):
    shares: list[ShareIncomingListItem]
    next_cursor: str | None = None

class ShareDetail(BaseModel):
    share_id: UUID
    from_user: UserSummary
    to_user_id: UUID
    entry_id: UUID
    entry_key_wrapped_for_recipient: CipherEnvelope
    note_cipher: CipherEnvelope | None = None
    created_at: datetime
    revoked_at: datetime | None = None

class SharedEntryDetail(BaseModel):
    entry_id: UUID
    owner_user_id: UUID
    title: str
    starred: bool
    occurred_on: date
    payload_manifest_cipher: CipherEnvelope
    payload_objects: EntryPayloadObjects
    created_at: datetime
    updated_at: datetime
