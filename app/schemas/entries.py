from pydantic import BaseModel, ConfigDict
from uuid import UUID
from datetime import datetime, date
from .core import CipherEnvelope

class EntryPayloadObjects(BaseModel):
    text_object_id: UUID
    image_object_ids: list[UUID] = []

class CreateEntryRequest(BaseModel):
    title: str
    starred: bool
    occurred_on: date
    entry_key_wrapped_by_master: CipherEnvelope
    payload_manifest_cipher: CipherEnvelope
    payload_objects: EntryPayloadObjects

class CreateEntryResponse(BaseModel):
    entry_id: UUID
    created_at: datetime
    updated_at: datetime

class EntryListItem(BaseModel):
    entry_id: UUID
    title: str
    starred: bool
    occurred_on: date
    created_at: datetime
    updated_at: datetime
    model_config = ConfigDict(from_attributes=True)

class EntryDetail(BaseModel):
    entry_id: UUID
    title: str
    starred: bool
    occurred_on: date
    created_at: datetime
    updated_at: datetime
    entry_key_wrapped_by_master: CipherEnvelope
    payload_manifest_cipher: CipherEnvelope
    payload_objects: EntryPayloadObjects
    model_config = ConfigDict(from_attributes=True)

class ListEntriesResponse(BaseModel):
    entries: list[EntryListItem]
    next_cursor: str | None = None

class PatchEntryRequest(BaseModel):
    title: str | None = None
    starred: bool | None = None
    occurred_on: date | None = None

class ReplaceEntryPayloadRequest(BaseModel):
    entry_key_wrapped_by_master: CipherEnvelope
    payload_manifest_cipher: CipherEnvelope
    payload_objects: EntryPayloadObjects
