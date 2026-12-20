from pydantic import BaseModel, ConfigDict, Field
from uuid import UUID
from datetime import datetime, date
from typing import Literal
from .core import CipherEnvelope, UserSummary


class EntryPayloadObjects(BaseModel):
    text_object_id: UUID
    image_object_ids: list[UUID] = []


class CreateEntryRequest(BaseModel):
    title: str
    starred: bool
    occurred_on: date
    visibility: Literal["private", "friends", "public"] = "private"
    word_count: int = 0
    tags: list[str] = Field(default_factory=list)
    entry_key_wrapped_by_master: CipherEnvelope | None = None
    payload_manifest_cipher: CipherEnvelope | None = None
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
    visibility: str = "private"
    word_count: int = 0
    tags: list[str] = Field(default_factory=list)
    created_at: datetime
    updated_at: datetime
    owner: UserSummary | None = None
    model_config = ConfigDict(from_attributes=True)


class EntryDetail(BaseModel):
    entry_id: UUID
    title: str
    starred: bool
    occurred_on: date
    visibility: str = "private"
    word_count: int = 0
    tags: list[str] = Field(default_factory=list)
    created_at: datetime
    updated_at: datetime
    entry_key_wrapped_by_master: CipherEnvelope | None = None
    payload_manifest_cipher: CipherEnvelope | None = None
    payload_objects: EntryPayloadObjects
    owner: UserSummary | None = None
    model_config = ConfigDict(from_attributes=True)


class ListEntriesParams(BaseModel):
    from_: date | None = None
    to: date | None = None
    starred: bool | None = None
    sort: str = "occurred_on_desc"
    limit: int = 20
    cursor: str | None = None


class ListEntriesResponse(BaseModel):
    entries: list[EntryListItem]
    next_cursor: str | None = None


class EntryDatesResponse(BaseModel):
    """Lightweight response containing only entry dates for calendar highlighting."""

    dates: list[date]


class TagCount(BaseModel):
    name: str
    count: int


class TagListResponse(BaseModel):
    tags: list[TagCount]


class PatchEntryRequest(BaseModel):
    title: str | None = None
    starred: bool | None = None
    occurred_on: date | None = None
    visibility: Literal["private", "friends", "public"] | None = None
    # `None` leaves tags untouched; a list (including an empty list) replaces them.
    tags: list[str] | None = None


class ReplaceEntryPayloadRequest(BaseModel):
    entry_key_wrapped_by_master: CipherEnvelope
    payload_manifest_cipher: CipherEnvelope
    payload_objects: EntryPayloadObjects
