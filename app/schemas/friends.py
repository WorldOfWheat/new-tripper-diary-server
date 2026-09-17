from pydantic import BaseModel, Field, ConfigDict
from uuid import UUID
from datetime import datetime
from typing import Literal
from .core import CipherEnvelope, UserSummary


class FriendHandshakeMessage(BaseModel):
    type: Literal["handshake-v1"]
    sender_identity_version: int = Field(ge=1)
    # The recipient's one-time prekey the sender claimed. None for legacy handshakes.
    recipient_prekey_id: int | None = None
    sender_ephemeral_public_key_b64: str
    payload_cipher: CipherEnvelope
    signature_b64: str
    model_config = ConfigDict(from_attributes=True)


class UsingPrekey(BaseModel):
    prekey_id: int
    recipient_identity_version: int


class CreateFriendRequestRequest(BaseModel):
    to_user_id: UUID
    using_prekey: UsingPrekey
    handshake_message: FriendHandshakeMessage


class CreateFriendRequestResponse(BaseModel):
    friend_request_id: UUID
    status: Literal["pending"]
    created_at: datetime


class FriendRequestIncomingItem(BaseModel):
    friend_request_id: UUID
    from_user: UserSummary
    status: Literal["pending", "active", "rejected", "cancelled"]
    created_at: datetime


class ListIncomingFriendRequestsResponse(BaseModel):
    requests: list[FriendRequestIncomingItem]
    next_cursor: str | None = None


class HandshakeMessageItem(BaseModel):
    message_id: UUID
    direction: Literal["incoming", "outgoing"]
    handshake_message: FriendHandshakeMessage
    created_at: datetime


class ListHandshakeMessagesResponse(BaseModel):
    messages: list[HandshakeMessageItem]
    next_cursor: str | None = None


class PostHandshakeMessageRequest(BaseModel):
    handshake_message: FriendHandshakeMessage


class PostHandshakeMessageResponse(BaseModel):
    message_id: UUID
    created_at: datetime


class FriendshipListItem(BaseModel):
    friendship_id: UUID
    user: UserSummary
    created_at: datetime


class ListFriendsResponse(BaseModel):
    friends: list[FriendshipListItem]
