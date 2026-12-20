from pydantic import BaseModel, Field, ConfigDict
from uuid import UUID
from datetime import datetime
from typing import Literal
from .core import CipherEnvelope, UserSummary


class FriendHandshakeMessage(BaseModel):
    type: Literal["handshake-v3"]
    sender_identity_version: int = Field(ge=1)
    sender_ephemeral_public_key_b64: str
    # The initial request has no shared secret yet, so the payload is absent.
    # The responder's reply carries an AEAD payload encrypted with the secret.
    payload_cipher: CipherEnvelope | None = None
    signature_b64: str
    model_config = ConfigDict(from_attributes=True)


class CreateFriendRequestRequest(BaseModel):
    to_user_id: UUID
    handshake_message: FriendHandshakeMessage
    # Optional for older clients. New clients wrap the initiator's ephemeral
    # private key with the Master Key so the handshake can be completed on
    # another device (or after IndexedDB is cleared).
    wrapped_ephemeral_private_key: CipherEnvelope | None = None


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


class FriendRequestOutgoingItem(BaseModel):
    friend_request_id: UUID
    to_user: UserSummary
    status: Literal["pending", "active", "rejected", "cancelled"]
    created_at: datetime
    has_wrapped_ephemeral_key: bool = False


class ListOutgoingFriendRequestsResponse(BaseModel):
    requests: list[FriendRequestOutgoingItem]
    next_cursor: str | None = None


class WrappedEphemeralKeyResponse(BaseModel):
    wrapped_ephemeral_private_key: CipherEnvelope


class UpsertWrappedEphemeralKeyRequest(BaseModel):
    wrapped_ephemeral_private_key: CipherEnvelope


class StoredHandshakeMessage(BaseModel):
    # Read path tolerates legacy `handshake-v1` / `handshake-v2` rows so old
    # pending requests do not break listing. New writes still require v3.
    type: str
    sender_identity_version: int = Field(ge=1)
    sender_ephemeral_public_key_b64: str
    payload_cipher: CipherEnvelope | None = None
    signature_b64: str
    model_config = ConfigDict(from_attributes=True)


class HandshakeMessageItem(BaseModel):
    message_id: UUID
    direction: Literal["incoming", "outgoing"]
    handshake_message: StoredHandshakeMessage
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
