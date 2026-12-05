"""Tests for cross-device recovery of pending handshakes."""

import base64
import os
import uuid
from datetime import datetime, timedelta, timezone

import nacl.bindings
import pytest
from httpx import AsyncClient
from sqlalchemy import select

from app.core.security import create_access_token
from app.models.crypto import FriendRequest, PendingHandshakeKey
from app.models.user import MasterKeyChallenge, MasterKeyVerifier, User

WRAPPED_KEY = {
    "ciphertext_b64": "wrapped-ek",
    "alg": "XChaCha20-Poly1305",
    "nonce_b64": "nonce",
    "version": 1,
}


async def _make_friend(db_session, email: str = "friend@example.com"):
    friend = User(display_name="Friend", email=email)
    db_session.add(friend)
    await db_session.commit()
    await db_session.refresh(friend)
    return friend, {"access_token": create_access_token(subject=str(friend.id))}


async def _send_request(
    client: AsyncClient,
    auth_cookies: dict[str, str],
    to_user_id,
    wrapped: dict | None = WRAPPED_KEY,
):
    payload = {
        "to_user_id": str(to_user_id),
        "handshake_message": {
            "type": "handshake-v3",
            "sender_identity_version": 1,
            "sender_ephemeral_public_key_b64": "ephemeral_pk",
            "signature_b64": "sig1",
        },
    }
    if wrapped is not None:
        payload["wrapped_ephemeral_private_key"] = wrapped
    return await client.post(
        "/api/v1/friends/requests", json=payload, cookies=auth_cookies
    )


@pytest.mark.asyncio
async def test_outgoing_lists_wrapped_key_for_initiator_only(
    client: AsyncClient, auth_cookies, test_user, db_session
):
    friend, friend_cookies = await _make_friend(db_session)

    res = await _send_request(client, auth_cookies, friend.id)
    assert res.status_code == 200
    request_id = res.json()["friend_request_id"]

    res = await client.get(
        "/api/v1/friends/requests/outgoing", cookies=auth_cookies
    )
    assert res.status_code == 200
    requests = res.json()["requests"]
    assert len(requests) == 1
    assert requests[0]["friend_request_id"] == request_id
    assert requests[0]["to_user"]["user_id"] == str(friend.id)
    assert requests[0]["has_wrapped_ephemeral_key"] is True

    res = await client.get(
        "/api/v1/friends/requests/outgoing", cookies=friend_cookies
    )
    assert res.status_code == 200
    assert res.json()["requests"] == []

    res = await client.get(
        f"/api/v1/friends/requests/{request_id}/ephemeral-key",
        cookies=auth_cookies,
    )
    assert res.status_code == 200
    assert res.json()["wrapped_ephemeral_private_key"]["ciphertext_b64"] == (
        "wrapped-ek"
    )

    # The recipient must never receive the initiator's wrapped private key.
    res = await client.get(
        f"/api/v1/friends/requests/{request_id}/ephemeral-key",
        cookies=friend_cookies,
    )
    assert res.status_code == 404


@pytest.mark.asyncio
async def test_completed_handshake_key_can_be_deleted(
    client: AsyncClient, auth_cookies, test_user, db_session
):
    friend, friend_cookies = await _make_friend(db_session)
    res = await _send_request(client, auth_cookies, friend.id)
    request_id = res.json()["friend_request_id"]

    res = await client.post(
        f"/api/v1/friends/requests/{request_id}/accept", cookies=friend_cookies
    )
    assert res.status_code == 200

    # Accepting keeps the key: the initiator still needs it to derive the secret.
    res = await client.get(
        f"/api/v1/friends/requests/{request_id}/ephemeral-key",
        cookies=auth_cookies,
    )
    assert res.status_code == 200

    res = await client.delete(
        f"/api/v1/friends/requests/{request_id}/ephemeral-key",
        cookies=auth_cookies,
    )
    assert res.status_code == 200

    res = await client.get(
        f"/api/v1/friends/requests/{request_id}/ephemeral-key",
        cookies=auth_cookies,
    )
    assert res.status_code == 404

    res = await client.get(
        "/api/v1/friends/requests/outgoing", cookies=auth_cookies
    )
    assert res.json()["requests"][0]["has_wrapped_ephemeral_key"] is False


@pytest.mark.asyncio
async def test_reject_deletes_wrapped_key(
    client: AsyncClient, auth_cookies, test_user, db_session
):
    friend, friend_cookies = await _make_friend(db_session)
    res = await _send_request(client, auth_cookies, friend.id)
    request_id = res.json()["friend_request_id"]

    res = await client.post(
        f"/api/v1/friends/requests/{request_id}/reject", cookies=friend_cookies
    )
    assert res.status_code == 200

    res = await client.get(
        f"/api/v1/friends/requests/{request_id}/ephemeral-key",
        cookies=auth_cookies,
    )
    assert res.status_code == 404

    rows = (
        await db_session.execute(
            select(PendingHandshakeKey).where(
                PendingHandshakeKey.friend_request_id == uuid.UUID(request_id)
            )
        )
    ).scalars().all()
    assert rows == []


@pytest.mark.asyncio
async def test_expired_wrapped_key_is_deleted(
    client: AsyncClient, auth_cookies, test_user, db_session
):
    friend, _ = await _make_friend(db_session)
    res = await _send_request(client, auth_cookies, friend.id)
    request_id = res.json()["friend_request_id"]

    row = (
        await db_session.execute(
            select(PendingHandshakeKey).where(
                PendingHandshakeKey.friend_request_id == uuid.UUID(request_id)
            )
        )
    ).scalar_one()
    row.expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
    await db_session.commit()

    res = await client.get(
        f"/api/v1/friends/requests/{request_id}/ephemeral-key",
        cookies=auth_cookies,
    )
    assert res.status_code == 404

    db_session.expire_all()
    rows = (
        await db_session.execute(
            select(PendingHandshakeKey).where(
                PendingHandshakeKey.friend_request_id == uuid.UUID(request_id)
            )
        )
    ).scalars().all()
    assert rows == []


@pytest.mark.asyncio
async def test_rekey_rewraps_pending_handshake_key(
    client: AsyncClient, auth_cookies, test_user, db_session
):
    friend, _ = await _make_friend(db_session)
    res = await _send_request(client, auth_cookies, friend.id)
    request_id = res.json()["friend_request_id"]

    seed = os.urandom(32)
    verifier_pk, verifier_sk = nacl.bindings.crypto_sign_seed_keypair(seed)
    db_session.add(
        MasterKeyVerifier(
            user_id=test_user.id,
            version=1,
            kdf_name="argon2id",
            m=3,
            t=1,
            p=1,
            salt_b64="salt",
            verifier_b64=base64.b64encode(verifier_pk).decode(),
        )
    )
    challenge_bytes = b"challenge"
    challenge = MasterKeyChallenge(
        user_id=test_user.id,
        challenge_b64=base64.b64encode(challenge_bytes).decode(),
        expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
    )
    db_session.add(challenge)
    await db_session.commit()
    await db_session.refresh(challenge)

    signed = nacl.bindings.crypto_sign(challenge_bytes, verifier_sk)
    old_proof_b64 = base64.b64encode(
        signed[: nacl.bindings.crypto_sign_BYTES]
    ).decode()

    new_wrapped = {
        "ciphertext_b64": "rewrapped-ek",
        "alg": "XChaCha20-Poly1305",
        "nonce_b64": "new-nonce",
        "version": 2,
    }
    payload = {
        "old_challenge_id": str(challenge.challenge_id),
        "old_proof_b64": old_proof_b64,
        "new_verifier": {
            "verifier_version": 2,
            "kdf_params": {"name": "argon2id", "m": 4, "t": 2, "p": 1},
            "salt_b64": "bmV3LXNhbHQ=",
            "verifier_b64": base64.b64encode(os.urandom(32)).decode(),
        },
        "new_private_keys_wrapped_by_master": {
            "ciphertext_b64": "new-identity",
            "alg": "XChaCha20-Poly1305",
            "nonce_b64": "new-identity-nonce",
            "version": 2,
        },
        "pending_handshake_keys": [
            {
                "friend_request_id": request_id,
                "ciphertext_b64": new_wrapped["ciphertext_b64"],
                "alg": new_wrapped["alg"],
                "nonce_b64": new_wrapped["nonce_b64"],
                "version": new_wrapped["version"],
            }
        ],
    }
    res = await client.post(
        "/api/v1/me/re-key", json=payload, cookies=auth_cookies
    )
    assert res.status_code == 200

    res = await client.get(
        f"/api/v1/friends/requests/{request_id}/ephemeral-key",
        cookies=auth_cookies,
    )
    assert res.status_code == 200
    assert (
        res.json()["wrapped_ephemeral_private_key"]["ciphertext_b64"]
        == "rewrapped-ek"
    )


@pytest.mark.asyncio
async def test_put_ephemeral_key_creates_and_updates(
    client: AsyncClient, auth_cookies, test_user, db_session
):
    """Legacy/local-only handshakes can upload their wrapped key later."""
    friend, friend_cookies = await _make_friend(db_session)
    res = await _send_request(client, auth_cookies, friend.id, wrapped=None)
    request_id = res.json()["friend_request_id"]

    res = await client.get(
        f"/api/v1/friends/requests/{request_id}/ephemeral-key",
        cookies=auth_cookies,
    )
    assert res.status_code == 404

    payload = {"wrapped_ephemeral_private_key": WRAPPED_KEY}
    res = await client.put(
        f"/api/v1/friends/requests/{request_id}/ephemeral-key",
        json=payload,
        cookies=auth_cookies,
    )
    assert res.status_code == 200

    res = await client.get(
        f"/api/v1/friends/requests/{request_id}/ephemeral-key",
        cookies=auth_cookies,
    )
    assert res.status_code == 200
    assert res.json()["wrapped_ephemeral_private_key"]["ciphertext_b64"] == (
        "wrapped-ek"
    )

    updated = {
        "ciphertext_b64": "updated-ek",
        "alg": "XChaCha20-Poly1305",
        "nonce_b64": "updated-nonce",
        "version": 2,
    }
    res = await client.put(
        f"/api/v1/friends/requests/{request_id}/ephemeral-key",
        json={"wrapped_ephemeral_private_key": updated},
        cookies=auth_cookies,
    )
    assert res.status_code == 200

    res = await client.get(
        f"/api/v1/friends/requests/{request_id}/ephemeral-key",
        cookies=auth_cookies,
    )
    assert res.json()["wrapped_ephemeral_private_key"]["ciphertext_b64"] == (
        "updated-ek"
    )

    # The responder cannot upload or replace the initiator's key.
    res = await client.put(
        f"/api/v1/friends/requests/{request_id}/ephemeral-key",
        json={"wrapped_ephemeral_private_key": updated},
        cookies=friend_cookies,
    )
    assert res.status_code == 404


@pytest.mark.asyncio
async def test_create_request_without_wrapped_key_still_works(
    client: AsyncClient, auth_cookies, test_user, db_session
):
    """Older clients that do not upload a wrapped key keep working."""
    friend, _ = await _make_friend(db_session)
    res = await _send_request(client, auth_cookies, friend.id, wrapped=None)
    assert res.status_code == 200
    request_id = res.json()["friend_request_id"]

    row = (
        await db_session.execute(
            select(PendingHandshakeKey).where(
                PendingHandshakeKey.friend_request_id == uuid.UUID(request_id)
            )
        )
    ).scalar_one_or_none()
    assert row is None

    res = await client.get(
        "/api/v1/friends/requests/outgoing", cookies=auth_cookies
    )
    assert res.json()["requests"][0]["has_wrapped_ephemeral_key"] is False
