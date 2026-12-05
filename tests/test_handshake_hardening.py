"""Authorization and prekey-binding tests for the friend handshake."""

import pytest
from httpx import AsyncClient


async def _oauth_user(client: AsyncClient, code: str) -> tuple[dict[str, str], str]:
    res = await client.post(
        "/api/v1/auth/oauth/callback",
        json={
            "provider": "google",
            "code": code,
            "redirect_uri": "http://localhost/callback",
            "state": "mock_state_token",
        },
    )
    data = res.json()
    return {"access_token": data["access_token"]}, data["user"]["user_id"]


async def _create_identity(client: AsyncClient, cookies: dict[str, str]) -> None:
    res = await client.put(
        "/api/v1/me/crypto-identity",
        json={
            "identity_version": 1,
            "signing_public_key_b64": "mock_signing_pk",
            "key_agreement_public_key_b64": "mock_key_agreement_pk",
            "private_keys_wrapped_by_master": {
                "ciphertext_b64": "mock_ciphertext",
                "alg": "XChaCha20-Poly1305",
                "nonce_b64": "mock_nonce",
                "version": 1,
            },
            "device_label": "test",
        },
        cookies=cookies,
    )
    assert res.status_code == 200


async def _upload_prekey(
    client: AsyncClient, cookies: dict[str, str], prekey_id: int = 1
) -> None:
    res = await client.post(
        "/api/v1/me/prekeys",
        json={
            "identity_version": 1,
            "prekeys": [
                {
                    "prekey_id": prekey_id,
                    "public_key_b64": f"pk{prekey_id}",
                    "signature_b64": f"sig{prekey_id}",
                }
            ],
        },
        cookies=cookies,
    )
    assert res.status_code == 200


def _request_payload(
    to_user_id: str,
    *,
    recipient_prekey_id: int | None = None,
    recipient_one_time_prekey_id: int | None = None,
) -> dict:
    return {
        "to_user_id": to_user_id,
        "using_prekey": {
            "prekey_id": recipient_prekey_id or 1,
            "recipient_identity_version": 1,
        },
        "handshake_message": {
            "type": "handshake-v1",
            "sender_identity_version": 1,
            "recipient_prekey_id": recipient_prekey_id,
            "recipient_one_time_prekey_id": recipient_one_time_prekey_id,
            "sender_ephemeral_public_key_b64": "dGVzdC1lcGhlbWVyYWwtcHVibGljLWtleQ==",
            "payload_cipher": {
                "ciphertext_b64": "dGVzdC1jaXBoZXJ0ZXh0",
                "alg": "XChaCha20-Poly1305",
                "nonce_b64": "dGVzdC1ub25jZQ==",
                "version": 1,
            },
            "signature_b64": "dGVzdC1zaWduYXR1cmU=",
        },
    }


@pytest.mark.asyncio
async def test_handshake_messages_require_participant(client: AsyncClient):
    alice_cookies, _ = await _oauth_user(client, "hardening_alice")
    bob_cookies, bob_id = await _oauth_user(client, "hardening_bob")
    mallory_cookies, _ = await _oauth_user(client, "hardening_mallory")

    create = await client.post(
        "/api/v1/friends/requests",
        json=_request_payload(bob_id),
        cookies=alice_cookies,
    )
    assert create.status_code == 200
    request_id = create.json()["friend_request_id"]

    # A third party must not be able to read or write the handshake thread.
    read = await client.get(
        f"/api/v1/friends/requests/{request_id}/handshake-messages",
        cookies=mallory_cookies,
    )
    assert read.status_code == 404

    write = await client.post(
        f"/api/v1/friends/requests/{request_id}/handshake-messages",
        json={"handshake_message": _request_payload(bob_id)["handshake_message"]},
        cookies=mallory_cookies,
    )
    assert write.status_code == 404

    # Both participants can read it.
    for cookies in (alice_cookies, bob_cookies):
        res = await client.get(
            f"/api/v1/friends/requests/{request_id}/handshake-messages",
            cookies=cookies,
        )
        assert res.status_code == 200
        assert len(res.json()["messages"]) == 1


@pytest.mark.asyncio
async def test_create_friend_request_requires_a_claimed_prekey(client: AsyncClient):
    alice_cookies, _ = await _oauth_user(client, "prekey_alice")
    bob_cookies, bob_id = await _oauth_user(client, "prekey_bob")
    await _create_identity(client, bob_cookies)
    await _upload_prekey(client, bob_cookies, 1)

    # Alice has not claimed Bob's prekey yet.
    res = await client.post(
        "/api/v1/friends/requests",
        json=_request_payload(bob_id, recipient_prekey_id=1),
        cookies=alice_cookies,
    )
    assert res.status_code == 400

    # Claim it, then the same request is accepted.
    claim = await client.post(
        "/api/v1/prekeys/claim", json={"user_id": bob_id}, cookies=alice_cookies
    )
    assert claim.status_code == 200
    assert claim.json()["one_time_prekey"]["prekey_id"] == 1

    res = await client.post(
        "/api/v1/friends/requests",
        json=_request_payload(bob_id, recipient_prekey_id=1),
        cookies=alice_cookies,
    )
    assert res.status_code == 200


@pytest.mark.asyncio
async def test_create_friend_request_rejects_duplicate_pending(client: AsyncClient):
    alice_cookies, _ = await _oauth_user(client, "dup_alice")
    _, bob_id = await _oauth_user(client, "dup_bob")

    payload = _request_payload(bob_id)
    first = await client.post(
        "/api/v1/friends/requests", json=payload, cookies=alice_cookies
    )
    assert first.status_code == 200

    second = await client.post(
        "/api/v1/friends/requests", json=payload, cookies=alice_cookies
    )
    assert second.status_code == 409


@pytest.mark.asyncio
async def test_accept_and_reject_require_pending_state(client: AsyncClient):
    alice_cookies, _ = await _oauth_user(client, "state_alice")
    bob_cookies, bob_id = await _oauth_user(client, "state_bob")

    create = await client.post(
        "/api/v1/friends/requests",
        json=_request_payload(bob_id),
        cookies=alice_cookies,
    )
    request_id = create.json()["friend_request_id"]

    accept = await client.post(
        f"/api/v1/friends/requests/{request_id}/accept", cookies=bob_cookies
    )
    assert accept.status_code == 200

    second_accept = await client.post(
        f"/api/v1/friends/requests/{request_id}/accept", cookies=bob_cookies
    )
    assert second_accept.status_code == 409

    reject_after_accept = await client.post(
        f"/api/v1/friends/requests/{request_id}/reject", cookies=bob_cookies
    )
    assert reject_after_accept.status_code == 409


@pytest.mark.asyncio
async def test_remove_friend_allows_a_new_request(client: AsyncClient):
    alice_cookies, _ = await _oauth_user(client, "readd_alice")
    bob_cookies, bob_id = await _oauth_user(client, "readd_bob")

    create = await client.post(
        "/api/v1/friends/requests",
        json=_request_payload(bob_id),
        cookies=alice_cookies,
    )
    request_id = create.json()["friend_request_id"]
    accept = await client.post(
        f"/api/v1/friends/requests/{request_id}/accept", cookies=bob_cookies
    )
    assert accept.status_code == 200

    friends = (await client.get("/api/v1/friends", cookies=alice_cookies)).json()
    friendship_id = friends["friends"][0]["friendship_id"]

    remove = await client.delete(
        f"/api/v1/friends/{friendship_id}", cookies=alice_cookies
    )
    assert remove.status_code == 200

    # The old request must no longer block a new one.
    again = await client.post(
        "/api/v1/friends/requests",
        json=_request_payload(bob_id),
        cookies=alice_cookies,
    )
    assert again.status_code == 200
