"""
Test the friend key exchange API flow end-to-end.

This test verifies the complete cryptographic handshake between two users,
including identity setup, prekey upload, handshake message exchange,
friend request flow, and entry sharing with encrypted keys.

The test uses realistic (but predictable) test key material rather than
the full client-side crypto to verify the server handles the data correctly.
"""

import base64
import uuid
import pytest
from httpx import AsyncClient

# ---------------------------------------------------------------------------
# Test key material (deterministic for reproducibility)
# These follow the same pattern the client uses:
#   - Ed25519 signing key pair (seeded from master key)
#   - X25519 key agreement key pair (converted from Ed25519)
#   - Prekey X25519 key pair
# ---------------------------------------------------------------------------

# User A's keys: seeded from master key "test-password-a" (simulated)
USER_A_SIGNING_PUB_B64 = "VUysCNl6P2MMOJCyO/yLL9HmRkF4t3xmm+RCm9ZSLDI="

# Ed25519 signing public key converted to X25519 (key agreement public key)
USER_A_AGREEMENT_PUB_B64 = "Xi7vyQ8iyozAi42f+kyG+M5bkS0prN6C4fTX1Edo6Fw="

# User B's keys
USER_B_SIGNING_PUB_B64 = "qFkYlFFdFhRNvBQPhSldWijhVQ2WIGMcf8Lf5QAK0zA="

# Ed25519 signing public key converted to X25519
USER_B_AGREEMENT_PUB_B64 = "CbFoXODG4qPVy2r1BzGn6AjgSVzQ5yQ/6TSLBBcA5wU="

# Prekey (X25519) for User B — will be uploaded and then claimed by User A
USER_B_PREKEY_PUB_B64 = "ZEpFIFFq2tNNnJLyQyHf/5k4lUQSLN13RaoL3U2kGRE="
USER_B_PREKEY_SIG_B64 = "q0hDbG9uZUFydGljbGVJZGVudGlmaWVyU2lnbmF0dXJlZm9yVGVzdGluZw=="

# User A's ephemeral key for the handshake
USER_A_EPHEMERAL_PUB_B64 = "Gx7zPqDsRkNwOy9Lm3Vj5Bc8Wt2Xn4Yp6Aq1Zo0iMvc="
USER_A_EPHEMERAL_SIG_B64 = "RHNpZ25hdHVyZUZvckVwaGVtZXJhbEtleUluVGVzdERhdGFCYXNlNjQ="

# Encrypted greeting payload (just placeholder data — server doesn't verify cipher)
GREETING_CIPHERTEXT = {
    "ciphertext_b64": "Z3JlZXRpbmctZW5jcnlwdGVk",
    "alg": "XChaCha20-Poly1305",
    "nonce_b64": "dGVzdC1ub25jZS0yNHktYnl0ZXM=",
    "version": 1,
}


@pytest.mark.asyncio
async def test_friend_key_agreement_handshake_api(
    client: AsyncClient, auth_cookies: dict[str, str]
):
    """
    Test the full friend request + handshake message flow.

    This test verifies the server-side API handles the cryptographic
    handshake data correctly when User A sends a friend request to User B,
    and User B retrieves the handshake messages.
    """
    # ── Setup: Create User B as a second user ──────────────────────────────
    payload = {
        "provider": "google",
        "code": "mock_friend_key_user_b",
        "redirect_uri": "http://localhost/callback",
        "state": "mock_state_token",
    }
    res = await client.post("/api/v1/auth/oauth/callback", json=payload)
    assert res.status_code == 200
    friend_token = res.json()["access_token"]
    friend_cookies = {"access_token": friend_token}

    # Get both user IDs
    me_resp = await client.get("/api/v1/me", cookies=auth_cookies)
    user_a_id = me_resp.json()["user_id"]

    me_resp = await client.get("/api/v1/me", cookies=friend_cookies)
    user_b_id = me_resp.json()["user_id"]

    # ── Step 1: User B sets up crypto identity ────────────────────────────
    identity_payload = {
        "identity_version": 1,
        "signing_public_key_b64": USER_B_SIGNING_PUB_B64,
        "key_agreement_public_key_b64": USER_B_AGREEMENT_PUB_B64,
        "private_keys_wrapped_by_master": {
            "ciphertext_b64": base64.b64encode(b"encrypted_sk_b").decode(),
            "alg": "XChaCha20-Poly1305",
            "nonce_b64": base64.b64encode(b"nonce_for_b_private_key").decode(),
            "version": 1,
        },
        "device_label": "test-device-b",
    }
    res = await client.put(
        "/api/v1/me/crypto-identity",
        json=identity_payload,
        cookies=friend_cookies,
    )
    assert res.status_code == 200

    # ── Step 2: User B uploads one-time prekeys ────────────────────────────
    prekeys_payload = {
        "identity_version": 1,
        "prekeys": [
            {
                "prekey_id": 1,
                "public_key_b64": USER_B_PREKEY_PUB_B64,
                "signature_b64": USER_B_PREKEY_SIG_B64,
            },
            {
                "prekey_id": 2,
                "public_key_b64": "YW5vdGhlci1wcmVrZXktcHViLWtleS0zMg==",
                "signature_b64": "c2lnbmVkLXByZWtleS0y",
            },
        ],
    }
    res = await client.post(
        "/api/v1/me/prekeys", json=prekeys_payload, cookies=friend_cookies
    )
    assert res.status_code == 200
    assert res.json()["accepted"] == 2

    # ── Step 3: Verify prekey status ───────────────────────────────────────
    res = await client.get("/api/v1/me/prekeys/status", cookies=friend_cookies)
    assert res.status_code == 200
    assert res.json()["remaining_one_time_prekeys"] == 2

    # ── Step 4: User A sets up crypto identity ─────────────────────────────
    identity_payload_a = {
        "identity_version": 1,
        "signing_public_key_b64": USER_A_SIGNING_PUB_B64,
        "key_agreement_public_key_b64": USER_A_AGREEMENT_PUB_B64,
        "private_keys_wrapped_by_master": {
            "ciphertext_b64": base64.b64encode(b"encrypted_sk_a").decode(),
            "alg": "XChaCha20-Poly1305",
            "nonce_b64": base64.b64encode(b"nonce_for_a_private_key").decode(),
            "version": 1,
        },
        "device_label": "test-device-a",
    }
    res = await client.put(
        "/api/v1/me/crypto-identity",
        json=identity_payload_a,
        cookies=auth_cookies,
    )
    assert res.status_code == 200

    # ── Step 5: User A claims one of User B's prekeys ──────────────────────
    claim_payload = {"user_id": user_b_id}
    res = await client.post(
        "/api/v1/prekeys/claim", json=claim_payload, cookies=auth_cookies
    )
    assert res.status_code == 200
    claim_data = res.json()
    assert claim_data["user_id"] == user_b_id
    assert claim_data["identity_version"] == 1
    assert claim_data["signing_public_key_b64"] == USER_B_SIGNING_PUB_B64
    assert claim_data["key_agreement_public_key_b64"] == USER_B_AGREEMENT_PUB_B64
    assert claim_data["one_time_prekey"]["public_key_b64"] == USER_B_PREKEY_PUB_B64
    assert claim_data["one_time_prekey"]["prekey_id"] == 1

    # Verify remaining prekeys decreased
    res = await client.get("/api/v1/me/prekeys/status", cookies=friend_cookies)
    assert res.json()["remaining_one_time_prekeys"] == 1

    # ── Step 6: User A gets User B's identity (without claiming prekey) ────
    res = await client.get(
        f"/api/v1/prekeys/identity/{user_b_id}", cookies=auth_cookies
    )
    assert res.status_code == 200
    identity_data = res.json()
    assert identity_data["user_id"] == user_b_id
    assert identity_data["signing_public_key_b64"] == USER_B_SIGNING_PUB_B64
    assert identity_data["key_agreement_public_key_b64"] == USER_B_AGREEMENT_PUB_B64
    # The identity-only endpoint returns a non-claiming preview of the NEXT
    # available prekey. Prekey 1 was already claimed in Step 5, so this must
    # surface prekey 2 — and must NOT consume it.
    assert identity_data["one_time_prekey"]["prekey_id"] == 2
    assert identity_data["one_time_prekey"]["public_key_b64"] != ""

    # The preview must be side-effect free: the prekey count is unchanged.
    res = await client.get("/api/v1/me/prekeys/status", cookies=friend_cookies)
    assert res.json()["remaining_one_time_prekeys"] == 1

    # ── Step 7: User A sends a friend request with handshake message ───────
    freq_payload = {
        "to_user_id": user_b_id,
        "using_prekey": {
            "prekey_id": 1,
            "recipient_identity_version": 1,
        },
        "handshake_message": {
            "type": "handshake-v1",
            "sender_identity_version": 1,
            "sender_ephemeral_public_key_b64": USER_A_EPHEMERAL_PUB_B64,
            "payload_cipher": GREETING_CIPHERTEXT,
            "signature_b64": USER_A_EPHEMERAL_SIG_B64,
        },
    }
    res = await client.post(
        "/api/v1/friends/requests", json=freq_payload, cookies=auth_cookies
    )
    assert res.status_code == 200
    freq_data = res.json()
    freq_id = freq_data["friend_request_id"]
    assert freq_data["status"] == "pending"

    # ── Step 8: User B lists incoming requests ─────────────────────────────
    res = await client.get("/api/v1/friends/requests/incoming", cookies=friend_cookies)
    assert res.status_code == 200
    incoming = res.json()
    assert len(incoming["requests"]) == 1
    assert incoming["requests"][0]["from_user"]["user_id"] == user_a_id
    assert incoming["requests"][0]["status"] == "pending"

    # ── Step 9: User B retrieves the handshake message ─────────────────────
    res = await client.get(
        f"/api/v1/friends/requests/{freq_id}/handshake-messages",
        cookies=friend_cookies,
    )
    assert res.status_code == 200
    msgs = res.json()
    assert len(msgs["messages"]) == 1
    msg = msgs["messages"][0]
    assert msg["direction"] == "incoming"  # B receives A's message
    assert msg["handshake_message"]["type"] == "handshake-v1"
    assert (
        msg["handshake_message"]["sender_ephemeral_public_key_b64"]
        == USER_A_EPHEMERAL_PUB_B64
    )
    assert msg["handshake_message"]["signature_b64"] == USER_A_EPHEMERAL_SIG_B64
    assert msg["handshake_message"]["payload_cipher"]["alg"] == "XChaCha20-Poly1305"

    # ── Step 10: User B posts a reply handshake message ────────────────────
    reply_payload = {
        "handshake_message": {
            "type": "handshake-v1",
            "sender_identity_version": 1,
            "sender_ephemeral_public_key_b64": "cmVwbHktZXBoZW1lcmFsLXB1YmtleS0zMg==",
            "payload_cipher": {
                "ciphertext_b64": "cmVwbHktZW5jcnlwdGVkLWdyZWV0aW5n",
                "alg": "XChaCha20-Poly1305",
                "nonce_b64": "cmVwbHktbm9uY2UtMjRieXRlcw==",
                "version": 1,
            },
            "signature_b64": "cmVwbHktc2lnbmF0dXJlLWZvci10ZXN0",
        }
    }
    res = await client.post(
        f"/api/v1/friends/requests/{freq_id}/handshake-messages",
        json=reply_payload,
        cookies=friend_cookies,
    )
    assert res.status_code == 200
    assert "message_id" in res.json()

    # ── Step 11: User A retrieves both messages ────────────────────────────
    res = await client.get(
        f"/api/v1/friends/requests/{freq_id}/handshake-messages",
        cookies=auth_cookies,
    )
    assert res.status_code == 200
    msgs = res.json()
    assert len(msgs["messages"]) == 2

    outgoing_msgs = [m for m in msgs["messages"] if m["direction"] == "outgoing"]
    incoming_msgs = [m for m in msgs["messages"] if m["direction"] == "incoming"]
    assert len(outgoing_msgs) == 1  # A's original message
    assert len(incoming_msgs) == 1  # B's reply

    # ── Step 12: User B accepts the friend request ─────────────────────────
    res = await client.post(
        f"/api/v1/friends/requests/{freq_id}/accept", cookies=friend_cookies
    )
    assert res.status_code == 200

    # ── Step 13: Verify friendships are created (bidirectional) ────────────
    res = await client.get("/api/v1/friends", cookies=auth_cookies)
    assert res.status_code == 200
    friends_a = res.json()["friends"]
    assert len(friends_a) == 1
    assert friends_a[0]["user"]["user_id"] == user_b_id

    res = await client.get("/api/v1/friends", cookies=friend_cookies)
    assert res.status_code == 200
    friends_b = res.json()["friends"]
    assert len(friends_b) == 1
    assert friends_b[0]["user"]["user_id"] == user_a_id

    # ── Step 14: Create an entry and share it with the friend ──────────────
    entry_payload = {
        "title": "Shared Secret Diary",
        "starred": False,
        "occurred_on": "2026-06-06",
        "visibility": "friends",
        "entry_key_wrapped_by_master": {
            "ciphertext_b64": base64.b64encode(b"entry_key_encrypted").decode(),
            "alg": "XChaCha20-Poly1305",
            "nonce_b64": base64.b64encode(b"nonce_for_entry_key").decode(),
            "version": 1,
        },
        "payload_manifest_cipher": {
            "ciphertext_b64": base64.b64encode(b"manifest_encrypted").decode(),
            "alg": "XChaCha20-Poly1305",
            "nonce_b64": base64.b64encode(b"nonce_for_manifest").decode(),
            "version": 1,
        },
        "payload_objects": {
            "text_object_id": str(uuid.uuid4()),
            "image_object_ids": [],
        },
    }
    res = await client.post("/api/v1/entries", json=entry_payload, cookies=auth_cookies)
    assert res.status_code == 200
    entry_id = res.json()["entry_id"]

    share_payload = {
        "entry_id": entry_id,
        "to_user_id": user_b_id,
        "entry_key_wrapped_for_recipient": {
            "ciphertext_b64": base64.b64encode(b"shared_entry_key").decode(),
            "alg": "XChaCha20-Poly1305",
            "nonce_b64": base64.b64encode(b"nonce_for_shared_key").decode(),
            "version": 1,
        },
    }
    res = await client.post("/api/v1/shares", json=share_payload, cookies=auth_cookies)
    assert res.status_code == 200

    # ── Step 15: Friend retrieves the share key for the entry ──────────────
    res = await client.get(
        f"/api/v1/entries/share-key/{entry_id}", cookies=friend_cookies
    )
    assert res.status_code == 200
    share_key = res.json()
    assert (
        share_key["entry_key_wrapped_for_recipient"]["ciphertext_b64"]
        == base64.b64encode(b"shared_entry_key").decode()
    )

    # ── Step 16: Friend retrieves incoming shares list ─────────────────────
    res = await client.get("/api/v1/shares/incoming", cookies=friend_cookies)
    assert res.status_code == 200
    shares = res.json()["shares"]
    assert len(shares) == 1
    assert shares[0]["entry_id"] == entry_id
    assert shares[0]["from_user"]["user_id"] == user_a_id

    # ── Step 17: Friend can see the entry in the friends wall ──────────────
    res = await client.get("/api/v1/entries/friends", cookies=friend_cookies)
    assert res.status_code == 200
    friend_entries = res.json()["entries"]
    assert len(friend_entries) >= 1
    entry_ids = [e["entry_id"] for e in friend_entries]
    assert entry_id in entry_ids

    # ── Step 18: Friend can view the entry detail ──────────────────────────
    res = await client.get(f"/api/v1/entries/{entry_id}", cookies=friend_cookies)
    assert res.status_code == 200
    entry_detail = res.json()
    assert entry_detail["entry_id"] == entry_id
    assert entry_detail["title"] == "Shared Secret Diary"
    assert entry_detail["entry_key_wrapped_by_master"] is not None
    assert entry_detail["payload_manifest_cipher"] is not None


@pytest.mark.asyncio
async def test_friend_request_rejection(
    client: AsyncClient, auth_cookies: dict[str, str]
):
    """Test that friend request rejection works correctly."""
    # Create User B
    payload = {
        "provider": "google",
        "code": "mock_reject_user_b",
        "redirect_uri": "http://localhost/callback",
        "state": "mock_state_token",
    }
    res = await client.post("/api/v1/auth/oauth/callback", json=payload)
    friend_token = res.json()["access_token"]
    friend_cookies = {"access_token": friend_token}
    friend_id = res.json()["user"]["user_id"]

    # Send friend request (with minimal valid data)
    freq_payload = {
        "to_user_id": friend_id,
        "using_prekey": {"prekey_id": 1, "recipient_identity_version": 1},
        "handshake_message": {
            "type": "handshake-v1",
            "sender_identity_version": 1,
            "sender_ephemeral_public_key_b64": "dGVzdC1lcGhlbWVyYWwta2V5",
            "payload_cipher": {
                "ciphertext_b64": "dGVzdC1jaXBodGV4dA==",
                "alg": "XChaCha20-Poly1305",
                "nonce_b64": "dGVzdC1ub25jZQ==",
                "version": 1,
            },
            "signature_b64": "dGVzdC1zaWduYXR1cmU=",
        },
    }
    res = await client.post(
        "/api/v1/friends/requests", json=freq_payload, cookies=auth_cookies
    )
    freq_id = res.json()["friend_request_id"]

    # Reject the request
    res = await client.post(
        f"/api/v1/friends/requests/{freq_id}/reject", cookies=friend_cookies
    )
    assert res.status_code == 200

    # Verify request no longer appears as incoming
    res = await client.get("/api/v1/friends/requests/incoming", cookies=friend_cookies)
    assert len(res.json()["requests"]) == 0

    # Verify no friendship created
    res = await client.get("/api/v1/friends", cookies=auth_cookies)
    assert len(res.json()["friends"]) == 0


@pytest.mark.asyncio
async def test_friend_request_unauthorized_access(
    client: AsyncClient, auth_cookies: dict[str, str]
):
    """Test that unauthorized access to friend request endpoints is blocked."""

    # Create two other users (B and C)
    async def make_user(code):
        payload = {
            "provider": "google",
            "code": code,
            "redirect_uri": "http://localhost/callback",
            "state": "mock_state_token",
        }
        res = await client.post("/api/v1/auth/oauth/callback", json=payload)
        return res.json()["access_token"]

    token_b = await make_user("mock_unauth_b")
    token_c = await make_user("mock_unauth_c")
    cookies_b = {"access_token": token_b}
    cookies_c = {"access_token": token_c}

    # Get user B's ID
    me_resp = await client.get("/api/v1/me", cookies=cookies_b)
    user_b_id = me_resp.json()["user_id"]

    # User A sends request to B
    freq_payload = {
        "to_user_id": user_b_id,
        "using_prekey": {"prekey_id": 1, "recipient_identity_version": 1},
        "handshake_message": {
            "type": "handshake-v1",
            "sender_identity_version": 1,
            "sender_ephemeral_public_key_b64": "dGVzdC1lcGhlbWVyYWwta2V5",
            "payload_cipher": {
                "ciphertext_b64": "dGVzdC1jaXBodGV4dA==",
                "alg": "XChaCha20-Poly1305",
                "nonce_b64": "dGVzdC1ub25jZQ==",
                "version": 1,
            },
            "signature_b64": "dGVzdC1zaWduYXR1cmU=",
        },
    }
    res = await client.post(
        "/api/v1/friends/requests", json=freq_payload, cookies=auth_cookies
    )
    freq_id = res.json()["friend_request_id"]

    # User C (not the recipient) tries to accept → should fail
    res = await client.post(
        f"/api/v1/friends/requests/{freq_id}/accept", cookies=cookies_c
    )
    assert res.status_code == 404

    # User C tries to reject → should fail
    res = await client.post(
        f"/api/v1/friends/requests/{freq_id}/reject", cookies=cookies_c
    )
    assert res.status_code == 404

    # User C tries to view incoming requests → should not see A→B request
    res = await client.get("/api/v1/friends/requests/incoming", cookies=cookies_c)
    assert len(res.json()["requests"]) == 0


@pytest.mark.asyncio
async def test_friend_share_key_not_found(
    client: AsyncClient, auth_cookies: dict[str, str]
):
    """Test that requesting a share key for an unshared entry returns 404."""
    # Create an entry (for test_user via auth_cookies)
    entry_payload = {
        "title": "Private Entry",
        "starred": False,
        "occurred_on": "2026-06-06",
        "entry_key_wrapped_by_master": {
            "ciphertext_b64": "dGVzdC1rZXk=",
            "alg": "XChaCha20-Poly1305",
            "nonce_b64": "dGVzdC1ub25jZQ==",
            "version": 1,
        },
        "payload_manifest_cipher": {
            "ciphertext_b64": "dGVzdC1tYW5pZmVzdA==",
            "alg": "XChaCha20-Poly1305",
            "nonce_b64": "dGVzdC1ub25jZQ==",
            "version": 1,
        },
        "payload_objects": {
            "text_object_id": str(uuid.uuid4()),
            "image_object_ids": [],
        },
    }
    res = await client.post("/api/v1/entries", json=entry_payload, cookies=auth_cookies)
    entry_id = res.json()["entry_id"]

    # Create another user who wasn't shared with
    payload = {
        "provider": "google",
        "code": "mock_no_share_user",
        "redirect_uri": "http://localhost/callback",
        "state": "mock_state_token",
    }
    res = await client.post("/api/v1/auth/oauth/callback", json=payload)
    other_cookies = {"access_token": res.json()["access_token"]}

    # Try to get share key → should 404
    res = await client.get(
        f"/api/v1/entries/share-key/{entry_id}", cookies=other_cookies
    )
    assert res.status_code == 404
