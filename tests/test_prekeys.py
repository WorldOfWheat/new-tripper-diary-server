import base64
import os

import pytest
from httpx import AsyncClient


@pytest.mark.asyncio
async def test_prekeys_flow(client: AsyncClient, auth_cookies: dict[str, str]):
    """測試 Prekeys 的上傳、狀態檢查與領取流程"""

    # 首先需要建立 CryptoIdentity 才能被 Claim
    identity_payload = {
        "identity_version": 1,
        "signing_public_key_b64": "mock_signing_pk",
        "key_agreement_public_key_b64": "mock_key_agreement_pk",
        "private_keys_wrapped_by_master": {
            "ciphertext_b64": "mock_ciphertext",
            "alg": "XChaCha20-Poly1305",
            "nonce_b64": "mock_nonce",
            "version": 1,
        },
        "device_label": "My iPhone",
    }
    await client.put(
        "/api/v1/me/crypto-identity", json=identity_payload, cookies=auth_cookies
    )

    # 1. 上傳 Prekeys
    upload_payload = {
        "identity_version": 1,
        "prekeys": [
            {"prekey_id": 1, "public_key_b64": "pk1", "signature_b64": "sig1"},
            {"prekey_id": 2, "public_key_b64": "pk2", "signature_b64": "sig2"},
        ],
    }
    response = await client.post(
        "/api/v1/me/prekeys", json=upload_payload, cookies=auth_cookies
    )
    assert response.status_code == 200
    assert response.json()["accepted"] == 2

    # 2. 檢查 Prekeys 狀態
    response = await client.get("/api/v1/me/prekeys/status", cookies=auth_cookies)
    assert response.status_code == 200
    assert response.json()["remaining_one_time_prekeys"] == 2

    # 獲取自己 user_id 來測試 Claim
    me_resp = await client.get("/api/v1/me", cookies=auth_cookies)
    user_id = me_resp.json()["user_id"]

    # 3. 領取 Prekey (模擬好友想跟我建立連線)
    claim_payload = {"user_id": user_id}
    response = await client.post(
        "/api/v1/prekeys/claim", json=claim_payload, cookies=auth_cookies
    )
    assert response.status_code == 200
    claim_data = response.json()
    assert claim_data["user_id"] == user_id
    assert claim_data["identity_version"] == 1
    assert "one_time_prekey" in claim_data

    # 4. 再次檢查狀態，剩餘數量應該減 1
    response = await client.get("/api/v1/me/prekeys/status", cookies=auth_cookies)
    assert response.json()["remaining_one_time_prekeys"] == 1


def _wrapped(prekey_id: int, ciphertext: str = "ct") -> dict:
    return {
        "prekey_id": prekey_id,
        "ciphertext_b64": ciphertext,
        "alg": "XChaCha20-Poly1305",
        "nonce_b64": "nonce",
        "version": 1,
    }


@pytest.mark.asyncio
async def test_prekey_private_keys_append_only(
    client: AsyncClient, auth_cookies: dict[str, str]
):
    """Prekey private keys are stored append-only and never overwritten."""
    # 1. Upload two prekey private keys
    response = await client.post(
        "/api/v1/me/prekey-private-keys",
        json={"prekeys": [_wrapped(1, "ct-1"), _wrapped(2, "ct-2")]},
        cookies=auth_cookies,
    )
    assert response.status_code == 200
    assert response.json() == {"accepted": 2, "skipped": 0}

    # 2. Re-uploading the SAME ids is a no-op (never overwrites)
    response = await client.post(
        "/api/v1/me/prekey-private-keys",
        json={"prekeys": [_wrapped(1, "CLOBBER"), _wrapped(3, "ct-3")]},
        cookies=auth_cookies,
    )
    assert response.status_code == 200
    assert response.json() == {"accepted": 1, "skipped": 1}

    # 3. The original value for prekey 1 must be intact
    response = await client.get(
        "/api/v1/me/prekey-private-keys/1", cookies=auth_cookies
    )
    assert response.status_code == 200
    assert response.json()["ciphertext_b64"] == "ct-1"

    # 4. Listing returns all three, ordered by prekey_id
    response = await client.get("/api/v1/me/prekey-private-keys", cookies=auth_cookies)
    assert response.status_code == 200
    ids = [p["prekey_id"] for p in response.json()["prekeys"]]
    assert ids == [1, 2, 3]


@pytest.mark.asyncio
async def test_prekey_private_keys_are_owner_scoped(
    client: AsyncClient, auth_cookies: dict[str, str]
):
    """A user can only read their own prekey private keys."""
    await client.post(
        "/api/v1/me/prekey-private-keys",
        json={"prekeys": [_wrapped(1, "mine")]},
        cookies=auth_cookies,
    )

    # A different user (no cookies) must not be able to read them
    response = await client.get("/api/v1/me/prekey-private-keys/1")
    assert response.status_code in (401, 403)

    response = await client.get("/api/v1/me/prekey-private-keys")
    assert response.status_code in (401, 403)


@pytest.mark.asyncio
async def test_prekey_private_key_not_found(
    client: AsyncClient, auth_cookies: dict[str, str]
):
    """Fetching an unknown prekey id returns 404."""
    response = await client.get(
        "/api/v1/me/prekey-private-keys/999", cookies=auth_cookies
    )
    assert response.status_code == 404


@pytest.mark.asyncio
async def test_rekey_rewraps_prekey_private_keys(
    client: AsyncClient, auth_cookies: dict[str, str]
):
    """A master-key change must re-wrap the separately-stored prekey private keys.

    Regression test: prekey private keys live in their own append-only table, so
    they are NOT carried by the identity bundle. The re-key endpoint must update
    them explicitly, otherwise they stay encrypted with the old master key.
    """
    import nacl.bindings

    # 1. Store a prekey private key under the OLD master key
    await client.post(
        "/api/v1/me/prekey-private-keys",
        json={"prekeys": [_wrapped(1, "old-ct")]},
        cookies=auth_cookies,
    )

    # 2. Set up a verifier + challenge so the re-key proof can be verified
    seed = os.urandom(32)
    pk, sk = nacl.bindings.crypto_sign_seed_keypair(seed)
    verifier_b64 = base64.b64encode(pk).decode("utf-8")
    await client.post(
        "/api/v1/me/master-key/verifier",
        json={
            "verifier_version": 1,
            "kdf_params": {"name": "argon2id", "m": 3, "t": 1, "p": 1},
            "salt_b64": "dGVzdC1zYWx0",
            "verifier_b64": verifier_b64,
        },
        cookies=auth_cookies,
    )
    challenge = (
        await client.get("/api/v1/me/master-key/challenge", cookies=auth_cookies)
    ).json()
    challenge_bytes = base64.b64decode(challenge["challenge_b64"])
    signed = nacl.bindings.crypto_sign(challenge_bytes, sk)
    old_proof_b64 = base64.b64encode(signed[: nacl.bindings.crypto_sign_BYTES]).decode(
        "utf-8"
    )

    # 3. Re-key, re-wrapping the prekey private key with the new master key
    res = await client.post(
        "/api/v1/me/re-key",
        json={
            "old_challenge_id": challenge["challenge_id"],
            "old_proof_b64": old_proof_b64,
            "new_verifier": {
                "verifier_version": 2,
                "kdf_params": {"name": "argon2id", "m": 4, "t": 2, "p": 2},
                "salt_b64": "bmV3LXNhbHQ=",
                "verifier_b64": "bmV3",
            },
            "new_private_keys_wrapped_by_master": {
                "ciphertext_b64": "new-identity-ct",
                "alg": "XChaCha20-Poly1305",
                "nonce_b64": "new-nonce",
                "version": 2,
            },
            "prekey_private_keys": [
                {
                    "prekey_id": 1,
                    "ciphertext_b64": "new-ct",
                    "alg": "XChaCha20-Poly1305",
                    "nonce_b64": "new-nonce",
                    "version": 2,
                }
            ],
        },
        cookies=auth_cookies,
    )
    assert res.status_code == 200

    # 4. The stored prekey private key must now hold the NEW ciphertext
    res = await client.get("/api/v1/me/prekey-private-keys/1", cookies=auth_cookies)
    assert res.status_code == 200
    assert res.json()["ciphertext_b64"] == "new-ct"
    assert res.json()["version"] == 2
