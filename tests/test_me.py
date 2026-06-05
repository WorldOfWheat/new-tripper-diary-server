import base64
import os
import pytest
from httpx import AsyncClient
import nacl.bindings


@pytest.mark.asyncio
async def test_get_me(client: AsyncClient, auth_headers: dict[str, str]):
    """測試獲取當前登入使用者資訊"""
    response = await client.get("/api/v1/me", headers=auth_headers)
    assert response.status_code == 200
    assert "user_id" in response.json()


@pytest.mark.asyncio
async def test_master_key_flow(client: AsyncClient, auth_headers: dict[str, str]):
    """測試 Master Key 的設定與挑戰驗證流程"""

    # Generate a real Ed25519 keypair for verification
    seed = os.urandom(32)
    pk, sk = nacl.bindings.crypto_sign_seed_keypair(seed)
    verifier_b64 = base64.b64encode(pk).decode("utf-8")

    # 1. 儲存 Verifier (註冊 Master Key)
    upsert_payload = {
        "verifier_version": 1,
        "kdf_params": {"name": "argon2id", "m": 65536, "t": 3, "p": 4},
        "salt_b64": "mock_salt",
        "verifier_b64": verifier_b64,
        "hint": "My dog's name",
    }
    response = await client.post(
        "/api/v1/me/master-key/verifier", json=upsert_payload, headers=auth_headers
    )
    assert response.status_code == 200

    # 2. 獲取 Challenge (登入時需要驗證)
    response = await client.get("/api/v1/me/master-key/challenge", headers=auth_headers)
    assert response.status_code == 200
    challenge_data = response.json()
    assert "challenge_id" in challenge_data
    assert "challenge_b64" in challenge_data

    # 3. Sign the challenge with the private key
    # crypto_sign returns signature+message; extract first 64 bytes as signature
    challenge_bytes = base64.b64decode(challenge_data["challenge_b64"])
    signed = nacl.bindings.crypto_sign(challenge_bytes, sk)
    signature = signed[: nacl.bindings.crypto_sign_BYTES]
    proof_b64 = base64.b64encode(signature).decode("utf-8")

    verify_payload = {
        "challenge_id": challenge_data["challenge_id"],
        "proof_b64": proof_b64,
    }
    response = await client.post(
        "/api/v1/me/master-key/verify", json=verify_payload, headers=auth_headers
    )
    assert response.status_code == 200
    assert response.json()["valid"] is True

    # 4. Verify that bad signature returns False
    bad_payload = {
        "challenge_id": challenge_data["challenge_id"],
        "proof_b64": base64.b64encode(b"bad_signature_here").decode("utf-8"),
    }
    response = await client.post(
        "/api/v1/me/master-key/verify", json=bad_payload, headers=auth_headers
    )
    assert response.status_code == 200
    assert response.json()["valid"] is False


@pytest.mark.asyncio
async def test_crypto_identity_upsert(
    client: AsyncClient, auth_headers: dict[str, str]
):
    """測試上傳與更新用戶的密碼學身分 (Crypto Identity)"""
    payload = {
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
    response = await client.put(
        "/api/v1/me/crypto-identity", json=payload, headers=auth_headers
    )
    assert response.status_code == 200
    assert response.json()["status"] == "ok"
