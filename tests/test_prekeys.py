import pytest
from httpx import AsyncClient

@pytest.mark.asyncio
async def test_prekeys_flow(client: AsyncClient, auth_headers: dict[str, str]):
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
            "version": 1
        },
        "device_label": "My iPhone"
    }
    await client.put("/api/v1/me/crypto-identity", json=identity_payload, headers=auth_headers)
    
    # 1. 上傳 Prekeys
    upload_payload = {
        "identity_version": 1,
        "prekeys": [
            {"prekey_id": 1, "public_key_b64": "pk1", "signature_b64": "sig1"},
            {"prekey_id": 2, "public_key_b64": "pk2", "signature_b64": "sig2"}
        ]
    }
    response = await client.post("/api/v1/me/prekeys", json=upload_payload, headers=auth_headers)
    assert response.status_code == 200
    assert response.json()["accepted"] == 2

    # 2. 檢查 Prekeys 狀態
    response = await client.get("/api/v1/me/prekeys/status", headers=auth_headers)
    assert response.status_code == 200
    assert response.json()["remaining_one_time_prekeys"] == 2

    # 獲取自己 user_id 來測試 Claim
    me_resp = await client.get("/api/v1/me", headers=auth_headers)
    user_id = me_resp.json()["user_id"]

    # 3. 領取 Prekey (模擬好友想跟我建立連線)
    claim_payload = {"user_id": user_id}
    response = await client.post("/api/v1/prekeys/claim", json=claim_payload, headers=auth_headers)
    assert response.status_code == 200
    claim_data = response.json()
    assert claim_data["user_id"] == user_id
    assert claim_data["identity_version"] == 1
    assert "one_time_prekey" in claim_data

    # 4. 再次檢查狀態，剩餘數量應該減 1
    response = await client.get("/api/v1/me/prekeys/status", headers=auth_headers)
    assert response.json()["remaining_one_time_prekeys"] == 1
