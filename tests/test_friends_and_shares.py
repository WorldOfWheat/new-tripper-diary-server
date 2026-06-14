import pytest
from httpx import AsyncClient
import uuid


@pytest.mark.asyncio
async def test_friends_and_shares_flow(
    client: AsyncClient, auth_cookies: dict[str, str]
):
    """測試好友邀請交握與日記分享流程"""

    # 我們需要另一個使用者作為好友
    # 因為 auth_cookies 對應 test_user，我們發 API 來建立第二個使用者
    payload = {
        "provider": "google",
        "code": "mock_auth_code_friend",
        "redirect_uri": "http://localhost/callback",
        "state": "mock_state_token",
    }
    res = await client.post("/api/v1/auth/oauth/callback", json=payload)
    friend_token = res.json()["access_token"]
    friend_cookies = {"access_token": friend_token}

    me_resp = await client.get("/api/v1/me", cookies=auth_cookies)
    my_user_id = me_resp.json()["user_id"]

    friend_resp = await client.get("/api/v1/me", cookies=friend_cookies)
    friend_user_id = friend_resp.json()["user_id"]

    # 1. 發送好友邀請 (Handshake Message)
    request_payload = {
        "to_user_id": friend_user_id,
        "using_prekey": {"prekey_id": 1, "recipient_identity_version": 1},
        "handshake_message": {
            "type": "handshake-v1",
            "sender_identity_version": 1,
            "sender_ephemeral_public_key_b64": "ephemeral_pk",
            "payload_cipher": {
                "ciphertext_b64": "c1",
                "alg": "a1",
                "nonce_b64": "n1",
                "version": 1,
            },
            "signature_b64": "sig1",
        },
    }
    response = await client.post(
        "/api/v1/friends/requests", json=request_payload, cookies=auth_cookies
    )
    assert response.status_code == 200
    freq_id = response.json()["friend_request_id"]

    # 2. 好友查看傳入邀請
    response = await client.get(
        "/api/v1/friends/requests/incoming", cookies=friend_cookies
    )
    assert response.status_code == 200
    assert len(response.json()["requests"]) == 1
    assert response.json()["requests"][0]["from_user"]["user_id"] == my_user_id

    # 3. 好友接受邀請
    response = await client.post(
        f"/api/v1/friends/requests/{freq_id}/accept", cookies=friend_cookies
    )
    assert response.status_code == 200

    # 4. 驗證好友名單
    response = await client.get("/api/v1/friends", cookies=auth_cookies)
    assert response.status_code == 200
    assert len(response.json()["friends"]) == 1
    assert response.json()["friends"][0]["user"]["user_id"] == friend_user_id

    # 5. 我建立一個 Entry
    entry_payload = {
        "title": "Shared Diary",
        "starred": False,
        "occurred_on": "2026-06-05",
        "entry_key_wrapped_by_master": {
            "ciphertext_b64": "c1",
            "alg": "a1",
            "nonce_b64": "n1",
            "version": 1,
        },
        "payload_manifest_cipher": {
            "ciphertext_b64": "c2",
            "alg": "a2",
            "nonce_b64": "n2",
            "version": 1,
        },
        "payload_objects": {
            "text_object_id": str(uuid.uuid4()),
            "image_object_ids": [],
        },
    }
    res = await client.post("/api/v1/entries", json=entry_payload, cookies=auth_cookies)
    entry_id = res.json()["entry_id"]

    # 6. 分享該 Entry 給好友
    share_payload = {
        "entry_id": entry_id,
        "to_user_id": friend_user_id,
        "entry_key_wrapped_for_recipient": {
            "ciphertext_b64": "enc_key",
            "alg": "a1",
            "nonce_b64": "n1",
            "version": 1,
        },
    }
    response = await client.post(
        "/api/v1/shares", json=share_payload, cookies=auth_cookies
    )
    assert response.status_code == 200

    # 7. 好友查看被分享的內容
    response = await client.get("/api/v1/shares/incoming", cookies=friend_cookies)
    assert response.status_code == 200
    assert len(response.json()["shares"]) == 1
    assert response.json()["shares"][0]["from_user"]["user_id"] == my_user_id
