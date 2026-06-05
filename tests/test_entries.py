import pytest
from httpx import AsyncClient
import uuid

@pytest.mark.asyncio
async def test_entries_crud(client: AsyncClient, auth_headers: dict[str, str]):
    """測試日記文章的建立、讀取、更新、刪除流程"""
    
    # 1. 建立 Entry
    text_obj_id = str(uuid.uuid4())
    img_obj_id = str(uuid.uuid4())
    
    create_payload = {
        "title": "My Encrypted Diary",
        "starred": True,
        "occurred_on": "2026-06-05",
        "entry_key_wrapped_by_master": {
            "ciphertext_b64": "c1", "alg": "a1", "nonce_b64": "n1", "version": 1
        },
        "payload_manifest_cipher": {
            "ciphertext_b64": "c2", "alg": "a2", "nonce_b64": "n2", "version": 1
        },
        "payload_objects": {
            "text_object_id": text_obj_id,
            "image_object_ids": [img_obj_id]
        }
    }
    
    response = await client.post("/api/v1/entries", json=create_payload, headers=auth_headers)
    assert response.status_code == 200
    entry_data = response.json()
    entry_id = entry_data["entry_id"]
    assert "created_at" in entry_data

    # 2. 列出 Entries
    response = await client.get("/api/v1/entries", headers=auth_headers)
    assert response.status_code == 200
    list_data = response.json()
    assert len(list_data["entries"]) == 1
    assert list_data["entries"][0]["title"] == "My Encrypted Diary"

    # 3. 獲取單一 Entry 細節
    response = await client.get(f"/api/v1/entries/{entry_id}", headers=auth_headers)
    assert response.status_code == 200
    detail_data = response.json()
    assert detail_data["payload_objects"]["text_object_id"] == text_obj_id

    # 4. 更新 Entry 標題 (Patch)
    patch_payload = {"title": "Updated Title", "starred": False}
    response = await client.patch(f"/api/v1/entries/{entry_id}", json=patch_payload, headers=auth_headers)
    assert response.status_code == 200

    # 確認是否更新成功
    response = await client.get(f"/api/v1/entries/{entry_id}", headers=auth_headers)
    assert response.json()["title"] == "Updated Title"
    assert response.json()["starred"] is False

    # 5. 更新 Payload (Put)
    put_payload = {
        "entry_key_wrapped_by_master": {
            "ciphertext_b64": "c3", "alg": "a1", "nonce_b64": "n1", "version": 2
        },
        "payload_manifest_cipher": {
            "ciphertext_b64": "c4", "alg": "a2", "nonce_b64": "n2", "version": 2
        },
        "payload_objects": {
            "text_object_id": text_obj_id,
            "image_object_ids": [] # 移除了圖片
        }
    }
    response = await client.put(f"/api/v1/entries/{entry_id}/payload", json=put_payload, headers=auth_headers)
    assert response.status_code == 200

    # 6. 刪除 Entry
    response = await client.delete(f"/api/v1/entries/{entry_id}", headers=auth_headers)
    assert response.status_code == 200

    # 確認已被刪除
    response = await client.get(f"/api/v1/entries/{entry_id}", headers=auth_headers)
    assert response.status_code == 404
