import pytest
from httpx import AsyncClient

@pytest.mark.asyncio
async def test_objects_presign_flow(client: AsyncClient, auth_cookies: dict[str, str]):
    """測試 S3 Object 預先簽名上傳與下載的完整流程"""
    
    # 1. 請求上傳 Presigned URL
    upload_payload = {
        "purpose": "entry_payload",
        "items": [
            {"kind": "text_json", "content_type": "application/json", "byte_size": 1024, "checksum_sha256_b64": "hash1"},
            {"kind": "image", "content_type": "image/jpeg", "byte_size": 2048, "checksum_sha256_b64": "hash2"}
        ]
    }
    response = await client.post("/api/v1/objects/presign-upload", json=upload_payload, cookies=auth_cookies)
    assert response.status_code == 200
    upload_data = response.json()
    assert "upload_batch_id" in upload_data
    assert len(upload_data["objects"]) == 2
    
    object_id_1 = upload_data["objects"][0]["object_id"]
    object_id_2 = upload_data["objects"][1]["object_id"]
    
    # 確認回傳的預先簽名網址資訊
    assert "upload_url" in upload_data["objects"][0]
    
    # 2. 確認物件已上傳 (Commit)
    commit_payload = {
        "upload_batch_id": upload_data["upload_batch_id"],
        "objects": [
            {"object_id": object_id_1},
            {"object_id": object_id_2}
        ]
    }
    response = await client.post("/api/v1/objects/commit", json=commit_payload, cookies=auth_cookies)
    assert response.status_code == 200
    
    # 3. 請求下載 Presigned URL
    download_payload = {
        "objects": [
            {"object_id": object_id_1}
        ]
    }
    response = await client.post("/api/v1/objects/presign-download", json=download_payload, cookies=auth_cookies)
    assert response.status_code == 200
    download_data = response.json()
    assert len(download_data["downloads"]) == 1
    assert "download_url" in download_data["downloads"][0]
