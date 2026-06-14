"""
Extended tests for /me endpoints covering edge cases.
"""

import pytest
import base64
import os
from httpx import AsyncClient
from unittest.mock import patch


@pytest.mark.asyncio
async def test_get_me_unauthorized(client: AsyncClient):
    """Test /me returns 401 without auth token."""
    res = await client.get("/api/v1/me")
    assert res.status_code == 401


@pytest.mark.asyncio
async def test_get_me_authenticated(client: AsyncClient, auth_cookies: dict[str, str]):
    """Test /me returns user info."""
    res = await client.get("/api/v1/me", cookies=auth_cookies)
    assert res.status_code == 200
    data = res.json()
    assert "user_id" in data
    assert "display_name" in data


@pytest.mark.asyncio
async def test_master_key_verifier_flow(
    client: AsyncClient, auth_cookies: dict[str, str]
):
    """Test master key verifier set + challenge + verify flow."""
    verifier = {
        "verifier_version": 1,
        "kdf_params": {"name": "argon2id", "m": 3, "t": 1, "p": 1},
        "salt_b64": "dGVzdC1zYWx0",
        "verifier_b64": "dGVzdC12ZXJpZmllcg==",
    }
    res = await client.post(
        "/api/v1/me/master-key/verifier", json=verifier, cookies=auth_cookies
    )
    assert res.status_code == 200

    # Get challenge
    res = await client.get("/api/v1/me/master-key/challenge", cookies=auth_cookies)
    assert res.status_code == 200
    challenge = res.json()
    assert "challenge_id" in challenge
    assert "challenge_b64" in challenge

    # Verify with invalid challenge_id returns 404
    res = await client.post(
        "/api/v1/me/master-key/verify",
        json={
            "challenge_id": "00000000-0000-0000-0000-000000000000",
            "proof_b64": "test",
        },
        cookies=auth_cookies,
    )
    assert res.status_code == 404


@pytest.mark.asyncio
async def test_master_key_challenge_without_verifier(
    client: AsyncClient, auth_cookies: dict[str, str]
):
    """Test that getting a challenge without setting verifier returns 404."""
    res = await client.get("/api/v1/me/master-key/challenge", cookies=auth_cookies)
    assert res.status_code == 404


@pytest.mark.asyncio
async def test_login_history(client: AsyncClient, auth_cookies: dict[str, str]):
    """Test login history endpoint."""
    res = await client.get("/api/v1/me/login-history", cookies=auth_cookies)
    assert res.status_code == 200
    data = res.json()
    assert "records" in data


@pytest.mark.asyncio
async def test_telegram_link_status(client: AsyncClient, auth_cookies: dict[str, str]):
    """Test Telegram link status endpoint."""
    res = await client.get("/api/v1/me/telegram/status", cookies=auth_cookies)
    assert res.status_code == 200
    data = res.json()
    assert "linked" in data

    res = await client.post("/api/v1/me/telegram/request-link", cookies=auth_cookies)
    assert res.status_code == 200
    data = res.json()
    assert "code" in data
    assert "bot_username" in data


@pytest.mark.asyncio
async def test_set_crypto_identity_invalid(
    client: AsyncClient, auth_cookies: dict[str, str]
):
    """Test setting crypto identity with invalid data."""
    res = await client.put("/api/v1/me/crypto-identity", json={}, cookies=auth_cookies)
    assert res.status_code == 422


@pytest.mark.asyncio
async def test_prekey_status(client: AsyncClient, auth_cookies: dict[str, str]):
    """Test prekey status endpoint."""
    res = await client.get("/api/v1/me/prekeys/status", cookies=auth_cookies)
    assert res.status_code == 200
    data = res.json()
    assert "remaining_one_time_prekeys" in data


@pytest.mark.asyncio
async def test_prekey_upload_requires_auth(client: AsyncClient):
    """Test prekey upload requires authentication."""
    res = await client.post(
        "/api/v1/me/prekeys", json={"identity_version": 1, "prekeys": []}
    )
    assert res.status_code == 401


# ── New tests for 90%+ coverage ─────────────────────────────────────


@pytest.mark.asyncio
async def test_upsert_master_key_verifier_update_existing(
    client: AsyncClient, auth_cookies: dict[str, str]
):
    """Test updating an existing verifier (covers lines 87-94)."""
    verifier = {
        "verifier_version": 1,
        "kdf_params": {"name": "argon2id", "m": 3, "t": 1, "p": 1},
        "salt_b64": "b2xkLXNhbHQ=",
        "verifier_b64": "b2xkLXZlcmlmaWVy",
    }
    res = await client.post(
        "/api/v1/me/master-key/verifier", json=verifier, cookies=auth_cookies
    )
    assert res.status_code == 200

    # Now update the verifier
    verifier2 = {
        "verifier_version": 2,
        "kdf_params": {"name": "argon2id", "m": 4, "t": 2, "p": 2},
        "salt_b64": "bmV3LXNhbHQ=",
        "verifier_b64": "bmV3LXZlcmlmaWVy",
        "hint": "new hint",
    }
    res = await client.post(
        "/api/v1/me/master-key/verifier", json=verifier2, cookies=auth_cookies
    )
    assert res.status_code == 200

    # Get challenge to verify the new params are used
    res = await client.get("/api/v1/me/master-key/challenge", cookies=auth_cookies)
    assert res.status_code == 200
    data = res.json()
    assert data["kdf_m"] == 4
    assert data["kdf_t"] == 2
    assert data["kdf_p"] == 2


@pytest.mark.asyncio
async def test_change_master_key(
    client: AsyncClient, auth_cookies, test_user, db_session
):
    """Test the full master key change flow (covers lines 125-204)."""
    import nacl.bindings
    import nacl.exceptions

    # 1. First set up a verifier with a real Ed25519 keypair
    seed = os.urandom(32)
    pk, sk = nacl.bindings.crypto_sign_seed_keypair(seed)
    verifier_b64 = base64.b64encode(pk).decode("utf-8")

    verifier_payload = {
        "verifier_version": 1,
        "kdf_params": {"name": "argon2id", "m": 3, "t": 1, "p": 1},
        "salt_b64": "dGVzdC1zYWx0",
        "verifier_b64": verifier_b64,
    }
    res = await client.post(
        "/api/v1/me/master-key/verifier", json=verifier_payload, cookies=auth_cookies
    )
    assert res.status_code == 200

    # 2. Get a challenge
    res = await client.get("/api/v1/me/master-key/challenge", cookies=auth_cookies)
    assert res.status_code == 200
    challenge = res.json()
    challenge_id = challenge["challenge_id"]
    challenge_bytes = base64.b64decode(challenge["challenge_b64"])

    # 3. Sign the challenge with the old key
    signed = nacl.bindings.crypto_sign(challenge_bytes, sk)
    old_proof = signed[: nacl.bindings.crypto_sign_BYTES]
    old_proof_b64 = base64.b64encode(old_proof).decode("utf-8")

    # Also set up a crypto identity so the change-key flow updates it
    from app.models.crypto import CryptoIdentity

    identity = CryptoIdentity(
        user_id=test_user.id,
        identity_version=1,
        signing_public_key_b64="spk",
        key_agreement_public_key_b64="kapk",
        pk_ciphertext="old_ct",
        pk_alg="aes-256-gcm",
        pk_nonce="old_nonce",
        pk_aad="old_aad",
        pk_version=1,
        device_label="test-device",
    )
    db_session.add(identity)
    await db_session.commit()

    # 4. Change the master key
    pk2, sk2 = nacl.bindings.crypto_sign_seed_keypair(os.urandom(32))
    new_verifier_b64 = base64.b64encode(pk2).decode("utf-8")

    change_payload = {
        "old_challenge_id": challenge_id,
        "old_proof_b64": old_proof_b64,
        "new_verifier": {
            "verifier_version": 2,
            "kdf_params": {"name": "argon2id", "m": 4, "t": 2, "p": 2},
            "salt_b64": "bmV3LXNhbHQ=",
            "verifier_b64": new_verifier_b64,
            "hint": "new hint",
        },
        "new_private_keys_wrapped_by_master": {
            "ciphertext_b64": "new_key_ct",
            "alg": "aes-256-gcm",
            "nonce_b64": "new_nonce",
            "version": 2,
        },
    }
    res = await client.post(
        "/api/v1/me/master-key/change", json=change_payload, cookies=auth_cookies
    )
    assert res.status_code == 200

    # Verify the verifier was updated by checking challenge params
    res = await client.get("/api/v1/me/master-key/challenge", cookies=auth_cookies)
    assert res.status_code == 200
    data = res.json()
    assert data["kdf_m"] == 4
    assert data["kdf_t"] == 2
    assert data["kdf_p"] == 2

    # Verify crypto identity pk fields were updated
    res = await client.get("/api/v1/me/crypto-identity", cookies=auth_cookies)
    assert res.status_code == 200
    assert (
        res.json()["private_keys_wrapped_by_master"]["ciphertext_b64"] == "new_key_ct"
    )


@pytest.mark.asyncio
async def test_change_master_key_invalid_challenge(
    client: AsyncClient, auth_cookies, test_user, db_session
):
    """Test change master key with invalid challenge returns 404."""
    import nacl.bindings
    import nacl.exceptions

    # Set up a verifier first
    seed = os.urandom(32)
    pk, _ = nacl.bindings.crypto_sign_seed_keypair(seed)
    verifier_b64 = base64.b64encode(pk).decode("utf-8")

    verifier_payload = {
        "verifier_version": 1,
        "kdf_params": {"name": "argon2id", "m": 3, "t": 1, "p": 1},
        "salt_b64": "dGVzdC1zYWx0",
        "verifier_b64": verifier_b64,
    }
    await client.post(
        "/api/v1/me/master-key/verifier", json=verifier_payload, cookies=auth_cookies
    )

    change_payload = {
        "old_challenge_id": "00000000-0000-0000-0000-000000000000",
        "old_proof_b64": base64.b64encode(b"fake").decode(),
        "new_verifier": {
            "verifier_version": 2,
            "kdf_params": {"name": "argon2id", "m": 4, "t": 2, "p": 2},
            "salt_b64": "bmV3LXNhbHQ=",
            "verifier_b64": "bmV3",
        },
        "new_private_keys_wrapped_by_master": {
            "ciphertext_b64": "ct",
            "alg": "aes-256-gcm",
            "nonce_b64": "nonce",
            "version": 1,
        },
    }
    res = await client.post(
        "/api/v1/me/master-key/change", json=change_payload, cookies=auth_cookies
    )
    assert res.status_code == 404


@pytest.mark.asyncio
async def test_change_master_key_expired_challenge(
    client: AsyncClient, auth_cookies, test_user, db_session
):
    """Test change master key with expired challenge returns 401 (line 145)."""
    import nacl.bindings
    from app.models.user import MasterKeyVerifier, MasterKeyChallenge
    from datetime import datetime, timezone, timedelta

    seed = os.urandom(32)
    pk, _ = nacl.bindings.crypto_sign_seed_keypair(seed)
    verifier_b64 = base64.b64encode(pk).decode("utf-8")

    verifier = MasterKeyVerifier(
        user_id=test_user.id,
        version=1,
        kdf_name="argon2id",
        m=3,
        t=1,
        p=1,
        salt_b64="salt",
        verifier_b64=verifier_b64,
    )
    db_session.add(verifier)

    challenge = MasterKeyChallenge(
        user_id=test_user.id,
        challenge_b64=base64.b64encode(b"data").decode(),
        expires_at=datetime.now(timezone.utc) - timedelta(hours=1),
    )
    db_session.add(challenge)
    await db_session.commit()

    change_payload = {
        "old_challenge_id": str(challenge.challenge_id),
        "old_proof_b64": base64.b64encode(b"proof").decode(),
        "new_verifier": {
            "verifier_version": 2,
            "kdf_params": {"name": "argon2id", "m": 4, "t": 2, "p": 2},
            "salt_b64": "bmV3LXNhbHQ=",
            "verifier_b64": "bmV3",
        },
        "new_private_keys_wrapped_by_master": {
            "ciphertext_b64": "ct",
            "alg": "aes-256-gcm",
            "nonce_b64": "nonce",
            "version": 1,
        },
    }
    res = await client.post(
        "/api/v1/me/master-key/change", json=change_payload, cookies=auth_cookies
    )
    assert res.status_code == 401
    assert "expired" in res.json()["detail"]


@pytest.mark.asyncio
async def test_change_master_key_general_exception(
    client: AsyncClient, auth_cookies, test_user, db_session
):
    """Test change master key with garbage proof triggers general exception (lines 172-173)."""
    from app.models.user import MasterKeyVerifier, MasterKeyChallenge
    from datetime import datetime, timezone, timedelta

    verifier = MasterKeyVerifier(
        user_id=test_user.id,
        version=1,
        kdf_name="argon2id",
        m=3,
        t=1,
        p=1,
        salt_b64=base64.b64encode(b"salt").decode(),
        verifier_b64=base64.b64encode(b"not-a-valid-key").decode(),
    )
    db_session.add(verifier)

    challenge = MasterKeyChallenge(
        user_id=test_user.id,
        challenge_b64=base64.b64encode(b"data").decode(),
        expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
    )
    db_session.add(challenge)
    await db_session.commit()

    change_payload = {
        "old_challenge_id": str(challenge.challenge_id),
        "old_proof_b64": base64.b64encode(b"not-valid-ed25519-sig").decode(),
        "new_verifier": {
            "verifier_version": 2,
            "kdf_params": {"name": "argon2id", "m": 4, "t": 2, "p": 2},
            "salt_b64": "bmV3",
            "verifier_b64": "bmV3",
        },
        "new_private_keys_wrapped_by_master": {
            "ciphertext_b64": "ct",
            "alg": "aes-256-gcm",
            "nonce_b64": "nonce",
            "version": 1,
        },
    }
    res = await client.post(
        "/api/v1/me/master-key/change", json=change_payload, cookies=auth_cookies
    )
    assert res.status_code == 401


@pytest.mark.asyncio
async def test_change_master_key_bad_signature(
    client: AsyncClient, auth_cookies, test_user, db_session
):
    """Test change master key with bad signature returns 401."""
    import nacl.bindings
    import nacl.exceptions

    seed = os.urandom(32)
    pk, _ = nacl.bindings.crypto_sign_seed_keypair(seed)
    verifier_b64 = base64.b64encode(pk).decode("utf-8")

    verifier_payload = {
        "verifier_version": 1,
        "kdf_params": {"name": "argon2id", "m": 3, "t": 1, "p": 1},
        "salt_b64": "dGVzdC1zYWx0",
        "verifier_b64": verifier_b64,
    }
    res = await client.post(
        "/api/v1/me/master-key/verifier", json=verifier_payload, cookies=auth_cookies
    )
    assert res.status_code == 200

    # Get a challenge
    res = await client.get("/api/v1/me/master-key/challenge", cookies=auth_cookies)
    assert res.status_code == 200
    challenge = res.json()

    change_payload = {
        "old_challenge_id": challenge["challenge_id"],
        "old_proof_b64": base64.b64encode(b"bad_signature").decode(),
        "new_verifier": {
            "verifier_version": 2,
            "kdf_params": {"name": "argon2id", "m": 4, "t": 2, "p": 2},
            "salt_b64": "bmV3LXNhbHQ=",
            "verifier_b64": "bmV3",
        },
        "new_private_keys_wrapped_by_master": {
            "ciphertext_b64": "ct",
            "alg": "aes-256-gcm",
            "nonce_b64": "nonce",
            "version": 1,
        },
    }
    res = await client.post(
        "/api/v1/me/master-key/change", json=change_payload, cookies=auth_cookies
    )
    assert res.status_code == 401


@pytest.mark.asyncio
async def test_telegram_link_bot_not_configured(
    client: AsyncClient, auth_cookies: dict[str, str]
):
    """Test telegram link request when bot is not configured (line 216)."""
    with patch("app.core.config.settings.TELEGRAM_BOT_TOKEN", ""):
        with patch("app.core.config.settings.TELEGRAM_BOT_USERNAME", ""):
            res = await client.post(
                "/api/v1/me/telegram/request-link", cookies=auth_cookies
            )
            assert res.status_code == 503


@pytest.mark.asyncio
async def test_verify_master_key_expired_challenge(
    client: AsyncClient, auth_cookies, test_user, db_session
):
    """Test verify with expired challenge returns 401 (line 304)."""
    import nacl.bindings
    from app.models.user import MasterKeyVerifier, MasterKeyChallenge
    from datetime import datetime, timezone, timedelta
    import uuid

    # Set up verifier
    seed = os.urandom(32)
    pk, _ = nacl.bindings.crypto_sign_seed_keypair(seed)
    verifier_b64 = base64.b64encode(pk).decode("utf-8")

    verifier = MasterKeyVerifier(
        user_id=test_user.id,
        version=1,
        kdf_name="argon2id",
        m=3,
        t=1,
        p=1,
        salt_b64="salt",
        verifier_b64=verifier_b64,
    )
    db_session.add(verifier)

    # Create an expired challenge
    challenge = MasterKeyChallenge(
        user_id=test_user.id,
        challenge_b64=base64.b64encode(b"challenge_data").decode(),
        expires_at=datetime.now(timezone.utc) - timedelta(hours=1),
    )
    db_session.add(challenge)
    await db_session.commit()

    res = await client.post(
        "/api/v1/me/master-key/verify",
        json={
            "challenge_id": str(challenge.challenge_id),
            "proof_b64": base64.b64encode(b"proof").decode(),
        },
        cookies=auth_cookies,
    )
    assert res.status_code == 401
    assert "expired" in res.json()["detail"]


@pytest.mark.asyncio
async def test_verify_master_key_verifier_not_found(
    client: AsyncClient, auth_cookies, test_user, db_session
):
    """Test verify when verifier is missing (line 315)."""
    from app.models.user import MasterKeyChallenge
    from datetime import datetime, timezone, timedelta

    # Create a challenge but no verifier
    challenge = MasterKeyChallenge(
        user_id=test_user.id,
        challenge_b64=base64.b64encode(b"data").decode(),
        expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
    )
    db_session.add(challenge)
    await db_session.commit()

    res = await client.post(
        "/api/v1/me/master-key/verify",
        json={
            "challenge_id": str(challenge.challenge_id),
            "proof_b64": base64.b64encode(b"proof").decode(),
        },
        cookies=auth_cookies,
    )
    assert res.status_code == 404


@pytest.mark.asyncio
async def test_verify_master_key_general_exception(
    client: AsyncClient, auth_cookies, test_user, db_session
):
    """Test verify when decoding fails triggers general exception handler (lines 332-333)."""
    from app.models.user import MasterKeyVerifier, MasterKeyChallenge
    from datetime import datetime, timezone, timedelta

    # Set up verifier with valid data
    seed = os.urandom(32)
    import nacl.bindings

    pk, _ = nacl.bindings.crypto_sign_seed_keypair(seed)
    verifier_b64 = base64.b64encode(pk).decode("utf-8")

    verifier = MasterKeyVerifier(
        user_id=test_user.id,
        version=1,
        kdf_name="argon2id",
        m=3,
        t=1,
        p=1,
        salt_b64="salt",
        verifier_b64=verifier_b64,
    )
    db_session.add(verifier)

    challenge = MasterKeyChallenge(
        user_id=test_user.id,
        challenge_b64=base64.b64encode(b"data").decode(),
        expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
    )
    db_session.add(challenge)
    await db_session.commit()

    # Send invalid base64 proof to trigger exception
    res = await client.post(
        "/api/v1/me/master-key/verify",
        json={
            "challenge_id": str(challenge.challenge_id),
            "proof_b64": "not-valid-base64!!!",
        },
        cookies=auth_cookies,
    )
    assert res.status_code == 200
    assert res.json()["valid"] is False


@pytest.mark.asyncio
async def test_get_crypto_identity_not_found(
    client: AsyncClient, auth_cookies: dict[str, str]
):
    """Test get crypto identity when none exists returns 404 (lines 342-357)."""
    res = await client.get("/api/v1/me/crypto-identity", cookies=auth_cookies)
    assert res.status_code == 404


@pytest.mark.asyncio
async def test_upsert_crypto_identity_update(
    client: AsyncClient, auth_cookies, test_user, db_session
):
    """Test updating an existing crypto identity (lines 384-392)."""
    from app.models.crypto import CryptoIdentity

    # First create one via the API
    payload = {
        "identity_version": 1,
        "signing_public_key_b64": "original_spk",
        "key_agreement_public_key_b64": "original_kapk",
        "private_keys_wrapped_by_master": {
            "ciphertext_b64": "original_ct",
            "alg": "XChaCha20-Poly1305",
            "nonce_b64": "original_nonce",
            "version": 1,
        },
        "device_label": "Device 1",
    }
    res = await client.put(
        "/api/v1/me/crypto-identity", json=payload, cookies=auth_cookies
    )
    assert res.status_code == 200

    # Now update it
    payload2 = {
        "identity_version": 2,
        "signing_public_key_b64": "updated_spk",
        "key_agreement_public_key_b64": "updated_kapk",
        "private_keys_wrapped_by_master": {
            "ciphertext_b64": "updated_ct",
            "alg": "XChaCha20-Poly1305",
            "nonce_b64": "updated_nonce",
            "version": 2,
        },
        "device_label": "Device 2",
    }
    res = await client.put(
        "/api/v1/me/crypto-identity", json=payload2, cookies=auth_cookies
    )
    assert res.status_code == 200

    # Verify
    res = await client.get("/api/v1/me/crypto-identity", cookies=auth_cookies)
    assert res.status_code == 200
    data = res.json()
    assert data["identity_version"] == 2
    assert data["signing_public_key_b64"] == "updated_spk"
    assert data["private_keys_wrapped_by_master"]["ciphertext_b64"] == "updated_ct"


@pytest.mark.asyncio
async def test_change_master_key_no_verifier(
    client: AsyncClient, auth_cookies, test_user, db_session
):
    """Test change master key when no verifier exists returns 404 (line 154-157)."""
    import nacl.bindings
    from app.models.user import MasterKeyChallenge
    from datetime import datetime, timezone, timedelta

    # Create a challenge but no verifier
    challenge = MasterKeyChallenge(
        user_id=test_user.id,
        challenge_b64=base64.b64encode(b"data").decode(),
        expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
    )
    db_session.add(challenge)
    await db_session.commit()

    change_payload = {
        "old_challenge_id": str(challenge.challenge_id),
        "old_proof_b64": base64.b64encode(b"proof").decode(),
        "new_verifier": {
            "verifier_version": 2,
            "kdf_params": {"name": "argon2id", "m": 4, "t": 2, "p": 2},
            "salt_b64": "bmV3LXNhbHQ=",
            "verifier_b64": "bmV3",
        },
        "new_private_keys_wrapped_by_master": {
            "ciphertext_b64": "ct",
            "alg": "aes-256-gcm",
            "nonce_b64": "nonce",
            "version": 1,
        },
    }
    res = await client.post(
        "/api/v1/me/master-key/change", json=change_payload, cookies=auth_cookies
    )
    assert res.status_code == 404
