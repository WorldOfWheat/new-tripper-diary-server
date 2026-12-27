"""Tests for the recovery-passphrase Master Key envelope endpoints."""

import base64
import os
from datetime import datetime, timezone

import nacl.bindings
import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.models.user import RecoveryKeyEnvelope, User


def _auth_cookies(user_id: str) -> dict[str, str]:
    from jose import jwt

    token = jwt.encode(
        {
            "sub": user_id,
            "exp": datetime.now(timezone.utc).timestamp() + 3600,
            "token_version": 0,
        },
        settings.SECRET_KEY,
        algorithm=settings.ALGORITHM,
    )
    return {"access_token": token}


def _sample_envelope() -> dict:
    aad = base64.b64encode(b"sample-recovery-aad").decode("utf-8")
    return {
        "kdf_params": {"name": "argon2id", "m": 65536, "t": 2, "p": 1},
        "salt_b64": base64.b64encode(b"0123456789abcdef").decode("utf-8"),
        "envelope": {
            "ciphertext_b64": base64.b64encode(b"wrapped-master-key").decode("utf-8"),
            "alg": "XChaCha20-Poly1305",
            "nonce_b64": base64.b64encode(b"0123456789abcdef01234567").decode(
                "utf-8"
            ),
            "aad_b64": aad,
            "version": 2,
        },
    }


async def _setup_verifier_and_proof(
    client: AsyncClient, cookies: dict[str, str]
) -> tuple[dict, str]:
    """Install a real Ed25519 verifier and return a signed challenge proof."""
    seed = os.urandom(32)
    pk, sk = nacl.bindings.crypto_sign_seed_keypair(seed)
    res = await client.post(
        "/api/v1/me/master-key/verifier",
        json={
            "verifier_version": 1,
            "kdf_params": {"name": "argon2id", "m": 3, "t": 1, "p": 1},
            "salt_b64": "dGVzdC1zYWx0",
            "verifier_b64": base64.b64encode(pk).decode("utf-8"),
        },
        cookies=cookies,
    )
    assert res.status_code == 200

    res = await client.get("/api/v1/me/master-key/challenge", cookies=cookies)
    assert res.status_code == 200
    challenge = res.json()
    challenge_bytes = base64.b64decode(challenge["challenge_b64"])
    signed = nacl.bindings.crypto_sign(challenge_bytes, sk)
    proof = base64.b64encode(signed[: nacl.bindings.crypto_sign_BYTES]).decode(
        "utf-8"
    )
    return challenge, proof


def _rekey_payload(
    challenge_id: str,
    proof_b64: str,
    new_recovery_key: dict | None = None,
) -> dict:
    pk2, _ = nacl.bindings.crypto_sign_seed_keypair(os.urandom(32))
    payload = {
        "old_challenge_id": challenge_id,
        "old_proof_b64": proof_b64,
        "new_verifier": {
            "verifier_version": 1,
            "kdf_params": {"name": "argon2id", "m": 3, "t": 1, "p": 1},
            "salt_b64": "bmV3LXNhbHQ=",
            "verifier_b64": base64.b64encode(pk2).decode("utf-8"),
        },
        "new_private_keys_wrapped_by_master": {
            "ciphertext_b64": "bmV3X2N0",
            "alg": "XChaCha20-Poly1305",
            "nonce_b64": "bmV3X25vbmNl",
            "version": 2,
        },
    }
    if new_recovery_key is not None:
        payload["new_recovery_key"] = new_recovery_key
    return payload


@pytest.mark.asyncio
async def test_recovery_key_requires_auth(client: AsyncClient):
    assert (await client.get("/api/v1/me/recovery-key")).status_code == 401
    assert (
        await client.put("/api/v1/me/recovery-key", json=_sample_envelope())
    ).status_code == 401
    assert (
        await client.request(
            "DELETE", "/api/v1/me/recovery-key", json={"challenge_id": "x", "proof_b64": "y"}
        )
    ).status_code == 401


@pytest.mark.asyncio
async def test_recovery_key_not_configured(
    client: AsyncClient, auth_cookies: dict[str, str]
):
    res = await client.get("/api/v1/me/recovery-key", cookies=auth_cookies)
    assert res.status_code == 200
    assert res.json() == {"configured": False, "kdf_params": None, "salt_b64": None, "envelope": None, "created_at": None, "updated_at": None}


@pytest.mark.asyncio
async def test_upsert_recovery_key_requires_fresh_proof(
    client: AsyncClient, auth_cookies: dict[str, str]
):
    payload = _sample_envelope()
    payload["challenge_id"] = "00000000-0000-0000-0000-000000000000"
    payload["proof_b64"] = "invalid"

    # No verifier/challenge exists yet -> 404
    res = await client.put(
        "/api/v1/me/recovery-key", json=payload, cookies=auth_cookies
    )
    assert res.status_code == 404

    # Install verifier, then use a bad proof -> 401
    challenge, _ = await _setup_verifier_and_proof(client, auth_cookies)
    bad_proof_payload = dict(payload)
    bad_proof_payload["challenge_id"] = challenge["challenge_id"]
    res = await client.put(
        "/api/v1/me/recovery-key", json=bad_proof_payload, cookies=auth_cookies
    )
    assert res.status_code == 401


@pytest.mark.asyncio
async def test_upsert_and_get_recovery_key(
    client: AsyncClient,
    auth_cookies: dict[str, str],
    db_session: AsyncSession,
    test_user: User,
):
    challenge, proof = await _setup_verifier_and_proof(client, auth_cookies)
    payload = _sample_envelope()
    payload["challenge_id"] = challenge["challenge_id"]
    payload["proof_b64"] = proof

    res = await client.put(
        "/api/v1/me/recovery-key", json=payload, cookies=auth_cookies
    )
    assert res.status_code == 200, res.text
    assert res.json() == {"status": "ok"}

    res = await client.get("/api/v1/me/recovery-key", cookies=auth_cookies)
    assert res.status_code == 200
    data = res.json()
    assert data["configured"] is True
    assert data["kdf_params"] == payload["kdf_params"]
    assert data["salt_b64"] == payload["salt_b64"]
    assert data["envelope"] == payload["envelope"]

    row = (
        await db_session.execute(
            select(RecoveryKeyEnvelope).where(
                RecoveryKeyEnvelope.user_id == test_user.id
            )
        )
    ).scalar_one()
    assert row.alg == "XChaCha20-Poly1305"
    assert row.version == 2


@pytest.mark.asyncio
async def test_upsert_recovery_key_overwrites_existing(
    client: AsyncClient, auth_cookies: dict[str, str]
):
    challenge, proof = await _setup_verifier_and_proof(client, auth_cookies)
    payload = _sample_envelope()
    payload["challenge_id"] = challenge["challenge_id"]
    payload["proof_b64"] = proof
    await client.put("/api/v1/me/recovery-key", json=payload, cookies=auth_cookies)

    updated = _sample_envelope()
    updated["envelope"]["ciphertext_b64"] = base64.b64encode(b"new-key").decode()
    updated["salt_b64"] = base64.b64encode(b"fedcba9876543210").decode()

    # Fresh challenge for the second write
    challenge2, proof2 = await _setup_verifier_and_proof(client, auth_cookies)
    updated["challenge_id"] = challenge2["challenge_id"]
    updated["proof_b64"] = proof2
    res = await client.put(
        "/api/v1/me/recovery-key", json=updated, cookies=auth_cookies
    )
    assert res.status_code == 200

    data = (await client.get("/api/v1/me/recovery-key", cookies=auth_cookies)).json()
    assert data["envelope"]["ciphertext_b64"] == updated["envelope"]["ciphertext_b64"]
    assert data["salt_b64"] == updated["salt_b64"]


@pytest.mark.asyncio
async def test_upsert_recovery_key_validation(
    client: AsyncClient, auth_cookies: dict[str, str]
):
    challenge, proof = await _setup_verifier_and_proof(client, auth_cookies)

    cases = []
    bad_alg = _sample_envelope()
    bad_alg["envelope"]["alg"] = "None"
    cases.append(bad_alg)

    old_version = _sample_envelope()
    old_version["envelope"]["version"] = 1
    cases.append(old_version)

    no_aad = _sample_envelope()
    no_aad["envelope"]["aad_b64"] = None
    cases.append(no_aad)

    bad_kdf = _sample_envelope()
    bad_kdf["kdf_params"]["name"] = "scrypt"
    cases.append(bad_kdf)

    bad_m = _sample_envelope()
    bad_m["kdf_params"]["m"] = 0
    cases.append(bad_m)

    no_salt = _sample_envelope()
    no_salt["salt_b64"] = ""
    cases.append(no_salt)

    for case in cases:
        case["challenge_id"] = challenge["challenge_id"]
        case["proof_b64"] = proof
        res = await client.put(
            "/api/v1/me/recovery-key", json=case, cookies=auth_cookies
        )
        assert res.status_code == 400, res.text

    # Nothing should have been stored.
    data = (await client.get("/api/v1/me/recovery-key", cookies=auth_cookies)).json()
    assert data["configured"] is False


@pytest.mark.asyncio
async def test_delete_recovery_key(
    client: AsyncClient,
    auth_cookies: dict[str, str],
    db_session: AsyncSession,
    test_user: User,
):
    challenge, proof = await _setup_verifier_and_proof(client, auth_cookies)
    payload = _sample_envelope()
    payload["challenge_id"] = challenge["challenge_id"]
    payload["proof_b64"] = proof
    await client.put("/api/v1/me/recovery-key", json=payload, cookies=auth_cookies)

    challenge2, proof2 = await _setup_verifier_and_proof(client, auth_cookies)

    # Bad proof -> 401 and row preserved
    res = await client.request(
        "DELETE",
        "/api/v1/me/recovery-key",
        json={"challenge_id": challenge2["challenge_id"], "proof_b64": "bad"},
        cookies=auth_cookies,
    )
    assert res.status_code == 401
    data = (await client.get("/api/v1/me/recovery-key", cookies=auth_cookies)).json()
    assert data["configured"] is True

    res = await client.request(
        "DELETE",
        "/api/v1/me/recovery-key",
        json={"challenge_id": challenge2["challenge_id"], "proof_b64": proof2},
        cookies=auth_cookies,
    )
    assert res.status_code == 200
    data = (await client.get("/api/v1/me/recovery-key", cookies=auth_cookies)).json()
    assert data["configured"] is False

    row = (
        await db_session.execute(
            select(RecoveryKeyEnvelope).where(
                RecoveryKeyEnvelope.user_id == test_user.id
            )
        )
    ).scalar_one_or_none()
    assert row is None

    # Deleting when already absent is idempotent
    challenge3, proof3 = await _setup_verifier_and_proof(client, auth_cookies)
    res = await client.request(
        "DELETE",
        "/api/v1/me/recovery-key",
        json={"challenge_id": challenge3["challenge_id"], "proof_b64": proof3},
        cookies=auth_cookies,
    )
    assert res.status_code == 200


@pytest.mark.asyncio
async def test_recovery_key_is_scoped_per_user(
    client: AsyncClient,
    auth_cookies: dict[str, str],
    db_session: AsyncSession,
    test_user: User,
):
    challenge, proof = await _setup_verifier_and_proof(client, auth_cookies)
    payload = _sample_envelope()
    payload["challenge_id"] = challenge["challenge_id"]
    payload["proof_b64"] = proof
    await client.put("/api/v1/me/recovery-key", json=payload, cookies=auth_cookies)

    other = User(display_name="other-recovery@example.com")
    db_session.add(other)
    await db_session.commit()
    await db_session.refresh(other)
    other_cookies = _auth_cookies(str(other.id))

    data = (await client.get("/api/v1/me/recovery-key", cookies=other_cookies)).json()
    assert data["configured"] is False


@pytest.mark.asyncio
async def test_rekey_deletes_recovery_key_when_omitted(
    client: AsyncClient, auth_cookies: dict[str, str]
):
    challenge, proof = await _setup_verifier_and_proof(client, auth_cookies)
    payload = _sample_envelope()
    payload["challenge_id"] = challenge["challenge_id"]
    payload["proof_b64"] = proof
    await client.put("/api/v1/me/recovery-key", json=payload, cookies=auth_cookies)

    challenge2, proof2 = await _setup_verifier_and_proof(client, auth_cookies)
    res = await client.post(
        "/api/v1/me/re-key",
        json=_rekey_payload(challenge2["challenge_id"], proof2),
        cookies=auth_cookies,
    )
    assert res.status_code == 200, res.text

    data = (await client.get("/api/v1/me/recovery-key", cookies=auth_cookies)).json()
    assert data["configured"] is False


@pytest.mark.asyncio
async def test_rekey_replaces_recovery_key_when_supplied(
    client: AsyncClient, auth_cookies: dict[str, str]
):
    challenge, proof = await _setup_verifier_and_proof(client, auth_cookies)
    payload = _sample_envelope()
    payload["challenge_id"] = challenge["challenge_id"]
    payload["proof_b64"] = proof
    await client.put("/api/v1/me/recovery-key", json=payload, cookies=auth_cookies)

    new_data = _sample_envelope()
    new_data["envelope"]["ciphertext_b64"] = base64.b64encode(
        b"new-master-key-wrapped"
    ).decode()

    challenge2, proof2 = await _setup_verifier_and_proof(client, auth_cookies)
    res = await client.post(
        "/api/v1/me/re-key",
        json=_rekey_payload(
            challenge2["challenge_id"], proof2, new_recovery_key=new_data
        ),
        cookies=auth_cookies,
    )
    assert res.status_code == 200, res.text

    data = (await client.get("/api/v1/me/recovery-key", cookies=auth_cookies)).json()
    assert data["configured"] is True
    assert data["envelope"]["ciphertext_b64"] == new_data["envelope"]["ciphertext_b64"]


@pytest.mark.asyncio
async def test_rekey_rejects_invalid_new_recovery_key(
    client: AsyncClient, auth_cookies: dict[str, str]
):
    challenge, proof = await _setup_verifier_and_proof(client, auth_cookies)
    bad = _sample_envelope()
    bad["envelope"]["version"] = 1

    res = await client.post(
        "/api/v1/me/re-key",
        json=_rekey_payload(challenge["challenge_id"], proof, new_recovery_key=bad),
        cookies=auth_cookies,
    )
    assert res.status_code == 400


@pytest.mark.asyncio
async def test_rekey_can_create_recovery_key_when_none_existed(
    client: AsyncClient, auth_cookies: dict[str, str]
):
    challenge, proof = await _setup_verifier_and_proof(client, auth_cookies)
    new_data = _sample_envelope()
    res = await client.post(
        "/api/v1/me/re-key",
        json=_rekey_payload(
            challenge["challenge_id"], proof, new_recovery_key=new_data
        ),
        cookies=auth_cookies,
    )
    assert res.status_code == 200, res.text

    data = (await client.get("/api/v1/me/recovery-key", cookies=auth_cookies)).json()
    assert data["configured"] is True
    assert data["envelope"] == new_data["envelope"]
