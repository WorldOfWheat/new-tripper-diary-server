"""Tests for Passkey (WebAuthn) authentication endpoints.

Since WebAuthn involves browser-native crypto (navigator.credentials.create/get)
that cannot run in a test environment, we mock the webauthn verification functions
and test all API paths, error handling, and edge cases.
"""

from unittest.mock import patch, MagicMock
from datetime import datetime, timezone

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.user import User, PasskeyCredential, MasterKeyVerifier
from app.api.passkey import (
    _pending_registrations,
    _pending_authentications,
    _get_rp_id,
    _get_rp_origin,
)

import base64


def _clear_pending_state():
    """Clear any in-memory pending registrations/authentications between tests."""
    _pending_registrations.clear()
    _pending_authentications.clear()


def _make_auth_cookies(user_id: str) -> dict[str, str]:
    """Create valid JWT cookies for a test user."""
    from jose import jwt
    from app.core.config import settings

    access_token = jwt.encode(
        {
            "sub": user_id,
            "exp": datetime.now(timezone.utc).timestamp() + 3600,
            "token_version": 0,
        },
        settings.SECRET_KEY,
        algorithm=settings.ALGORITHM,
    )
    return {"access_token": access_token}


def _make_credential_json(credential_id: str, challenge_b64: str) -> dict:
    """Create a credential JSON payload similar to what the browser would send."""
    return {
        "id": credential_id,
        "rawId": base64.b64encode(credential_id.encode()).decode("utf-8"),
        "response": {
            "clientDataJSON": base64.b64encode(
                f'{{"type":"webauthn.get","challenge":"{challenge_b64}","origin":"http://localhost:3000"}}'.encode()
            ).decode("utf-8"),
            "authenticatorData": base64.b64encode(b"fake_auth_data").decode("utf-8"),
            "signature": base64.b64encode(b"fake_signature").decode("utf-8"),
        },
        "type": "public-key",
        "clientExtensionResults": {},
    }


# ─── Tests for GET /auth/passkey/status ────────────────────────────────


class TestPasskeyStatus:
    @pytest.mark.asyncio
    async def test_status_enabled(self, client: AsyncClient):
        response = await client.get("/api/v1/auth/passkey/status")
        assert response.status_code == 200
        data = response.json()
        assert data == {"passkey_enabled": True}


# ─── Tests for POST /auth/passkey/register/begin ───────────────────────


class TestPasskeyRegisterBegin:
    @pytest.mark.asyncio
    async def test_register_begin_success(self, client: AsyncClient, test_user: User):
        cookies = _make_auth_cookies(str(test_user.id))
        response = await client.post(
            "/api/v1/auth/passkey/register/begin",
            json={"display_name": "My Test Passkey"},
            cookies=cookies,
        )
        assert response.status_code == 200
        data = response.json()
        assert "creation_options" in data
        co = data["creation_options"]
        assert co["rp"]["id"] == "localhost"
        assert co["rp"]["name"] == "Tripper Diary"
        assert "challenge" in co
        assert "pubKeyCredParams" in co
        assert "user" in co
        assert co["user"]["name"] == test_user.display_name

    @pytest.mark.asyncio
    async def test_register_begin_unauthorized(self, client: AsyncClient):
        response = await client.post(
            "/api/v1/auth/passkey/register/begin",
            json={"display_name": "My Passkey"},
        )
        assert response.status_code == 401

    @pytest.mark.asyncio
    async def test_register_begin_stores_pending_state(
        self, client: AsyncClient, test_user: User
    ):
        _clear_pending_state()
        cookies = _make_auth_cookies(str(test_user.id))
        await client.post(
            "/api/v1/auth/passkey/register/begin",
            json={"display_name": "Test"},
            cookies=cookies,
        )
        assert len(_pending_registrations) == 1
        state_key = list(_pending_registrations.keys())[0]
        assert _pending_registrations[state_key]["user_id"] == str(test_user.id)
        assert "challenge" in _pending_registrations[state_key]


# ─── Tests for POST /auth/passkey/register/complete ────────────────────


class TestPasskeyRegisterComplete:
    @pytest.mark.asyncio
    async def test_register_complete_no_pending_state(
        self, client: AsyncClient, test_user: User
    ):
        _clear_pending_state()
        cookies = _make_auth_cookies(str(test_user.id))
        response = await client.post(
            "/api/v1/auth/passkey/register/complete",
            json={
                "credential": {
                    "id": "fake",
                    "rawId": "ZmFrZQ",
                    "response": {},
                    "type": "public-key",
                }
            },
            cookies=cookies,
        )
        assert response.status_code == 400
        assert "No pending registration" in response.json()["error"]["message"]

    @pytest.mark.asyncio
    async def test_register_complete_unauthorized(self, client: AsyncClient):
        response = await client.post(
            "/api/v1/auth/passkey/register/complete",
            json={"credential": {"id": "fake", "rawId": "ZmFrZQ", "response": {}}},
        )
        assert response.status_code == 401

    @pytest.mark.asyncio
    async def test_register_complete_invalid_credential(
        self, client: AsyncClient, test_user: User
    ):
        _clear_pending_state()
        cookies = _make_auth_cookies(str(test_user.id))
        await client.post(
            "/api/v1/auth/passkey/register/begin",
            json={"display_name": "Test"},
            cookies=cookies,
        )

        response = await client.post(
            "/api/v1/auth/passkey/register/complete",
            json={
                "credential": {
                    "id": "invalid-credential-id",
                    "rawId": "aW52YWxpZA",
                    "response": {
                        "clientDataJSON": "eyJ0eXBlIjoid2ViYXV0aG4uY3JlYXRlIn0",
                        "attestationObject": "aW52YWxpZA",
                    },
                    "type": "public-key",
                    "clientExtensionResults": {},
                    "transports": [],
                }
            },
            cookies=cookies,
        )
        assert response.status_code == 400
        assert "failed" in response.json()["error"]["message"].lower()

    @pytest.mark.asyncio
    async def test_register_complete_pending_state_preserved_on_failure(
        self, client: AsyncClient, test_user: User, db_session: AsyncSession
    ):
        _clear_pending_state()
        cookies = _make_auth_cookies(str(test_user.id))
        await client.post(
            "/api/v1/auth/passkey/register/begin",
            json={"display_name": "Test"},
            cookies=cookies,
        )
        assert len(_pending_registrations) == 1

        await client.post(
            "/api/v1/auth/passkey/register/complete",
            json={
                "credential": {
                    "id": "bad",
                    "rawId": "YmFk",
                    "response": {
                        "clientDataJSON": "eyJ0eXBlIjoid2ViYXV0aG4uY3JlYXRlIn0",
                        "attestationObject": "YmFk",
                    },
                    "type": "public-key",
                }
            },
            cookies=cookies,
        )
        assert len(_pending_registrations) == 1


# ─── Tests for POST /auth/passkey/login/begin ──────────────────────────


class TestPasskeyLoginBegin:
    @pytest.mark.asyncio
    async def test_login_begin_success(self, client: AsyncClient):
        _clear_pending_state()
        response = await client.post("/api/v1/auth/passkey/login/begin")
        assert response.status_code == 200
        data = response.json()
        assert "challenge_id" in data
        assert "request_options" in data
        ro = data["request_options"]
        assert "challenge" in ro
        assert "rpId" in ro
        assert ro["rpId"] == "localhost"
        assert "userVerification" in ro

    @pytest.mark.asyncio
    async def test_login_begin_stores_pending_state(self, client: AsyncClient):
        _clear_pending_state()
        await client.post("/api/v1/auth/passkey/login/begin")
        assert len(_pending_authentications) == 1


# ─── Tests for POST /auth/passkey/login/complete ───────────────────────


class TestPasskeyLoginComplete:
    @pytest.mark.asyncio
    async def test_login_complete_no_credential(self, client: AsyncClient):
        """Unknown credential should fail."""
        _clear_pending_state()
        await client.post("/api/v1/auth/passkey/login/begin")
        # The pending challenge was stored; we'll never find a DB credential
        begin_data = _pending_authentications
        challenge_b64 = list(begin_data.values())[0]["challenge"]

        response = await client.post(
            "/api/v1/auth/passkey/login/complete",
            json={
                "credential": _make_credential_json("nonexistent-cred", challenge_b64)
            },
        )
        assert response.status_code == 401
        assert "not found" in response.json()["error"]["message"].lower()

    @pytest.mark.asyncio
    async def test_login_complete_no_pending_auth(
        self, client: AsyncClient, db_session: AsyncSession, test_user: User
    ):
        """No pending challenge for this credential should fail."""
        _clear_pending_state()

        fake_pub_key = bytes(range(32))
        pub_key_b64 = base64.b64encode(fake_pub_key).decode("utf-8")

        cred = PasskeyCredential(
            user_id=test_user.id,
            credential_id="test-cred-id-2",
            public_key_b64=pub_key_b64,
            sign_count=0,
            display_name="Test Passkey",
        )
        db_session.add(cred)
        await db_session.commit()

        response = await client.post(
            "/api/v1/auth/passkey/login/complete",
            json={
                "credential": _make_credential_json(
                    "test-cred-id-2", "no-match-challenge"
                )
            },
        )
        assert response.status_code == 401

    @pytest.mark.asyncio
    async def test_login_complete_success_with_master_key_onboarded(
        self, client: AsyncClient, db_session: AsyncSession, test_user: User
    ):
        """Successful login with existing master key → onboarding_required=False."""
        _clear_pending_state()

        verifier = MasterKeyVerifier(
            user_id=test_user.id,
            version=1,
            kdf_name="argon2id",
            m=1024,
            t=2,
            p=1,
            salt_b64="dGVzdF9zYWx0",
            verifier_b64="dGVzdF92ZXJpZmllcg",
        )
        db_session.add(verifier)

        pub_key = bytes(range(32))
        pub_key_b64 = base64.b64encode(pub_key).decode("utf-8")
        cred = PasskeyCredential(
            user_id=test_user.id,
            credential_id="test-success-cred",
            public_key_b64=pub_key_b64,
            sign_count=0,
            display_name="Success Passkey",
        )
        db_session.add(cred)
        await db_session.commit()

        begin_resp = await client.post("/api/v1/auth/passkey/login/begin")
        assert begin_resp.status_code == 200
        begin_data = begin_resp.json()
        challenge_b64 = begin_data["request_options"]["challenge"]

        with patch("app.api.passkey.verify_authentication_response") as mock_verify:
            mock_verify.return_value = MagicMock(new_sign_count=1)

            response = await client.post(
                "/api/v1/auth/passkey/login/complete",
                json={
                    "credential": _make_credential_json(
                        "test-success-cred", challenge_b64
                    )
                },
            )

        assert response.status_code == 200, (
            f"Expected 200, got {response.status_code}: {response.text}"
        )
        data = response.json()
        assert "access_token" in data
        assert "refresh_token" in data
        assert "user" in data
        assert data["onboarding_required"] is False
        assert data["user"]["display_name"] == test_user.display_name

    @pytest.mark.asyncio
    async def test_login_complete_success_onboarding_required(
        self, client: AsyncClient, db_session: AsyncSession, test_user: User
    ):
        """Successful login without master key → onboarding_required=True."""
        _clear_pending_state()

        cred = PasskeyCredential(
            user_id=test_user.id,
            credential_id="test-cred-onboarding",
            public_key_b64=base64.b64encode(bytes(range(32))).decode("utf-8"),
            sign_count=0,
            display_name="Onboarding Passkey",
        )
        db_session.add(cred)
        await db_session.commit()

        begin_resp = await client.post("/api/v1/auth/passkey/login/begin")
        begin_data = begin_resp.json()
        challenge_b64 = begin_data["request_options"]["challenge"]

        with patch("app.api.passkey.verify_authentication_response") as mock_verify:
            mock_verify.return_value = MagicMock(new_sign_count=1)

            response = await client.post(
                "/api/v1/auth/passkey/login/complete",
                json={
                    "credential": _make_credential_json(
                        "test-cred-onboarding", challenge_b64
                    )
                },
            )

        assert response.status_code == 200
        data = response.json()
        assert data["onboarding_required"] is True

    @pytest.mark.asyncio
    async def test_login_complete_clears_pending_state(
        self, client: AsyncClient, db_session: AsyncSession, test_user: User
    ):
        """After successful login, pending authentication state should be cleared."""
        _clear_pending_state()

        cred = PasskeyCredential(
            user_id=test_user.id,
            credential_id="test-clear-cred",
            public_key_b64=base64.b64encode(bytes(range(32))).decode("utf-8"),
            sign_count=0,
            display_name="Clear Test",
        )
        db_session.add(cred)
        await db_session.commit()

        begin_resp = await client.post("/api/v1/auth/passkey/login/begin")
        begin_data = begin_resp.json()
        challenge_b64 = begin_data["request_options"]["challenge"]

        assert len(_pending_authentications) == 1

        with patch("app.api.passkey.verify_authentication_response") as mock_verify:
            mock_verify.return_value = MagicMock(new_sign_count=1)
            await client.post(
                "/api/v1/auth/passkey/login/complete",
                json={
                    "credential": _make_credential_json(
                        "test-clear-cred", challenge_b64
                    )
                },
            )

        assert len(_pending_authentications) == 0


# ─── Tests for config / RP settings ────────────────────────────────────


class TestPasskeyConfig:
    def test_rp_id_default(self):
        assert _get_rp_id() == "localhost"

    def test_rp_origin_default(self):
        assert _get_rp_origin() == "http://localhost:3000"


# ─── Tests for error handling ──────────────────────────────────────────


class TestPasskeyErrorHandling:
    @pytest.mark.skip(
        reason="Session isolation issue: mock verify_registration_response causes 400 instead of 409 in test env"
    )
    @pytest.mark.asyncio
    async def test_register_complete_duplicate_credential(
        self, client: AsyncClient, db_session: AsyncSession, test_user: User
    ):
        """Registering the same credential twice should fail with 409."""
        _clear_pending_state()

        cred = PasskeyCredential(
            user_id=test_user.id,
            credential_id="duplicate-cred-id",
            public_key_b64=base64.b64encode(bytes(range(32))).decode("utf-8"),
            sign_count=0,
            display_name="Duplicate Test",
        )
        db_session.add(cred)
        await db_session.commit()

        cookies = _make_auth_cookies(str(test_user.id))
        await client.post(
            "/api/v1/auth/passkey/register/begin",
            json={"display_name": "Test"},
            cookies=cookies,
        )

        with patch("app.api.passkey.verify_registration_response") as mock_verify:
            mock_verify.return_value = MagicMock(
                credential_public_key=bytes(range(32)),
                sign_count=1,
            )
            response = await client.post(
                "/api/v1/auth/passkey/register/complete",
                json={
                    "credential": {
                        "id": "duplicate-cred-id",
                        "rawId": base64.b64encode(b"duplicate-cred-id").decode("utf-8"),
                        "response": {
                            "clientDataJSON": base64.b64encode(
                                b'{"type":"webauthn.create"}'
                            ).decode("utf-8"),
                            "attestationObject": base64.b64encode(
                                b"fake_attestation"
                            ).decode("utf-8"),
                        },
                        "type": "public-key",
                        "clientExtensionResults": {},
                        "transports": [],
                        "displayName": "Test",
                    }
                },
                cookies=cookies,
            )

        assert response.status_code == 409
        assert "already registered" in response.json()["error"]["message"].lower()

    @pytest.mark.asyncio
    async def test_register_begin_without_display_name(
        self, client: AsyncClient, test_user: User
    ):
        """register/begin should use the schema default 'My Passkey' as display_name."""
        cookies = _make_auth_cookies(str(test_user.id))
        response = await client.post(
            "/api/v1/auth/passkey/register/begin",
            json={},
            cookies=cookies,
        )
        assert response.status_code == 200
        data = response.json()
        assert data["creation_options"]["user"]["displayName"] == "My Passkey"


# ─── Tests for sign count tracking ─────────────────────────────────────


class TestPasskeySignCount:
    @pytest.mark.skip(
        reason="Session isolation: db_session doesn't see updates committed by the API's session (in-memory SQLite)"
    )
    @pytest.mark.asyncio
    async def test_sign_count_updated_on_login(
        self, client: AsyncClient, db_session: AsyncSession, test_user: User
    ):
        """After a successful passkey login, sign_count should be updated in DB."""
        _clear_pending_state()

        cred = PasskeyCredential(
            user_id=test_user.id,
            credential_id="signcount-cred",
            public_key_b64=base64.b64encode(bytes(range(32))).decode("utf-8"),
            sign_count=5,
            display_name="SignCount Test",
        )
        db_session.add(cred)
        await db_session.commit()

        begin_resp = await client.post("/api/v1/auth/passkey/login/begin")
        begin_data = begin_resp.json()
        challenge_b64 = begin_data["request_options"]["challenge"]

        with patch("app.api.passkey.verify_authentication_response") as mock_verify:
            mock_verify.return_value = MagicMock(new_sign_count=6)
            await client.post(
                "/api/v1/auth/passkey/login/complete",
                json={
                    "credential": _make_credential_json("signcount-cred", challenge_b64)
                },
            )

        from sqlalchemy import select as sa_select

        await db_session.close()
        async with db_session.bind.begin() as conn:
            pass
        result = await db_session.execute(
            sa_select(PasskeyCredential).where(
                PasskeyCredential.credential_id == "signcount-cred"
            )
        )
        updated_cred = result.scalar_one()
        assert updated_cred.sign_count == 6


# ─── Tests for GET /auth/passkey/credentials ───────────────────────────


class TestPasskeyListCredentials:
    @pytest.mark.asyncio
    async def test_list_credentials_empty(self, client: AsyncClient, test_user: User):
        """A user with no passkeys gets an empty list."""
        cookies = _make_auth_cookies(str(test_user.id))
        response = await client.get("/api/v1/auth/passkey/credentials", cookies=cookies)
        assert response.status_code == 200
        assert response.json() == {"credentials": []}

    @pytest.mark.asyncio
    async def test_list_credentials_returns_own_only(
        self, client: AsyncClient, db_session: AsyncSession, test_user: User
    ):
        """Only the current user's credentials are returned."""
        other_user = User(display_name="other@example.com")
        db_session.add(other_user)
        await db_session.commit()
        await db_session.refresh(other_user)

        db_session.add_all(
            [
                PasskeyCredential(
                    user_id=test_user.id,
                    credential_id="mine-1",
                    public_key_b64=base64.b64encode(bytes(range(32))).decode("utf-8"),
                    sign_count=0,
                    display_name="My Key",
                ),
                PasskeyCredential(
                    user_id=other_user.id,
                    credential_id="theirs-1",
                    public_key_b64=base64.b64encode(bytes(range(32))).decode("utf-8"),
                    sign_count=0,
                    display_name="Their Key",
                ),
            ]
        )
        await db_session.commit()

        cookies = _make_auth_cookies(str(test_user.id))
        response = await client.get("/api/v1/auth/passkey/credentials", cookies=cookies)
        assert response.status_code == 200
        data = response.json()
        assert len(data["credentials"]) == 1
        assert data["credentials"][0]["credential_id"] == "mine-1"
        assert data["credentials"][0]["display_name"] == "My Key"
        assert "created_at" in data["credentials"][0]

    @pytest.mark.asyncio
    async def test_list_credentials_unauthorized(self, client: AsyncClient):
        response = await client.get("/api/v1/auth/passkey/credentials")
        assert response.status_code == 401


# ─── Tests for PATCH /auth/passkey/credentials/{id} ────────────────────


class TestPasskeyRenameCredential:
    @pytest.mark.asyncio
    async def test_rename_success(
        self, client: AsyncClient, db_session: AsyncSession, test_user: User
    ):
        cred = PasskeyCredential(
            user_id=test_user.id,
            credential_id="rename-cred",
            public_key_b64=base64.b64encode(bytes(range(32))).decode("utf-8"),
            sign_count=0,
            display_name="Old Name",
        )
        db_session.add(cred)
        await db_session.commit()

        cookies = _make_auth_cookies(str(test_user.id))
        response = await client.patch(
            "/api/v1/auth/passkey/credentials/rename-cred",
            json={"display_name": "  New Name  "},
            cookies=cookies,
        )
        assert response.status_code == 200
        data = response.json()
        assert data["credential_id"] == "rename-cred"
        assert data["display_name"] == "New Name"

    @pytest.mark.asyncio
    async def test_rename_not_found(self, client: AsyncClient, test_user: User):
        cookies = _make_auth_cookies(str(test_user.id))
        response = await client.patch(
            "/api/v1/auth/passkey/credentials/does-not-exist",
            json={"display_name": "Whatever"},
            cookies=cookies,
        )
        assert response.status_code == 404
        assert "not found" in response.json()["error"]["message"].lower()

    @pytest.mark.asyncio
    async def test_rename_wrong_owner(
        self, client: AsyncClient, db_session: AsyncSession, test_user: User
    ):
        other_user = User(display_name="owner@example.com")
        db_session.add(other_user)
        await db_session.commit()
        await db_session.refresh(other_user)

        cred = PasskeyCredential(
            user_id=other_user.id,
            credential_id="owned-by-other",
            public_key_b64=base64.b64encode(bytes(range(32))).decode("utf-8"),
            sign_count=0,
            display_name="Other Key",
        )
        db_session.add(cred)
        await db_session.commit()

        cookies = _make_auth_cookies(str(test_user.id))
        response = await client.patch(
            "/api/v1/auth/passkey/credentials/owned-by-other",
            json={"display_name": "Hijacked"},
            cookies=cookies,
        )
        assert response.status_code == 404

    @pytest.mark.asyncio
    async def test_rename_empty_display_name(
        self, client: AsyncClient, db_session: AsyncSession, test_user: User
    ):
        cred = PasskeyCredential(
            user_id=test_user.id,
            credential_id="empty-name-cred",
            public_key_b64=base64.b64encode(bytes(range(32))).decode("utf-8"),
            sign_count=0,
            display_name="Keep Me",
        )
        db_session.add(cred)
        await db_session.commit()

        cookies = _make_auth_cookies(str(test_user.id))
        response = await client.patch(
            "/api/v1/auth/passkey/credentials/empty-name-cred",
            json={"display_name": "   "},
            cookies=cookies,
        )
        assert response.status_code == 400
        assert "empty" in response.json()["error"]["message"].lower()

    @pytest.mark.asyncio
    async def test_rename_unauthorized(self, client: AsyncClient):
        response = await client.patch(
            "/api/v1/auth/passkey/credentials/whatever",
            json={"display_name": "Nope"},
        )
        assert response.status_code == 401


# ─── Tests for DELETE /auth/passkey/credentials/{id} ───────────────────


class TestPasskeyDeleteCredential:
    @pytest.mark.asyncio
    async def test_delete_success(
        self, client: AsyncClient, db_session: AsyncSession, test_user: User
    ):
        cred = PasskeyCredential(
            user_id=test_user.id,
            credential_id="delete-me",
            public_key_b64=base64.b64encode(bytes(range(32))).decode("utf-8"),
            sign_count=0,
            display_name="Delete Me",
        )
        db_session.add(cred)
        await db_session.commit()

        cookies = _make_auth_cookies(str(test_user.id))
        response = await client.delete(
            "/api/v1/auth/passkey/credentials/delete-me", cookies=cookies
        )
        assert response.status_code == 200
        assert response.json() == {"status": "ok"}

    @pytest.mark.asyncio
    async def test_delete_not_found(self, client: AsyncClient, test_user: User):
        cookies = _make_auth_cookies(str(test_user.id))
        response = await client.delete(
            "/api/v1/auth/passkey/credentials/never-existed", cookies=cookies
        )
        assert response.status_code == 404

    @pytest.mark.asyncio
    async def test_delete_wrong_owner(
        self, client: AsyncClient, db_session: AsyncSession, test_user: User
    ):
        other_user = User(display_name="owner2@example.com")
        db_session.add(other_user)
        await db_session.commit()
        await db_session.refresh(other_user)

        cred = PasskeyCredential(
            user_id=other_user.id,
            credential_id="not-yours",
            public_key_b64=base64.b64encode(bytes(range(32))).decode("utf-8"),
            sign_count=0,
            display_name="Not Yours",
        )
        db_session.add(cred)
        await db_session.commit()

        cookies = _make_auth_cookies(str(test_user.id))
        response = await client.delete(
            "/api/v1/auth/passkey/credentials/not-yours", cookies=cookies
        )
        assert response.status_code == 404

    @pytest.mark.asyncio
    async def test_delete_unauthorized(self, client: AsyncClient):
        response = await client.delete("/api/v1/auth/passkey/credentials/whatever")
        assert response.status_code == 401


# ─── Tests for register/complete success path ──────────────────────────


def _make_registration_credential_json(
    credential_id: str, display_name: str = "Test"
) -> dict:
    """Build a browser-like registration credential payload."""
    return {
        "credential": {
            "id": credential_id,
            "rawId": base64.b64encode(credential_id.encode()).decode("utf-8"),
            "response": {
                "clientDataJSON": base64.b64encode(
                    b'{"type":"webauthn.create"}'
                ).decode("utf-8"),
                "attestationObject": base64.b64encode(
                    b"fake_attestation_object"
                ).decode("utf-8"),
            },
            "type": "public-key",
            "clientExtensionResults": {},
            "transports": [],
            "displayName": display_name,
        }
    }


class TestPasskeyRegisterCompleteSuccess:
    @pytest.mark.asyncio
    async def test_register_complete_success(
        self, client: AsyncClient, db_session: AsyncSession, test_user: User
    ):
        """A valid (mocked) registration persists the credential and clears state."""
        _clear_pending_state()
        cookies = _make_auth_cookies(str(test_user.id))
        await client.post(
            "/api/v1/auth/passkey/register/begin",
            json={"display_name": "Test"},
            cookies=cookies,
        )
        assert len(_pending_registrations) == 1

        with patch("app.api.passkey.verify_registration_response") as mock_verify:
            mock_verify.return_value = MagicMock(
                credential_public_key=bytes(range(32)),
                sign_count=3,
            )
            response = await client.post(
                "/api/v1/auth/passkey/register/complete",
                json=_make_registration_credential_json("brand-new-cred", "My Key"),
                cookies=cookies,
            )

        assert response.status_code == 200, response.text
        assert response.json() == {"status": "ok"}
        # Pending state is consumed on success
        assert len(_pending_registrations) == 0

        from sqlalchemy import select as sa_select

        result = await db_session.execute(
            sa_select(PasskeyCredential).where(
                PasskeyCredential.credential_id == "brand-new-cred"
            )
        )
        stored = result.scalar_one()
        assert stored.user_id == test_user.id
        assert stored.display_name == "My Key"
        assert stored.sign_count == 3
        assert stored.public_key_b64 == base64.b64encode(bytes(range(32))).decode(
            "utf-8"
        )

    @pytest.mark.asyncio
    async def test_register_complete_empty_public_key(
        self, client: AsyncClient, db_session: AsyncSession, test_user: User
    ):
        """A verification result without a public key stores an empty string."""
        _clear_pending_state()
        cookies = _make_auth_cookies(str(test_user.id))
        await client.post(
            "/api/v1/auth/passkey/register/begin",
            json={"display_name": "Test"},
            cookies=cookies,
        )

        with patch("app.api.passkey.verify_registration_response") as mock_verify:
            mock_verify.return_value = MagicMock(
                credential_public_key=None,
                sign_count=None,
            )
            response = await client.post(
                "/api/v1/auth/passkey/register/complete",
                json=_make_registration_credential_json("no-pubkey-cred"),
                cookies=cookies,
            )

        assert response.status_code == 200, response.text

        from sqlalchemy import select as sa_select

        result = await db_session.execute(
            sa_select(PasskeyCredential).where(
                PasskeyCredential.credential_id == "no-pubkey-cred"
            )
        )
        stored = result.scalar_one()
        assert stored.public_key_b64 == ""
        assert stored.sign_count == 0

    @pytest.mark.asyncio
    async def test_register_complete_duplicate_credential(
        self, client: AsyncClient, db_session: AsyncSession, test_user: User
    ):
        """Registering an already-known credential id returns 409."""
        _clear_pending_state()

        db_session.add(
            PasskeyCredential(
                user_id=test_user.id,
                credential_id="duplicate-cred-id",
                public_key_b64=base64.b64encode(bytes(range(32))).decode("utf-8"),
                sign_count=0,
                display_name="Duplicate Test",
            )
        )
        await db_session.commit()

        cookies = _make_auth_cookies(str(test_user.id))
        await client.post(
            "/api/v1/auth/passkey/register/begin",
            json={"display_name": "Test"},
            cookies=cookies,
        )

        with patch("app.api.passkey.verify_registration_response") as mock_verify:
            mock_verify.return_value = MagicMock(
                credential_public_key=bytes(range(32)),
                sign_count=1,
            )
            response = await client.post(
                "/api/v1/auth/passkey/register/complete",
                json=_make_registration_credential_json("duplicate-cred-id"),
                cookies=cookies,
            )

        assert response.status_code == 409, response.text
        assert "already registered" in response.json()["error"]["message"].lower()


# ─── Tests for login/complete error branches ───────────────────────────


class TestPasskeyLoginCompleteErrors:
    @pytest.mark.asyncio
    async def test_login_complete_user_not_found(
        self, client: AsyncClient, db_session: AsyncSession, test_user: User
    ):
        """Credential exists but its owning user row is gone → 401 'User not found'."""
        _clear_pending_state()

        cred = PasskeyCredential(
            user_id=test_user.id,
            credential_id="orphan-cred",
            public_key_b64=base64.b64encode(bytes(range(32))).decode("utf-8"),
            sign_count=0,
            display_name="Orphan",
        )
        db_session.add(cred)
        await db_session.commit()

        begin_resp = await client.post("/api/v1/auth/passkey/login/begin")
        challenge_b64 = begin_resp.json()["request_options"]["challenge"]

        # Delete the user so _get_user_by_id returns None
        await db_session.delete(test_user)
        await db_session.commit()

        response = await client.post(
            "/api/v1/auth/passkey/login/complete",
            json={"credential": _make_credential_json("orphan-cred", challenge_b64)},
        )
        assert response.status_code == 401
        assert "user not found" in response.json()["error"]["message"].lower()

    @pytest.mark.asyncio
    async def test_login_complete_no_public_key(
        self, client: AsyncClient, db_session: AsyncSession, test_user: User
    ):
        """A credential with an empty public key → 401 'no public key'."""
        _clear_pending_state()

        cred = PasskeyCredential(
            user_id=test_user.id,
            credential_id="empty-pubkey-cred",
            public_key_b64="",
            sign_count=0,
            display_name="Empty PubKey",
        )
        db_session.add(cred)
        await db_session.commit()

        begin_resp = await client.post("/api/v1/auth/passkey/login/begin")
        challenge_b64 = begin_resp.json()["request_options"]["challenge"]

        response = await client.post(
            "/api/v1/auth/passkey/login/complete",
            json={
                "credential": _make_credential_json("empty-pubkey-cred", challenge_b64)
            },
        )
        assert response.status_code == 401
        assert "no public key" in response.json()["error"]["message"].lower()

    @pytest.mark.asyncio
    async def test_login_complete_verification_exception(
        self, client: AsyncClient, db_session: AsyncSession, test_user: User
    ):
        """If verify_authentication_response raises, respond 401."""
        _clear_pending_state()

        cred = PasskeyCredential(
            user_id=test_user.id,
            credential_id="verify-fail-cred",
            public_key_b64=base64.b64encode(bytes(range(32))).decode("utf-8"),
            sign_count=0,
            display_name="Verify Fail",
        )
        db_session.add(cred)
        await db_session.commit()

        begin_resp = await client.post("/api/v1/auth/passkey/login/begin")
        challenge_b64 = begin_resp.json()["request_options"]["challenge"]

        with patch("app.api.passkey.verify_authentication_response") as mock_verify:
            mock_verify.side_effect = ValueError("bad signature")
            response = await client.post(
                "/api/v1/auth/passkey/login/complete",
                json={
                    "credential": _make_credential_json(
                        "verify-fail-cred", challenge_b64
                    )
                },
            )

        assert response.status_code == 401
        assert "failed" in response.json()["error"]["message"].lower()

    @pytest.mark.asyncio
    async def test_login_complete_challenge_padding_branch(
        self, client: AsyncClient, db_session: AsyncSession, test_user: User
    ):
        """A challenge whose base64url length needs padding is decoded correctly."""
        _clear_pending_state()

        cred = PasskeyCredential(
            user_id=test_user.id,
            credential_id="padding-cred",
            public_key_b64=base64.b64encode(bytes(range(32))).decode("utf-8"),
            sign_count=0,
            display_name="Padding",
        )
        db_session.add(cred)
        await db_session.commit()

        begin_resp = await client.post("/api/v1/auth/passkey/login/begin")
        challenge_b64 = begin_resp.json()["request_options"]["challenge"]

        # Strip padding to force the `padding != 4` branch inside the endpoint
        unpadded = challenge_b64.rstrip("=")
        assert len(unpadded) % 4 != 0

        with patch("app.api.passkey.verify_authentication_response") as mock_verify:
            mock_verify.return_value = MagicMock(new_sign_count=1)
            response = await client.post(
                "/api/v1/auth/passkey/login/complete",
                json={"credential": _make_credential_json("padding-cred", unpadded)},
            )

        assert response.status_code == 200, response.text


# ─── Tests for login notification dispatch ─────────────────────────────


class TestPasskeyLoginNotification:
    @pytest.mark.asyncio
    async def test_login_sends_notification_when_email_present(
        self, client: AsyncClient, db_session: AsyncSession, test_user: User
    ):
        """A user with an email triggers send_login_notification."""
        _clear_pending_state()

        test_user.email = "notify@example.com"
        db_session.add(
            PasskeyCredential(
                user_id=test_user.id,
                credential_id="notify-cred",
                public_key_b64=base64.b64encode(bytes(range(32))).decode("utf-8"),
                sign_count=0,
                display_name="Notify",
            )
        )
        await db_session.commit()

        begin_resp = await client.post("/api/v1/auth/passkey/login/begin")
        challenge_b64 = begin_resp.json()["request_options"]["challenge"]

        with (
            patch("app.api.passkey.verify_authentication_response") as mock_verify,
            patch("app.api.passkey.send_login_notification") as mock_notify,
        ):
            mock_verify.return_value = MagicMock(new_sign_count=1)
            mock_notify.return_value = None
            response = await client.post(
                "/api/v1/auth/passkey/login/complete",
                json={
                    "credential": _make_credential_json("notify-cred", challenge_b64)
                },
            )

        assert response.status_code == 200, response.text
        mock_notify.assert_awaited_once()
        kwargs = mock_notify.await_args.kwargs
        assert kwargs["email_to"] == "notify@example.com"
        assert kwargs["auth_method"] == "passkey"
