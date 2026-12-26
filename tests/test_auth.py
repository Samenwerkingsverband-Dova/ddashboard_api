from datetime import datetime, timedelta, timezone

import jwt as pyjwt

UNAUTHORIZED_MESSAGE = "You are not authorized (no token or invalid token is present)."


def _encode(payload=None, secret="test-secret", algorithm="HS256"):
    now = datetime.now(timezone.utc)
    claims = {
        "email": "user@example.com",
        "iss": "test-issuer",
        "aud": "test-audience",
        "iat": now,
        "exp": now + timedelta(minutes=5),
    }
    claims.update(payload or {})
    return pyjwt.encode(claims, secret, algorithm=algorithm)


def _configure_jwt(monkeypatch):
    monkeypatch.setenv("FUSIONAUTH_JWT_SECRET", "test-secret")
    monkeypatch.setenv("FUSIONAUTH_ISSUER", "test-issuer")
    monkeypatch.setenv("FUSIONAUTH_AUDIENCE", "test-audience")


class RecordingAccessControl:
    def __init__(self, result=None):
        self.calls = []
        self.result = result

    def retrieve_acl_user(self, username, conn):
        self.calls.append(username)
        return self.result


def _install_stub(monkeypatch, result=None):
    stub = RecordingAccessControl(result=result)

    def factory():
        return stub

    monkeypatch.setattr("core.security.access_control.AccessControl", factory)
    return stub


def test_protected_endpoint_without_token_returns_legacy_401_shape(client):
    response = client.get("/trips")
    assert response.status_code == 401
    assert response.json() == {"code": 401, "message": UNAUTHORIZED_MESSAGE}


def test_anonymous_consumer_header_is_rejected(client):
    response = client.get("/trips", headers={"X-Consumer-Username": "anonymous"})
    assert response.status_code == 401
    assert response.json()["message"] == UNAUTHORIZED_MESSAGE


def test_malformed_bearer_token_is_rejected(client):
    response = client.get("/trips", headers={"Authorization": "Bearer not-a-jwt"})
    assert response.status_code == 401
    assert response.json()["message"] == UNAUTHORIZED_MESSAGE


def test_valid_token_is_verified_and_looked_up(client, monkeypatch):
    _configure_jwt(monkeypatch)
    stub = _install_stub(monkeypatch)

    token = _encode()
    response = client.get("/trips", headers={"Authorization": "Bearer " + token})

    assert response.status_code == 401
    assert stub.calls == ["user@example.com"]


def test_unknown_user_is_rejected_with_dummy_conn(client, monkeypatch):
    _configure_jwt(monkeypatch)
    stub = _install_stub(monkeypatch, result=None)

    token = _encode()
    response = client.get("/trips", headers={"Authorization": "Bearer " + token})

    assert response.status_code == 401
    assert stub.calls == ["user@example.com"]


def test_forged_token_is_rejected_before_acl_lookup(client, monkeypatch):
    _configure_jwt(monkeypatch)
    stub = _install_stub(monkeypatch, result=object())

    token = _encode(secret="wrong-signing-secret")
    response = client.get("/trips", headers={"Authorization": "Bearer " + token})

    assert response.status_code == 401
    assert stub.calls == []


def test_multiple_credentials_in_authorization_header_are_rejected(client, monkeypatch):
    _configure_jwt(monkeypatch)
    stub = _install_stub(monkeypatch, result=object())

    valid = _encode()
    forged = _encode({"email": "admin@example.com"}, secret="wrong-signing-secret")
    response = client.get(
        "/trips",
        headers={"Authorization": f"x {forged} Bearer {valid}"},
    )

    assert response.status_code == 401
    assert stub.calls == []


def test_query_jwt_parameter_is_rejected(client, monkeypatch):
    _configure_jwt(monkeypatch)
    stub = _install_stub(monkeypatch, result=object())

    valid = _encode()
    response = client.get(
        "/trips",
        params={"jwt": valid},
        headers={"Authorization": "Bearer " + valid},
    )

    assert response.status_code == 401
    assert stub.calls == []


def test_wrong_issuer_and_audience_are_rejected(client, monkeypatch):
    _configure_jwt(monkeypatch)
    stub = _install_stub(monkeypatch, result=object())

    for claims in ({"iss": "other-issuer"}, {"aud": "other-audience"}):
        response = client.get(
            "/trips",
            headers={"Authorization": "Bearer " + _encode(claims)},
        )
        assert response.status_code == 401
    assert stub.calls == []
