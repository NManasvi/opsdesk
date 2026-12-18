import jwt
import pytest
from app.security import (
    create_access_token,
    decode_access_token,
    hash_password,
    verify_password,
)


def test_password_hash_and_verify():
    hashed = hash_password("StrongPass!123")
    assert hashed != "StrongPass!123"
    assert verify_password("StrongPass!123", hashed) is True
    assert verify_password("WrongPass!123", hashed) is False


def test_jwt_roundtrip_and_tamper():
    token = create_access_token(subject="42", role="responder")
    payload = decode_access_token(token)
    assert payload["sub"] == "42"
    assert payload["role"] == "responder"

    with pytest.raises(jwt.PyJWTError):
        decode_access_token(token + "tamper")
