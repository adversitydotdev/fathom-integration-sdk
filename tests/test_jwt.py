"""RS256 JWT signing matches OpenSSL."""

import base64
import json
import subprocess
from pathlib import Path

import pytest

from fathom_integration.jwt import jwt_rs256


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _openssl_sign(signing_input: bytes, key_path: Path) -> bytes:
    return subprocess.run(
        ["openssl", "dgst", "-sha256", "-sign", str(key_path)],
        input=signing_input,
        capture_output=True,
        check=True,
    ).stdout


@pytest.fixture
def rsa_pkcs1_pem(tmp_path: Path) -> Path:
    key = tmp_path / "rsa.pem"
    subprocess.run(["openssl", "genrsa", "-out", str(key), "2048"], check=True, capture_output=True)
    return key


@pytest.fixture
def rsa_pkcs8_pem(tmp_path: Path) -> Path:
    key = tmp_path / "pkcs8.pem"
    subprocess.run(
        ["openssl", "genpkey", "-algorithm", "RSA", "-out", str(key), "-pkeyopt", "rsa_keygen_bits:2048"],
        check=True,
        capture_output=True,
    )
    return key


def _assert_matches_openssl(pem_path: Path, claims: dict) -> None:
    token = jwt_rs256(claims, pem_path.read_text())
    header_b64, payload_b64, sig_b64 = token.split(".")
    signing_input = f"{header_b64}.{payload_b64}".encode()
    expected = _openssl_sign(signing_input, pem_path)
    assert sig_b64 == _b64url(expected)
    assert json.loads(base64.urlsafe_b64decode(payload_b64 + "==")) == claims


def test_pkcs1_pem_matches_openssl(rsa_pkcs1_pem: Path) -> None:
    _assert_matches_openssl(rsa_pkcs1_pem, {"sub": "service@example.com", "iat": 1_700_000_000})


def test_pkcs8_pem_matches_openssl(rsa_pkcs8_pem: Path) -> None:
    claims = {"aud": "https://oauth2.googleapis.com/token", "exp": 1_800_000_000}
    _assert_matches_openssl(rsa_pkcs8_pem, claims)
