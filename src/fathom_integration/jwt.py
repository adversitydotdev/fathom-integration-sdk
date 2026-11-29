"""JWT RS256 signing with PKCS#1 v1.5 and SHA-256, standard library only.

Signs constant claim sets with a trusted PEM private key. Does not verify tokens.
"""

import base64
import hashlib
import json
from collections.abc import Mapping
from typing import Any

# DER prefix for SHA-256 DigestInfo in EMSA-PKCS1-v1_5 (RFC 8017).
_SHA256_DIGEST_INFO = bytes.fromhex("3031300d060960864801650304020105000420")


class _DerReader:
    def __init__(self, data: bytes, offset: int = 0) -> None:
        self.data = data
        self.offset = offset

    def _read_tag(self) -> int:
        tag = self.data[self.offset]
        self.offset += 1
        return tag

    def _read_length(self) -> int:
        first = self.data[self.offset]
        self.offset += 1
        if first < 0x80:
            return first
        nbytes = first & 0x7F
        length = int.from_bytes(self.data[self.offset : self.offset + nbytes], "big")
        self.offset += nbytes
        return length

    def expect_sequence(self) -> tuple[int, int]:
        if self._read_tag() != 0x30:
            raise ValueError("expected ASN.1 SEQUENCE")
        length = self._read_length()
        start = self.offset
        return start, start + length

    def read_integer(self) -> int:
        if self._read_tag() != 0x02:
            raise ValueError("expected ASN.1 INTEGER")
        length = self._read_length()
        raw = self.data[self.offset : self.offset + length]
        self.offset += length
        return int.from_bytes(raw, "big")

    def read_octet_string(self) -> bytes:
        if self._read_tag() != 0x04:
            raise ValueError("expected ASN.1 OCTET STRING")
        length = self._read_length()
        raw = self.data[self.offset : self.offset + length]
        self.offset += length
        return raw

    def skip(self, end: int) -> None:
        self.offset = end


def _pem_to_der(pem: str) -> bytes:
    lines = [line.strip() for line in pem.strip().splitlines() if line and not line.startswith("-----")]
    return base64.b64decode("".join(lines))


def _parse_pkcs1_private_key(der: bytes) -> tuple[int, int]:
    reader = _DerReader(der)
    reader.expect_sequence()
    if reader.read_integer() != 0:
        raise ValueError("unsupported RSA private key version")
    modulus = reader.read_integer()
    reader.read_integer()
    private = reader.read_integer()
    return modulus, private


def _rsa_private_exponent(der: bytes) -> tuple[int, int]:
    """Return (modulus, private exponent) from PKCS#1 or PKCS#8 PEM DER."""
    reader = _DerReader(der)
    reader.expect_sequence()
    if reader.read_integer() != 0:
        raise ValueError("unsupported RSA private key version")
    if reader.data[reader.offset] == 0x30:
        _, alg_end = reader.expect_sequence()
        reader.skip(alg_end)
        return _parse_pkcs1_private_key(reader.read_octet_string())
    modulus = reader.read_integer()
    reader.read_integer()
    private = reader.read_integer()
    return modulus, private


def _pkcs1_v15_sha256(message: bytes, modulus: int, private: int) -> bytes:
    digest = hashlib.sha256(message).digest()
    trailer = _SHA256_DIGEST_INFO + digest
    key_size = (modulus.bit_length() + 7) // 8
    padding = key_size - len(trailer) - 3
    if padding < 8:
        raise ValueError("RSA key too short for SHA-256")
    encoded = b"\x00\x01" + (b"\xff" * padding) + b"\x00" + trailer
    as_int = int.from_bytes(encoded, "big")
    if as_int >= modulus:
        raise ValueError("message too long for modulus")
    signed = pow(as_int, private, modulus)
    return signed.to_bytes(key_size, "big")


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def jwt_rs256(claims: Mapping[str, Any], pem: str) -> str:
    """Return a compact RS256 JWT for `claims` signed with `pem` (PKCS#1 or PKCS#8)."""
    header = _b64url(json.dumps({"alg": "RS256", "typ": "JWT"}, separators=(",", ":")).encode())
    payload = _b64url(json.dumps(dict(claims), separators=(",", ":")).encode())
    signing_input = f"{header}.{payload}".encode()
    modulus, private = _rsa_private_exponent(_pem_to_der(pem))
    signature = _pkcs1_v15_sha256(signing_input, modulus, private)
    return f"{header}.{payload}.{_b64url(signature)}"
