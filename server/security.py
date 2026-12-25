"""Tiện ích bảo mật & mã hóa cho OGK-Server (AES-256-GCM, băm bí mật)."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import os
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from server.config import get_settings

_NONCE_SIZE = 12
_TAG_SIZE = 16
_KEY_SIZE = 32
_TOKEN_PREFIX = "v1:"


class SecurityConfigError(RuntimeError):
    """Ném ra khi thiếu hoặc sai định dạng khóa bảo mật trong biến môi trường."""


def generate_aes_gcm_key_b64() -> str:
    """Sinh khóa AES-256-GCM ngẫu nhiên 32 byte dạng Base64."""
    return base64.b64encode(os.urandom(_KEY_SIZE)).decode("ascii")


def get_aes_gcm_key() -> bytes:
    """Đọc khóa AES-256-GCM từ biến môi trường AES_GCM_KEY_B64 (không hardcode)."""
    raw_b64 = (get_settings().aes_gcm_key_b64 or os.environ.get("AES_GCM_KEY_B64", "")).strip()
    if not raw_b64 or raw_b64.startswith("REPLACE_WITH_"):
        raise SecurityConfigError(
            "Thiếu khóa AES_GCM_KEY_B64 hợp lệ trong biến môi trường (.env)."
        )
    try:
        key = base64.b64decode(raw_b64, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise SecurityConfigError("AES_GCM_KEY_B64 không phải chuỗi Base64 hợp lệ.") from exc

    if len(key) != _KEY_SIZE:
        raise SecurityConfigError(
            f"AES_GCM_KEY_B64 phải giải mã ra đúng {_KEY_SIZE} bytes (nhận được {len(key)})."
        )
    return key


def encrypt_field(
    plaintext: str,
    aad: bytes | None = None,
    key: bytes | None = None,
) -> str:
    """Mã hóa chuỗi bằng AES-256-GCM kèm nonce ngẫu nhiên 12 bytes."""
    active_key = key if key is not None else get_aes_gcm_key()
    nonce = os.urandom(_NONCE_SIZE)
    ciphertext = AESGCM(active_key).encrypt(nonce, plaintext.encode("utf-8"), aad)
    payload = base64.urlsafe_b64encode(nonce + ciphertext).decode("ascii")
    return f"{_TOKEN_PREFIX}{payload}"


def decrypt_field(
    token: str,
    aad: bytes | None = None,
    key: bytes | None = None,
) -> str:
    """Giải mã chuỗi AES-256-GCM định dạng 'v1:<base64url(nonce+ct+tag)>'."""
    if not isinstance(token, str) or not token.startswith(_TOKEN_PREFIX):
        raise ValueError("Token mã hóa không đúng định dạng v1.")

    active_key = key if key is not None else get_aes_gcm_key()
    encoded = token[len(_TOKEN_PREFIX) :]
    try:
        raw = base64.urlsafe_b64decode(encoded.encode("ascii"))
    except (binascii.Error, ValueError) as exc:
        raise ValueError("Token mã hóa không phải Base64URL hợp lệ.") from exc

    if len(raw) < _NONCE_SIZE + _TAG_SIZE:
        raise ValueError("Dữ liệu mã hóa bị cắt cụt hoặc quá ngắn.")

    nonce = raw[:_NONCE_SIZE]
    ciphertext = raw[_NONCE_SIZE:]
    try:
        plaintext_bytes = AESGCM(active_key).decrypt(nonce, ciphertext, aad)
    except InvalidTag as exc:
        raise ValueError("Giải mã AES-GCM thất bại: sai khóa, sai AAD hoặc dữ liệu bị chỉnh sửa.") from exc

    return plaintext_bytes.decode("utf-8")


def encrypt_json_field(
    data: dict[str, Any],
    aad: bytes | None = None,
    key: bytes | None = None,
) -> str:
    """Tuần tự hóa dict JSON chuẩn hóa rồi mã hóa AES-256-GCM."""
    serialized = json.dumps(data, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return encrypt_field(serialized, aad=aad, key=key)


def decrypt_json_field(
    token: str,
    aad: bytes | None = None,
    key: bytes | None = None,
) -> dict[str, Any]:
    """Giải mã AES-256-GCM và parse lại thành dict JSON."""
    parsed = json.loads(decrypt_field(token, aad=aad, key=key))
    if not isinstance(parsed, dict):
        raise ValueError("Dữ liệu giải mã không phải JSON object.")
    return parsed


def hash_secret_sha256(value: str) -> str:
    """Băm SHA-256 hex cho token phiên / refresh token / bí mật thiết bị."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def verify_secret_sha256(value: str, expected_hash: str) -> bool:
    """So sánh hằng thời gian giá trị thô với hash SHA-256 đã lưu."""
    actual = hash_secret_sha256(value)
    return hmac.compare_digest(actual, expected_hash)
