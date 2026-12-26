"""[N1.2] Thiết lập Windows ACL cho %ProgramData%\\KidGuard\\ và bảo vệ bí mật bằng DPAPI.

- Áp đặt protected DACL chỉ cho ``NT AUTHORITY\\SYSTEM`` (S-1-5-18) và
  ``BUILTIN\\Administrators`` (S-1-5-32-544) được phép ghi/sửa/xóa.
- File ``ipc_token.txt`` hỗ trợ ACL riêng chỉ cho ``BUILTIN\\Users`` (S-1-5-32-545)
  quyền đọc (read-only) để Tray UI kết nối IPC mà không thể sửa/xóa dữ liệu.
- Mã hóa bí mật thiết bị (access/refresh token) bằng Windows DPAPI (``win32crypt``)
  hoặc AES-256-GCM đọc khóa từ biến môi trường ``AGENT_LOCAL_AES_KEY_B64`` (không hardcode).
"""

from __future__ import annotations

import base64
import binascii
import logging
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

# Well-known SIDs của Windows
SID_SYSTEM = "S-1-5-18"
SID_ADMINISTRATORS = "S-1-5-32-544"
SID_USERS = "S-1-5-32-545"

# Các hằng số cờ Win32 DPAPI chính thức (win32crypt trong pywin32 không export sẵn)
CRYPTPROTECT_UI_FORBIDDEN = 0x01
CRYPTPROTECT_LOCAL_MACHINE = 0x04

DPAPI_ENTROPY = b"KidGuard-OGK-Agent-DPAPI-v1"
_AES_AAD = b"kidguard-agent-secret-v1"
_DPAPI_PREFIX = "dpapi:"
_AES_PREFIX = "aesgcm:"


def build_icacls_command(target_dir: Path) -> list[str]:
    """Tạo lệnh icacls tắt kế thừa và chỉ cấp quyền ghi cho SYSTEM & Administrators."""
    return [
        "icacls",
        str(target_dir),
        "/inheritance:r",
        "/grant:r",
        f"*{SID_SYSTEM}:(OI)(CI)F",
        f"*{SID_ADMINISTRATORS}:(OI)(CI)F",
    ]


def apply_windows_acl(target_dir: Path, use_icacls_fallback: bool = True) -> dict[str, Any]:
    """Áp đặt protected DACL chỉ cho SYSTEM và Administrators được ghi/sửa/xóa."""
    target_dir = Path(target_dir)
    target_dir.mkdir(parents=True, exist_ok=True)

    if sys.platform != "win32":
        os.chmod(target_dir, 0o700)
        return {
            "ok": True,
            "method": "posix_chmod_700",
            "path": str(target_dir),
            "writers": ["owner"],
        }

    try:
        import ntsecuritycon as con
        import win32security

        sd = win32security.GetFileSecurity(
            str(target_dir), win32security.DACL_SECURITY_INFORMATION
        )
        dacl = win32security.ACL()

        system_sid = win32security.ConvertStringSidToSid(SID_SYSTEM)
        admins_sid = win32security.ConvertStringSidToSid(SID_ADMINISTRATORS)
        inherit_flags = con.OBJECT_INHERIT_ACE | con.CONTAINER_INHERIT_ACE

        dacl.AddAccessAllowedAceEx(
            win32security.ACL_REVISION_DS,
            inherit_flags,
            con.FILE_ALL_ACCESS,
            system_sid,
        )
        dacl.AddAccessAllowedAceEx(
            win32security.ACL_REVISION_DS,
            inherit_flags,
            con.FILE_ALL_ACCESS,
            admins_sid,
        )

        sd.SetSecurityDescriptorDacl(1, dacl, 0)
        win32security.SetFileSecurity(
            str(target_dir),
            win32security.DACL_SECURITY_INFORMATION
            | win32security.PROTECTED_DACL_SECURITY_INFORMATION,
            sd,
        )
        return {
            "ok": True,
            "method": "win32security",
            "path": str(target_dir),
            "writers": ["NT AUTHORITY\\SYSTEM", "BUILTIN\\Administrators"],
        }
    except Exception as exc:
        logger.warning("Thiết lập ACL bằng win32security thất bại: %s", exc)
        if not use_icacls_fallback:
            return {
                "ok": False,
                "method": "win32security",
                "path": str(target_dir),
                "error": str(exc),
            }

    cmd = build_icacls_command(target_dir)
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=15,
        )
        if proc.returncode == 0:
            return {
                "ok": True,
                "method": "icacls",
                "path": str(target_dir),
                "writers": ["NT AUTHORITY\\SYSTEM", "BUILTIN\\Administrators"],
            }
        return {
            "ok": False,
            "method": "icacls",
            "path": str(target_dir),
            "returncode": proc.returncode,
            "error": (proc.stderr or proc.stdout).strip(),
        }
    except Exception as exc:
        return {"ok": False, "method": "icacls", "path": str(target_dir), "error": str(exc)}


def apply_ipc_token_read_acl(token_path: Path) -> dict[str, Any]:
    """Đặt DACL cho ipc_token.txt: SYSTEM/Admins toàn quyền, Users chỉ đọc (read-only)."""
    token_path = Path(token_path)
    if not token_path.exists():
        return {"ok": False, "path": str(token_path), "error": "File token không tồn tại."}

    if sys.platform != "win32":
        os.chmod(token_path, 0o644)
        return {"ok": True, "method": "posix_chmod_644", "path": str(token_path)}

    try:
        import ntsecuritycon as con
        import win32security

        sd = win32security.GetFileSecurity(
            str(token_path), win32security.DACL_SECURITY_INFORMATION
        )
        dacl = win32security.ACL()

        system_sid = win32security.ConvertStringSidToSid(SID_SYSTEM)
        admins_sid = win32security.ConvertStringSidToSid(SID_ADMINISTRATORS)
        users_sid = win32security.ConvertStringSidToSid(SID_USERS)

        dacl.AddAccessAllowedAce(
            win32security.ACL_REVISION, con.FILE_ALL_ACCESS, system_sid
        )
        dacl.AddAccessAllowedAce(
            win32security.ACL_REVISION, con.FILE_ALL_ACCESS, admins_sid
        )
        dacl.AddAccessAllowedAce(
            win32security.ACL_REVISION, con.FILE_GENERIC_READ, users_sid
        )

        sd.SetSecurityDescriptorDacl(1, dacl, 0)
        win32security.SetFileSecurity(
            str(token_path),
            win32security.DACL_SECURITY_INFORMATION
            | win32security.PROTECTED_DACL_SECURITY_INFORMATION,
            sd,
        )
        return {
            "ok": True,
            "method": "win32security",
            "path": str(token_path),
            "writers": ["NT AUTHORITY\\SYSTEM", "BUILTIN\\Administrators"],
            "readers": ["BUILTIN\\Users"],
        }
    except Exception as exc:
        logger.warning("Đặt ACL chỉ đọc cho %s thất bại: %s", token_path, exc)
        return {"ok": False, "method": "win32security", "path": str(token_path), "error": str(exc)}


def verify_windows_acl(target_dir: Path) -> dict[str, Any]:
    """Kiểm tra danh sách SID có quyền ghi/xóa trên thư mục dữ liệu agent."""
    target_dir = Path(target_dir)
    if not target_dir.exists():
        return {"ok": False, "exists": False, "path": str(target_dir), "writers": []}

    if sys.platform != "win32":
        mode = target_dir.stat().st_mode & 0o777
        return {
            "ok": (mode & 0o022) == 0,
            "exists": True,
            "method": "posix",
            "mode": oct(mode),
            "path": str(target_dir),
            "writers": ["owner"],
            "unauthorized_writers": [],
        }

    try:
        import ntsecuritycon as con
        import win32security

        sd = win32security.GetFileSecurity(
            str(target_dir), win32security.DACL_SECURITY_INFORMATION
        )
        dacl = sd.GetSecurityDescriptorDacl()
        write_mask = (
            con.FILE_WRITE_DATA
            | con.FILE_APPEND_DATA
            | con.FILE_WRITE_EA
            | con.FILE_WRITE_ATTRIBUTES
            | con.DELETE
            | con.GENERIC_WRITE
            | con.GENERIC_ALL
        )
        allowed_writers = {SID_SYSTEM, SID_ADMINISTRATORS}
        found_writers: list[str] = []
        unauthorized_writers: list[str] = []

        if dacl is not None:
            for idx in range(dacl.GetAceCount()):
                ace = dacl.GetAce(idx)
                ace_type = ace[0][0]
                mask = ace[1]
                sid = ace[2]
                if ace_type != win32security.ACCESS_ALLOWED_ACE_TYPE:
                    continue
                if mask & write_mask:
                    sid_str = win32security.ConvertSidToStringSid(sid)
                    found_writers.append(sid_str)
                    if sid_str not in allowed_writers:
                        unauthorized_writers.append(sid_str)

        return {
            "ok": len(unauthorized_writers) == 0 and len(found_writers) > 0,
            "exists": True,
            "method": "win32security",
            "path": str(target_dir),
            "writers": sorted(set(found_writers)),
            "unauthorized_writers": sorted(set(unauthorized_writers)),
        }
    except Exception as exc:
        return {
            "ok": False,
            "exists": True,
            "method": "win32security",
            "path": str(target_dir),
            "error": str(exc),
        }


def _get_env_aes_key() -> bytes | None:
    key_b64 = os.environ.get("AGENT_LOCAL_AES_KEY_B64", "").strip()
    if not key_b64:
        return None
    try:
        key = base64.b64decode(key_b64, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("AGENT_LOCAL_AES_KEY_B64 không phải chuỗi Base64 hợp lệ.") from exc
    if len(key) != 32:
        raise ValueError(
            f"AGENT_LOCAL_AES_KEY_B64 phải giải mã đúng 32 bytes (nhận {len(key)})."
        )
    return key


def dpapi_protect(
    plaintext: str,
    *,
    use_local_machine: bool = False,
    prefer_aes_env: bool = False,
) -> str:
    """Mã hóa chuỗi bí mật bằng Windows DPAPI, hoặc AES-256-GCM từ biến môi trường."""
    raw = plaintext.encode("utf-8")

    if not prefer_aes_env and sys.platform == "win32":
        try:
            import win32crypt

            flags = CRYPTPROTECT_UI_FORBIDDEN
            if use_local_machine:
                flags |= CRYPTPROTECT_LOCAL_MACHINE
            encrypted = win32crypt.CryptProtectData(
                raw,
                "KidGuardAgentSecret",
                DPAPI_ENTROPY,
                None,
                None,
                flags,
            )
            return _DPAPI_PREFIX + base64.b64encode(encrypted).decode("ascii")
        except ImportError:
            pass

    key = _get_env_aes_key()
    if key is not None:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        nonce = os.urandom(12)
        ciphertext = AESGCM(key).encrypt(nonce, raw, _AES_AAD)
        return _AES_PREFIX + base64.b64encode(nonce + ciphertext).decode("ascii")

    raise RuntimeError(
        "Không có DPAPI (win32crypt) và chưa đặt AGENT_LOCAL_AES_KEY_B64 trong biến môi trường."
    )


def dpapi_unprotect(token: str) -> str:
    """Giải mã chuỗi bí mật đã được bảo vệ bởi dpapi_protect()."""
    if not isinstance(token, str) or not token:
        raise ValueError("Chuỗi bí mật cần giải mã không hợp lệ.")

    if token.startswith(_DPAPI_PREFIX):
        import win32crypt

        encrypted = base64.b64decode(token[len(_DPAPI_PREFIX) :])
        _desc, plaintext_bytes = win32crypt.CryptUnprotectData(
            encrypted,
            DPAPI_ENTROPY,
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
        )
        return plaintext_bytes.decode("utf-8")

    if token.startswith(_AES_PREFIX):
        key = _get_env_aes_key()
        if key is None:
            raise RuntimeError("Thiếu AGENT_LOCAL_AES_KEY_B64 để giải mã bí mật cục bộ.")
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        raw = base64.b64decode(token[len(_AES_PREFIX) :])
        if len(raw) < 28:
            raise ValueError("Dữ liệu mã hóa AES-GCM quá ngắn hoặc bị cắt cụt.")
        nonce, ciphertext = raw[:12], raw[12:]
        return AESGCM(key).decrypt(nonce, ciphertext, _AES_AAD).decode("utf-8")

    raise ValueError("Định dạng bí mật cục bộ không được hỗ trợ.")
