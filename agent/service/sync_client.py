"""[N2.1–N2.2] Client HTTPS/WSS TLS 1.2+, Certificate Pinning & đồng bộ OGK-Server.

Cơ chế bảo mật:
- Bắt buộc giao thức ``https://`` cho REST và ``wss://`` cho WebSocket (từ chối plaintext).
- Ép phiên bản giao thức tối thiểu ``TLS 1.2`` (``ssl.TLSVersion.TLSv1_2``).
- Xác minh mã băm ``SHA-256`` của chứng chỉ máy chủ (và tùy chọn SPKI pin SHA-256 base64)
  **ngay trong bước bắt tay TLS** thông qua ``PinnedSSLContext`` / ``PinnedSSLSocket`` /
  ``PinnedSSLObject`` trước khi bất kỳ byte HTTP hoặc Bearer token nào được gửi đi.
- Tắt đọc proxy từ biến môi trường (``trust_env=False``, ``proxy=None``).
- [N2.2] Ghép đôi thiết bị (mã 8 ký tự), tự động xoay vòng refresh token (15 phút),
  heartbeat 60 giây, đồng bộ ``GET /policy`` + xác minh chặt ``HMAC-SHA256`` (F4)
  và đồng bộ bảng phân loại tên miền về ``LocalStore``.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import platform
import socket
import ssl
import threading
import time
import uuid
from collections.abc import Callable, Iterable, Mapping
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx
import websockets
from cryptography import x509
from cryptography.hazmat.primitives import serialization

from agent.service.config import OfflineExpiryMonitor
from agent.service.local_store import (
    LocalStore,
    PolicyIntegrityError,
    verify_policy_hmac,
)

ALLOWED_TLS_VERSIONS: tuple[str, ...] = ("TLSv1.2", "TLSv1.3")


class CertificatePinningError(ssl.SSLError):
    """Ném ra ngay trong bắt tay TLS khi phiên bản TLS < 1.2 hoặc fingerprint không khớp."""


def extract_pinning_error(exc: BaseException) -> CertificatePinningError | None:
    """Duyệt chuỗi ngoại lệ (__cause__/__context__) để bóc tách CertificatePinningError."""
    stack: list[BaseException] = [exc]
    visited: set[int] = set()
    while stack:
        current = stack.pop()
        obj_id = id(current)
        if obj_id in visited:
            continue
        visited.add(obj_id)
        if isinstance(current, CertificatePinningError):
            return current
        cause = getattr(current, "__cause__", None)
        context = getattr(current, "__context__", None)
        if cause is not None:
            stack.append(cause)
        if context is not None:
            stack.append(context)
    return None


def normalize_sha256_fingerprint(fingerprint: str) -> str:
    """Chuẩn hóa SHA-256 fingerprint về chuỗi 64 ký tự hex chữ thường (không dấu ':')."""
    cleaned = str(fingerprint or "").replace(":", "").replace(" ", "").strip().lower()
    if len(cleaned) != 64:
        raise ValueError(
            f"SHA-256 fingerprint phải dài đúng 64 ký tự hex, nhận được {len(cleaned)}."
        )
    try:
        bytes.fromhex(cleaned)
    except ValueError as exc:
        raise ValueError(f"SHA-256 fingerprint chứa ký tự không phải hex: {fingerprint!r}.") from exc
    return cleaned


def compute_der_cert_sha256(cert_der: bytes) -> str:
    """Tính mã băm SHA-256 hex chữ thường của chứng chỉ DER."""
    return hashlib.sha256(cert_der).hexdigest().lower()


def compute_der_spki_sha256_b64(cert_der: bytes) -> str:
    """Tính mã băm SHA-256 base64 của SubjectPublicKeyInfo (khớp generate_certs.py)."""
    cert = x509.load_der_x509_certificate(cert_der)
    spki_der = cert.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return base64.b64encode(hashlib.sha256(spki_der).digest()).decode("ascii")


def _normalize_pin_collection(
    value: str | Iterable[str] | None,
    *,
    normalizer: Any,
) -> frozenset[str]:
    if value is None:
        return frozenset()
    items = [value] if isinstance(value, str) else list(value)
    result: set[str] = set()
    for raw in items:
        text = str(raw or "").strip()
        if not text:
            continue
        result.add(normalizer(text))
    return frozenset(result)


def load_pinning_metadata(pinning_path: Path) -> dict[str, Any]:
    """Đọc tệp pinning.json (do scripts/generate_certs.py sinh) và chuẩn hóa fingerprint."""
    path = Path(pinning_path)
    if not path.is_file():
        raise FileNotFoundError(f"Không tìm thấy tệp pinning metadata: {path}")
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"Tệp pinning metadata không phải JSON object: {path}")
    raw_sha = data.get("server_cert_sha256", "")
    normalized_sha = normalize_sha256_fingerprint(str(raw_sha))
    spki_b64 = str(data.get("server_spki_sha256_b64") or "").strip()
    out = dict(data)
    out["server_cert_sha256"] = normalized_sha
    out["server_spki_sha256_b64"] = spki_b64
    return out


class PinnedSSLSocket(ssl.SSLSocket):
    """SSLSocket xác minh TLS 1.2+ và SHA-256 pin ngay trong do_handshake()."""

    def do_handshake(self, block: bool = False) -> None:
        super().do_handshake(block=block)
        ctx = self.context
        if isinstance(ctx, PinnedSSLContext):
            try:
                ctx._verify_peer_pin(self)
            except CertificatePinningError:
                try:
                    self.close()
                except OSError:
                    pass
                raise


class PinnedSSLObject(ssl.SSLObject):
    """SSLObject (asyncio/WSS) xác minh TLS 1.2+ và SHA-256 pin ngay khi bắt tay xong."""

    def do_handshake(self) -> None:
        super().do_handshake()
        ctx = self.context
        if isinstance(ctx, PinnedSSLContext):
            ctx._verify_peer_pin(self)


class PinnedSSLContext(ssl.SSLContext):
    """SSLContext bắt buộc TLS 1.2+ và kiểm tra SHA-256 certificate/SPKI pin trong handshake."""

    sslsocket_class = PinnedSSLSocket
    sslobject_class = PinnedSSLObject

    pinned_sha256: frozenset[str] = frozenset()
    pinned_spki_sha256_b64: frozenset[str] = frozenset()

    def _verify_peer_pin(self, ssl_obj: ssl.SSLSocket | ssl.SSLObject) -> None:
        version = ssl_obj.version()
        if version not in ALLOWED_TLS_VERSIONS:
            raise CertificatePinningError(
                f"Phiên bản TLS không đạt yêu cầu (cần TLS 1.2+): nhận được {version!r}."
            )

        cert_der = ssl_obj.getpeercert(binary_form=True)
        if not cert_der:
            raise CertificatePinningError("Máy chủ không cung cấp chứng chỉ TLS để xác minh pin.")

        actual_sha256 = compute_der_cert_sha256(cert_der)
        sha_matched = any(
            hmac.compare_digest(actual_sha256, expected) for expected in self.pinned_sha256
        )
        if not sha_matched:
            expected_preview = ", ".join(p[:12] + "..." for p in sorted(self.pinned_sha256))
            raise CertificatePinningError(
                "SHA-256 fingerprint của chứng chỉ máy chủ không khớp "
                f"(thực tế: {actual_sha256[:12]}..., kỳ vọng: {expected_preview})."
            )

        if self.pinned_spki_sha256_b64:
            actual_spki = compute_der_spki_sha256_b64(cert_der)
            spki_matched = any(
                hmac.compare_digest(actual_spki, expected)
                for expected in self.pinned_spki_sha256_b64
            )
            if not spki_matched:
                expected_spki_preview = ", ".join(
                    p[:12] + "..." for p in sorted(self.pinned_spki_sha256_b64)
                )
                raise CertificatePinningError(
                    "SPKI SHA-256 pin của chứng chỉ máy chủ không khớp "
                    f"(thực tế: {actual_spki[:12]}..., kỳ vọng: {expected_spki_preview})."
                )


def build_pinned_ssl_context(
    pinned_sha256: str | Iterable[str],
    *,
    ca_cert_path: Path | None = None,
    pinned_spki_sha256_b64: str | Iterable[str] | None = None,
    check_hostname: bool = True,
) -> PinnedSSLContext:
    """Tạo PinnedSSLContext TLS 1.2+ bắt buộc có ít nhất 1 SHA-256 fingerprint hợp lệ."""
    normalized_sha = _normalize_pin_collection(
        pinned_sha256,
        normalizer=normalize_sha256_fingerprint,
    )
    if not normalized_sha:
        raise ValueError("Bắt buộc cấu hình ít nhất 1 SHA-256 fingerprint cho Certificate Pinning.")

    normalized_spki = _normalize_pin_collection(
        pinned_spki_sha256_b64,
        normalizer=lambda s: str(s).strip(),
    )

    ctx = PinnedSSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.options |= ssl.OP_NO_COMPRESSION
    ctx.pinned_sha256 = normalized_sha
    ctx.pinned_spki_sha256_b64 = normalized_spki

    if ca_cert_path is not None:
        ca_path = Path(ca_cert_path)
        if not ca_path.is_file():
            raise FileNotFoundError(f"Không tìm thấy tệp CA cert: {ca_path}")
        ctx.load_verify_locations(cafile=str(ca_path))
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.check_hostname = bool(check_hostname)
    else:
        # Chế độ leaf-only pin: tắt kiểm tra chuỗi CA/hostname nhưng VẪN xác minh
        # TLS 1.2+ và SHA-256 fingerprint ngay bên trong do_handshake().
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

    return ctx


def _validate_https_url(url: str) -> str:
    cleaned = str(url or "").strip().rstrip("/")
    parsed = urlparse(cleaned)
    if parsed.scheme != "https" or not parsed.hostname:
        raise ValueError(f"Bắt buộc dùng URL https:// cho kết nối bảo mật, nhận được: {url!r}.")
    return cleaned


def _validate_wss_url(url: str) -> str:
    cleaned = str(url or "").strip()
    parsed = urlparse(cleaned)
    if parsed.scheme != "wss" or not parsed.hostname:
        raise ValueError(f"Bắt buộc dùng URL wss:// cho WebSocket bảo mật, nhận được: {url!r}.")
    return cleaned


def https_to_wss_url(https_url: str) -> str:
    """Chuyển đổi địa chỉ gốc ``https://...`` sang ``wss://...``."""
    base = _validate_https_url(https_url)
    return "wss://" + base[len("https://") :]


def create_pinned_httpx_client(
    base_url: str,
    ssl_context: PinnedSSLContext,
    *,
    timeout: float = 10.0,
) -> httpx.Client:
    """Tạo httpx.Client dùng PinnedSSLContext và tắt proxy môi trường (trust_env=False)."""
    safe_base = _validate_https_url(base_url)
    return httpx.Client(
        base_url=safe_base,
        verify=ssl_context,
        timeout=timeout,
        trust_env=False,
    )


def connect_pinned_websocket(
    ws_url: str,
    ssl_context: PinnedSSLContext,
    *,
    headers: Mapping[str, str] | None = None,
    open_timeout: float = 10.0,
) -> Any:
    """Mở kết nối WebSocket ``wss://`` có Certificate Pinning và tắt proxy môi trường."""
    safe_ws = _validate_wss_url(ws_url)
    return websockets.connect(
        safe_ws,
        ssl=ssl_context,
        additional_headers=dict(headers) if headers else None,
        open_timeout=open_timeout,
        proxy=None,
    )


def verify_tls_endpoint(
    url: str,
    pinned_sha256: str | Iterable[str],
    *,
    ca_cert_path: Path | None = None,
    pinned_spki_sha256_b64: str | Iterable[str] | None = None,
    timeout: float = 5.0,
    check_hostname: bool = True,
) -> dict[str, Any]:
    """Mở bắt tay TLS 1.2+ thực tế tới endpoint https:// hoặc wss:// và xác minh pin."""
    parsed = urlparse(str(url or "").strip())
    if parsed.scheme not in ("https", "wss") or not parsed.hostname:
        raise ValueError(
            f"Chỉ hỗ trợ kiểm tra endpoint https:// hoặc wss://, nhận được: {url!r}."
        )
    host = parsed.hostname
    port = parsed.port or 443
    ctx = build_pinned_ssl_context(
        pinned_sha256,
        ca_cert_path=ca_cert_path,
        pinned_spki_sha256_b64=pinned_spki_sha256_b64,
        check_hostname=check_hostname,
    )

    with socket.create_connection((host, port), timeout=timeout) as raw_sock:
        with ctx.wrap_socket(raw_sock, server_hostname=host) as tls_sock:
            cert_der = tls_sock.getpeercert(binary_form=True)
            if not cert_der:
                raise CertificatePinningError("Không đọc được chứng chỉ DER từ máy chủ.")
            return {
                "ok": True,
                "host": host,
                "port": port,
                "tls_version": tls_sock.version(),
                "cert_sha256": compute_der_cert_sha256(cert_der),
                "spki_sha256_b64": compute_der_spki_sha256_b64(cert_der),
            }


class PinnedTransport:
    """Lớp vận chuyển HTTPS/WSS dùng TLS 1.2+ và Certificate Pinning cho OGK-Agent."""

    def __init__(
        self,
        base_url: str,
        pinned_sha256: str | Iterable[str],
        *,
        ca_cert_path: Path | None = None,
        pinned_spki_sha256_b64: str | Iterable[str] | None = None,
        timeout: float = 10.0,
        check_hostname: bool = True,
    ) -> None:
        self.base_url = _validate_https_url(base_url)
        self.ws_base_url = https_to_wss_url(self.base_url)
        self.pinned_sha256 = _normalize_pin_collection(
            pinned_sha256,
            normalizer=normalize_sha256_fingerprint,
        )
        self.ca_cert_path = Path(ca_cert_path) if ca_cert_path is not None else None
        self.pinned_spki_sha256_b64 = _normalize_pin_collection(
            pinned_spki_sha256_b64,
            normalizer=lambda s: str(s).strip(),
        )
        self.check_hostname = bool(check_hostname)
        self.ssl_context = build_pinned_ssl_context(
            self.pinned_sha256,
            ca_cert_path=self.ca_cert_path,
            pinned_spki_sha256_b64=self.pinned_spki_sha256_b64 or None,
            check_hostname=self.check_hostname,
        )
        self._client = create_pinned_httpx_client(
            self.base_url,
            self.ssl_context,
            timeout=timeout,
        )

    def __enter__(self) -> PinnedTransport:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def close(self) -> None:
        self._client.close()

    def request(self, method: str, path: str, **kwargs: Any) -> httpx.Response:
        """Gửi request HTTPS; ném thẳng CertificatePinningError nếu sai pin hoặc TLS < 1.2."""
        try:
            return self._client.request(method, path, **kwargs)
        except Exception as exc:
            pin_err = extract_pinning_error(exc)
            if pin_err is not None:
                raise pin_err from exc
            raise

    def get(self, path: str, **kwargs: Any) -> httpx.Response:
        return self.request("GET", path, **kwargs)

    def post(self, path: str, **kwargs: Any) -> httpx.Response:
        return self.request("POST", path, **kwargs)

    def verify_connection(self, timeout: float = 5.0) -> dict[str, Any]:
        return verify_tls_endpoint(
            self.base_url,
            self.pinned_sha256,
            ca_cert_path=self.ca_cert_path,
            pinned_spki_sha256_b64=self.pinned_spki_sha256_b64 or None,
            timeout=timeout,
            check_hostname=self.check_hostname,
        )

    def open_websocket(
        self,
        path: str,
        *,
        headers: Mapping[str, str] | None = None,
        open_timeout: float = 10.0,
    ) -> Any:
        normalized_path = path if path.startswith("/") else f"/{path}"
        return connect_pinned_websocket(
            f"{self.ws_base_url}{normalized_path}",
            self.ssl_context,
            headers=headers,
            open_timeout=open_timeout,
        )


# --- [N2.2] Ghép đôi 8 ký tự, Refresh Token 15m, Heartbeat 60s & Policy HMAC ---


class SyncAuthError(RuntimeError):
    """Ném ra khi OGK-Agent chưa ghép đôi hoặc thiếu thông tin xác thực thiết bị."""


class DeviceRevokedError(SyncAuthError):
    """Ném ra khi thiết bị đã bị phụ huynh thu hồi hoặc refresh token không còn hợp lệ."""


def build_device_fingerprint() -> str:
    """Sinh mã định danh ổn định của thiết bị (32 ký tự hex từ SHA-256)."""
    raw = "|".join(
        [
            platform.node().strip().lower(),
            f"{uuid.getnode():012x}",
            platform.system().strip().lower(),
            platform.machine().strip().lower(),
        ]
    )
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


def parse_iso_utc(raw: str | datetime | None) -> datetime | None:
    """Chuyển đổi chuỗi ISO timestamp (hoặc datetime) sang datetime UTC."""
    if raw is None:
        return None
    if isinstance(raw, datetime):
        dt = raw
    else:
        text = str(raw).strip()
        if not text:
            return None
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        try:
            dt = datetime.fromisoformat(text)
        except ValueError:
            return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


class SyncClient:
    """Client đồng bộ HTTPS/WSS giữa OGK-Agent và OGK-Server."""

    def __init__(
        self,
        transport: PinnedTransport,
        store: LocalStore,
        *,
        policy_hmac_secret: str = "",
        require_policy_hmac: bool = True,
        offline_monitor: OfflineExpiryMonitor | None = None,
        on_policy_updated: Callable[[dict[str, Any]], None] | None = None,
        on_server_time: Callable[[datetime, int | None], None] | None = None,
    ) -> None:
        self.transport = transport
        self.store = store
        self.policy_hmac_secret = str(policy_hmac_secret or "")
        self.require_policy_hmac = bool(require_policy_hmac)
        self.offline_monitor = offline_monitor
        self.on_policy_updated = on_policy_updated
        self.on_server_time = on_server_time

        self._auth_lock = threading.RLock()
        self._access_token_expires_mono: float | None = None
        self.revoked = False

    def __enter__(self) -> SyncClient:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def close(self) -> None:
        self.transport.close()

    def _mark_server_contact(self, server_time: datetime | None = None) -> None:
        if self.offline_monitor is not None:
            self.offline_monitor.mark_online(server_time)
        else:
            self.store.record_server_contact(server_time)

    def _require_credentials(self) -> dict[str, Any]:
        creds = self.store.load_credentials()
        if not creds or not creds.get("device_id"):
            raise SyncAuthError("Thiết bị chưa được ghép đôi với OGK-Server.")
        return creds

    def enroll(
        self,
        code: str,
        *,
        device_fingerprint: str | None = None,
        device_name: str = "Windows PC",
        os_info: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Ghép đôi thiết bị bằng mã 8 ký tự và lưu token mã hóa DPAPI vào LocalStore."""
        clean_code = str(code or "").strip().upper()
        if len(clean_code) < 8:
            raise ValueError("Mã ghép đôi phải dài tối thiểu 8 ký tự.")
        fp = (device_fingerprint or build_device_fingerprint()).strip()

        payload: dict[str, Any] = {
            "code": clean_code,
            "device_fingerprint": fp,
            "device_name": (device_name or "Windows PC").strip(),
        }
        if os_info is not None:
            payload["os_info"] = os_info

        resp = self.transport.post("/enroll", json=payload)
        resp.raise_for_status()
        data = resp.json()

        expires_in = int(data.get("expires_in", 900))
        self.store.save_credentials(
            device_id=str(data["device_id"]),
            child_id=int(data["child_id"]),
            access_token=str(data["access_token"]),
            refresh_token=str(data["refresh_token"]),
            device_fingerprint=fp,
        )
        with self._auth_lock:
            self._access_token_expires_mono = time.monotonic() + max(60, expires_in)
            self.revoked = False
        self._mark_server_contact()
        return data

    def refresh_access_token(self, failed_access_token: str | None = None) -> dict[str, Any]:
        """Đổi refresh token lấy access token mới và xoay vòng refresh token (chống double-rotate)."""
        with self._auth_lock:
            creds = self._require_credentials()
            current_access = str(creds.get("access_token") or "")
            if failed_access_token is not None and current_access and current_access != failed_access_token:
                return {
                    "device_id": creds["device_id"],
                    "access_token": current_access,
                    "refresh_token": creds["refresh_token"],
                    "rotated_by_peer": True,
                }

            refresh_token = str(creds.get("refresh_token") or "")
            if not refresh_token:
                raise SyncAuthError("Thiếu refresh token trong LocalStore.")

            resp = self.transport.post(
                "/enroll/refresh",
                json={
                    "device_id": creds["device_id"],
                    "refresh_token": refresh_token,
                },
            )
            if resp.status_code == 401:
                self.revoked = True
                raise DeviceRevokedError(
                    "Refresh token không hợp lệ hoặc thiết bị đã bị phụ huynh thu hồi."
                )
            resp.raise_for_status()
            data = resp.json()

            new_access = str(data["access_token"])
            new_refresh = str(data["refresh_token"])
            expires_in = int(data.get("expires_in", 900))
            self.store.update_tokens(new_access, new_refresh)
            self._access_token_expires_mono = time.monotonic() + max(60, expires_in)
            self.revoked = False
            return data

    def _authed_request(self, method: str, path: str, **kwargs: Any) -> httpx.Response:
        """Gửi HTTPS request có Bearer access token; tự refresh 1 lần khi sắp hết hạn hoặc gặp 401."""
        creds = self._require_credentials()
        if (
            self._access_token_expires_mono is not None
            and (self._access_token_expires_mono - time.monotonic()) < 60.0
        ):
            self.refresh_access_token()
            creds = self._require_credentials()

        used_token = str(creds.get("access_token") or "")
        headers = dict(kwargs.pop("headers", None) or {})
        headers["Authorization"] = f"Bearer {used_token}"

        resp = self.transport.request(method, path, headers=headers, **kwargs)
        if resp.status_code == 401:
            self.refresh_access_token(failed_access_token=used_token)
            creds = self._require_credentials()
            headers["Authorization"] = f"Bearer {creds['access_token']}"
            resp = self.transport.request(method, path, headers=headers, **kwargs)
        return resp

    def fetch_policy(self) -> dict[str, Any]:
        """Tải chính sách active từ GET /policy và xác minh chặt HMAC-SHA256 trước khi lưu."""
        creds = self._require_credentials()
        resp = self._authed_request("GET", "/policy")
        resp.raise_for_status()
        data = resp.json()

        policy_id = data.get("id")
        child_id = int(data["child_id"])
        version = int(data["version"])
        rules = data.get("rules")
        hmac_sig = str(data.get("hmac_signature") or "").strip().lower()

        if child_id != int(creds["child_id"]):
            raise PolicyIntegrityError(
                f"child_id trong policy ({child_id}) không khớp thiết bị ({creds['child_id']})."
            )
        if not isinstance(rules, dict):
            raise PolicyIntegrityError("Nội dung rules trong policy không phải JSON object.")

        if self.require_policy_hmac:
            if not self.policy_hmac_secret:
                raise PolicyIntegrityError(
                    "Chưa cấu hình POLICY_HMAC_SECRET để xác minh chữ ký chính sách."
                )
            if not verify_policy_hmac(
                child_id=child_id,
                version=version,
                rules=rules,
                signature=hmac_sig,
                secret=self.policy_hmac_secret,
            ):
                raise PolicyIntegrityError(
                    f"Chữ ký HMAC-SHA256 của policy version {version} không hợp lệ — từ chối áp dụng (F4)."
                )

        saved = self.store.save_policy(
            child_id=child_id,
            version=version,
            rules=rules,
            hmac_signature=hmac_sig,
            policy_id=policy_id,
            hmac_secret=self.policy_hmac_secret or None,
            require_hmac=self.require_policy_hmac,
        )
        if not saved:
            raise PolicyIntegrityError("Không thể lưu chính sách do lỗi xác minh toàn vẹn HMAC-SHA256.")

        policy_record = self.store.load_policy(
            hmac_secret=self.policy_hmac_secret or None,
            strict=self.require_policy_hmac,
        )
        if policy_record is None:
            raise PolicyIntegrityError("Không đọc lại được chính sách vừa lưu.")

        if self.on_policy_updated is not None:
            self.on_policy_updated(policy_record)
        return policy_record

    def sync_domain_categories(self, page_size: int = 500) -> int:
        """Đồng bộ toàn bộ bảng phân loại 6 nhóm tên miền, cờ NT6 và DoH về LocalStore."""
        size = max(1, min(500, int(page_size)))
        page = 1
        all_items: list[dict[str, Any]] = []
        while True:
            resp = self._authed_request(
                "GET",
                "/policy/device/domain-categories",
                params={"page": page, "page_size": size},
            )
            resp.raise_for_status()
            data = resp.json()
            items = data.get("items") or []
            if not isinstance(items, list):
                break
            all_items.extend(items)
            total = int(data.get("total", len(all_items)))
            if len(all_items) >= total or not items:
                break
            page += 1
        return self.store.replace_domain_categories(all_items)

    def send_heartbeat(
        self,
        *,
        status: str = "online",
        quota_used_sec: int = 0,
        tray_ui_alive: bool = True,
        auto_sync_policy: bool = True,
    ) -> dict[str, Any]:
        """Gửi nhịp tim POST /heartbeat (chu kỳ 60s), đồng bộ giờ server và tải policy mới nếu lệch version."""
        cached_policy = self.store.load_policy(
            hmac_secret=self.policy_hmac_secret or None,
            strict=False,
        )
        current_version = int(cached_policy["version"]) if cached_policy else 0

        payload = {
            "status": status,
            "quota_used_sec": max(0, min(86400, int(quota_used_sec))),
            "policy_version": current_version,
            "tray_ui_alive": bool(tray_ui_alive),
            "client_time": datetime.now(timezone.utc).isoformat(),
        }
        resp = self._authed_request("POST", "/heartbeat", json=payload)
        resp.raise_for_status()
        data = dict(resp.json())

        server_time = parse_iso_utc(data.get("server_time"))
        self._mark_server_contact(server_time)
        if server_time is not None and self.on_server_time is not None:
            self.on_server_time(server_time, data.get("clock_skew_sec"))

        if auto_sync_policy and (data.get("policy_outdated") or cached_policy is None):
            data["synced_policy"] = self.fetch_policy()

        return data
