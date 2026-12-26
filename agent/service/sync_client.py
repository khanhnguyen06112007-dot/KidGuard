"""[N2.1] Client HTTPS/WSS dùng TLS 1.2+ và Certificate Pinning cho OGK-Agent.

Cơ chế bảo mật:
- Bắt buộc giao thức ``https://`` cho REST và ``wss://`` cho WebSocket (từ chối plaintext).
- Ép phiên bản giao thức tối thiểu ``TLS 1.2`` (``ssl.TLSVersion.TLSv1_2``).
- Xác minh mã băm ``SHA-256`` của chứng chỉ máy chủ (và tùy chọn SPKI pin SHA-256 base64)
  **ngay trong bước bắt tay TLS** thông qua ``PinnedSSLContext`` / ``PinnedSSLSocket`` /
  ``PinnedSSLObject`` trước khi bất kỳ byte HTTP hoặc Bearer token nào được gửi đi.
- Nếu fingerprint không khớp, kết nối bị từ chối ngay với ``CertificatePinningError``.
- Tắt đọc proxy từ biến môi trường (``trust_env=False``, ``proxy=None``) để tránh nhiễu
  đường truyền TLS nội bộ.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import socket
import ssl
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx
import websockets
from cryptography import x509
from cryptography.hazmat.primitives import serialization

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
