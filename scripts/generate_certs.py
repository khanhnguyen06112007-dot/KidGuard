"""Sinh CA tự ký, chứng chỉ TLS 1.2+ cho môi trường phòng lab và SHA-256 fingerprint."""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import hashlib
import ipaddress
import json
from pathlib import Path
from typing import Iterable

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

DEFAULT_SAN_DNS: tuple[str, ...] = ("localhost", "kidguard.local")
DEFAULT_SAN_IPS: tuple[str, ...] = ("127.0.0.1", "::1")


def _format_colon_hex(hex_digest: str) -> str:
    upper = hex_digest.upper()
    return ":".join(upper[i : i + 2] for i in range(0, len(upper), 2))


def _dedupe(items: Iterable[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for raw in items:
        item = raw.strip()
        if item and item not in seen:
            seen.add(item)
            result.append(item)
    return result


def compute_cert_sha256(cert_path: Path) -> str:
    """Đọc chứng chỉ PEM và trả về SHA-256 hex (chữ thường, không dấu ':') của DER bytes."""
    cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
    return cert.fingerprint(hashes.SHA256()).hex().lower()


def _compute_spki_sha256_b64(cert: x509.Certificate) -> str:
    spki_der = cert.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return base64.b64encode(hashlib.sha256(spki_der).digest()).decode("ascii")


def _extract_san_lists(cert: x509.Certificate) -> tuple[list[str], list[str]]:
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        return [], []
    dns_list = list(san.get_values_for_type(x509.DNSName))
    ip_list = [str(ip) for ip in san.get_values_for_type(x509.IPAddress)]
    return dns_list, ip_list


def _build_metadata_from_certs(ca_cert_path: Path, server_cert_path: Path) -> dict:
    ca_cert = x509.load_pem_x509_certificate(ca_cert_path.read_bytes())
    server_cert = x509.load_pem_x509_certificate(server_cert_path.read_bytes())
    ca_sha = ca_cert.fingerprint(hashes.SHA256()).hex().lower()
    server_sha = server_cert.fingerprint(hashes.SHA256()).hex().lower()
    san_dns, san_ips = _extract_san_lists(server_cert)
    return {
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "valid_from": server_cert.not_valid_before_utc.isoformat(),
        "valid_until": server_cert.not_valid_after_utc.isoformat(),
        "ca_cert_sha256": ca_sha,
        "ca_cert_sha256_colon": _format_colon_hex(ca_sha),
        "server_cert_sha256": server_sha,
        "server_cert_sha256_colon": _format_colon_hex(server_sha),
        "server_spki_sha256_b64": _compute_spki_sha256_b64(server_cert),
        "san_dns": san_dns,
        "san_ips": san_ips,
    }


def _generate_root_ca(
    now: dt.datetime, days: int
) -> tuple[rsa.RSAPrivateKey, x509.Certificate]:
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "VN"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "OpenGuard Kids HCMUS"),
            x509.NameAttribute(NameOID.COMMON_NAME, "KidGuard Lab Root CA"),
        ]
    )
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=days))
        .add_extension(
            x509.BasicConstraints(ca=True, path_length=0),
            critical=True,
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()),
            critical=False,
        )
        .sign(private_key=ca_key, algorithm=hashes.SHA256())
    )
    return ca_key, ca_cert


def _generate_server_cert(
    ca_key: rsa.RSAPrivateKey,
    ca_cert: x509.Certificate,
    san_dns: list[str],
    san_ips: list[str],
    now: dt.datetime,
    days: int,
) -> tuple[rsa.RSAPrivateKey, x509.Certificate]:
    server_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "VN"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "OpenGuard Kids HCMUS"),
            x509.NameAttribute(NameOID.COMMON_NAME, "localhost"),
        ]
    )

    san_entries: list[x509.GeneralName] = [x509.DNSName(name) for name in san_dns]
    for ip_str in san_ips:
        san_entries.append(x509.IPAddress(ipaddress.ip_address(ip_str)))

    server_cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_cert.subject)
        .public_key(server_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=days))
        .add_extension(
            x509.BasicConstraints(ca=False, path_length=None),
            critical=True,
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False,
        )
        .add_extension(
            x509.SubjectAlternativeName(san_entries),
            critical=False,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(server_key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
            critical=False,
        )
        .sign(private_key=ca_key, algorithm=hashes.SHA256())
    )
    return server_key, server_cert


def generate_lab_certs(
    out_dir: Path,
    extra_dns: list[str] | None = None,
    extra_ips: list[str] | None = None,
    days: int = 365,
    force: bool = False,
) -> dict:
    """Sinh Root CA, Server Certificate TLS 1.2+ và pinning.json trong out_dir.

    Nếu các tệp chứng chỉ đã tồn tại và force=False, giữ nguyên để tránh làm lệch
    SHA-256 fingerprint đang ghim trên Agent.
    """
    out_dir.mkdir(parents=True, exist_ok=True)
    ca_key_path = out_dir / "ca.key"
    ca_cert_path = out_dir / "ca.crt"
    server_key_path = out_dir / "server.key"
    server_cert_path = out_dir / "server.crt"
    pinning_path = out_dir / "pinning.json"

    all_exist = all(
        path.exists()
        for path in (ca_key_path, ca_cert_path, server_key_path, server_cert_path)
    )
    if all_exist and not force:
        if pinning_path.exists():
            return json.loads(pinning_path.read_text(encoding="utf-8"))
        metadata = _build_metadata_from_certs(ca_cert_path, server_cert_path)
        pinning_path.write_text(
            json.dumps(metadata, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        return metadata

    san_dns = _dedupe([*DEFAULT_SAN_DNS, *(extra_dns or [])])
    san_ips = _dedupe([*DEFAULT_SAN_IPS, *(extra_ips or [])])
    now = dt.datetime.now(dt.timezone.utc)

    ca_key, ca_cert = _generate_root_ca(now=now, days=days)
    server_key, server_cert = _generate_server_cert(
        ca_key=ca_key,
        ca_cert=ca_cert,
        san_dns=san_dns,
        san_ips=san_ips,
        now=now,
        days=days,
    )

    ca_key_path.write_bytes(
        ca_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    ca_cert_path.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))

    server_key_path.write_bytes(
        server_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    server_cert_path.write_bytes(server_cert.public_bytes(serialization.Encoding.PEM))

    metadata = _build_metadata_from_certs(ca_cert_path, server_cert_path)
    pinning_path.write_text(
        json.dumps(metadata, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return metadata


def main() -> None:
    repo_root = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(
        description="Sinh CA tự ký, chứng chỉ TLS 1.2+ cho phòng lab KidGuard và xuất SHA-256 fingerprint."
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=repo_root / "certs",
        help="Thư mục lưu chứng chỉ (mặc định: <repo>/certs)",
    )
    parser.add_argument(
        "--dns",
        action="append",
        default=[],
        help="Thêm tên miền vào SAN (có thể truyền nhiều lần)",
    )
    parser.add_argument(
        "--ip",
        action="append",
        default=[],
        help="Thêm địa chỉ IP LAN/VPS vào SAN (có thể truyền nhiều lần)",
    )
    parser.add_argument(
        "--days",
        type=int,
        default=365,
        help="Số ngày hiệu lực của chứng chỉ (mặc định: 365)",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Ghi đè nếu chứng chỉ đã tồn tại",
    )
    args = parser.parse_args()

    out_dir: Path = args.out_dir
    existed_before = all(
        (out_dir / name).exists()
        for name in ("ca.key", "ca.crt", "server.key", "server.crt")
    )

    metadata = generate_lab_certs(
        out_dir=out_dir,
        extra_dns=args.dns,
        extra_ips=args.ip,
        days=args.days,
        force=args.force,
    )

    if existed_before and not args.force:
        print(f"Chứng chỉ đã tồn tại tại: {out_dir} (giữ nguyên; dùng --force để tạo lại)")
    else:
        print(f"Đã sinh chứng chỉ TLS 1.2+ tại: {out_dir}")
        print(f"  - Root CA cert : {out_dir / 'ca.crt'}")
        print(f"  - Root CA key  : {out_dir / 'ca.key'}")
        print(f"  - Server cert  : {out_dir / 'server.crt'}")
        print(f"  - Server key   : {out_dir / 'server.key'}")
        print(f"  - Pinning info : {out_dir / 'pinning.json'}")

    print(f"SAN DNS : {', '.join(metadata['san_dns'])}")
    print(f"SAN IPs : {', '.join(metadata['san_ips'])}")
    print(f"Hiệu lực: {metadata['valid_from']} -> {metadata['valid_until']}")
    print(f"TLS_SERVER_CERT_SHA256={metadata['server_cert_sha256']}")


if __name__ == "__main__":
    main()
