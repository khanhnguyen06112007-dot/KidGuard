"""[N5.1] F2: DNS Proxy cục bộ (127.0.0.1:53), lọc subdomain, 6 nhóm, DoH & NT6.

Thứ tự ưu tiên bất biến trong `DomainPolicyEngine.evaluate()`:
1. Miễn chặn vĩnh viễn NT6 (Tổng đài 111, cổng trường học, cứu hộ & cờ `is_nt6_exempt`).
2. Chặn điểm cuối DoH (`block_doh_endpoints=True`, khớp cả subdomain).
3. Danh sách `blocked_domains` (khớp chính xác và mọi subdomain).
4. Danh sách `allowed_domains` (khớp chính xác và mọi subdomain).
5. Phân loại 6 nhóm tên miền (mặc định trẻ 6-11 tuổi chặn `social`, `age_inappropriate`).
6. Còn lại: cho phép chuyển tiếp lên upstream DNS.
"""

from __future__ import annotations

import json
import logging
import socket
import socketserver
import threading
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from dnslib import A, AAAA, QTYPE, RCODE, RR, DNSRecord

from shared.constants import (
    DEFAULT_BLOCKED_CATEGORIES_6_11,
    default_policy_rules,
    extract_second_level_domain,
    is_nt6_exempt_domain,
)

logger = logging.getLogger(__name__)

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CATEGORIES_JSON = REPO_ROOT / "data" / "domain_categories.json"


def _normalize_domain(raw: str) -> str:
    return str(raw or "").strip().lower().strip(".")


def _safe_sld(domain: str) -> str:
    try:
        return extract_second_level_domain(domain)
    except ValueError:
        return _normalize_domain(domain)


def load_default_domain_categories(json_path: Path | None = None) -> list[dict[str, Any]]:
    """Nạp bảng phân loại tên miền mặc định từ data/domain_categories.json."""
    path = Path(json_path) if json_path is not None else DEFAULT_CATEGORIES_JSON
    if not path.is_file():
        return []
    data = json.loads(path.read_text(encoding="utf-8"))
    items = data.get("domains") if isinstance(data, dict) else []
    return list(items) if isinstance(items, list) else []


def _suffix_candidates(domain: str) -> list[str]:
    """Sinh danh sách miền cha theo thứ tự từ cụ thể nhất đến gốc (longest-suffix match)."""
    clean = _normalize_domain(domain)
    if not clean:
        return []
    labels = clean.split(".")
    return [".".join(labels[i:]) for i in range(len(labels))]


@dataclass(frozen=True)
class DomainDecision:
    """Kết quả đánh giá chính sách tên miền."""

    domain: str
    second_level_domain: str
    action: str  # "allow" | "block" | "safesearch"
    category: str
    reason: str
    rule_author: str
    is_nt6_exempt: bool = False
    is_doh_endpoint: bool = False
    safesearch_target: str | None = None


class DomainPolicyEngine:
    """Bộ đánh giá chính sách tên miền (NT6, DoH, subdomain, 6 nhóm tuổi)."""

    def __init__(
        self,
        policy_rules: dict[str, Any] | None = None,
        categories: list[dict[str, Any]] | None = None,
    ) -> None:
        self._lock = threading.RLock()
        self._rule_author: str = "Phụ huynh"
        self._blocked_categories: set[str] = set(DEFAULT_BLOCKED_CATEGORIES_6_11)
        self._blocked_domains: set[str] = set()
        self._allowed_domains: set[str] = set()
        self._enforce_safesearch: bool = True
        self._block_doh_endpoints: bool = True
        self._category_map: dict[str, dict[str, Any]] = {}

        initial_cats = (
            categories if categories is not None else load_default_domain_categories()
        )
        self.replace_categories(initial_cats)
        self.update_policy(policy_rules or default_policy_rules())

    def replace_categories(self, items: list[dict[str, Any]]) -> int:
        indexed: dict[str, dict[str, Any]] = {}
        for item in items:
            domain = _normalize_domain(str(item.get("domain") or ""))
            if not domain:
                continue
            indexed[domain] = {
                "domain": domain,
                "category": str(item.get("category") or "uncategorized").strip().lower(),
                "is_nt6_exempt": bool(item.get("is_nt6_exempt")),
                "is_doh_endpoint": bool(item.get("is_doh_endpoint")),
            }
        with self._lock:
            self._category_map = indexed
        return len(indexed)

    def update_policy(self, policy_rules: dict[str, Any]) -> None:
        with self._lock:
            author = str((policy_rules or {}).get("rule_author") or "").strip()
            self._rule_author = author or "Phụ huynh"
            domain_rules = (policy_rules or {}).get("domain_rules") or {}
            self._blocked_categories = {
                str(c).strip().lower()
                for c in (domain_rules.get("blocked_categories") or [])
                if str(c).strip()
            }
            self._blocked_domains = {
                _normalize_domain(d)
                for d in (domain_rules.get("blocked_domains") or [])
                if _normalize_domain(d)
            }
            self._allowed_domains = {
                _normalize_domain(d)
                for d in (domain_rules.get("allowed_domains") or [])
                if _normalize_domain(d)
            }
            self._enforce_safesearch = bool(domain_rules.get("enforce_safesearch", True))
            self._block_doh_endpoints = bool(domain_rules.get("block_doh_endpoints", True))

    def _lookup_entry(self, clean_domain: str) -> dict[str, Any] | None:
        for cand in _suffix_candidates(clean_domain):
            entry = self._category_map.get(cand)
            if entry is not None:
                return entry
        return None

    def _matches_domain_set(self, clean_domain: str, domain_set: set[str]) -> str | None:
        for cand in _suffix_candidates(clean_domain):
            if cand in domain_set:
                return cand
        return None

    def evaluate(self, qname: str) -> DomainDecision:
        """Đánh giá một tên miền theo đúng thứ tự ưu tiên NT6 -> DoH -> luật -> 6 nhóm."""
        clean = _normalize_domain(qname)
        sld = _safe_sld(clean)

        with self._lock:
            rule_author = self._rule_author
            entry = self._lookup_entry(clean)
            category = str(entry["category"]) if entry else "uncategorized"
            entry_nt6 = bool(entry["is_nt6_exempt"]) if entry else False
            entry_doh = bool(entry["is_doh_endpoint"]) if entry else False

            # 1) Miễn chặn vĩnh viễn NT6 (kể cả khi ai đó cố thêm vào blocked_domains)
            if is_nt6_exempt_domain(clean) or entry_nt6:
                return DomainDecision(
                    domain=clean,
                    second_level_domain=sld,
                    action="allow",
                    category=category,
                    reason="Tên miền thuộc danh sách miễn chặn vĩnh viễn NT6 (an toàn/khẩn cấp/giáo dục).",
                    rule_author="Hệ thống (NT6)",
                    is_nt6_exempt=True,
                    is_doh_endpoint=False,
                )

            # 2) Chặn điểm cuối DoH để tránh vượt bộ lọc DNS
            if self._block_doh_endpoints and entry_doh:
                return DomainDecision(
                    domain=clean,
                    second_level_domain=sld,
                    action="block",
                    category=category,
                    reason="Điểm cuối DNS-over-HTTPS (DoH) bị chặn để giữ bộ lọc DNS hoạt động minh bạch.",
                    rule_author=rule_author,
                    is_doh_endpoint=True,
                )

            # 3) blocked_domains (khớp chính xác và mọi subdomain)
            matched_block = self._matches_domain_set(clean, self._blocked_domains)
            if matched_block is not None:
                return DomainDecision(
                    domain=clean,
                    second_level_domain=sld,
                    action="block",
                    category=category,
                    reason=f"Tên miền '{matched_block}' (và tên miền con) nằm trong danh sách bị chặn.",
                    rule_author=rule_author,
                )

            # 4) allowed_domains (khớp chính xác và mọi subdomain)
            matched_allow = self._matches_domain_set(clean, self._allowed_domains)
            if matched_allow is not None:
                return DomainDecision(
                    domain=clean,
                    second_level_domain=sld,
                    action="allow",
                    category=category,
                    reason=f"Tên miền '{matched_allow}' được phụ huynh cho phép.",
                    rule_author=rule_author,
                )

            # 5) Chặn theo 6 nhóm phân loại (mặc định trẻ 6-11 chặn social, age_inappropriate)
            if category in self._blocked_categories:
                return DomainDecision(
                    domain=clean,
                    second_level_domain=sld,
                    action="block",
                    category=category,
                    reason=f"Tên miền thuộc nhóm '{category}' đang bị chặn theo chính sách độ tuổi.",
                    rule_author=rule_author,
                )

            # 6) Cho phép chuyển tiếp upstream
            return DomainDecision(
                domain=clean,
                second_level_domain=sld,
                action="allow",
                category=category,
                reason="",
                rule_author=rule_author,
            )


def _default_udp_forward(raw_query: bytes, upstream_dns: str, timeout: float = 2.5) -> bytes:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.sendto(raw_query, (upstream_dns, 53))
        data, _ = sock.recvfrom(4096)
        return data


class _ThreadedUDPServer(socketserver.ThreadingMixIn, socketserver.UDPServer):
    allow_reuse_address = True
    daemon_threads = True


class LocalDNSProxyServer:
    """Máy chủ UDP DNS Proxy cục bộ lắng nghe mặc định tại 127.0.0.1:53."""

    def __init__(
        self,
        engine: DomainPolicyEngine,
        *,
        host: str = "127.0.0.1",
        port: int = 53,
        upstream_dns: str = "8.8.8.8",
        upstream_resolver: Callable[[bytes], bytes] | None = None,
    ) -> None:
        self.engine = engine
        self.host = host
        self.port = int(port)
        self.upstream_dns = upstream_dns
        self._upstream_resolver = upstream_resolver or (
            lambda raw: _default_udp_forward(raw, self.upstream_dns)
        )
        self._server: _ThreadedUDPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def bound_port(self) -> int:
        if self._server is None:
            return self.port
        return int(self._server.server_address[1])

    def _build_block_reply(self, request: DNSRecord) -> bytes:
        reply = request.reply()
        qname = request.q.qname
        qtype = request.q.qtype
        if qtype == QTYPE.A:
            reply.add_answer(RR(qname, QTYPE.A, rdata=A("0.0.0.0"), ttl=60))
        elif qtype == QTYPE.AAAA:
            reply.add_answer(RR(qname, QTYPE.AAAA, rdata=AAAA("::"), ttl=60))
        elif qtype in (64, 65):  # SVCB / HTTPS RR
            reply.header.rcode = RCODE.NOERROR
        else:
            reply.header.rcode = RCODE.NXDOMAIN
        return reply.pack()

    def handle_dns_packet(self, raw_data: bytes) -> tuple[bytes, DomainDecision | None]:
        try:
            request = DNSRecord.parse(raw_data)
        except Exception:
            return b"", None
        if not request.questions:
            return b"", None

        qname = str(request.q.qname)
        decision = self.engine.evaluate(qname)

        if decision.action == "block":
            return self._build_block_reply(request), decision

        try:
            return self._upstream_resolver(raw_data), decision
        except Exception as exc:
            logger.debug("Upstream DNS lỗi cho %s: %s", qname, exc)
            reply = request.reply()
            reply.header.rcode = RCODE.SERVFAIL
            return reply.pack(), decision

    def start(self) -> None:
        if self._server is not None:
            return
        proxy = self

        class _Handler(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                raw_data, sock = self.request
                response, _decision = proxy.handle_dns_packet(raw_data)
                if response:
                    sock.sendto(response, self.client_address)

        self._server = _ThreadedUDPServer((self.host, self.port), _Handler)
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            name="ogk-dns-proxy",
            daemon=True,
        )
        self._thread.start()

    def stop(self) -> None:
        srv = self._server
        self._server = None
        if srv is not None:
            try:
                srv.shutdown()
            finally:
                srv.server_close()
        thread = self._thread
        self._thread = None
        if thread is not None and thread.is_alive():
            thread.join(timeout=3.0)
