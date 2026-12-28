"""[N5.1–N5.3] F2: DNS Proxy cục bộ (127.0.0.1:53), SafeSearch, log NT2 & thông báo NT4.

- [N5.1] DomainPolicyEngine (NT6 bất biến -> DoH -> blocked_domains -> allowed_domains -> 6 nhóm).
- [N5.2] Cưỡng chế SafeSearch bằng bản ghi DNS CNAME và trả NOERROR rỗng cho HTTPS RR (65).
- [N5.3] Ghi sự kiện `domain_query`/`blocked_domain` chỉ lưu tên miền cấp hai (NT2),
  và gửi thông báo giải thích minh bạch kèm lý do + ai đặt luật khi chặn web (NT4).
"""

from __future__ import annotations

import json
import logging
import socket
import socketserver
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from dnslib import A, AAAA, CNAME, QTYPE, RCODE, RR, DNSRecord

from agent.service.local_store import LocalStore
from shared.constants import (
    DEFAULT_BLOCKED_CATEGORIES_6_11,
    SAFESEARCH_REWRITES,
    default_policy_rules,
    extract_second_level_domain,
    is_nt6_exempt_domain,
)

logger = logging.getLogger(__name__)

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CATEGORIES_JSON = REPO_ROOT / "data" / "domain_categories.json"

EXTENDED_SAFESEARCH_REWRITES: dict[str, str] = {
    **SAFESEARCH_REWRITES,
    "google.com.vn": "forcesafesearch.google.com",
    "www.google.com.vn": "forcesafesearch.google.com",
    "www.duckduckgo.com": "safe.duckduckgo.com",
    "youtube.com": "restrict.youtube.com",
    "m.youtube.com": "restrict.youtube.com",
    "youtubei.googleapis.com": "restrict.youtube.com",
    "youtube.googleapis.com": "restrict.youtube.com",
}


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

            # 5.5) Cưỡng chế SafeSearch cho công cụ tìm kiếm / YouTube
            if self._enforce_safesearch and clean in EXTENDED_SAFESEARCH_REWRITES:
                target = EXTENDED_SAFESEARCH_REWRITES[clean]
                return DomainDecision(
                    domain=clean,
                    second_level_domain=sld,
                    action="safesearch",
                    category=category,
                    reason=f"Áp dụng SafeSearch bắt buộc ({clean} -> {target}).",
                    rule_author=rule_author,
                    safesearch_target=target,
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
        store: LocalStore | None = None,
        policy_id: int | None = None,
        on_notification: Callable[[dict[str, Any]], None] | None = None,
        query_log_dedupe_sec: float = 30.0,
        block_notify_dedupe_sec: float = 30.0,
    ) -> None:
        self.engine = engine
        self.host = host
        self.port = int(port)
        self.upstream_dns = upstream_dns
        self._upstream_resolver = upstream_resolver or (
            lambda raw: _default_udp_forward(raw, self.upstream_dns)
        )
        self.store = store
        self.policy_id = policy_id
        self._on_notification = on_notification
        self._query_log_dedupe_sec = max(0.0, float(query_log_dedupe_sec))
        self._block_notify_dedupe_sec = max(0.0, float(block_notify_dedupe_sec))
        self._log_lock = threading.RLock()
        self._last_query_logged: dict[str, float] = {}
        self._last_block_notified: dict[str, float] = {}
        self._server: _ThreadedUDPServer | None = None
        self._thread: threading.Thread | None = None

    def set_policy_id(self, policy_id: int | None) -> None:
        self.policy_id = policy_id

    def _record_decision(self, decision: DomainDecision) -> None:
        """Ghi sự kiện tên miền cấp hai (NT2) và gửi thông báo giải thích khi chặn (NT4)."""
        clean_domain = _normalize_domain(decision.domain)
        if not clean_domain or "." not in clean_domain:
            return
        try:
            sld = extract_second_level_domain(clean_domain)
        except ValueError:
            return

        now_mono = time.monotonic()
        if decision.action == "block":
            with self._log_lock:
                last_n = self._last_block_notified.get(sld, -9999.0)
                should_notify = (now_mono - last_n) >= self._block_notify_dedupe_sec
                if should_notify:
                    self._last_block_notified[sld] = now_mono

            if self.store is not None:
                try:
                    self.store.enqueue_event(
                        event_type="blocked_domain",
                        subject=sld,
                        duration_sec=0,
                        policy_id=self.policy_id,
                    )
                except Exception as exc:
                    logger.warning("Không ghi được sự kiện blocked_domain/%s: %s", sld, exc)

            if should_notify and self._on_notification is not None:
                try:
                    self._on_notification(
                        {
                            "type": "blocked_domain",
                            "domain": clean_domain,
                            "second_level_domain": sld,
                            "subject": sld,
                            "category": decision.category,
                            "reason": decision.reason,
                            "rule_author": decision.rule_author,
                            "is_doh_endpoint": decision.is_doh_endpoint,
                            "ts": datetime.now(timezone.utc).isoformat(),
                        }
                    )
                except Exception as exc:
                    logger.warning("Callback thông báo chặn web lỗi: %s", exc)
            return

        # allow / safesearch -> ghi domain_query (chỉ tên miền cấp hai, có dedupe)
        with self._log_lock:
            last_q = self._last_query_logged.get(sld, -9999.0)
            if (now_mono - last_q) < self._query_log_dedupe_sec:
                return
            self._last_query_logged[sld] = now_mono

        if self.store is not None:
            try:
                self.store.enqueue_event(
                    event_type="domain_query",
                    subject=sld,
                    duration_sec=0,
                    policy_id=self.policy_id,
                )
            except Exception as exc:
                logger.warning("Không ghi được sự kiện domain_query/%s: %s", sld, exc)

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

    def _build_safesearch_reply(self, request: DNSRecord, target: str) -> bytes:
        reply = request.reply()
        qname = request.q.qname
        qtype = request.q.qtype
        # Trả NOERROR rỗng cho HTTPS (65) / SVCB (64) ngăn trình duyệt né SafeSearch qua ECH
        if qtype in (64, 65):
            reply.header.rcode = RCODE.NOERROR
            return reply.pack()
        target_fqdn = target if target.endswith(".") else f"{target}."
        reply.add_answer(RR(qname, QTYPE.CNAME, rdata=CNAME(target_fqdn), ttl=300))
        if qtype == QTYPE.A:
            try:
                sub_query = DNSRecord.question(target, "A").pack()
                sub_raw = self._upstream_resolver(sub_query)
                sub_reply = DNSRecord.parse(sub_raw)
                for rr in sub_reply.rr:
                    if rr.rtype == QTYPE.A:
                        reply.add_answer(rr)
            except Exception as exc:
                logger.debug("Không phân giải kèm A record cho SafeSearch %s: %s", target, exc)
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
        self._record_decision(decision)

        if decision.action == "block":
            return self._build_block_reply(request), decision

        if decision.action == "safesearch" and decision.safesearch_target:
            return self._build_safesearch_reply(request, decision.safesearch_target), decision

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


def probe_local_dns(
    host: str = "127.0.0.1",
    port: int = 53,
    qname: str = "www.google.com",
    *,
    timeout: float = 2.0,
    retries: int = 5,
    retry_delay: float = 0.4,
) -> dict[str, Any]:
    """Kiểm tra DNS Proxy cục bộ đang phản hồi hợp lệ (có A record) trước khi đổi DNS hệ thống."""
    last_error = "no_response"
    query_bytes = DNSRecord.question(qname, "A").pack()
    for attempt in range(max(1, int(retries))):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.settimeout(timeout)
                sock.sendto(query_bytes, (host, int(port)))
                raw, _ = sock.recvfrom(4096)
            reply = DNSRecord.parse(raw)
            answers = [str(rr.rdata) for rr in reply.rr]
            has_a = any(rr.rtype == QTYPE.A for rr in reply.rr)
            if reply.header.rcode == RCODE.NOERROR and has_a:
                return {
                    "ok": True,
                    "qname": qname,
                    "answers": answers,
                    "attempts": attempt + 1,
                }
            last_error = f"rcode={RCODE[reply.header.rcode]}, answers={answers}"
        except Exception as exc:
            last_error = str(exc)
        if attempt + 1 < retries:
            time.sleep(retry_delay)
    return {"ok": False, "qname": qname, "error": last_error}


def _run_powershell(script: str, timeout: float = 15.0) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [
            "powershell.exe",
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            script,
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        check=False,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )


def enable_windows_loopback_dns(interface_alias: str | None = None) -> dict[str, Any]:
    """Trỏ DNS IPv4 của card mạng đang có Internet về 127.0.0.1 và xóa DNS cache."""
    if sys.platform != "win32":
        return {"ok": False, "reason": "not_windows"}

    if interface_alias:
        safe_alias = interface_alias.replace("'", "''")
        ps = (
            f"$ifs = @('{safe_alias}'); "
            "foreach ($a in $ifs) { Set-DnsClientServerAddress -InterfaceAlias $a -ServerAddresses 127.0.0.1 }; "
            "Clear-DnsClientCache -ErrorAction SilentlyContinue; "
            "$ifs -join ','"
        )
    else:
        ps = (
            "$ifs = @(Get-NetIPConfiguration -ErrorAction SilentlyContinue "
            "| Where-Object { $_.IPv4DefaultGateway -ne $null } "
            "| Select-Object -ExpandProperty InterfaceAlias -Unique); "
            "foreach ($a in $ifs) { Set-DnsClientServerAddress -InterfaceAlias $a -ServerAddresses 127.0.0.1 }; "
            "Clear-DnsClientCache -ErrorAction SilentlyContinue; "
            "$ifs -join ','"
        )
    try:
        proc = _run_powershell(ps)
        aliases = [a.strip() for a in proc.stdout.strip().split(",") if a.strip()]
        if proc.returncode == 0 and aliases:
            return {"ok": True, "interfaces": aliases}
        return {
            "ok": False,
            "interfaces": aliases,
            "error": (proc.stderr or proc.stdout or "Không tìm thấy card mạng đang có Internet.").strip(),
        }
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


def restore_windows_loopback_dns() -> dict[str, Any]:
    """Khôi phục DNS tự động (DHCP) cho mọi card mạng đang trỏ về 127.0.0.1 và xóa DNS cache."""
    if sys.platform != "win32":
        return {"ok": True, "reason": "not_windows", "restored_interfaces": []}

    ps = (
        "$ifs = @(Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue "
        "| Where-Object { $_.ServerAddresses -contains '127.0.0.1' } "
        "| Select-Object -ExpandProperty InterfaceIndex -Unique); "
        "foreach ($idx in $ifs) { "
        "Set-DnsClientServerAddress -InterfaceIndex $idx -ResetServerAddresses -ErrorAction SilentlyContinue "
        "}; "
        "Clear-DnsClientCache -ErrorAction SilentlyContinue; "
        "$ifs -join ','"
    )
    try:
        proc = _run_powershell(ps)
        restored = [i.strip() for i in proc.stdout.strip().split(",") if i.strip()]
        return {
            "ok": proc.returncode == 0,
            "restored_interfaces": restored,
            "error": proc.stderr.strip() if proc.returncode != 0 else "",
        }
    except Exception as exc:
        return {"ok": False, "restored_interfaces": [], "error": str(exc)}
