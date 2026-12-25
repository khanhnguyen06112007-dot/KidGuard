"""Hằng số và cấu hình mặc định dùng chung giữa OGK-Server và OGK-Agent."""

# 9 loại sự kiện hợp lệ theo lược đồ bắt buộc F3
EVENT_TYPES: tuple[str, ...] = (
    "app_start",
    "app_stop",
    "domain_query",
    "blocked_app",
    "blocked_domain",
    "quota_warning",
    "locked",
    "unlock_request",
    "override_granted",
)

# 4 lệnh khẩn qua WebSocket / hàng đợi lệnh (độ trễ < 5s)
COMMAND_TYPES: tuple[str, ...] = (
    "lock_now",
    "unlock",
    "add_15m",
    "wipe_local_data",
)

# 3 vai trò phân quyền bắt buộc (F5)
USER_ROLES: tuple[str, ...] = (
    "parent",
    "child-view",
    "admin",
)

# 6 nhóm phân loại tên miền (F2)
DOMAIN_CATEGORIES: tuple[str, ...] = (
    "education",
    "entertainment",
    "social",
    "games",
    "age_inappropriate",
    "uncategorized",
)

# Nhóm mặc định bị chặn cho trẻ 6-11 tuổi
DEFAULT_BLOCKED_CATEGORIES_6_11: tuple[str, ...] = (
    "social",
    "age_inappropriate",
)

# Danh sách tên miền miễn chặn vĩnh viễn theo nguyên tắc NT6
# (Tổng đài quốc gia bảo vệ trẻ em 111, cơ quan giáo dục/cổng trường học, dịch vụ khẩn cấp)
NT6_EXEMPT_DOMAINS: tuple[str, ...] = (
    "tongdai111.vn",
    "111.gov.vn",
    "moet.gov.vn",
    "hcmus.edu.vn",
    "vnuhcm.edu.vn",
    "chinhphu.vn",
    "dichvucong.gov.vn",
    "moh.gov.vn",
    "bocongan.gov.vn",
)

# Ánh xạ DNS cưỡng chế SafeSearch (F2)
SAFESEARCH_REWRITES: dict[str, str] = {
    "www.google.com": "forcesafesearch.google.com",
    "google.com": "forcesafesearch.google.com",
    "www.bing.com": "strict.bing.com",
    "bing.com": "strict.bing.com",
    "duckduckgo.com": "safe.duckduckgo.com",
    "www.youtube.com": "restrict.youtube.com",
}

# Các ngưỡng thời gian mặc định (F1, F3, vòng đời 2.3)
RETENTION_DAYS: int = 90
HEARTBEAT_INTERVAL_SEC: int = 60
GRACE_PERIOD_SEC: int = 60
WARNING_THRESHOLDS_MIN: tuple[int, ...] = (10, 5, 1)
IDLE_THRESHOLD_SEC: int = 300


def is_nt6_exempt_domain(domain: str) -> bool:
    """Kiểm tra tên miền (hoặc tên miền con) có nằm trong danh sách miễn chặn NT6 hay không."""
    clean = (domain or "").strip().lower().lstrip(".").rstrip(".")
    if not clean:
        return False
    return any(
        clean == exempt or clean.endswith(f".{exempt}")
        for exempt in NT6_EXEMPT_DOMAINS
    )


def make_default_weekly_schedule() -> list[list[int]]:
    """Ma trận lịch tuần 7x48 (mỗi ô 30 phút): mặc định cho phép 07:00-21:00 (slot 14..41)."""
    day_row = [1 if 14 <= slot <= 41 else 0 for slot in range(48)]
    return [list(day_row) for _ in range(7)]


def default_policy_rules(age_group: str = "6-11") -> dict:
    """Tạo bộ quy tắc chính sách mặc định theo nhóm độ tuổi (F1, F2, NT4, NT6)."""
    blocked_cats = (
        list(DEFAULT_BLOCKED_CATEGORIES_6_11)
        if age_group == "6-11"
        else ["age_inappropriate"]
    )
    return {
        "weekday_quota_minutes": 90,
        "weekend_quota_minutes": 120,
        "weekly_schedule": make_default_weekly_schedule(),
        "app_rules": {
            "mode": "blocklist",
            "blocked_apps": [],
            "allowed_apps": [],
            "app_group_budgets": [],
        },
        "domain_rules": {
            "age_group": age_group,
            "blocked_categories": blocked_cats,
            "blocked_domains": [],
            "allowed_domains": [],
            "enforce_safesearch": True,
            "block_doh_endpoints": True,
        },
        "grace_period_sec": GRACE_PERIOD_SEC,
        "idle_threshold_sec": IDLE_THRESHOLD_SEC,
        "warning_thresholds_min": list(WARNING_THRESHOLDS_MIN),
        "expire_mode": "fail-closed",
        "expire_days": 3,
        "rule_author": "Phụ huynh",
    }


def canonicalize_policy_payload(child_id: int, version: int, rules: dict) -> str:
    """Tuần tự hóa JSON chuẩn hóa để Server và Agent ký/xác minh HMAC-SHA256 khớp nhau."""
    import json

    payload = {
        "child_id": int(child_id),
        "version": int(version),
        "rules": rules,
    }
    return json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


# Các hậu tố công cộng 2 phần phổ biến để trích đúng tên miền cấp hai (eTLD+1 — NT2)
MULTI_PART_PUBLIC_SUFFIXES: frozenset[str] = frozenset(
    {
        "edu.vn",
        "gov.vn",
        "com.vn",
        "org.vn",
        "net.vn",
        "ac.vn",
        "int.vn",
        "info.vn",
        "pro.vn",
        "co.uk",
        "org.uk",
        "ac.uk",
        "gov.uk",
        "com.au",
        "edu.au",
        "gov.au",
        "co.jp",
        "or.jp",
        "ac.jp",
        "co.kr",
        "com.sg",
    }
)


def extract_second_level_domain(domain: str) -> str:
    """Chuẩn hóa và trích tên miền cấp hai (eTLD+1); từ chối URL đầy đủ hoặc chuỗi sai."""
    if not isinstance(domain, str):
        raise ValueError("Tên miền phải là chuỗi ký tự.")
    raw = domain.strip().lower()
    if not raw:
        raise ValueError("Tên miền không được để trống.")

    forbidden = ("://", "/", "\\", "?", "#", "&", "=", ":", " ", "\t", "\n", "\r", "..")
    if any(token in raw for token in forbidden):
        raise ValueError(
            "Chỉ được lưu tên miền cấp hai, cấm URL đầy đủ hoặc ký tự đường dẫn (NT2)."
        )

    cleaned = raw.strip(".")
    labels = cleaned.split(".")
    if len(labels) < 2 or any(not lbl for lbl in labels):
        raise ValueError(f"Tên miền không hợp lệ: {domain}")

    last_two = ".".join(labels[-2:])
    if last_two in MULTI_PART_PUBLIC_SUFFIXES:
        if len(labels) >= 3:
            return ".".join(labels[-3:])
        raise ValueError(f"Tên miền thiếu phần định danh chính: {domain}")
    return last_two
