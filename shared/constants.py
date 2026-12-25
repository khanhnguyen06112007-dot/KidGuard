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
