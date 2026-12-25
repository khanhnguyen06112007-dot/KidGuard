"""Cấu hình hệ thống OGK-Server đọc từ biến môi trường (.env)."""

from __future__ import annotations

from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # Môi trường & Máy chủ
    kidguard_env: str = "development"
    server_host: str = "0.0.0.0"
    server_port: int = 8443
    database_url: str = "sqlite:///./kidguard_server.db"

    # Khóa mã hóa & chữ ký toàn vẹn (F5)
    aes_gcm_key_b64: str = ""
    policy_hmac_secret: str = ""
    jwt_secret_key: str = ""
    session_secret_key: str = ""

    # Đường dẫn chứng chỉ TLS 1.2+
    tls_cert_path: str = "certs/server.crt"
    tls_key_path: str = "certs/server.key"
    tls_ca_cert_path: str = "certs/ca.crt"
    tls_server_cert_sha256: str = ""

    # Chính sách bảo mật & lưu trữ (F3, F5)
    retention_days: int = 90
    login_max_attempts: int = 5
    login_lockout_minutes: int = 15
    session_ttl_hours: int = 12
    enrollment_code_ttl_minutes: int = 10
    access_token_ttl_minutes: int = 15
    refresh_token_ttl_days: int = 30
    rate_limit_per_minute: int = 120

    # Chính sách hết hạn khi Agent mất kết nối N ngày (mục 2.3)
    agent_expire_mode: str = "fail-closed"
    agent_expire_days: int = 3


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Trả về instance Settings được cache (dùng clear_settings_cache() khi test)."""
    return Settings()


def clear_settings_cache() -> None:
    """Xóa cache cấu hình để nạp lại biến môi trường mới (hữu ích khi chạy pytest)."""
    get_settings.cache_clear()
