"""Package OGK-Agent Tray UI (chạy trong phiên người dùng — NT1, NT3, NT4, NT5)."""

from agent.tray.ipc_client import (
    IPCClient,
    IPCClientError,
    RequestFeedbackTracker,
    TrayController,
    format_audit_entry_vi,
    format_duration_vi,
    format_notification_vi,
)
from agent.tray.transparency_ui import summarize_report_for_child
from agent.tray.tray_app import KidGuardTrayApp, compute_icon_state, create_tray_icon_image

__all__ = [
    "IPCClient",
    "IPCClientError",
    "KidGuardTrayApp",
    "RequestFeedbackTracker",
    "TrayController",
    "compute_icon_state",
    "create_tray_icon_image",
    "format_audit_entry_vi",
    "format_duration_vi",
    "format_notification_vi",
    "summarize_report_for_child",
]
