"""[N6.1] Script cài đặt/gỡ Windows Service OGK-Agent, ACL & Recovery Options (SCM).

- Sao chép DLL runtime (``python3*.dll``, ``pywin32_system32/*.dll``) vào thư mục
  ``.venv/Scripts`` cạnh ``pythonservice.exe`` để chạy ổn định dưới ``LocalSystem``.
- Cấu hình **Service Recovery Options** của SCM tự khởi động lại sau 5s / 15s / 30s
  khi xảy ra sự cố, ĐỒNG THỜI đặt ``SERVICE_CONFIG_FAILURE_ACTIONS_FLAG = False``
  (``failureflag 0``) để việc Service chủ động dừng sạch (mã thoát 0 do cơ chế chống ẩn F5)
  không bị SCM tự bật lại trái ý muốn.
- Hỗ trợ chế độ ``dry-run`` không cần quyền Administrator để kiểm tra toàn bộ kế hoạch.
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

# Bảo đảm console Windows in tiếng Việt UTF-8 không crash cp1252
for _stream_name in ("stdout", "stderr"):
    _stream = getattr(sys, _stream_name, None)
    if _stream is not None and hasattr(_stream, "reconfigure"):
        try:
            _stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from agent.service.acl_setup import apply_windows_acl, build_icacls_command
from agent.service.config import AgentConfig

SERVICE_NAME = "OGK-Agent"
SERVICE_SCRIPT = REPO_ROOT / "agent" / "service" / "win_service.py"
DEFAULT_RESTART_DELAYS_MS: tuple[int, int, int] = (5000, 15000, 30000)
DEFAULT_RESET_PERIOD_SEC = 86400


def sync_venv_runtime_dlls(target_dir: Path | None = None) -> dict[str, Any]:
    """Sao chép Python & pywin32 DLL vào cạnh pythonservice.exe trong .venv (cho LocalSystem)."""
    copied: list[str] = []
    if sys.platform != "win32":
        return {"ok": True, "copied": copied, "reason": "not_windows"}

    dest_dir = Path(target_dir) if target_dir is not None else Path(sys.exec_prefix)
    dest_scripts = dest_dir / "Scripts"
    target = dest_scripts if (dest_scripts / "pythonservice.exe").is_file() else dest_dir
    if not target.is_dir():
        return {"ok": False, "copied": copied, "error": f"Không tìm thấy thư mục đích: {target}"}

    base_prefix = Path(sys.base_prefix)
    candidates: list[Path] = []
    for pattern in ("python3.dll", "python3*.dll"):
        candidates.extend(base_prefix.glob(pattern))

    pywin32_dir = dest_dir / "Lib" / "site-packages" / "pywin32_system32"
    if pywin32_dir.is_dir():
        candidates.extend(pywin32_dir.glob("*.dll"))

    for src in candidates:
        if not src.is_file():
            continue
        dst = target / src.name
        try:
            if not dst.exists() or dst.stat().st_size != src.stat().st_size:
                shutil.copy2(src, dst)
                copied.append(str(dst))
        except OSError:
            continue

    return {"ok": True, "target": str(target), "copied": copied}


def build_scm_recovery_commands(
    service_name: str = SERVICE_NAME,
    restart_delays_ms: tuple[int, int, int] = DEFAULT_RESTART_DELAYS_MS,
    reset_period_sec: int = DEFAULT_RESET_PERIOD_SEC,
) -> list[list[str]]:
    """Tạo danh sách lệnh `sc.exe` tương đương để cấu hình SCM Recovery Options minh bạch."""
    d1, d2, d3 = restart_delays_ms
    return [
        [
            "sc.exe",
            "failure",
            service_name,
            f"reset={int(reset_period_sec)}",
            f"actions=restart/{int(d1)}/restart/{int(d2)}/restart/{int(d3)}",
        ],
        [
            "sc.exe",
            "failureflag",
            service_name,
            "0",
        ],
    ]


def configure_scm_recovery(
    service_name: str = SERVICE_NAME,
    restart_delays_ms: tuple[int, int, int] = DEFAULT_RESTART_DELAYS_MS,
    reset_period_sec: int = DEFAULT_RESET_PERIOD_SEC,
) -> dict[str, Any]:
    """Cấu hình Service Recovery Options qua win32service (tự fallback lệnh sc.exe)."""
    if sys.platform != "win32":
        return {"ok": False, "error": "Chỉ hỗ trợ trên Windows."}

    try:
        import win32service

        hscm = win32service.OpenSCManager(None, None, win32service.SC_MANAGER_ALL_ACCESS)
        try:
            hsvc = win32service.OpenService(
                hscm, service_name, win32service.SERVICE_ALL_ACCESS
            )
            try:
                actions = tuple(
                    (win32service.SC_ACTION_RESTART, int(delay_ms))
                    for delay_ms in restart_delays_ms
                )
                failure_actions = {
                    "ResetPeriod": int(reset_period_sec),
                    "RebootMsg": "",
                    "Command": "",
                    "Actions": actions,
                }
                win32service.ChangeServiceConfig2(
                    hsvc,
                    win32service.SERVICE_CONFIG_FAILURE_ACTIONS,
                    failure_actions,
                )
                # False (0): chỉ restart khi crash ngoài ý muốn, KHÔNG restart khi tự dừng mã thoát 0 (F5)
                win32service.ChangeServiceConfig2(
                    hsvc,
                    win32service.SERVICE_CONFIG_FAILURE_ACTIONS_FLAG,
                    False,
                )
                return {
                    "ok": True,
                    "method": "win32service.ChangeServiceConfig2",
                    "service_name": service_name,
                    "restart_delays_ms": list(restart_delays_ms),
                    "reset_period_sec": int(reset_period_sec),
                    "failure_actions_on_non_crash": False,
                }
            finally:
                win32service.CloseServiceHandle(hsvc)
        finally:
            win32service.CloseServiceHandle(hscm)
    except Exception as exc:
        cmds = build_scm_recovery_commands(service_name, restart_delays_ms, reset_period_sec)
        outputs: list[str] = []
        for cmd in cmds:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                check=False,
            )
            outputs.append(proc.stdout.strip() or proc.stderr.strip())
            if proc.returncode != 0:
                return {
                    "ok": False,
                    "method": "sc.exe",
                    "error": f"Lệnh {' '.join(cmd)} thất bại: {outputs[-1]}",
                    "win32_error": str(exc),
                }
        return {
            "ok": True,
            "method": "sc.exe",
            "service_name": service_name,
            "outputs": outputs,
            "failure_actions_on_non_crash": False,
        }


def build_install_plan(service_name: str = SERVICE_NAME) -> dict[str, Any]:
    """Tạo kế hoạch cài đặt đầy đủ (dùng cho dry-run không cần quyền Admin)."""
    cfg = AgentConfig.from_env(env_file=None)
    return {
        "service_name": service_name,
        "account": "LocalSystem",
        "service_script": str(SERVICE_SCRIPT),
        "python_executable": sys.executable,
        "data_dir": str(cfg.data_dir),
        "acl_command": build_icacls_command(cfg.data_dir),
        "service_install_command": [
            sys.executable,
            str(SERVICE_SCRIPT),
            "--startup",
            "auto",
            "install",
        ],
        "scm_recovery_commands": build_scm_recovery_commands(service_name),
        "failure_actions_on_non_crash": False,
        "stealth_free_notice": "Dịch vụ hiển thị công khai trong services.msc (NT1/F5).",
    }


def _run_service_cli(*args: str) -> subprocess.CompletedProcess[str]:
    cmd = [sys.executable, str(SERVICE_SCRIPT), *args]
    return subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Cài đặt, gỡ bỏ và cấu hình Recovery Options cho Windows Service OGK-Agent."
    )
    parser.add_argument(
        "action",
        choices=[
            "install",
            "uninstall",
            "start",
            "stop",
            "status",
            "configure-recovery",
            "apply-acl",
            "dry-run",
        ],
        help="Thao tác cần thực hiện.",
    )
    parser.add_argument("--service-name", default=SERVICE_NAME)
    args = parser.parse_args(argv)

    cfg = AgentConfig.from_env(env_file=None)

    if args.action == "dry-run":
        print(json.dumps(build_install_plan(args.service_name), ensure_ascii=False, indent=2))
        return 0

    if args.action == "apply-acl":
        res = apply_windows_acl(cfg.data_dir)
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0 if res.get("ok") else 1

    if args.action == "configure-recovery":
        res = configure_scm_recovery(args.service_name)
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0 if res.get("ok") else 1

    if args.action == "install":
        dll_res = sync_venv_runtime_dlls()
        acl_res = apply_windows_acl(cfg.data_dir)
        inst = _run_service_cli("--startup", "auto", "install")
        rec_res = configure_scm_recovery(args.service_name) if inst.returncode == 0 else {"ok": False}
        result = {
            "dll_sync": dll_res,
            "acl": acl_res,
            "install_rc": inst.returncode,
            "install_output": (inst.stdout + "\n" + inst.stderr).strip(),
            "recovery": rec_res,
        }
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0 if (inst.returncode == 0 and rec_res.get("ok")) else 1

    if args.action == "uninstall":
        proc = _run_service_cli("remove")
        print((proc.stdout + "\n" + proc.stderr).strip())
        return proc.returncode

    if args.action == "start":
        proc = _run_service_cli("start")
        print((proc.stdout + "\n" + proc.stderr).strip())
        return proc.returncode

    if args.action == "stop":
        proc = _run_service_cli("stop")
        print((proc.stdout + "\n" + proc.stderr).strip())
        return proc.returncode

    if args.action == "status":
        proc = subprocess.run(
            ["sc.exe", "query", args.service_name],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        print((proc.stdout + "\n" + proc.stderr).strip())
        return proc.returncode

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
