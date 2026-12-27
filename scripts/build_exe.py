"""Script đóng gói KidGuard Desktop App thành file thực thi Windows (.exe) bằng PyInstaller."""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
from pathlib import Path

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

from scripts.create_desktop_shortcut import (
    DEFAULT_ICON_PATH,
    create_desktop_shortcut,
    generate_app_icon,
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Đóng gói KidGuard Desktop App thành KidGuard.exe bằng PyInstaller."
    )
    parser.add_argument(
        "--onefile",
        action="store_true",
        help="Đóng gói thành 1 file duy nhất (mặc định dùng --onedir khởi động nhanh hơn).",
    )
    parser.add_argument(
        "--shortcut",
        action="store_true",
        help="Tạo/cập nhật shortcut KidGuard trên Desktop trỏ sang file .exe vừa build.",
    )
    args = parser.parse_args(argv)

    try:
        import PyInstaller  # noqa: F401
    except ImportError:
        print(
            "Chưa cài PyInstaller. Hãy cài trước bằng lệnh:\n"
            f'  "{sys.executable}" -m pip install pyinstaller',
            file=sys.stderr,
        )
        return 1

    icon_path = generate_app_icon(DEFAULT_ICON_PATH)
    sep = os.pathsep

    cmd = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--clean",
        "--noconsole",
        "--onefile" if args.onefile else "--onedir",
        "--name",
        "KidGuard",
        "--icon",
        str(icon_path),
        "--add-data",
        f"{REPO_ROOT / 'server' / 'templates'}{sep}server/templates",
        "--add-data",
        f"{REPO_ROOT / 'server' / 'static'}{sep}server/static",
        "--add-data",
        f"{REPO_ROOT / 'data'}{sep}data",
        "--add-data",
        f"{REPO_ROOT / 'assets'}{sep}assets",
        "--add-data",
        f"{REPO_ROOT / '.env.example'}{sep}.",
    ]

    hidden_imports = [
        "uvicorn.logging",
        "uvicorn.loops",
        "uvicorn.loops.auto",
        "uvicorn.protocols",
        "uvicorn.protocols.http",
        "uvicorn.protocols.http.auto",
        "uvicorn.protocols.websockets",
        "uvicorn.protocols.websockets.auto",
        "uvicorn.lifespan",
        "uvicorn.lifespan.on",
        "argon2",
        "argon2._ffi",
        "sqlalchemy.dialects.sqlite",
        "dnslib",
        "pystray._win32",
        "PIL._tkinter_finder",
        "jinja2",
    ]
    for mod in hidden_imports:
        cmd.extend(["--hidden-import", mod])

    cmd.append(str(REPO_ROOT / "kidguard_app.py"))

    print("Đang đóng gói KidGuard.exe bằng PyInstaller...")
    proc = subprocess.run(cmd, cwd=str(REPO_ROOT), check=False)
    if proc.returncode != 0:
        return proc.returncode

    exe_path = (
        REPO_ROOT / "dist" / "KidGuard.exe"
        if args.onefile
        else REPO_ROOT / "dist" / "KidGuard" / "KidGuard.exe"
    )
    print(f"Đóng gói hoàn tất: {exe_path}")

    if args.shortcut and exe_path.is_file():
        shortcut = create_desktop_shortcut(
            target_exe=exe_path,
            arguments="",
            working_dir=exe_path.parent,
            icon_path=icon_path,
            shortcut_name="KidGuard",
        )
        print(f"Đã cập nhật shortcut Desktop trỏ tới .exe: {shortcut}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
