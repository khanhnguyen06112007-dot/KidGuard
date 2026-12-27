"""Sinh icon chiếc khiên KidGuard (.ico) và tạo shortcut chạy trực tiếp trên Desktop Windows."""

from __future__ import annotations

import argparse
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
DEFAULT_ICON_PATH = REPO_ROOT / "assets" / "kidguard.ico"


def generate_app_icon(icon_path: Path = DEFAULT_ICON_PATH) -> Path:
    """Vẽ icon chiếc khiên KidGuard chất lượng cao (đa kích thước 16..256px)."""
    from PIL import Image, ImageDraw

    icon_path = Path(icon_path)
    icon_path.parent.mkdir(parents=True, exist_ok=True)

    size = 512
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)

    # Nền bo góc xanh navy hiện đại
    draw.rounded_rectangle(
        (16, 16, size - 16, size - 16),
        radius=110,
        fill="#0F172A",
        outline="#38BDF8",
        width=12,
    )

    # Hình chiếc khiên ở giữa
    shield_outer = [
        (size * 0.50, size * 0.14),
        (size * 0.80, size * 0.25),
        (size * 0.77, size * 0.56),
        (size * 0.50, size * 0.86),
        (size * 0.23, size * 0.56),
        (size * 0.20, size * 0.25),
    ]
    draw.polygon(shield_outer, fill="#0EA5E9", outline="#E0F2FE")

    # Viền sáng bên trong chiếc khiên
    shield_inner = [
        (size * 0.50, size * 0.20),
        (size * 0.74, size * 0.29),
        (size * 0.71, size * 0.54),
        (size * 0.50, size * 0.79),
        (size * 0.29, size * 0.54),
        (size * 0.26, size * 0.29),
    ]
    draw.polygon(shield_inner, fill="#0284C7")

    # Dấu tích trắng tượng trưng cho sự đồng hành an toàn
    draw.line(
        [
            (size * 0.36, size * 0.50),
            (size * 0.46, size * 0.61),
            (size * 0.65, size * 0.39),
        ],
        fill="#FFFFFF",
        width=36,
        joint="curve",
    )

    sizes = [(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)]
    img.save(str(icon_path), format="ICO", sizes=sizes)
    return icon_path


def get_windows_desktop_dir() -> Path:
    """Lấy đúng đường dẫn Desktop Windows (hỗ trợ cả trường hợp bật OneDrive Desktop)."""
    if sys.platform == "win32":
        try:
            proc = subprocess.run(
                [
                    "powershell",
                    "-NoProfile",
                    "-Command",
                    "[Environment]::GetFolderPath('Desktop')",
                ],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            desktop = (proc.stdout or "").strip()
            if desktop:
                p = Path(desktop)
                if p.is_dir():
                    return p
        except Exception:
            pass
    return Path.home() / "Desktop"


def resolve_pythonw_executable(repo_root: Path = REPO_ROOT) -> Path:
    """Ưu tiên .venv/Scripts/pythonw.exe; fallback pythonw.exe cạnh Python đang chạy."""
    venv_pythonw = repo_root / ".venv" / "Scripts" / "pythonw.exe"
    if venv_pythonw.is_file():
        return venv_pythonw

    current_py = Path(sys.executable)
    sibling_pyw = current_py.with_name("pythonw.exe")
    if sibling_pyw.is_file():
        return sibling_pyw
    return current_py


def _ps_quote(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def create_desktop_shortcut(
    *,
    target_exe: Path,
    arguments: str = "",
    working_dir: Path = REPO_ROOT,
    icon_path: Path = DEFAULT_ICON_PATH,
    shortcut_name: str = "KidGuard",
    description: str = "KidGuard (OpenGuard Kids) - All-in-One Desktop App",
) -> Path:
    """Tạo tệp shortcut .lnk trên màn hình Desktop Windows bằng WScript.Shell."""
    if sys.platform != "win32":
        raise RuntimeError("Tính năng tạo shortcut .lnk chỉ hỗ trợ trên Windows.")

    desktop_dir = get_windows_desktop_dir()
    desktop_dir.mkdir(parents=True, exist_ok=True)
    shortcut_path = desktop_dir / f"{shortcut_name}.lnk"

    script = (
        "$ws = New-Object -ComObject WScript.Shell; "
        f"$sc = $ws.CreateShortcut({_ps_quote(str(shortcut_path))}); "
        f"$sc.TargetPath = {_ps_quote(str(target_exe))}; "
        f"$sc.Arguments = {_ps_quote(arguments)}; "
        f"$sc.WorkingDirectory = {_ps_quote(str(working_dir))}; "
        f"$sc.IconLocation = {_ps_quote(str(icon_path) + ',0')}; "
        f"$sc.Description = {_ps_quote(description)}; "
        "$sc.Save()"
    )
    proc = subprocess.run(
        ["powershell", "-NoProfile", "-Command", script],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "").strip()
        raise RuntimeError(f"Không thể tạo shortcut trên Desktop: {err}")
    return shortcut_path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Sinh icon KidGuard (.ico) và tạo shortcut chạy trực tiếp trên Desktop."
    )
    parser.add_argument(
        "--exe",
        type=Path,
        default=None,
        help="Trỏ shortcut tới file .exe đã build bằng PyInstaller (mặc định dùng pythonw.exe).",
    )
    parser.add_argument(
        "--name",
        default="KidGuard",
        help="Tên biểu tượng shortcut trên Desktop (mặc định: KidGuard).",
    )
    parser.add_argument(
        "--icon-only",
        action="store_true",
        help="Chỉ tạo tệp assets/kidguard.ico, không tạo shortcut.",
    )
    args = parser.parse_args(argv)

    icon_path = generate_app_icon(DEFAULT_ICON_PATH)
    print(f"Đã tạo icon: {icon_path}")

    if args.icon_only:
        return 0

    if args.exe is not None:
        target = args.exe.resolve()
        if not target.is_file():
            print(f"Lỗi: không tìm thấy tệp {target}", file=sys.stderr)
            return 1
        arguments = ""
        working_dir = target.parent
    else:
        target = resolve_pythonw_executable(REPO_ROOT)
        arguments = f'"{REPO_ROOT / "kidguard_app.py"}"'
        working_dir = REPO_ROOT

    shortcut = create_desktop_shortcut(
        target_exe=target,
        arguments=arguments,
        working_dir=working_dir,
        icon_path=icon_path,
        shortcut_name=args.name,
    )
    print(f"Đã tạo shortcut Desktop: {shortcut}")
    print(f"  - Target   : {target}")
    if arguments:
        print(f"  - Arguments: {arguments}")
    print(f"  - Icon     : {icon_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
