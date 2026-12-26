# Hướng dẫn chạy & kiểm thử 3 giao diện — KidGuard (OpenGuard Kids)

Tài liệu hướng dẫn chạy đầy đủ **3 giao diện** của KidGuard trên **cùng 1 máy tính** (`127.0.0.1`), tách riêng cho **Linux** và **Windows 10/11**:

1. **Giao diện 1 — Dashboard Phụ huynh (Web):** Mở trên trình duyệt thường tại `https://127.0.0.1:8443` (vai trò `parent`).
2. **Giao diện 2 — Giao diện minh bạch của Trẻ trên Web (NT5):** Mở trên **cửa sổ Ẩn danh** (`Ctrl + Shift + N`) tại `https://127.0.0.1:8443` (vai trò `child-view`) để không bị đè cookie phiên với phụ huynh.
3. **Giao diện 3 — `OGK-Agent Tray UI` (Ứng dụng Desktop của trẻ):** Biểu tượng chiếc khiên ở khay hệ thống + các hộp thoại ghép đôi, đồng hồ thời gian còn lại, giải thích chặn (NT4), xin thêm giờ/báo chặn nhầm (NT3) và màn hình *"Hôm nay em đã dùng gì"* (NT5).

---

# PHẦN 1: HƯỚNG DẪN CHẠY TRÊN LINUX (Ubuntu / Debian — Bash)

> **Lưu ý trên Linux:** Linux dùng để test nhanh **Dashboard Phụ huynh**, **tài khoản `child-view`**, **Tray UI** và **luồng IPC/WebSocket/TLS Pinning**. Các tính năng đặc thù Windows (`pywin32` Windows Service, DPAPI, ACL `icacls`, khóa màn hình `LockWorkStation`) sẽ kiểm thử chính thức ở **Phần 2 (Windows 10/11)**.

## 1.1. Chuẩn bị môi trường (chỉ làm 1 lần)

Mở terminal tại thư mục gốc `KidGuard`:

```bash
# 1) Cài Tkinter cho giao diện desktop Tray UI (nếu chưa có)
sudo apt update && sudo apt install -y python3-tk

# 2) Tạo môi trường ảo .venv (nếu chưa có) và cài thư viện
python3 -m venv --without-pip .venv
pip --python .venv/bin/python install -r requirements.txt

# 3) Sinh chứng chỉ TLS 1.2+ phòng lab & tạo file .env tự động
.venv/bin/python scripts/generate_certs.py && .venv/bin/python -c '
import base64, json, os, secrets, pathlib
pin = json.loads(pathlib.Path("certs/pinning.json").read_text())["server_cert_sha256"]
env = pathlib.Path(".env.example").read_text(encoding="utf-8")
env = env.replace("AES_GCM_KEY_B64=REPLACE_WITH_BASE64_32_BYTES_KEY", f"AES_GCM_KEY_B64={base64.b64encode(os.urandom(32)).decode()}")
env = env.replace("POLICY_HMAC_SECRET=REPLACE_WITH_RANDOM_HEX_SECRET", f"POLICY_HMAC_SECRET={secrets.token_hex(32)}")
env = env.replace("JWT_SECRET_KEY=REPLACE_WITH_RANDOM_HEX_SECRET", f"JWT_SECRET_KEY={secrets.token_hex(32)}")
env = env.replace("SESSION_SECRET_KEY=REPLACE_WITH_RANDOM_HEX_SECRET", f"SESSION_SECRET_KEY={secrets.token_hex(32)}")
env = env.replace("TLS_SERVER_CERT_SHA256=REPLACE_WITH_SHA256_FROM_CERTS_PINNING_JSON", f"TLS_SERVER_CERT_SHA256={pin}")
pathlib.Path(".env").write_text(env, encoding="utf-8")
print("OK — Da tao .env thanh cong!")
'
```

## 1.2. Khởi chạy 3 tiến trình nền (mở 3 cửa sổ Terminal riêng)

### Terminal 1 — Chạy `OGK-Server` (Backend API + WebSocket + Web Dashboard)
```bash
.venv/bin/python -m server.main
```
Chờ thấy dòng `Uvicorn running on https://0.0.0.0:8443` là sẵn sàng.

### Terminal 2 — Chạy `OGK-Agent` (Service nền + Kênh IPC `127.0.0.1:18765`)
*(Trên Linux cần truyền biến `AGENT_LOCAL_AES_KEY_B64` để thay thế Windows DPAPI; giữ cố định 1 khóa nếu muốn lưu phiên ghép đôi giữa các lần chạy):*
```bash
AGENT_LOCAL_AES_KEY_B64="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" \
.venv/bin/python -c "import time; from agent.service.win_service import OGKAgentRuntime; rt = OGKAgentRuntime(enable_dns=False, enable_ws=True, enable_ipc=True, enforce_f5=True, tray_startup_grace_sec=60); rt.start(); print('Agent IPC dang chay tai 127.0.0.1:' + str(rt.ipc_server.bound_port)); [time.sleep(1) for _ in iter(int, 1) if rt.is_running]"
```

### Terminal 3 — Chạy `OGK-Agent Tray UI` (Giao diện 3 — App Desktop của trẻ)
*(Mở trong vòng 60 giây sau Terminal 2 để gửi nhịp tim chống ẩn F5):*
```bash
.venv/bin/python -m agent.tray.tray_app --open-enroll
```

## 1.3. Mở và thao tác trên cả 3 giao diện (Linux)

1. **Giao diện 1 — Dashboard Phụ huynh (Trình duyệt thường):**
   - Truy cập **`https://127.0.0.1:8443/register`** *(chấp nhận chứng chỉ tự ký: Advanced → Proceed to 127.0.0.1)*.
   - Đăng ký tài khoản phụ huynh mới *(mật khẩu ≥ 10 ký tự, ví dụ `phuhuynh@example.com` / `ParentPass@2026`)*.
   - Bấm **`+ Thêm hồ sơ trẻ`** (ví dụ: `Bé An`, nhóm `6–11` tuổi).
   - Bấm **`Tạo mã ghép 8 ký tự`** (đồng hồ đếm ngược 10 phút).
   - Bấm **`+ Tạo tài khoản child-view (NT5)`** để tạo email/mật khẩu cho trẻ (ví dụ `bean@example.com` / `ChildPass@2026`).
   - Nhấn `F12` → `Ctrl + Shift + M` nếu muốn kiểm thử giao diện **Mobile Responsive**.

2. **Giao diện 2 — Giao diện Web của Trẻ `child-view` (Cửa sổ Ẩn danh):**
   - Mở cửa sổ trình duyệt ẩn danh (**`Ctrl + Shift + N`**) → truy cập **`https://127.0.0.1:8443/login`**.
   - Đăng nhập bằng tài khoản `child-view` vừa tạo (`bean@example.com` / `ChildPass@2026`).
   - Trẻ xem được đúng bộ báo cáo, chính sách hiện tại và **Nhật ký thay đổi luật (Audit log)** ở chế độ chỉ xem (không có nút sửa/xóa).

3. **Giao diện 3 — App Desktop `OGK-Agent Tray UI`:**
   - Nhập **mã ghép 8 ký tự** từ Giao diện 1 vào cửa sổ ghép đôi đang mở → bấm **Xác nhận ghép đôi**.
   - Bấm vào biểu tượng khiên KidGuard trên thanh khay hệ thống (hoặc mở sẵn màn hình minh bạch bằng `.venv/bin/python -m agent.tray.tray_app --open-transparency`) để thử:
     - **Thời gian còn lại & Khung giờ cho phép hôm nay**
     - **Xin thêm giờ** / **Con nghĩ trang này bị chặn nhầm** → duyệt ở Giao diện 1 → xem phản hồi tự hiện lên ở Giao diện 3 và cộng giờ `< 5 giây`.
     - **Hôm nay em đã dùng gì** & tab **Nhật ký thay đổi luật (Audit Log)**.

## 1.4. Dừng hệ thống trên Linux
- Đóng **Tray UI** (chuột phải biểu tượng khiên → *Thoát Tray UI* — Terminal 2 sẽ tự dừng theo cơ chế chống ẩn F5).
- Bấm `Ctrl + C` ở Terminal 1 (`OGK-Server`) và Terminal 2 (nếu còn chạy).

---

# PHẦN 2: HƯỚNG DẪN CHẠY TRÊN WINDOWS 10/11 (PowerShell)

> **Khuyến nghị:** Dùng môi trường Windows 10/11 để chạy **đầy đủ 100% tính năng** (Windows Service `LocalSystem`, ACL `%ProgramData%\KidGuard\`, DPAPI, DNS Proxy `127.0.0.1:53` + SafeSearch, chặn ứng dụng bằng SHA-256 và khóa phiên thật).

## 2.1. Chuẩn bị môi trường (chỉ làm 1 lần)

Mở **PowerShell** tại thư mục gốc `KidGuard`:

```powershell
# 1) Tạo môi trường ảo .venv và cài toàn bộ thư viện (bao gồm pywin32, pystray, pillow)
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install --upgrade pip
pip install -r requirements.txt

# 2) Sinh chứng chỉ TLS 1.2+ phòng lab & SHA-256 fingerprint
.\.venv\Scripts\python.exe scripts\generate_certs.py

# 3) Tạo file .env tự động từ .env.example
.\.venv\Scripts\python.exe -c "import base64, json, os, secrets, pathlib; pin = json.loads(pathlib.Path('certs/pinning.json').read_text())['server_cert_sha256']; env = pathlib.Path('.env.example').read_text(encoding='utf-8').replace('AES_GCM_KEY_B64=REPLACE_WITH_BASE64_32_BYTES_KEY', 'AES_GCM_KEY_B64=' + base64.b64encode(os.urandom(32)).decode()).replace('POLICY_HMAC_SECRET=REPLACE_WITH_RANDOM_HEX_SECRET', 'POLICY_HMAC_SECRET=' + secrets.token_hex(32)).replace('JWT_SECRET_KEY=REPLACE_WITH_RANDOM_HEX_SECRET', 'JWT_SECRET_KEY=' + secrets.token_hex(32)).replace('SESSION_SECRET_KEY=REPLACE_WITH_RANDOM_HEX_SECRET', 'SESSION_SECRET_KEY=' + secrets.token_hex(32)).replace('TLS_SERVER_CERT_SHA256=REPLACE_WITH_SHA256_FROM_CERTS_PINNING_JSON', 'TLS_SERVER_CERT_SHA256=' + pin); pathlib.Path('.env').write_text(env, encoding='utf-8'); print('OK - Da tao .env!')"
```

*(Nếu PowerShell chặn chạy `Activate.ps1`, chạy 1 lần: `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` hoặc gọi thẳng `.\.venv\Scripts\python.exe` không cần activate.)*

## 2.2. Khởi chạy hệ thống trên cùng 1 máy Windows (3 cửa sổ PowerShell)

### Cửa sổ 1 — Chạy `OGK-Server` (PowerShell thường)
```powershell
.\.venv\Scripts\python.exe -m server.main
```
Chờ thấy dòng `Uvicorn running on https://0.0.0.0:8443`.

### Cửa sổ 2 — Chạy `OGK-Agent` (Chọn 1 trong 2 chế độ)

#### Tùy chọn A — Chế độ test giao diện nhanh (KHÔNG cần cài Windows Service, không đổi DNS mạng)
```powershell
.\.venv\Scripts\python.exe -c "import time; from agent.service.win_service import OGKAgentRuntime; rt = OGKAgentRuntime(enable_dns=False, enable_ws=True, enable_ipc=True, enforce_f5=True, tray_startup_grace_sec=60); rt.start(); print('Agent IPC dang chay tai 127.0.0.1:' + str(rt.ipc_server.bound_port)); [time.sleep(1) for _ in iter(int, 1) if rt.is_running]"
```

#### Tùy chọn B — Chế độ đầy đủ để Demo / Nghiệm thu (PowerShell **Run as Administrator**)
```powershell
# 1) Cài đặt Windows Service (LocalSystem), áp ACL %ProgramData%\KidGuard\ & cấu hình Recovery Options
.\.venv\Scripts\python.exe scripts\install_service.py install
.\.venv\Scripts\python.exe scripts\install_service.py start
.\.venv\Scripts\python.exe scripts\install_service.py status

# 2) (Tùy chọn) Trỏ DNS máy về 127.0.0.1 để bật lọc Web & SafeSearch (thay "Wi-Fi" bằng tên card mạng của bạn)
Get-NetAdapter | Where-Object Status -eq "Up"
Set-DnsClientServerAddress -InterfaceAlias "Wi-Fi" -ServerAddresses 127.0.0.1
Clear-DnsClientCache
nslookup www.google.com 127.0.0.1
```

### Cửa sổ 3 — Chạy `OGK-Agent Tray UI` (Giao diện 3 — PowerShell quyền User bình thường)
*(Khởi chạy trong vòng 30–60 giây sau khi bật Agent ở Cửa sổ 2 để gửi nhịp tim F5):*
```powershell
.\.venv\Scripts\python.exe -m agent.tray.tray_app --open-enroll
```

## 2.3. Mở và kiểm thử song song 3 giao diện trên Windows

1. **Giao diện 1 — Dashboard Phụ huynh (Trình duyệt thường):**
   - Vào **`https://127.0.0.1:8443/register`** → chấp nhận chứng chỉ tự ký → tạo tài khoản phụ huynh (mật khẩu ≥ 10 ký tự).
   - Tạo hồ sơ trẻ → bấm **`Tạo mã ghép 8 ký tự`** và **`+ Tạo tài khoản child-view (NT5)`**.
   - Kiểm thử các trang:
     - `/dashboard`: Sinh mã ghép, gửi lệnh khẩn **`Khóa ngay`** / **`Mở khóa`** / **`+15 phút`** (`< 5 giây`), duyệt yêu cầu của trẻ, thu hồi thiết bị.
     - `/dashboard/children/1/policy`: Chỉnh quota, kéo chọn **Lịch tuần `7×48`**, thêm ứng dụng bị chặn (tên + SHA-256), ngân sách nhóm app, 6 nhóm tên miền.
     - `/dashboard/children/1/reports`: Biểu đồ ngày/tuần, Top 10 ứng dụng & tên miền, Audit Log (xem cũ ↔ mới), nút **`Xóa toàn bộ dữ liệu của con tôi`** (xác nhận 2 bước).

2. **Giao diện 2 — Giao diện Web của Trẻ `child-view` (Cửa sổ Ẩn danh `Ctrl + Shift + N`):**
   - Mở trình duyệt ở chế độ **Ẩn danh** → vào **`https://127.0.0.1:8443/login`** → đăng nhập bằng tài khoản `child-view`.
   - Kiểm chứng trẻ thấy cùng bộ báo cáo & nhật ký thay đổi luật của phụ huynh (NT5) và không có quyền sửa/xóa.

3. **Giao diện 3 — App Desktop `OGK-Agent Tray UI` (Góc dưới phải màn hình):**
   - Nhập **mã ghép 8 ký tự** vào hộp thoại vừa bật → ghép đôi thành công, biểu tượng khiên màu xanh hiện cố định ở khay hệ thống (NT1).
   - Bấm chuột phải vào biểu tượng khiên để kiểm thử:
     - **Xem thời gian còn lại & khung giờ cho phép hôm nay** (F1).
     - **Hôm nay em đã dùng gì** + tab **Nhật ký thay đổi luật** (NT5).
     - **Xin thêm giờ** & **Con nghĩ trang này bị chặn nhầm** (NT3) → duyệt bên Giao diện 1 → nhận pop-up phản hồi ngay bên Giao diện 3.
     - Mở thử 1 ứng dụng hoặc tên miền trong danh sách chặn → xem pop-up **giải thích lý do + người đặt luật (NT4)**.

## 2.4. Dọn dẹp & khôi phục sau khi test xong trên Windows

```powershell
# 1) Khôi phục DNS tự động (nếu trước đó đã trỏ về 127.0.0.1) — PowerShell Administrator
Set-DnsClientServerAddress -InterfaceAlias "Wi-Fi" -ResetServerAddresses
Clear-DnsClientCache

# 2) Dừng & gỡ Windows Service (nếu đã dùng Tùy chọn B) — PowerShell Administrator
.\.venv\Scripts\python.exe scripts\install_service.py stop
.\.venv\Scripts\python.exe scripts\install_service.py uninstall
```
*(Nếu dùng nút **`Khóa ngay`** trên Windows thật, máy sẽ khóa màn hình đăng nhập Windows — bạn chỉ cần nhập lại mật khẩu Windows để tiếp tục.)*

---

# PHẦN 3: XỬ LÝ NHANH CÁC LỖI THƯỜNG GẶP

| Tình huống | Nguyên nhân & Cách xử lý |
| :--- | :--- |
| Trình duyệt cảnh báo *Your connection is not private* | Bình thường vì dùng chứng chỉ TLS tự ký phòng lab → bấm **Advanced → Proceed to 127.0.0.1**. |
| Đăng nhập `child-view` xong thì tab Phụ huynh bị đăng xuất | Do 2 tab cùng trình duyệt dùng chung cookie phiên → mở `child-view` ở **cửa sổ Ẩn danh (`Ctrl + Shift + N`)**. |
| Đăng nhập sai 5 lần bị báo khóa 15 phút (`HTTP 423`) | Đây là tính năng bảo mật F5 hoạt động đúng; chờ 15 phút hoặc xóa file `kidguard_server.db` (khi đang test cục bộ) rồi khởi động lại Server. |
| Agent tự dừng sau ~30–60 giây | Cơ chế chống chế độ ẩn **F5** hoạt động đúng vì chưa mở **Tray UI** → bật Cửa sổ 3 (`tray_app`) trong vòng 30–60s sau khi bật Agent. |
| Linux báo `No module named 'tkinter'` | Chạy `sudo apt install -y python3-tk` rồi chạy lại Cửa sổ 3. |
| Windows mất mạng sau khi tắt Service | Chưa khôi phục DNS khỏi `127.0.0.1` → chạy `Set-DnsClientServerAddress -InterfaceAlias "Wi-Fi" -ResetServerAddresses` bằng PowerShell Admin. |
