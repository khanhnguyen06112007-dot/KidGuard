# Hướng dẫn chạy & kiểm thử 3 giao diện — KidGuard (OpenGuard Kids)

Tài liệu hướng dẫn chạy đầy đủ **3 giao diện** của KidGuard trên **cùng 1 máy tính** (`127.0.0.1`), tách riêng cho **Windows 10/11 (PowerShell)** và **Linux (Bash)**:

1. **Giao diện 1 — Dashboard Phụ huynh (Web):** Mở trên trình duyệt thường tại `https://127.0.0.1:8443` (vai trò `parent`).
2. **Giao diện 2 — Giao diện minh bạch của Trẻ trên Web (NT5):** Mở trên **cửa sổ Ẩn danh** (`Ctrl + Shift + N`) tại `https://127.0.0.1:8443` (vai trò `child-view`) để không bị đè cookie phiên với phụ huynh.
3. **Giao diện 3 — `OGK-Agent Tray UI` (Ứng dụng Desktop của trẻ):** Biểu tượng chiếc khiên ở khay hệ thống + các hộp thoại ghép đôi, đồng hồ thời gian còn lại, giải thích chặn (NT4), xin thêm giờ/báo chặn nhầm (NT3) và màn hình *"Hôm nay em đã dùng gì"* (NT5).

> **Mẹo sử dụng tài liệu:** Mỗi lệnh đều được đặt trong **khung code riêng** để bạn bấm Copy và chạy lần lượt từng bước, tránh dán gộp quá nhiều lệnh cùng lúc.

---

# PHẦN 1: HƯỚNG DẪN CHẠY TRÊN WINDOWS 10/11 (PowerShell)

> **Khuyến nghị:** Dùng môi trường Windows 10/11 để chạy **đầy đủ 100% tính năng** (Windows Service `LocalSystem`, ACL `%ProgramData%\KidGuard\`, DPAPI, DNS Proxy `127.0.0.1:53` + SafeSearch, chặn ứng dụng bằng SHA-256 và khóa phiên thật).

## 1.1. Chuẩn bị môi trường (chỉ làm 1 lần)

Mở **PowerShell** và di chuyển vào thư mục gốc dự án `KidGuard`:

```powershell
cd D:\KidGuard
```

### Bước 1: Kiểm tra Python trên máy

```powershell
python --version
```

- Nếu hiện `Python 3.11+` hoặc `Python 3.13.x`, tạo môi trường ảo `.venv`:

```powershell
python -m venv .venv
```

- **Nếu lệnh `python` bị lỗi hoặc mở Microsoft Store** (do chưa thêm Python vào `PATH`), dùng trực tiếp đường dẫn file `python.exe` đã cài trên máy (ví dụ Python 3.13):

```powershell
& "$env:LOCALAPPDATA\Programs\Python\Python313\python.exe" -m venv .venv
```

### Bước 2: Nâng cấp `pip` và cài đặt thư viện

*(Gọi trực tiếp `.\.venv\Scripts\python.exe` nên không cần chạy `Activate.ps1`.)*

```powershell
.\.venv\Scripts\python.exe -m pip install --upgrade pip
```

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

*(Tùy chọn: Nếu bạn vẫn muốn dùng `.\.venv\Scripts\Activate.ps1` mà PowerShell chặn quyền thực thi, chạy 1 lần lệnh sau rồi mở lại PowerShell:)*

```powershell
Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
```

### Bước 3: Sinh chứng chỉ TLS 1.2+ phòng lab & SHA-256 fingerprint

```powershell
.\.venv\Scripts\python.exe scripts\generate_certs.py
```

### Bước 4: Tạo file `.env` tự động từ `.env.example`

```powershell
.\.venv\Scripts\python.exe -c "import base64, json, os, secrets, pathlib; pin = json.loads(pathlib.Path('certs/pinning.json').read_text())['server_cert_sha256']; env = pathlib.Path('.env.example').read_text(encoding='utf-8').replace('AES_GCM_KEY_B64=REPLACE_WITH_BASE64_32_BYTES_KEY', 'AES_GCM_KEY_B64=' + base64.b64encode(os.urandom(32)).decode()).replace('POLICY_HMAC_SECRET=REPLACE_WITH_RANDOM_HEX_SECRET', 'POLICY_HMAC_SECRET=' + secrets.token_hex(32)).replace('JWT_SECRET_KEY=REPLACE_WITH_RANDOM_HEX_SECRET', 'JWT_SECRET_KEY=' + secrets.token_hex(32)).replace('SESSION_SECRET_KEY=REPLACE_WITH_RANDOM_HEX_SECRET', 'SESSION_SECRET_KEY=' + secrets.token_hex(32)).replace('TLS_SERVER_CERT_SHA256=REPLACE_WITH_SHA256_FROM_CERTS_PINNING_JSON', 'TLS_SERVER_CERT_SHA256=' + pin); pathlib.Path('.env').write_text(env, encoding='utf-8'); print('OK - Da tao .env!')"
```

---

## 1.2. Khởi chạy hệ thống trên cùng 1 máy Windows (3 cửa sổ PowerShell)

### Cửa sổ 1 — Chạy `OGK-Server` (PowerShell thường)

```powershell
.\.venv\Scripts\python.exe -m server.main
```

Chờ thấy dòng `Uvicorn running on https://0.0.0.0:8443` là sẵn sàng.

---

### Cửa sổ 2 — Chạy `OGK-Agent` (Chọn 1 trong 2 tùy chọn)

#### Tùy chọn A — Test giao diện nhanh (KHÔNG cần Admin, không đổi DNS mạng)

```powershell
.\.venv\Scripts\python.exe -c "import time; from agent.service.win_service import OGKAgentRuntime; rt = OGKAgentRuntime(enable_dns=False, enable_ws=True, enable_ipc=True, enforce_f5=True, tray_startup_grace_sec=60); rt.start(); print('Agent IPC dang chay tai 127.0.0.1:' + str(rt.ipc_server.bound_port)); [time.sleep(1) for _ in iter(int, 1) if rt.is_running]"
```

#### Tùy chọn B — Chế độ đầy đủ để Demo / Nghiệm thu (PowerShell **Run as Administrator**)

Chỉ cần **1 lệnh duy nhất** (tự cài Service + ACL + `PYTHONPATH`, khởi động, kiểm tra DNS Proxy `127.0.0.1:53` hoạt động rồi mới trỏ DNS — nếu DNS Proxy không phân giải được sẽ tự giữ nguyên DNS mạng để không làm mất mạng; và khi tắt Service/Tray UI, DNS cũng **tự động khôi phục**):

```powershell
.\.venv\Scripts\python.exe scripts\install_service.py up
```

*(Nếu muốn chạy Windows Service nhưng **không đổi DNS hệ thống**, thêm `--no-dns`:)*

```powershell
.\.venv\Scripts\python.exe scripts\install_service.py up --no-dns
```

> **Lưu ý quan trọng (F5 chống chế độ ẩn):** Ngay sau khi lệnh `up` xong, mở **Cửa sổ 3 (`tray_app`) trong vòng 60 giây** để gửi nhịp tim giữ Service sống. Nếu quên mở quá 60 giây, Service sẽ tự dừng theo cơ chế F5 và **tự khôi phục DNS** để máy không bị mất mạng.

*(Tùy chọn)* Kiểm tra nhanh DNS Proxy & SafeSearch trên `127.0.0.1:53`:

```powershell
nslookup www.google.com 127.0.0.1
```

---

### Cửa sổ 3 — Chạy `OGK-Agent Tray UI` (Giao diện 3 — PowerShell quyền User bình thường)

*(Khởi chạy trong vòng 30–60 giây sau khi bật Agent ở Cửa sổ 2 để gửi nhịp tim F5):*

```powershell
.\.venv\Scripts\python.exe -m agent.tray.tray_app --open-enroll
```

*(Nếu đã ghép đôi xong và muốn mở trực tiếp màn hình minh bạch của trẻ:)*

```powershell
.\.venv\Scripts\python.exe -m agent.tray.tray_app --open-transparency
```

---

## 1.3. Mở và kiểm thử song song 3 giao diện trên Windows

1. **Giao diện 1 — Dashboard Phụ huynh (Trình duyệt thường):**
   - Vào `https://127.0.0.1:8443/register` → chấp nhận chứng chỉ tự ký (**Advanced → Proceed to 127.0.0.1**) → tạo tài khoản phụ huynh (mật khẩu ≥ 10 ký tự, ví dụ `phuhuynh@example.com` / `ParentPass@2026`).
   - Tạo hồ sơ trẻ → bấm **`Tạo mã ghép 8 ký tự`** và **`+ Tạo tài khoản child-view (NT5)`**.
   - Kiểm thử các trang:
     - `/dashboard`: Sinh mã ghép, gửi lệnh khẩn **`Khóa ngay`** / **`Mở khóa`** / **`+15 phút`** (`< 5 giây`), duyệt yêu cầu của trẻ, thu hồi thiết bị.
     - `/dashboard/children/1/policy`: Chỉnh quota, kéo chọn **Lịch tuần `7×48`**, thêm ứng dụng bị chặn (tên + SHA-256), ngân sách nhóm app, 6 nhóm tên miền.
     - `/dashboard/children/1/reports`: Biểu đồ ngày/tuần, Top 10 ứng dụng & tên miền, Audit Log (xem cũ ↔ mới), nút **`Xóa toàn bộ dữ liệu của con tôi`** (xác nhận 2 bước).
   - Nhấn `F12` → `Ctrl + Shift + M` nếu muốn kiểm thử giao diện **Mobile Responsive**.

2. **Giao diện 2 — Giao diện Web của Trẻ `child-view` (Cửa sổ Ẩn danh `Ctrl + Shift + N`):**
   - Mở trình duyệt ở chế độ **Ẩn danh** → vào `https://127.0.0.1:8443/login` → đăng nhập bằng tài khoản `child-view`.
   - Kiểm chứng trẻ thấy cùng bộ báo cáo & nhật ký thay đổi luật của phụ huynh (NT5) và không có quyền sửa/xóa.

3. **Giao diện 3 — App Desktop `OGK-Agent Tray UI` (Góc dưới phải màn hình):**
   - Nhập **mã ghép 8 ký tự** vào hộp thoại vừa bật → ghép đôi thành công, biểu tượng khiên màu xanh hiện cố định ở khay hệ thống (NT1).
   - Bấm chuột phải vào biểu tượng khiên để kiểm thử:
     - **Xem thời gian còn lại & khung giờ cho phép hôm nay** (F1).
     - **Hôm nay em đã dùng gì** + tab **Nhật ký thay đổi luật** (NT5).
     - **Xin thêm giờ** & **Con nghĩ trang này bị chặn nhầm** (NT3) → duyệt bên Giao diện 1 → nhận pop-up phản hồi ngay bên Giao diện 3.
     - Mở thử 1 ứng dụng hoặc tên miền trong danh sách chặn → xem pop-up **giải thích lý do + người đặt luật (NT4)**.

---

## 1.4. Dọn dẹp & khôi phục sau khi test xong trên Windows

Mở **PowerShell (Run as Administrator)** và chạy **1 lệnh duy nhất** (tự khôi phục DNS tự động, xóa DNS cache, dừng và gỡ Windows Service):

```powershell
.\.venv\Scripts\python.exe scripts\install_service.py down
```

*(Hoặc nếu chỉ muốn khôi phục DNS ngay mà chưa gỡ Service:)*

```powershell
.\.venv\Scripts\python.exe scripts\install_service.py restore-dns
```

*(Nếu dùng nút **`Khóa ngay`** trên Windows thật, máy sẽ khóa màn hình đăng nhập Windows — bạn chỉ cần nhập lại mật khẩu Windows để tiếp tục.)*

---

# PHẦN 2: HƯỚNG DẪN CHẠY TRÊN LINUX (Ubuntu / Debian — Bash)

> **Lưu ý trên Linux:** Linux dùng để test nhanh **Dashboard Phụ huynh**, **tài khoản `child-view`**, **Tray UI** và **luồng IPC/WebSocket/TLS Pinning**. Các tính năng đặc thù Windows (`pywin32` Windows Service, DPAPI, ACL `icacls`, khóa màn hình `LockWorkStation`) kiểm thử chính thức ở **Phần 1 (Windows 10/11)**.

## 2.1. Chuẩn bị môi trường (chỉ làm 1 lần)

1. Cài Tkinter cho giao diện desktop Tray UI:

```bash
sudo apt update && sudo apt install -y python3-tk
```

2. Tạo môi trường ảo `.venv` và cài thư viện:

```bash
python3 -m venv --without-pip .venv
```

```bash
pip --python .venv/bin/python install -r requirements.txt
```

3. Sinh chứng chỉ TLS 1.2+ phòng lab:

```bash
.venv/bin/python scripts/generate_certs.py
```

4. Tạo file `.env` tự động từ `.env.example`:

```bash
.venv/bin/python -c '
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

## 2.2. Khởi chạy 3 tiến trình nền (mở 3 cửa sổ Terminal riêng)

### Terminal 1 — Chạy `OGK-Server`

```bash
.venv/bin/python -m server.main
```

### Terminal 2 — Chạy `OGK-Agent` (Service nền + Kênh IPC `127.0.0.1:18765`)

*(Trên Linux truyền `AGENT_LOCAL_AES_KEY_B64` để thay thế Windows DPAPI; giữ cố định 1 khóa nếu muốn lưu phiên ghép đôi giữa các lần chạy):*

```bash
AGENT_LOCAL_AES_KEY_B64="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" \
.venv/bin/python -c "import time; from agent.service.win_service import OGKAgentRuntime; rt = OGKAgentRuntime(enable_dns=False, enable_ws=True, enable_ipc=True, enforce_f5=True, tray_startup_grace_sec=60); rt.start(); print('Agent IPC dang chay tai 127.0.0.1:' + str(rt.ipc_server.bound_port)); [time.sleep(1) for _ in iter(int, 1) if rt.is_running]"
```

### Terminal 3 — Chạy `OGK-Agent Tray UI` (Giao diện 3)

*(Mở trong vòng 60 giây sau Terminal 2 để gửi nhịp tim chống ẩn F5):*

```bash
.venv/bin/python -m agent.tray.tray_app --open-enroll
```

*(Hoặc mở thẳng màn hình minh bạch sau khi đã ghép đôi:)*

```bash
.venv/bin/python -m agent.tray.tray_app --open-transparency
```

## 2.3. Thao tác & dừng hệ thống trên Linux

- Thực hiện kiểm thử cả 3 giao diện giống **Mục 1.3**.
- Để dừng: Đóng **Tray UI** (chuột phải biểu tượng khiên → *Thoát Tray UI* — Terminal 2 sẽ tự dừng theo cơ chế F5), sau đó bấm `Ctrl + C` ở Terminal 1 (`OGK-Server`) và Terminal 2 (nếu còn chạy).

---

# PHẦN 3: XỬ LÝ NHANH CÁC LỖI THƯỜNG GẶP

### 1. Lỗi `.\.venv\Scripts\python.exe is not recognized` (Windows)
- **Nguyên nhân:** Lệnh `python -m venv .venv` trước đó bị lỗi (thường do `python` trỏ vào shortcut Microsoft Store thay vì Python thật) nên chưa có thư mục `.venv`.
- **Cách xử lý:** Tạo lại `.venv` bằng đường dẫn đầy đủ của Python đã cài (xem **Bước 1 — Mục 1.1**):

```powershell
& "$env:LOCALAPPDATA\Programs\Python\Python313\python.exe" -m venv .venv
```

### 2. Lỗi `nslookup www.google.com 127.0.0.1` báo `No response from server` (Windows)
- **Nguyên nhân:**
  1. Dán gộp lệnh khiến `nslookup` chạy khi Service vẫn đang ở trạng thái `START_PENDING` (`WAIT_HINT : 0x7d0`).
  2. Quá 30 giây chưa bật **Cửa sổ 3 (`tray_app`)** nên cơ chế chống ẩn **F5** đã tự dừng Service.
  3. Cổng UDP `53` chưa bind được hoặc Service gặp lỗi khi khởi động.
- **Cách xử lý:**
  1. Kiểm tra lại trạng thái Service:

```powershell
.\.venv\Scripts\python.exe scripts\install_service.py status
```

  2. Nếu `STATE` là `STOPPED`, bật lại Service rồi mở ngay **Cửa sổ 3 (`tray_app`)** trong vòng 30 giây:

```powershell
.\.venv\Scripts\python.exe scripts\install_service.py start
```

  3. Kiểm tra xem cổng `53` và `18765` đã lắng nghe chưa (PowerShell Admin):

```powershell
netstat -ano | Select-String ":53 |:18765 "
```

  4. Nếu cần xem log chi tiết lý do Service không chạy được (PowerShell Admin):

```powershell
.\.venv\Scripts\python.exe agent\service\win_service.py debug
```

### 3. Windows mất mạng sau khi tắt Service hoặc DNS Proxy chưa chạy
- **Nguyên nhân:** DNS card mạng vẫn đang trỏ về `127.0.0.1`.
- **Cách xử lý (PowerShell Run as Administrator):**

```powershell
Set-DnsClientServerAddress -InterfaceAlias "Wi-Fi" -ResetServerAddresses
```

```powershell
Clear-DnsClientCache
```

### 4. Trình duyệt cảnh báo *Your connection is not private*
- **Nguyên nhân:** Hệ thống dùng chứng chỉ TLS tự ký phục vụ phòng lab.
- **Cách xử lý:** Bấm **Advanced → Proceed to 127.0.0.1**.

### 5. Đăng nhập `child-view` xong thì tab Phụ huynh bị đăng xuất
- **Nguyên nhân:** Hai tab cùng trình duyệt dùng chung cookie phiên.
- **Cách xử lý:** Mở `child-view` trong **cửa sổ Ẩn danh (`Ctrl + Shift + N`)**.

### 6. Đăng nhập sai 5 lần bị báo khóa 15 phút (`HTTP 423`)
- **Nguyên nhân:** Tính năng chống brute-force (F5) hoạt động đúng.
- **Cách xử lý:** Chờ 15 phút, hoặc khi đang test cục bộ có thể dừng Server rồi xóa file DB và chạy lại Server:

```powershell
Remove-Item .\kidguard_server.db -ErrorAction SilentlyContinue
```

### 7. Agent tự dừng sau ~30–60 giây
- **Nguyên nhân:** Cơ chế chống chế độ ẩn **F5** hoạt động đúng vì chưa mở **Tray UI**.
- **Cách xử lý:** Khởi chạy **Cửa sổ 3 (`tray_app`)** trong vòng 30–60 giây sau khi bật Agent:

```powershell
.\.venv\Scripts\python.exe -m agent.tray.tray_app --open-enroll
```

### 8. Linux báo `No module named 'tkinter'`
- **Cách xử lý:** Cài `python3-tk` rồi chạy lại Terminal 3:

```bash
sudo apt install -y python3-tk
```
