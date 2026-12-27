# KidGuard (OpenGuard Kids)

> **"Công cụ đồng hành, không phải phần mềm theo dõi lén"**  
> Đồ án môn học **Xây dựng ứng dụng hỗ trợ quản lý việc sử dụng máy tính của trẻ em** — Khoa Công nghệ Thông tin, Trường Đại học Khoa học Tự nhiên, ĐHQG-HCM (HCMUS).

| Hạng mục | Thông tin |
| :--- | :--- |
| **Hình thức** | Đồ án môn học theo nhóm — 03 sinh viên (Khánh, Nguyên, Đức) |
| **Nền tảng Agent** | Windows 10/11 (x64) |
| **Trọng tâm đánh giá** | Kỹ thuật lập trình hệ thống và mạng |
| **Công nghệ chính** | Python 3.11+ · FastAPI · SQLite (WAL) · SQLAlchemy · Uvicorn (TLS 1.2+) · `pywin32` · `psutil` |
| **Hình thức chấm** | Sản phẩm + báo cáo + vấn đáp cá nhân |

---

## 1. Giới thiệu sản phẩm

**KidGuard (OpenGuard Kids)** là hệ thống quản lý thời gian sử dụng máy tính và lọc nội dung an toàn theo độ tuổi dành cho trẻ em trên Windows 10/11, được thiết kế xoay quanh sự **minh bạch hai chiều** giữa phụ huynh và trẻ.

Khác với các phần mềm giám sát ngầm, KidGuard trao cho trẻ khả năng nhìn thấy rõ mình đang được hỗ trợ, hiểu lý do khi một ứng dụng hoặc trang web bị giới hạn, có kênh gửi yêu cầu tới phụ huynh và cùng xem lại chính bộ báo cáo cũng như nhật ký thay đổi luật của phụ huynh.

### Phạm vi sử dụng hợp pháp
- Chỉ sử dụng cho mục đích giáo dục và nghiên cứu đồ án môn học trên thiết bị thuộc sở hữu của thành viên nhóm hoặc máy ảo/phòng lab đã được đồng ý.
- Điểm ghi nhận sự đồng ý của phụ huynh theo tinh thần Nghị định 13/2023/NĐ-CP được thực hiện thông qua bước ghép đôi thiết bị bằng **mã ghép 8 ký tự** (có hạn 10 phút) tạo trên Dashboard phụ huynh.

---

## 2. Triết lý thiết kế bắt buộc (NT1–NT6) & Danh mục CẤM

Mọi thành phần trong KidGuard đều bắt buộc tuân thủ 6 nguyên tắc sau:

| # | Nguyên tắc | Biểu hiện bắt buộc trong sản phẩm |
| :---: | :--- | :--- |
| **NT1** | **Trẻ biết mình đang được hỗ trợ** | Biểu tượng khay hệ thống (Tray UI) luôn hiển thị khi agent chạy; có thông báo khi agent khởi động. |
| **NT2** | **Tối thiểu dữ liệu** | Chỉ thu thập siêu dữ liệu sử dụng: tên ứng dụng, tên miền cấp hai, thời lượng, dấu thời gian. **Không lưu** URL đầy đủ, tiêu đề cửa sổ, nội dung gõ phím hay ảnh chụp màn hình. |
| **NT3** | **Trẻ có tiếng nói** | Có nút **`'Xin thêm giờ'`** và **`'Con nghĩ trang này bị chặn nhầm'`** gửi yêu cầu tới phụ huynh; mọi yêu cầu đều được ghi nhận và có phản hồi. |
| **NT4** | **Mọi hành động phải giải thích được** | Khi chặn ứng dụng hoặc trang web, hiển thị rõ lý do và ai đặt ra luật đó; không chặn im lặng hoặc giả vờ lỗi mạng. |
| **NT5** | **Minh bạch hai chiều** | Trẻ được xem cùng bộ báo cáo mà phụ huynh xem (qua giao diện thân thiện) và xem được nhật ký thay đổi luật của phụ huynh. |
| **NT6** | **An toàn có ưu tiên tuyệt đối** | Miễn chặn vĩnh viễn: cổng thông tin trường học, **Tổng đài quốc gia bảo vệ trẻ em 111**, dịch vụ cứu hộ khẩn cấp. Việc khóa máy không bao giờ chặn cuộc gọi khẩn cấp của hệ điều hành. |

### Danh mục CẤM tuyệt đối
Sản phẩm **KHÔNG** được phép hiện thực:
1. Đọc nội dung tin nhắn, email, tài liệu cá nhân.
2. Ẩn tiến trình, ẩn dịch vụ, dùng kỹ thuật rootkit hoặc chống gỡ kiểu mã độc.
3. Gửi dữ liệu người dùng tới dịch vụ bên thứ ba.
4. Thử nghiệm trên trẻ em thật hoặc trên máy tính người khác khi không có sự đồng ý (và tuyệt đối không sử dụng tên miền người lớn thật làm dữ liệu thử nghiệm).

---

## 3. Kiến trúc hệ thống & Giao thức

### 3.1. Sơ đồ kiến trúc tổng thể

```text
  MÁY CỦA TRẺ (Windows 10/11)                      MÁY CHỦ (LAN hoặc VPS lab)
+------------------------------+                 +------------------------------+
| OGK-Agent (Python)           |                 | OGK-Server (FastAPI)         |
| +--------------------------+ |     HTTPS       | +--------------------------+ |
| | Windows Service (SYSTEM) | |    TLS 1.2+     | | /auth /enroll /policy    | |
| | - Policy Enforcer        | |<--------------->| | /events /commands        | |
| | - Screen-time Counter    | |  heartbeat 60s  | | /reports /audit          | |
| | - App Controller         | |                 | +--------------------------+ |
| | - DNS Proxy 127.0.0.1:53 | |    WebSocket    | | SQLite (WAL) +SQLAlchemy | |
| | - Local cache (SQLite)   | |    lệnh gấp     | | (policy, event, audit)   | |
| +--------------------------+ |                 +------------------------------+
|              ^               |                                ^
|              | named pipe    |                                | HTTPS
|              | / localhost   |                                |
| +--------------------------+ |                 +------------------------------+
| | Tray UI (quyền user)     | |                 | Dashboard phụ huynh (web)    |
| | - Đồng hồ còn lại        | |                 | - Lịch & Quota               |
| | - Nút 'Xin thêm giờ'     | |                 | - Báo cáo & Yêu cầu          |
| | - Màn hình minh bạch     | |                 | - Cấu hình từ xa, mọi thiết  |
| +--------------------------+ |                 |   bị (máy tính & điện thoại) |
+------------------------------+                 +------------------------------+
```

### 3.2. Các thành phần chính

| Thành phần | Trách nhiệm chính | Ghi chú kỹ thuật |
| :--- | :--- | :--- |
| **OGK-Agent — Service** | Áp dụng chính sách, đếm thời gian, chặn ứng dụng, phân giải DNS có lọc, đệm sự kiện khi mất mạng | Chạy dưới `LocalSystem`; dùng `pywin32` (`win32serviceutil`), `psutil`; tự khôi phục qua Service Recovery Options của SCM |
| **OGK-Agent — Tray UI** | Giao diện dành cho trẻ: đồng hồ còn lại, giải thích lý do bị chặn, gửi yêu cầu NT3, màn hình minh bạch NT5 | Chạy trong phiên người dùng; giao tiếp với service qua Named Pipe hoặc HTTP `127.0.0.1` có token cục bộ |
| **OGK-Server** | Xác thực phụ huynh, quản lý trẻ/thiết bị, phát hành chính sách ký HMAC, nhận sự kiện, tổng hợp báo cáo, ghi nhật ký kiểm toán | FastAPI + Uvicorn + TLS 1.2+; SQLite chế độ WAL; phân trang và giới hạn tần suất (rate limit) |
| **Dashboard phụ huynh** | Cấu hình từ xa: quota, lịch tuần 7×48, danh sách app/miền, gửi lệnh khẩn, duyệt yêu cầu, xem báo cáo & xóa dữ liệu | Jinja2 + HTMX (hoặc HTML/JS nhẹ), giao diện responsive dùng tốt trên trình duyệt điện thoại |
| **Kho dữ liệu cục bộ** | Bản sao chính sách gần nhất + hàng đợi sự kiện ngoại tuyến | SQLite đặt trong `%ProgramData%\KidGuard\` với Windows ACL chỉ `SYSTEM` và `Administrators` được phép ghi |

### 3.3. Vòng đời & Giao thức truyền thông

- **Ghép đôi (Enrollment):** Phụ huynh tạo mã ghép **8 ký tự** (hiệu lực **10 phút**) trên Dashboard; agent gửi mã kèm `device_fingerprint`; server cấp `device_id` và cặp token (**access token 15 phút + refresh token dài hạn**).
- **Nhịp tim (Heartbeat 60 giây):** Agent gửi trạng thái hoạt động, quota đã dùng, `policy_version` hiện tại; server trả `policy_version` mới nhất và danh sách lệnh chờ. Khi lệch phiên bản, agent gọi `GET /policy` và xác minh chữ ký **HMAC-SHA256**.
- **Lệnh khẩn qua WebSocket:** Các lệnh `lock_now`, `unlock`, `add_15m`, `wipe_local_data` được đẩy từ server xuống agent với **độ trễ dưới 5 giây**.
- **Chế độ ngoại tuyến:** Agent tiếp tục áp dụng chính sách từ bộ nhớ đệm, tiếp tục đếm giờ, đệm sự kiện cục bộ; khi có mạng trở lại sẽ đồng bộ theo lô có **`idempotency_key`** để tránh đếm trùng.
- **Chính sách hết hạn khi mất kết nối:** Được cấu hình rõ (`fail-open` hoặc `fail-closed` sau `N` ngày mất mạng) và tài liệu hóa lý do lựa chọn trong báo cáo / `PRIVACY.md`.

---

## 4. Tính năng chính của sản phẩm (F1–F5)

### F1. Quản lý thời gian sử dụng
- **Hạn mức theo ngày:** Cấu hình riêng cho ngày thường và cuối tuần (ví dụ: 90 phút/ngày; nghiệm thu đặt quota 3 phút khóa đúng hạn).
- **Lịch tuần 7×48:** Ma trận cho phép/khóa với độ phân giải 30 phút; ngoài khung giờ cho phép máy bị khóa trong vòng **≤ 5 giây**.
- **Đếm thời gian sử dụng thực:** Không tính giờ khi máy đang khóa hoặc không có thao tác quá 5 phút (sai số ≤ ±30 giây mỗi giờ).
- **Cảnh báo & ân hạn:** Nhắc trước **10, 5 và 1 phút**; có **khoảng ân hạn 60 giây** để trẻ lưu bài trước khi khóa.
- **Chống chỉnh đồng hồ hệ thống:** Kết hợp đồng hồ đơn điệu và đối chiếu giờ máy chủ (lùi đồng hồ 3 giờ không làm tăng quota và có ghi nhận sự kiện bất thường).
- *(Nên có)* Ngân sách thời gian độc lập theo nhóm ứng dụng (ví dụ: học tập không giới hạn, trò chơi 45 phút).

### F2. Lọc và kiểm soát ứng dụng / website theo độ tuổi
- **Kiểm soát ứng dụng:** Danh sách cho phép/chặn đối chiếu đồng thời **tên tiến trình và mã băm SHA-256** của tệp thực thi (đổi tên `notepad.exe` thành `game.exe` vẫn nhận diện đúng). Khi chặn sẽ kết thúc tiến trình và hiển thị cửa sổ giải thích lý do (NT4).
- **DNS Proxy cục bộ (`127.0.0.1:53`):** Hỗ trợ chặn theo tên miền và **toàn bộ tên miền con**, xử lý phát hiện điểm cuối DoH; đạt tiêu chí chặn **≥ 95%** trong bộ 50 tên miền kiểm thử và **0 dương tính giả** trên 20 tên miền giáo dục.
- **Phân loại 6 nhóm tên miền:** Giáo dục, giải trí, mạng xã hội, trò chơi, không phù hợp lứa tuổi *(mô phỏng trung tính, không dùng web người lớn thật)*, chưa phân loại — tối thiểu **200 mục** với chính sách mặc định cho trẻ **6–11 tuổi**.
- **Cưỡng chế SafeSearch:** Ánh xạ bản ghi DNS cưỡng chế tìm kiếm an toàn (ví dụ: Google → `forcesafesearch.google.com`).

### F3. Ghi nhận & Báo cáo hoạt động minh bạch
- **Lược đồ sự kiện tối giản (7 trường bắt buộc):** `ts`, `device_id`, `child_id`, `type`, `subject`, `duration_sec`, `policy_id` với `type ∈ {app_start, app_stop, domain_query, blocked_app, blocked_domain, quota_warning, locked, unlock_request, override_granted}`. Trường `subject` chỉ lưu tên ứng dụng hoặc tên miền cấp hai (không URL đầy đủ).
- **Dashboard phụ huynh:** Biểu đồ thời lượng theo ngày/tuần, top 10 ứng dụng, top 10 tên miền, số lần bị chặn và danh sách yêu cầu từ trẻ.
- **Màn hình `'Hôm nay em đã dùng gì'` cho trẻ:** Cùng bộ dữ liệu với phụ huynh nhưng trình bày bằng ngôn ngữ thân thiện và hình ảnh minh họa.
- **Lưu trữ 90 ngày & quyền xóa dữ liệu:** Có tác vụ tự động dọn dữ liệu quá 90 ngày và nút **`'Xóa toàn bộ dữ liệu của con tôi'`** xóa đồng thời trên server và bộ đệm agent.
- **Tệp `PRIVACY.md`:** Bảng minh bạch `Trường dữ liệu ↔ Mục đích ↔ Thời hạn lưu ↔ Ai xem được`.

### F4. Quản lý từ xa & Kiểm toán
- Mô hình **`1 phụ huynh : n trẻ : m thiết bị`**.
- Thay đổi chính sách trên Dashboard có hiệu lực trên máy trẻ trong vòng **60 giây**; lệnh khẩn trong vòng **5 giây**.
- Chính sách được đánh số phiên bản (`policy_version`) và ký **HMAC-SHA256** để agent từ chối chính sách bị chỉnh sửa trái phép.
- **Nhật ký kiểm toán (Audit log):** Ghi rõ ai thay đổi, lúc nào, từ địa chỉ IP nào, giá trị cũ và giá trị mới. Trẻ được quyền xem nhật ký này (NT5).

### F5. Bảo mật & Quyền riêng tư
- **Xác thực phụ huynh:** Băm mật khẩu bằng **Argon2id/scrypt**, tối thiểu 10 ký tự, khóa tạm **15 phút sau 5 lần sai**, rate limit theo IP.
- **Phiên làm việc:** Cookie `HttpOnly`, `Secure`, `SameSite=Lax`; hạn phiên **12 giờ**; đăng xuất hủy phiên phía máy chủ; chống **CSRF** cho mọi thao tác ghi.
- **Kênh truyền:** **TLS 1.2+** (CA tự ký cho môi trường lab); agent **ghim chứng chỉ (certificate pinning)** và từ chối kết nối khi không khớp.
- **Định danh thiết bị:** Access token hạn **15 phút** + refresh token; gắn với `device_id`; có danh sách thu hồi khi gỡ thiết bị.
- **Dữ liệu lưu trữ:** Mã hóa trường nhạy cảm bằng **AES-GCM**; khóa lấy từ biến môi trường hoặc **DPAPI**, không hardcode; băm bí mật thiết bị.
- **Phân quyền & Chống IDOR:** 3 vai trò (`parent`, `child-view`, `admin`); kiểm tra quyền sở hữu ở tầng truy vấn SQL.
- **Đặc quyền cục bộ:** Tài khoản trẻ không thuộc nhóm `Administrators`; thư mục dữ liệu agent đặt ACL chỉ `SYSTEM` và `Administrators` được ghi.
- **Chống lạm dụng:** Không có chế độ ẩn. **Nếu không thể hiển thị biểu tượng Tray UI, agent phải tự dừng.**

---

## 5. Công nghệ sử dụng

- **Ngôn ngữ:** Python 3.11+
- **Backend / API / WebSocket:** FastAPI, Uvicorn (TLS 1.2+), SQLAlchemy
- **Cơ sở dữ liệu:** SQLite (chế độ WAL trên Server & Local Cache trên Agent)
- **Hệ thống & Mạng Windows:** `pywin32` (`win32serviceutil`, `win32security`, `win32crypt`/DPAPI), `psutil`, DNS Proxy `127.0.0.1:53`
- **Bảo mật:** Argon2id / scrypt, AES-GCM, HMAC-SHA256, Certificate Pinning, CSRF Token, Cookie bảo mật
- **Giao diện:** Dashboard web responsive (Jinja2 + HTMX / HTML/JS nhẹ) & Windows Tray UI

---

## 6. Cấu trúc thư mục dự án

```text
KidGuard/
├── server/                 # OGK-Server (FastAPI, database, security, WebSocket, dashboard templates/static)
├── agent/
│   ├── service/            # OGK-Agent Windows Service, local store/ACL, F1, F2, DNS proxy, IPC
│   └── tray/               # OGK-Agent Tray UI, thông báo NT1/NT3/NT4, màn hình minh bạch NT5
├── shared/                 # Hằng số và kiểu dữ liệu dùng chung
├── data/                   # Bảng phân loại >= 200 tên miền (NT6) & bộ 60 miền kiểm thử trung tính
├── certs/                  # Thư mục chứng chỉ TLS lab (không commit private key thật)
├── scripts/                # Script sinh TLS cert, cài đặt Service, tạo shortcut & đóng gói .exe
│   ├── generate_certs.py
│   ├── install_service.py
│   ├── create_desktop_shortcut.py
│   └── build_exe.py
├── assets/                 # Biểu tượng ứng dụng Desktop (kidguard.ico)
├── tests/                  # Bộ kiểm thử tự động Server, Agent & E2E (test_e2e_stage3.py)
├── kidguard_app.py         # Ứng dụng Desktop All-in-One (1-click trên Windows)
├── README.md               # Mô tả sản phẩm & hướng dẫn sử dụng chi tiết
├── PRIVACY.md              # Bảng minh bạch dữ liệu quyền riêng tư (F3)
├── instruction.md          # Hướng dẫn chạy nhanh 3 giao diện trên 1 máy (Windows & Linux)
├── task.md                 # Kế hoạch phân công tuần tự & quy định commit
├── requirements.txt        # Thư viện Python
├── .env.example            # Mẫu biến môi trường
└── .gitignore
```

---

## 7. Nhóm thực hiện & Quản lý tiến độ

Công việc được phân chia công bằng và thực hiện **tuần tự trên nhánh `main`**:

1. **Khánh** — Nền tảng dự án, `OGK-Server`, Database, Bảo mật F5, API/WebSocket, TLS Certs & Dữ liệu phân loại ≥ 200 tên miền (`25/12` → `12:00 26/12`).
2. **Nguyên** — `OGK-Agent — Windows Service`, Local Cache/ACL/DPAPI, Time Enforcer (F1), App Controller SHA-256, DNS Proxy `127.0.0.1:53` + SafeSearch (F2) & IPC (`12:00 26/12` → `09:00 27/12`).
3. **Đức** — `OGK-Agent — Tray UI` (NT1/NT3/NT4/NT5), Dashboard Phụ huynh Responsive, `PRIVACY.md`, cập nhật mục Hướng dẫn sử dụng trong `README.md` & kiểm thử tích hợp E2E (`09:00 27/12` → `23:00 27/12`).

- **Chi tiết nhiệm vụ, quy trình bàn giao (`Xong` trên group Zalo) và quy định commit:** xem tại [task.md](./task.md).
- **Bảng minh bạch dữ liệu quyền riêng tư:** xem tại [PRIVACY.md](./PRIVACY.md).
- **Hướng dẫn chạy nhanh 3 giao diện trên cùng 1 máy (Windows & Linux):** xem tại [instruction.md](./instruction.md).

---

## 8. Hướng dẫn cài đặt & Sử dụng

Hệ thống hỗ trợ **2 cách chạy** linh hoạt: **1-click bằng App Desktop** (nhanh gọn để trải nghiệm và quay demo trên 1 máy) hoặc **tách riêng Server + Windows Service `LocalSystem` + DNS Proxy** (chuẩn kiến trúc triển khai thật, demo qua LAN/điện thoại).

### 8.1. Yêu cầu môi trường & Cài đặt thư viện

- **Hệ điều hành:** Windows 10/11 (x64) cho máy chạy `OGK-Agent` và App Desktop; Windows hoặc Linux cho máy chạy `OGK-Server` / bộ kiểm thử.
- **Python:** Phiên bản **3.11 – 3.13** (đã kiểm chứng trên Python 3.13).
- **Quyền hạn:**
  - Chạy `OGK-Server`, `Tray UI` và App Desktop chế độ cơ bản: quyền người dùng bình thường (tài khoản trẻ **không** thuộc nhóm `Administrators`).
  - Bật **DNS Proxy `127.0.0.1:53`**, cài Windows Service `OGK-Agent`, áp Windows ACL cho `%ProgramData%\KidGuard\` và trỏ DNS hệ thống: cần quyền **Administrator**.

Clone repo, tạo môi trường ảo (khuyến nghị) và cài đặt thư viện:

```powershell
git clone https://github.com/khanhnguyen06112007-dot/KidGuard.git
cd KidGuard

python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install --upgrade pip
pip install -r requirements.txt
```

*(Trên Linux/WSL dùng `source .venv/bin/activate` thay cho `Activate.ps1`; gói `pywin32` tự động bỏ qua trên Linux nhờ điều kiện `sys_platform == "win32"` trong `requirements.txt`.)*

---

### 8.2. Cách 1 (Khuyên dùng — 1 Click): Chạy bằng Ứng dụng Desktop `KidGuard All-in-One`

Phù hợp nhất khi muốn mở nhanh toàn bộ hệ thống ngay trên màn hình Desktop mà không cần mở nhiều cửa sổ terminal. Cách này hỗ trợ cả **demo trên 1 máy** lẫn **demo trên 2 máy (hoặc máy tính + điện thoại)**.

#### A. Cài đặt 1 lần duy nhất (tạo icon trên Desktop)

1. **Tạo biểu tượng chiếc khiên `KidGuard` trên Desktop:**
   ```powershell
   python scripts/create_desktop_shortcut.py
   ```
   Lệnh này tạo icon đa kích thước tại `assets/kidguard.ico` và shortcut `KidGuard.lnk` trên Desktop (chạy qua `pythonw.exe` để không bật cửa sổ console đen).

2. *(Tùy chọn)* **Đóng gói thành file `.exe` độc lập bằng PyInstaller:**
   ```powershell
   pip install pyinstaller
   python scripts/build_exe.py --shortcut
   ```

3. **Cơ chế tự động ở lần chạy đầu tiên:**
   Khi click đúp icon `KidGuard`, `kidguard_app.py` tự động thực hiện toàn bộ:
   - Sinh chứng chỉ TLS 1.2+ phòng lab (`certs/`) và tạo tệp `.env` với **4 khóa bí mật ngẫu nhiên** + `TLS_SERVER_CERT_SHA256` (nếu chưa có).
   - Khởi chạy nền `OGK-Server` (FastAPI + Uvicorn TLS 1.2+) lắng nghe trên **`0.0.0.0:8443`** — tự tái sử dụng nếu đã có server đang chạy.
   - Kết nối tới Windows Service `OGK-Agent` (nếu đã cài), hoặc tự khởi chạy `OGKAgentRuntime` cục bộ (IPC `127.0.0.1:18765`, WebSocket, F1/F2).
   - Mở **Cửa sổ Điều khiển KidGuard** (giao diện Sáng/Tối) kèm biểu tượng khay hệ thống luôn hiển thị (**NT1**).

   > **Lưu ý về DNS Proxy cổng 53:** Khi mở bình thường, Server + Agent + Tray UI + kiểm soát thời gian (F1) + kiểm soát ứng dụng hoạt động đầy đủ. Nếu muốn lọc web DNS Proxy tại `127.0.0.1:53`, hãy **chuột phải vào icon `KidGuard` → Run as administrator**.

#### B. Thao tác trên 1 máy (Tất cả trong 1)

Click đúp biểu tượng `KidGuard` trên Desktop → ngay từ **Cửa sổ Điều khiển KidGuard**, bạn có thể:
- Mở **Dashboard Phụ huynh** (`https://127.0.0.1:8443`).
- Thao tác trực tiếp các nút dành cho **Trẻ** (**NT3 / NT4 / NT5**), ghép đôi thiết bị bằng mã 8 ký tự.
- Mở **Giao diện Web Trẻ (`child-view`)** ở chế độ Ẩn danh (tránh đè cookie phiên phụ huynh).

#### C. Thao tác trên 2 máy (Khuyên dùng khi quay demo — Máy 1: Trẻ, Máy 2: Phụ huynh)

Do `kidguard_app.py` tự khởi chạy sẵn `OGK-Server` lắng nghe `0.0.0.0:8443` cùng `OGK-Agent` + `Tray UI` cục bộ, mô hình 2 máy rất gọn:
- **Máy 1 (Windows — Máy của Trẻ):** Cài repo & chạy App Desktop `KidGuard` (kiêm luôn `OGK-Server` + `OGK-Agent` + `Tray UI`).
- **Máy 2 (Laptop Windows/macOS/Linux hoặc Điện thoại — Máy của Phụ huynh):** **Không cần cài Python hay clone repo**, chỉ cần trình duyệt web.

Thực hiện theo 5 bước sau:

1. **Bước 1 — Kết nối cùng mạng LAN / Wi-Fi:**
   - Cho Máy 1 và Máy 2 kết nối cùng một mạng Wi-Fi hoặc LAN.
   - *Mẹo nếu Wi-Fi trường/quán bật **AP/Client Isolation** chặn các thiết bị thấy nhau:* bật **Mobile Hotspot** trên điện thoại (Máy 2) và cho Máy 1 kết nối vào Hotspot đó.

2. **Bước 2 — Xem IP LAN & mở cổng `8443/TCP` trên Windows Firewall của Máy 1:**
   ```powershell
   # 1. Xem địa chỉ IPv4 LAN của Máy 1 (ví dụ: 192.168.1.15)
   ipconfig

   # 2. Mở PowerShell với quyền Administrator trên Máy 1 (chỉ cần chạy 1 lần)
   New-NetFirewallRule -DisplayName "KidGuard Server 8443" -Direction Inbound -Protocol TCP -LocalPort 8443 -Action Allow
   ```
   *(Tùy chọn: nếu muốn thêm IP LAN vào chứng chỉ TLS SAN để khớp địa chỉ IP, chạy `python scripts/generate_certs.py --ip 192.168.1.15 --force` và cập nhật lại `TLS_SERVER_CERT_SHA256` trong `.env` theo `certs/pinning.json`. Bước này **không bắt buộc** để trình duyệt trên Máy 2 truy cập.)*

3. **Bước 3 — Khởi chạy App Desktop trên Máy 1 (Máy Trẻ):**
   - Click đúp icon **`KidGuard`** trên Desktop Máy 1.
   - *(Tùy chọn)* Nếu muốn demo luôn lọc web / SafeSearch qua DNS Proxy cổng `53`, chuột phải icon `KidGuard` → **Run as administrator** và trỏ DNS card mạng Máy 1 sang `127.0.0.1` (xem lệnh ở bước 5 mục 8.3; nhớ khôi phục DHCP sau khi demo xong).

4. **Bước 4 — Mở Dashboard Phụ huynh & ghép đôi từ Máy 2 (Máy Phụ huynh):**
   - Trên trình duyệt của Máy 2 (Chrome/Edge/Safari), truy cập **`https://<IP-LAN-Máy-1>:8443`** (ví dụ: `https://192.168.1.15:8443`).
   - Chấp nhận cảnh báo chứng chỉ tự ký phòng lab (*Chrome/Edge: **Advanced → Proceed***; *Safari: **Show Details → visit this website***).
   - Đăng ký / đăng nhập tài khoản Phụ huynh (mật khẩu ≥ 10 ký tự) → tạo hồ sơ Trẻ → bấm **`Tạo mã ghép 8 ký tự`**.
   - Quay lại **Máy 1**, bấm nút **`Ghép đôi thiết bị`** trên Cửa sổ Điều khiển `KidGuard` và nhập mã 8 ký tự vừa tạo.

5. **Bước 5 — Trình diễn tương tác thời gian thực giữa 2 máy & dọn dẹp:**
   - **Máy 2 → Máy 1:** Gửi lệnh khẩn **`Khóa ngay` / `Mở khóa` / `+15 phút`** hoặc chỉnh hạn mức / lịch `7×48` → Máy 1 cập nhật tức thì qua WebSocket (`< 5 giây`).
   - **Máy 1 → Máy 2:** Bấm gửi **`Xin thêm giờ`** hoặc **`Báo chặn nhầm`** → Máy 2 nhận & duyệt kèm ghi chú → Máy 1 bật hộp thoại phản hồi (**NT3**).
   - **Kiểm tra minh bạch & xóa dữ liệu:** Máy 2 xem **Báo cáo & Kiểm toán**, hoặc thử nút **`Xóa toàn bộ dữ liệu của con tôi`** (gõ xác nhận **`XOA DU LIEU`**).
   - *(Tùy chọn)* Gỡ rule Firewall trên Máy 1 sau khi kết thúc demo:
     ```powershell
     Remove-NetFirewallRule -DisplayName "KidGuard Server 8443"
     ```

> **Phân biệt với mô hình tách hẳn Server và Agent trên 2 PC Windows:** Vì `kidguard_app.py` luôn chạy cặp `Server + Agent` cục bộ trên Máy 1, nếu bạn muốn **Máy A chỉ chạy Server** (không có Agent) và **Máy B chỉ chạy Agent** kết nối từ xa qua `OGK_SERVER_URL=https://<IP-Máy-A>:8443` (kèm copy `certs/ca.crt`, `certs/pinning.json` và dùng chung `POLICY_HMAC_SECRET`), hãy sử dụng **Cách 2 (mục 8.3)**.

---

### 8.3. Cách 2 (Chuẩn hệ thống / Demo LAN & Điện thoại): Chạy riêng Server + Windows Service `LocalSystem` + DNS Proxy

Phù hợp khi muốn kiểm chứng đầy đủ cơ chế Windows Service `LocalSystem`, ACL hệ thống, SCM Recovery Options và điều khiển từ điện thoại/máy khác qua LAN.

1. **Sinh chứng chỉ TLS 1.2+ & Certificate Pinning (`certs/pinning.json`):**
   ```powershell
   # Chạy chung 1 máy (localhost / 127.0.0.1):
   .\.venv\Scripts\python.exe scripts\generate_certs.py

   # Chạy Server cho điện thoại/máy khác trong LAN truy cập (thêm IP LAN vào SAN):
   .\.venv\Scripts\python.exe scripts\generate_certs.py --ip 192.168.1.100 --force
   ```
   Tệp sinh ra (đã bị `.gitignore` chặn commit): `certs/ca.crt`, `certs/ca.key`, `certs/server.crt`, `certs/server.key`, `certs/pinning.json` kèm giá trị `TLS_SERVER_CERT_SHA256=...`.

2. **Tạo `.env` từ `.env.example` và điền 4 khóa bí mật ngẫu nhiên (không hardcode):**
   ```powershell
   Copy-Item .env.example .env

   .\.venv\Scripts\python.exe -c "import os, base64, secrets; print('AES_GCM_KEY_B64=' + base64.b64encode(os.urandom(32)).decode()); print('POLICY_HMAC_SECRET=' + secrets.token_hex(32)); print('JWT_SECRET_KEY=' + secrets.token_hex(32)); print('SESSION_SECRET_KEY=' + secrets.token_hex(32))"
   ```
   Mở `.env`, dán 4 giá trị trên và cập nhật `TLS_SERVER_CERT_SHA256` từ `certs/pinning.json`. Chế độ hết hạn ngoại tuyến mặc định là `AGENT_EXPIRE_MODE=fail-closed`, `AGENT_EXPIRE_DAYS=3`.

3. **Khởi chạy `OGK-Server` (cổng `8443`):**
   ```powershell
   .\.venv\Scripts\python.exe -m server.main
   ```
   Kiểm tra sức khỏe server tại `https://127.0.0.1:8443/health` (chấp nhận chứng chỉ tự ký phòng lab hoặc cài `certs/ca.crt` vào *Trusted Root Certification Authorities*).

4. **Cài đặt Windows Service `OGK-Agent` (mở PowerShell với quyền Administrator):**
   ```powershell
   # Xem trước kế hoạch cài đặt (không thay đổi hệ thống):
   .\.venv\Scripts\python.exe scripts\install_service.py dry-run

   # Cài đặt, áp Windows ACL, đặt Recovery Options và khởi động Service:
   .\.venv\Scripts\python.exe scripts\install_service.py install
   .\.venv\Scripts\python.exe scripts\install_service.py start
   .\.venv\Scripts\python.exe scripts\install_service.py status
   ```
   - `install` sao chép DLL runtime cần thiết cho `LocalSystem`, áp ACL chỉ cho `SYSTEM` và `Administrators` ghi vào `%ProgramData%\KidGuard\` (chỉ cấp đọc cho `ipc_token.txt`), đăng ký dịch vụ công khai **`OGK-Agent`** trong `services.msc` (**NT1**), và đặt SCM Recovery Options tự khởi động lại khi crash (`5s / 15s / 30s`) với `failureflag 0` để tôn trọng cơ chế tự dừng chống chế độ ẩn (**F5**).

5. **Trỏ DNS Windows sang `127.0.0.1` & kiểm chứng SafeSearch (F2):**
   ```powershell
   # Xem tên card mạng đang hoạt động (ví dụ: "Wi-Fi" hoặc "Ethernet")
   Get-NetAdapter | Where-Object Status -eq "Up"

   # Trỏ DNS sang DNS Proxy cục bộ (thay "Wi-Fi" bằng tên card mạng thực tế)
   Set-DnsClientServerAddress -InterfaceAlias "Wi-Fi" -ServerAddresses 127.0.0.1
   Clear-DnsClientCache

   # Kiểm chứng ép SafeSearch:
   nslookup www.google.com 127.0.0.1
   # Kỳ vọng trả CNAME: forcesafesearch.google.com

   # Khôi phục DNS tự động (DHCP) sau khi demo/test xong:
   Set-DnsClientServerAddress -InterfaceAlias "Wi-Fi" -ResetServerAddresses
   ```
   *(Khi dừng Service bình thường qua `stop`, `OGK-Agent` cũng tự gọi hàm khôi phục DNS loopback.)*

6. **Khởi chạy `Tray UI` trong vòng 60 giây sau khi start Service** (khớp `tray_startup_grace_sec=60.0` trong `agent/service/win_service.py` để gửi nhịp tim **F5**):
   ```powershell
   # Mở Tray UI trong phiên người dùng bình thường:
   .\.venv\Scripts\python.exe -m agent.tray.tray_app

   # Hoặc mở ngay hộp thoại nhập mã ghép 8 ký tự ở lần chạy đầu:
   .\.venv\Scripts\python.exe -m agent.tray.tray_app --open-enroll
   ```

7. **Dừng & gỡ Windows Service sau khi demo xong:**
   ```powershell
   .\.venv\Scripts\python.exe scripts\install_service.py stop
   .\.venv\Scripts\python.exe scripts\install_service.py uninstall
   ```

---

### 8.4. Hướng dẫn sử dụng từng bước (Phụ huynh ↔ Trẻ em)

1. **Bước 1 — Tạo tài khoản Phụ huynh & hồ sơ Trẻ:**
   - Mở `https://127.0.0.1:8443/register` (hoặc bấm nút mở Dashboard Phụ huynh trên App Desktop; có thể mở bằng IP LAN trên điện thoại).
   - Đăng ký tài khoản phụ huynh (**mật khẩu tối thiểu 10 ký tự**, băm Argon2id).
   - Tạo hồ sơ trẻ (nhóm tuổi mặc định `6-11`).
   - *(Tùy chọn)* Tạo thêm tài khoản **`child-view`** để trẻ tự đăng nhập xem báo cáo & lịch sử thay đổi luật của chính mình trên web (**NT5**).

2. **Bước 2 — Ghép đôi thiết bị bằng mã 8 ký tự:**
   - Trên Dashboard Phụ huynh, bấm **`Tạo mã ghép 8 ký tự`** (hiệu lực **10 phút**, là điểm ghi nhận đồng ý theo Nghị định 13/2023).
   - Trên App Desktop hoặc Tray UI (`agent.tray.tray_app --open-enroll`), nhập mã 8 ký tự và đặt tên thiết bị để hoàn tất ghép đôi qua TLS 1.2+ có Certificate Pinning.

3. **Bước 3 — Thao tác trên Dashboard Phụ huynh (Desktop & Mobile):**
   - **Tổng quan (`/dashboard`):** Quản lý nhiều trẻ/thiết bị; gửi lệnh khẩn **`Khóa ngay` / `Mở khóa` / `+15 phút`** qua WebSocket (`< 5 giây`); duyệt/từ chối yêu cầu **NT3** của trẻ kèm ghi chú phản hồi; thu hồi thiết bị.
   - **Chính sách (`/dashboard/children/{id}/policy`):** Chỉnh hạn mức ngày thường/cuối tuần; kéo chọn lưới **Lịch tuần `7×48`**; quản lý danh sách ứng dụng (tên + **SHA-256**) và ngân sách nhóm ứng dụng; bật/tắt 6 nhóm tên miền (**NT6** giữ nguyên các tên miền học tập/hỗ trợ như `tongdai111.vn`), **SafeSearch** và **chặn DoH**.
   - **Báo cáo & Kiểm toán (`/dashboard/children/{id}/reports`):** Xem biểu đồ ngày/tuần, Top 10 ứng dụng & tên miền, Nhật ký kiểm toán (ai sửa, lúc nào, IP, giá trị cũ ↔ mới), và nút **`Xóa toàn bộ dữ liệu của con tôi`** (xác nhận 2 bước: gõ **`XOA DU LIEU`**).

4. **Bước 4 — Thao tác trên Tray UI / App Desktop (phía Trẻ em):**
   - Theo dõi **đồng hồ thời gian còn lại** & **khung giờ cho phép hôm nay** (**F1**).
   - Nhận cảnh báo **10 / 5 / 1 phút** trước khi hết giờ và hộp thoại đếm ngược **ân hạn 60 giây** để lưu bài.
   - Khi ứng dụng/web bị chặn, đọc hộp thoại **giải thích minh bạch lý do + ai đặt luật** (**NT4**) và bấm nhanh **`Con nghĩ trang này bị chặn nhầm`** nếu cần.
   - Gửi yêu cầu **`Xin thêm giờ`** / **`Báo chặn nhầm`** (**NT3**) và nhận hộp thoại phản hồi ngay khi phụ huynh duyệt/từ chối.
   - Mở **`Hôm nay em đã dùng gì`** (**F3, NT5**) để xem biểu đồ sử dụng, Top ứng dụng/tên miền và **Audit log** thay đổi luật.
   - **Lưu ý nút đóng:** Bấm nút **`X`** trên cửa sổ App Desktop sẽ **thu nhỏ xuống khay hệ thống** (vẫn bảo vệ bình thường); chỉ khi chọn **`Thoát`** hoàn toàn mới dừng gửi nhịp tim **F5**.

5. **Bước 5 — Mở Web cho Trẻ (`child-view`):**
   - Bấm nút mở **Giao diện Trẻ (Ẩn danh)** trên App Desktop, hoặc tự mở cửa sổ ẩn danh (`Ctrl+Shift+N`) truy cập `https://127.0.0.1:8443/login` và đăng nhập bằng tài khoản `child-view`.
   - Giao diện chỉ cho phép **xem** (chống IDOR & chặn mọi thao tác ghi/sửa/xóa ở phía Server).

> Mẹo demo nhanh 3 giao diện (Phụ huynh, Trẻ Desktop, Trẻ Web) trên cùng 1 máy tính: xem thêm [instruction.md](./instruction.md).

---

### 8.5. Chạy bộ kiểm thử tự động

```powershell
# Kiểm tra cú pháp toàn bộ mã nguồn
.\.venv\Scripts\python.exe -m compileall -q server agent shared scripts tests

# Chạy toàn bộ test suite (Server + Agent + E2E Stage 3)
.\.venv\Scripts\python.exe -m pytest -v
```

Hoặc chạy riêng từng nhóm kiểm thử:

```powershell
.\.venv\Scripts\python.exe -m pytest tests\test_server.py -v
.\.venv\Scripts\python.exe -m pytest tests\test_agent.py -v
.\.venv\Scripts\python.exe -m pytest tests\test_e2e_stage3.py -v
```

---

### 8.6. Xử lý sự cố thường gặp (Troubleshooting)

- **Trình duyệt cảnh báo kết nối không an toàn (`Your connection is not private`):**
  Bình thường với chứng chỉ tự ký phòng lab. Bấm **Advanced → Proceed to 127.0.0.1 (unsafe)**, hoặc cài tệp `certs/ca.crt` vào *Trusted Root Certification Authorities* của máy demo.
- **Không lọc được web / DNS Proxy không bind cổng 53:**
  Cổng UDP/TCP `53` trên Windows yêu cầu quyền **Administrator**. Đóng App Desktop và mở lại bằng **Run as administrator**, hoặc chạy `scripts\install_service.py` từ PowerShell Admin. Kiểm tra thêm có dịch vụ nào khác đang chiếm cổng `53` không.
- **Mất mạng sau khi demo hoặc tắt đột ngột:**
  Khôi phục DNS card mạng về DHCP:
  ```powershell
  Set-DnsClientServerAddress -InterfaceAlias "Wi-Fi" -ResetServerAddresses
  Clear-DnsClientCache
  ```
- **App Desktop không khởi động khi click đúp shortcut:**
  Xem chi tiết lỗi tại log:
  - `C:\ProgramData\KidGuard\desktop_app.log` (mặc định nếu ghi được vào `ProgramData`)
  - hoặc `%LOCALAPPDATA%\KidGuard\desktop_app.log` (nếu fallback).
  Lưu ý: khi chạy qua `pythonw.exe` (không có console), lỗi thường liên quan đến thiếu thư viện Python hoặc cấu hình log; hãy chạy thử `python kidguard_app.py` trong terminal để xem log trực tiếp.
- **Lỗi xác minh Certificate Pinning hoặc chữ ký HMAC chính sách:**
  Kiểm tra giá trị `TLS_SERVER_CERT_SHA256` trong `.env` có khớp với `certs/pinning.json` hay không (nhất là sau khi chạy lại `generate_certs.py --force`), và đảm bảo Server cùng Agent dùng chung giá trị `POLICY_HMAC_SECRET`.
- **Service `OGK-Agent` tự dừng sau ~60 giây:**
  Đây là hành vi **chống chế độ ẩn (F5)** có chủ đích nếu chưa chạy `agent.tray.tray_app` gửi nhịp tim hiển thị biểu tượng khay hệ thống trong `60` giây đầu. Hãy khởi chạy Tray UI ngay sau `install_service.py start`.
