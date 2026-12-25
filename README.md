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
├── scripts/                # Script sinh TLS cert và cài đặt Windows Service
├── tests/                  # Bộ kiểm thử tự động cho Server & Agent
├── README.md               # Mô tả sản phẩm & hướng dẫn sử dụng
├── PRIVACY.md              # Bảng minh bạch dữ liệu quyền riêng tư (F3)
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
- **Bảng minh bạch dữ liệu quyền riêng tư:** xem tại `PRIVACY.md` *(được Đức tạo ở Giai đoạn 3)*.

---

## 8. Hướng dẫn cài đặt & Sử dụng

> **Ghi chú:** Mục này sẽ do **Đức** (thành viên hoàn thiện cuối cùng ở Giai đoạn 3) cập nhật chi tiết kèm các câu lệnh cài đặt, cấu hình và vận hành thực tế sau khi hoàn tất tích hợp toàn bộ sản phẩm vào ngày **27/12/2026**.

### 8.1. Yêu cầu môi trường
_(Đang chờ Đức cập nhật)_

### 8.2. Khởi tạo chứng chỉ TLS & chạy `OGK-Server`
_(Đang chờ Đức cập nhật)_

### 8.3. Cài đặt `OGK-Agent` Windows Service & cấu hình DNS `127.0.0.1`
_(Đang chờ Đức cập nhật)_

### 8.4. Khởi chạy Tray UI, ghép đôi thiết bị & sử dụng Dashboard phụ huynh
_(Đang chờ Đức cập nhật)_

### 8.5. Chạy bộ kiểm thử nghiệm thu
_(Đang chờ Đức cập nhật)_
