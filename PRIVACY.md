# Chính sách Quyền riêng tư & Minh bạch Dữ liệu — KidGuard (OpenGuard Kids)

> **Nguyên tắc cốt lõi:** *"Công cụ đồng hành, không phải phần mềm theo dõi lén"* (Tuân thủ **NT1–NT6**, **F3**, **F5** và tinh thần **Nghị định 13/2023/NĐ-CP** về bảo vệ dữ liệu cá nhân).

Tài liệu này công khai toàn bộ các trường dữ liệu mà **OGK-Server** và **OGK-Agent** lưu trữ, mục đích sử dụng cụ thể của từng trường, thời hạn lưu trữ và phạm vi người được phép xem. **Mọi trường không giải thích được mục đích đều đã được loại bỏ khỏi lược đồ.**

---

## 1. Bảng minh bạch trường dữ liệu bắt buộc (F3)

### 1.1. Lược đồ sự kiện sử dụng tối giản (Bảng `events` — Đúng 7 trường bắt buộc F3 + khóa chống trùng)

| Trường dữ liệu | Mục đích | Thời hạn lưu | Ai xem được |
| :--- | :--- | :--- | :--- |
| `ts` | Dấu thời gian UTC xảy ra sự kiện để vẽ biểu đồ theo ngày/tuần và đối chiếu lịch `7×48` | Tối đa **90 ngày** (tự động xóa qua `retention_cleanup_loop`) hoặc xóa ngay khi phụ huynh bấm nút xóa | Phụ huynh sở hữu, Trẻ (`child-view` / Tray UI — **NT5**), Admin |
| `device_id` | Xác định sự kiện phát sinh từ thiết bị nào trong mô hình `1 phụ huynh : n trẻ : m thiết bị` | Tối đa **90 ngày** (hoặc xóa ngay theo yêu cầu) | Phụ huynh sở hữu, Trẻ (**NT5**), Admin |
| `child_id` | Gắn sự kiện với hồ sơ trẻ và áp đặt kiểm tra quyền sở hữu ở tầng truy vấn SQL (chống IDOR) | Tối đa **90 ngày** (hoặc xóa ngay theo yêu cầu) | Phụ huynh sở hữu, Trẻ (**NT5**), Admin |
| `type` | Phân loại 1 trong 9 sự kiện hợp lệ: `app_start`, `app_stop`, `domain_query`, `blocked_app`, `blocked_domain`, `quota_warning`, `locked`, `unlock_request`, `override_granted` | Tối đa **90 ngày** (hoặc xóa ngay theo yêu cầu) | Phụ huynh sở hữu, Trẻ (**NT5**), Admin |
| `subject` | Chỉ lưu **tên ứng dụng** (ví dụ `notepad.exe`) hoặc **tên miền cấp hai eTLD+1** (ví dụ `hcmus.edu.vn`) để tổng hợp Top 10 app/domain và giải thích lý do chặn (**NT2** — bị kiểm tra chặt, cấm URL đầy đủ & tiêu đề cửa sổ) | Tối đa **90 ngày** (hoặc xóa ngay theo yêu cầu) | Phụ huynh sở hữu, Trẻ (**NT5**), Admin |
| `duration_sec` | Thời lượng sử dụng ứng dụng (giây) phục vụ thống kê thời gian thực theo ngày/tuần | Tối đa **90 ngày** (hoặc xóa ngay theo yêu cầu) | Phụ huynh sở hữu, Trẻ (**NT5**), Admin |
| `policy_id` | Liên kết sự kiện với phiên bản chính sách đã áp dụng tại thời điểm đó để giải thích minh bạch (**NT4**) | Tối đa **90 ngày** (hoặc xóa ngay theo yêu cầu) | Phụ huynh sở hữu, Trẻ (**NT5**), Admin |
| `idempotency_key` | Khóa duy nhất chống đếm trùng sự kiện khi Agent đồng bộ theo lô sau thời gian ngoại tuyến | Tối đa **90 ngày** (gắn liền vòng đời bản ghi `events`) | Hệ thống Server/Agent (kỹ thuật nội bộ) |

---

### 1.2. Các bảng quản trị tài khoản, chính sách, kiểm toán & tương tác trên `OGK-Server`

| Bảng & Trường dữ liệu | Mục đích | Thời hạn lưu | Ai xem được |
| :--- | :--- | :--- | :--- |
| **`users`**: `email`, `full_name`, `role`, `is_active` | Định danh tài khoản phụ huynh (`parent`), tài khoản xem minh bạch của trẻ (`child-view`) và quản trị (`admin`); hiển thị tên người đặt luật (**NT4**) | Cho đến khi tài khoản bị xóa | Chủ tài khoản, Admin |
| **`users`**: `password_hash`, `failed_login_attempts`, `locked_until` | Xác thực bằng **Argon2id** (không lưu mật khẩu thô) và khóa tạm **15 phút sau 5 lần nhập sai** (**F5**) | Cho đến khi tài khoản bị xóa | Chỉ hệ thống xác thực (không trả ra API) |
| **`sessions`**: `session_token_hash`, `csrf_token`, `ip_address`, `user_agent`, `expires_at`, `revoked` | Duy trì phiên đăng nhập phía máy chủ (hạn **12 giờ**), hủy phiên ngay khi đăng xuất và chống **CSRF** | Tự động dọn khi hết hạn (12 giờ) hoặc sau 7 ngày kể từ khi thu hồi | Chỉ hệ thống xác thực |
| **`children`**: `name`, `age_group`, `notes_enc` *(mã hóa AES-256-GCM)* | Quản lý hồ sơ trẻ, chọn nhóm lọc mặc định (`6–11` tuổi) và ghi chú riêng tư đã mã hóa AES-GCM | Cho đến khi xóa hồ sơ (`notes_enc` xóa ngay khi bấm *Xóa toàn bộ dữ liệu*) | Phụ huynh sở hữu, Trẻ (`name`, `age_group`), Admin |
| **`devices`**: `id`, `name`, `device_fingerprint`, `secret_hash`, `refresh_token_hash`, `encrypted_metadata` *(AES-GCM)*, `policy_version`, `last_heartbeat`, `revoked` | Định danh thiết bị Windows, xoay vòng access/refresh token, theo dõi nhịp tim 60 giây và danh sách thu hồi khi gỡ thiết bị | Cho đến khi gỡ thiết bị / xóa hồ sơ trẻ | Phụ huynh sở hữu, Trẻ (thông tin thiết bị của mình), Admin *(các trường hash/metadata mã hóa không lộ thô)* |
| **`enrollment_codes`**: `code`, `parent_id`, `child_id`, `consent_ip`, `expires_at`, `used`, `used_at` | Mã ghép đôi **8 ký tự** (hiệu lực **10 phút**) — điểm ghi nhận sự đồng ý của phụ huynh theo Nghị định 13/2023 | Tự động dọn **1 ngày** sau khi hết hạn | Phụ huynh sở hữu (khi tạo mã), hệ thống |
| **`policies`**: `child_id`, `version`, `rules_json`, `hmac_signature`, `is_active`, `updated_by_user_id` | Lưu quy tắc hạn mức, lịch tuần `7×48`, danh sách app (tên + SHA-256), lọc 6 nhóm tên miền, ngân sách nhóm app và chữ ký toàn vẹn **HMAC-SHA256** | Lưu theo vòng đời hồ sơ trẻ (phụ huynh có thể xóa các phiên bản cũ không active) | Phụ huynh sở hữu, Trẻ (**NT5**), Agent của trẻ, Admin |
| **`requests`**: `request_type`, `subject`, `requested_minutes`, `reason`, `status`, `parent_note`, `reviewed_by_user_id`, `reviewed_at` | Kênh tiếng nói của trẻ (**NT3**): gửi và nhận phản hồi cho yêu cầu `'Xin thêm giờ'` và `'Con nghĩ trang này bị chặn nhầm'` | Tối đa **90 ngày** sau khi xử lý (hoặc xóa ngay theo yêu cầu) | Phụ huynh sở hữu, Trẻ (**NT5**), Admin |
| **`commands`**: `device_id`, `command_type`, `payload_json`, `status`, `created_at`, `delivered_at`, `executed_at` | Đẩy lệnh khẩn (`lock_now`, `unlock`, `add_15m`, `wipe_local_data`) qua WebSocket `< 5 giây` và dự phòng qua heartbeat | Tối đa **90 ngày** (hoặc xóa ngay theo yêu cầu) | Phụ huynh sở hữu, Agent của thiết bị, Admin |
| **`audit_logs`**: `actor_user_id`, `actor_email`, `child_id`, `action`, `target_type`, `target_id`, `ip_address`, `old_value_json`, `new_value_json`, `created_at` | Nhật ký kiểm toán minh bạch hai chiều (**F4, NT5**): ghi rõ ai thay đổi, lúc nào, từ IP nào, giá trị cũ và giá trị mới | Tối đa **90 ngày** | Phụ huynh sở hữu, **Trẻ (NT5 — qua Tray UI & `child-view`)**, Admin |
| **`domain_categories`**: `domain`, `category`, `is_nt6_exempt`, `is_doh_endpoint`, `source` | Bảng phân loại công khai ≥ 200 tên miền an toàn chia 6 nhóm, cờ miễn chặn **NT6** và điểm cuối **DoH** (không chứa dữ liệu cá nhân) | Dữ liệu danh mục hệ thống | Tất cả người dùng đã đăng nhập & Agent |

---

### 1.3. Kho dữ liệu cục bộ trên máy trẻ (`%ProgramData%\KidGuard\agent_cache.db`)

Thư mục `%ProgramData%\KidGuard\` được áp đặt **Windows ACL** (`scripts/install_service.py` / `agent/service/acl_setup.py`) sao cho **chỉ `SYSTEM` và `Administrators` được quyền ghi**; riêng tệp `ipc_token.txt` chỉ cấp quyền đọc (`RX/R`) cho `BUILTIN\Users` để Tray UI giao tiếp qua `127.0.0.1`.

| Bảng cục bộ | Dữ liệu lưu & Bảo vệ | Mục đích & Thời hạn lưu |
| :--- | :--- | :--- |
| `kv_store` | `device_id`, `child_id`, `device_fingerprint`, `access_token`, `refresh_token` *(bảo vệ bằng **Windows DPAPI** / AES-GCM từ biến môi trường)*, `last_online_at`, `offline_elapsed_sec` | Duy trì phiên kết nối thiết bị có Certificate Pinning và bộ đếm thời lượng mất mạng chống chỉnh đồng hồ. Xóa sạch khi gỡ thiết bị hoặc nhận `wipe_local_data`. |
| `policy_cache` | Bản sao chính sách gần nhất (`version`, `rules_json`, `hmac_signature`) | Tiếp tục thực thi F1/F2 khi mất Internet; luôn xác minh HMAC-SHA256 trước khi nạp. |
| `quota_state` | `date_key`, `used_sec`, `bonus_sec`, `app_group_used_json`, `warnings_sent_json` | Lưu tiến độ thời gian đã dùng trong ngày (chống reset khi khởi động lại máy). Xóa ngay khi nhận `wipe_local_data`. |
| `event_queue` | Hàng đợi sự kiện chuẩn 7 trường F3 + `idempotency_key` chưa đồng bộ | Đệm sự kiện ngoại tuyến, tự đồng bộ theo lô khi có mạng và dọn dữ liệu quá **90 ngày** (hoặc xóa ngay khi nhận `wipe_local_data`). |
| `domain_categories` | Bản sao bảng phân loại 6 nhóm tên miền + cờ **NT6** + **DoH** | Phục vụ DNS Proxy `127.0.0.1:53` hoạt động hoàn toàn cục bộ, không gửi truy vấn cho bên thứ ba. |

---

## 2. Dữ liệu KidGuard TUYỆT ĐỐI KHÔNG thu thập (NT2 & Danh mục CẤM)

KidGuard cam kết và kiểm soát bằng mã nguồn (cả ở tầng Agent lẫn Pydantic validator của Server) rằng hệ thống **KHÔNG BAO GIỜ**:
1. Thu thập hay lưu **URL đầy đủ**, tham số truy vấn (`?q=...`), đường dẫn con (`/path`), hoặc nội dung trang web.
2. Thu thập **tiêu đề cửa sổ (window title)** của ứng dụng.
3. Ghi phím bấm (**keylogger**), chụp ảnh màn hình (**screenshot**), ghi âm hoặc bật webcam.
4. Đọc nội dung tin nhắn, email hay tệp tài liệu cá nhân.
5. Ẩn tiến trình, ẩn Windows Service, dùng kỹ thuật rootkit hoặc chống gỡ kiểu mã độc — **nếu biểu tượng Tray UI không hiển thị, Service bắt buộc tự dừng (F5)**.
6. Gửi bất kỳ dữ liệu nào của phụ huynh hoặc trẻ tới dịch vụ phân tích/quảng cáo bên thứ ba.

---

## 3. Phạm vi sử dụng hợp pháp & Cơ chế đồng ý (Nghị định 13/2023/NĐ-CP)

- **Phạm vi hợp pháp:** Hệ thống được xây dựng phục vụ đồ án môn học tại **Khoa CNTT, Trường ĐH Khoa học Tự nhiên, ĐHQG-HCM (HCMUS)**. Chỉ được triển khai trên thiết bị thuộc sở hữu của thành viên nhóm hoặc máy ảo/phòng lab có sự đồng ý rõ ràng; nghiêm cấm thử nghiệm trên trẻ em thật hoặc thiết bị của người khác khi chưa được đồng ý.
- **Điểm ghi nhận sự đồng ý của phụ huynh:** Trước khi bất kỳ thiết bị nào có thể kết nối vào hệ thống, phụ huynh phải chủ động đăng nhập Dashboard, chọn hồ sơ trẻ và bấm tạo **mã ghép đôi 8 ký tự** (có hiệu lực đúng **10 phút**). Máy chủ ghi nhận `consent_ip`, thời điểm tạo (`created_at`), thời điểm kích hoạt (`used_at`) và ghi vào `audit_logs` (`enrollment.code_created` và `device.enrolled`).
- **Quyền được thông báo của trẻ (NT1, NT4, NT5):** Ngay khi Agent khởi động, biểu tượng khiên KidGuard luôn hiển thị công khai trên khay hệ thống kèm thông báo khởi động; mọi lần chặn đều giải thích rõ lý do & người đặt luật; trẻ được quyền xem toàn bộ báo cáo hoạt động của chính mình và nhật ký thay đổi luật của phụ huynh.

---

## 4. Lưu trữ 90 ngày & Quyền xóa toàn bộ dữ liệu (F3)

1. **Tự động dọn dữ liệu quá 90 ngày:** `OGK-Server` chạy tác vụ nền `retention_cleanup_loop` (`server/database.py`) định kỳ xóa toàn bộ `events`, `audit_logs`, `requests` (đã xử lý) và `commands` quá `RETENTION_DAYS = 90` ngày. `OGK-Agent` cũng có cơ chế dọn `event_queue` quá 90 ngày tại `LocalStore`.
2. **Nút `'Xóa toàn bộ dữ liệu của con tôi'`:** Trên trang *Báo cáo & Kiểm toán* của Dashboard (xác nhận 2 bước), phụ huynh gọi `DELETE /children/{child_id}/data`. Server lập tức xóa sạch toàn bộ `events`, `requests`, `commands`, `notes_enc` của trẻ trên CSDL máy chủ, đồng thời phát lệnh `wipe_local_data` qua WebSocket (`< 5 giây`, dự phòng qua heartbeat) để Agent xóa sạch bộ đệm sự kiện và trạng thái quota cục bộ.

---

## 5. Lựa chọn & Lập luận Chính sách hết hạn khi mất kết nối N ngày

Khi máy trẻ mất kết nối tới `OGK-Server` trong thời gian ngắn (`< N` ngày), Agent vẫn tiếp tục áp dụng bình thường bản sao chính sách gần nhất đã ký **HMAC-SHA256** trong SQLite cache, đếm thời gian thực và đệm sự kiện ngoại tuyến có `idempotency_key`.

- **Cấu hình mặc định của nhóm:** **`AGENT_EXPIRE_MODE = fail-closed`** với ngưỡng **`AGENT_EXPIRE_DAYS = 3` ngày** (khớp với `.env.example`, `server/config.py` và `agent/service/config.py`).
- **Lập luận lựa chọn `fail-closed` sau 3 ngày:**
  1. **Chống né luật hiệu quả:** Ngăn kịch bản cố tình rút dây mạng, tắt Wi-Fi hoặc chặn cổng kết nối tới `OGK-Server` để vô hiệu hóa hạn mức thời gian (F1) và bộ lọc nội dung (F2) vô thời hạn.
  2. **Cân bằng tính sẵn sàng trong thực tế:** Ngưỡng **3 ngày (72 giờ)** đủ rộng để gia đình xử lý các sự cố mất Internet tạm thời hoặc bảo trì máy chủ mà không làm gián đoạn việc học hằng ngày của trẻ.
  3. **Chống lùi đồng hồ để kéo dài ngưỡng 3 ngày:** Thời lượng mất mạng được tính bằng `max(wall_elapsed_sec, offline_elapsed_sec)` trong đó `offline_elapsed_sec` tích lũy bền vững theo đồng hồ đơn điệu `time.monotonic()`, nên việc chỉnh lùi đồng hồ Windows không thể trì hoãn mốc hết hạn.
  4. **Đảm bảo tính nhân đạo & an toàn (NT4, NT6):** Khi kích hoạt `fail-closed` sau 3 ngày mất mạng, Agent hiển thị thông báo giải thích minh bạch lý do tạm khóa và **tuyệt đối bảo toàn danh sách miễn chặn vĩnh viễn NT6** (Tổng đài quốc gia bảo vệ trẻ em **111**, cổng trường học, dịch vụ cứu hộ và chức năng khẩn cấp của hệ điều hành).
- **Khả năng cấu hình linh hoạt (`fail-open`):** Trong trường hợp gia đình sinh sống ở khu vực mất Internet kéo dài trên 3 ngày và ưu tiên tối đa tính sẵn sàng học tập, phụ huynh có thể chuyển sang **`fail-open`** ngay trên trang *Chính sách* của Dashboard (hoặc đặt `AGENT_EXPIRE_MODE=fail-open` trong `.env`), đồng thời nhận thức rõ đánh đổi về mức độ chặt chống né luật.
