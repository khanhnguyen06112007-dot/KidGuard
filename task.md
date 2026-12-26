# Kế hoạch phân công & Quy định làm việc — KidGuard (OpenGuard Kids)

> **Đồ án môn học — OpenGuard Kids · Khoa CNTT, HCMUS**  
> **Repository:** `https://github.com/khanhnguyen06112007-dot/KidGuard.git`  
> **Nhánh làm việc duy nhất:** `main`  
> **Thứ tự thực hiện tuần tự:** **Khánh → Nguyên → Đức**  
> **Mục tiêu hoàn thiện sản phẩm:** Trong ngày **27/12/2026**  
> **Quay video thuyết trình demo & báo cáo:** Ngày **28/12/2026**  
> **Hạn nộp đồ án:** Ngày **29/12/2026**

---

## 1. Tổng quan tiến độ & Quy trình bàn giao tuần tự trên nhánh `main`

Vì cả 3 thành viên cùng làm việc và commit **trực tiếp trên nhánh `main`**, nhóm bắt buộc tuân thủ quy trình **nối tiếp tuần tự (không làm song song trên repo)**. Người sau chỉ được phép bắt đầu thao tác trên repository khi người trước đã đẩy code xong và nhắn đúng chữ **`Xong`** trên group Zalo.

### 1.1. Bảng phân chia thời gian chi tiết

| Giai đoạn | Thành viên | Thời gian bắt đầu | Hạn hoàn thành | Thời lượng | Phạm vi trách nhiệm chính |
| :---: | :---: | :---: | :---: | :---: | :--- |
| **Giai đoạn 1** | **Khánh** | `16:00` — **25/12/2026** | **`12:00` — 26/12/2026** | **20 giờ** | Khởi tạo nền tảng dự án, `OGK-Server` (FastAPI + Uvicorn TLS), Database (SQLite WAL + SQLAlchemy), Bảo mật F5, API/WebSocket, TLS Certs, Bộ dữ liệu ≥ 200 tên miền & danh sách miễn chặn NT6, Test server |
| **Giai đoạn 2** | **Nguyên** | `12:00` — **26/12/2026** *(sau khi Khánh nhắn `Xong`)* | **`09:00` — 27/12/2026** | **21 giờ** | `OGK-Agent — Windows Service`, Local Cache SQLite + ACL/DPAPI, Cert Pinning, Heartbeat/WebSocket, Time Enforcer (F1), App Controller SHA-256 & DNS Proxy `127.0.0.1:53` + SafeSearch (F2), IPC cục bộ, Test agent |
| **Giai đoạn 3** | **Đức** | `09:00` — **27/12/2026** *(sau khi Nguyên nhắn `Xong`)* | **`23:00` — 27/12/2026** | **14 giờ** | `OGK-Agent — Tray UI` (NT1/NT3/NT4/NT5), Dashboard Phụ huynh Web Responsive, `PRIVACY.md`, cập nhật mục **Hướng dẫn cài đặt & Sử dụng** trong `README.md`, kiểm thử tích hợp End-to-End (E2E) |
| **Giai đoạn 4** | **Cả 3 người** | `09:00` — **28/12/2026** | `23:00` — **28/12/2026** | **1 ngày** | Họp nhóm chạy demo tổng thể, quay video thuyết trình demo, hoàn thiện báo cáo đồ án |
| **Nộp bài** | **Cả 3 người** | Sáng **29/12/2026** | Theo hạn giảng viên | — | Rà soát toàn bộ repo, báo cáo, `PRIVACY.md`, `README.md`, video demo và nộp bài |

> **Lưu ý cho thời gian chờ lượt:** Trong lúc chờ Khánh và Nguyên bàn giao, **Đức** (và Nguyên trước đó) có thể đọc kỹ tài liệu, phác thảo layout UI/HTML hoặc bảng `PRIVACY.md` **cục bộ ngoài repo** để tăng tốc khi tới lượt. **Tuyệt đối không `commit` hoặc `push` lên `main` khi chưa tới lượt của mình.**

### 1.2. Quy trình bàn giao 5 bước bắt buộc

1. **Chờ tín hiệu bàn giao:** Chỉ bắt đầu làm việc trên repo sau khi thấy thành viên ngay trước mình nhắn đúng chữ **`Xong`** lên group Zalo.
2. **Đồng bộ code mới nhất:** Chạy lệnh `git pull origin main` và kiểm tra `git log -n 5 --stat` để nắm rõ những file và task người trước đã hoàn thành cùng các lưu ý kỹ thuật.
3. **Thực hiện & tự kiểm chứng:** Hoàn thành đầy đủ toàn bộ mã task được giao ở Phần 4, tự chạy các lệnh test/kiểm thử để đảm bảo hệ thống chạy đúng không lỗi cú pháp hay crash, sau đó đánh dấu `[x]` vào các task đã hoàn thành trong `task.md`.
4. **Commit chặt chẽ & đẩy lên `main`:** Commit theo đúng khuôn mẫu bắt buộc ở Phần 2 rồi chạy `git push origin main`. Tuyệt đối không tạo nhánh phụ, không `git push --force`, không đẩy xen ngang lượt người khác.
5. **Xác nhận & báo Zalo:** Mở GitHub kiểm tra toàn bộ file và commit message đã hiển thị đầy đủ trên nhánh `main`. Sau đó nhắn đúng nội dung:
   ```text
   Xong
   ```
   lên group Zalo để người kế tiếp bắt đầu làm việc.

> **Cảnh báo trễ tiến độ:** Nếu thành viên nào nhận thấy có nguy cơ trễ mốc bàn giao quá **1 giờ**, **BẮT BUỘC** phải báo lên group Zalo **trước hạn ít nhất 2 giờ** kèm tình trạng hiện tại và thời gian dự kiến xong để cả nhóm chủ động điều chỉnh.

---

## 2. Quy định chặt chẽ về Commit (Bắt buộc 100% trên nhánh `main`)

Mọi commit đẩy lên nhánh `main` của cả 3 thành viên **PHẢI** tuân thủ tuyệt đối khuôn mẫu dưới đây. **Bất kỳ commit nào sai mẫu, thiếu mục, hoặc ghi chung chung sẽ phải sửa lại trước khi người tiếp theo tiếp nhận.**

### 2.1. Khuôn mẫu Commit Message bắt buộc

```text
[<TEN>][<LOAI>] <Tóm tắt ngắn gọn công việc (tối đa 72 ký tự)>

## Task đã hoàn thành:
- [<Mã Task>] <Mô tả cụ thể việc đã làm>
- [<Mã Task>] <Mô tả cụ thể việc đã làm>

## Bug đã fix:
- [FIX] <Triệu chứng lỗi> -> <Nguyên nhân> -> <Cách đã xử lý>
(Nếu commit này không có bug nào được fix, BẮT BUỘC ghi rõ: "- Không có")

## File chính thay đổi:
- <đường dẫn file 1>
- <đường dẫn file 2>

## Kiểm chứng đã chạy:
- <Lệnh test / kịch bản đã tự kiểm tra và kết quả đạt được>
```

### 2.2. Quy ước bắt buộc cho từng trường

- **`<TEN>`** *(chỉ dùng 1 trong 3 giá trị viết hoa, không dấu)*:
  - `KHANH`
  - `NGUYEN`
  - `DUC`
- **`<LOAI>`** *(chỉ dùng 1 trong 6 giá trị viết hoa)*:
  - `FEAT`: Thêm tính năng mới.
  - `FIX`: Sửa lỗi (khi commit thuần sửa bug).
  - `DOCS`: Thêm/cập nhật tài liệu (`README.md`, `PRIVACY.md`, `task.md`, hướng dẫn).
  - `TEST`: Thêm/chỉnh sửa test suite hoặc dữ liệu kiểm thử.
  - `REFACTOR`: Tái cấu trúc mã nguồn không đổi hành vi.
  - `CHORE`: Cấu hình dự án, `.gitignore`, `requirements.txt`, script tiện ích.
- **Dòng tiêu đề:** Không quá **72 ký tự**, rõ nghĩa, không kết thúc bằng dấu chấm.
- **Mục `## Task đã hoàn thành:`**: Phải gắn đúng **mã task** (`K1.1`, `N3.2`, `D2.4`...) khớp hoàn toàn với danh sách ở Phần 4 của `task.md`.
- **Mục `## Bug đã fix:`**: **BẮT BUỘC luôn phải có mặt** trong mọi commit — tuyệt đối không được xóa mục này.
  - Nếu có bug đã xử lý: ghi đủ 3 vế `Triệu chứng lỗi -> Nguyên nhân -> Cách đã xử lý`.
  - Nếu không có bug nào được fix: ghi đúng dòng `- Không có`.
- **Mục `## File chính thay đổi:`**: Liệt kê các tệp chính đã thêm/sửa/xóa.
- **Mục `## Kiểm chứng đã chạy:`**: Ghi rõ câu lệnh hoặc kịch bản đã tự chạy test và kết quả thực tế (ví dụ: `pytest pass 18/18`, `nslookup trả forcesafesearch.google.com`).

### 2.3. Ví dụ Commit hợp lệ

#### Ví dụ 1 — Có hoàn thành task và có fix bug (`FEAT`)

```text
[KHANH][FEAT] Xay dung API policy, audit log va kiem tra HMAC

## Task đã hoàn thành:
- [K4.2] Thêm CRUD /policy cho quota, lịch tuần 7x48, app/domain và tự tăng policy_version
- [K4.2] Ký toàn vẹn HMAC-SHA256 cho policy JSON và ghi audit_logs mỗi lần thay đổi
- [K4.2] Mở endpoint GET /audit cho cả vai trò parent và child-view theo nguyên tắc NT5

## Bug đã fix:
- [FIX] Lỗi chữ ký HMAC không khớp khi client parse lại JSON -> Thứ tự key trong dict không cố định khi serialize -> Chuẩn hóa json.dumps(..., sort_keys=True, separators=(",", ":")) trước khi ký và lưu

## File chính thay đổi:
- server/routes/policy.py
- server/routes/audit.py
- server/security.py
- tests/test_server.py
- task.md

## Kiểm chứng đã chạy:
- pytest tests/test_server.py -k "policy or audit" -> pass 8/8
- Kiểm tra thủ công tài khoản child-view truy cập GET /audit của trẻ khác -> HTTP 403 (chống IDOR)
```

#### Ví dụ 2 — Cập nhật giao diện/tài liệu không phát sinh bug (`DOCS`)

```text
[DUC][DOCS] Hoan thien PRIVACY.md va cap nhat cach dung README.md

## Task đã hoàn thành:
- [D3.1] Tạo tệp PRIVACY.md dạng bảng đầy đủ trường dữ liệu, mục đích, thời hạn lưu 90 ngày và quyền truy cập
- [D3.2] Cập nhật mục Hướng dẫn cài đặt & Sử dụng trong README.md kèm lệnh chạy thực tế từ đầu đến cuối

## Bug đã fix:
- Không có

## File chính thay đổi:
- PRIVACY.md
- README.md
- task.md

## Kiểm chứng đã chạy:
- Tự chạy lại toàn bộ lệnh hướng dẫn trong README.md từ môi trường venv mới -> Server, Service và Tray UI đều khởi chạy thành công
```

### 2.4. Cách thực thi commit nhiều dòng chuẩn trên Windows PowerShell

Để tránh lỗi xuống dòng hoặc lỗi dấu nháy trong PowerShell 5.1, khuyến khích dùng file tạm `commit_msg.txt` (bắt buộc đã nằm trong `.gitignore`):

```powershell
@'
[NGUYEN][FEAT] Cai dat bo dem thoi gian F1 va chong chinh dong ho

## Task đã hoàn thành:
- [N3.1] Áp dụng hạn mức ngày thường/cuối tuần và ma trận lịch tuần 7x48
- [N3.2] Đếm thời gian thực qua GetLastInputInfo, loại trừ lúc máy khóa hoặc idle > 5 phút
- [N3.4] Dùng time.monotonic() đối chiếu giờ server chống lùi đồng hồ 3 giờ

## Bug đã fix:
- [FIX] Lùi đồng hồ hệ thống làm quota tăng thêm 180 phút -> Bộ đếm dùng datetime.now() -> Chuyển sang tính delta bằng time.monotonic() và log sự kiện bất thường khi lệch giờ > 120s

## File chính thay đổi:
- agent/service/time_enforcer.py
- tests/test_agent.py
- task.md

## Kiểm chứng đã chạy:
- pytest tests/test_agent.py -k "time_enforcer" -> pass 6/6
- Test thực tế đặt quota 3 phút và lùi đồng hồ 3 giờ -> quota giữ nguyên, máy khóa đúng hạn
'@ | Set-Content -Path commit_msg.txt -Encoding UTF8

git add -A
git commit -F commit_msg.txt
Remove-Item commit_msg.txt
git push origin main
```

### 2.5. Các hành vi bị CẤM tuyệt đối

- **CẤM** commit message cộc lốc hoặc sai mẫu (như `"update"`, `"fix"`, `"fix bug"`, `"done"`, `"xong"`, `"push code"`, `"abc"`).
- **CẤM** xóa bỏ mục `## Bug đã fix:` trong commit message.
- **CẤM** commit mã nguồn lỗi cú pháp, crash khi khởi chạy, thiếu import hoặc chưa tự kiểm chứng.
- **CẤM** commit tệp rác, thư viện ảo hoặc thông tin nhạy cảm (`.venv/`, `venv/`, `__pycache__/`, `*.pyc`, `.env`, khóa bí mật thật ngoài lab, file `*.db` cá nhân, `commit_msg.txt`).
- **CẤM** tạo nhánh khác ngoài `main`, **CẤM** `git push --force`, **CẤM** sửa/rebase/squash lịch sử commit của người trước.
- **CẤM** commit hoặc push khi người trước chưa nhắn **`Xong`** trên group Zalo.
- **CẤM** hiện thực bất kỳ mục nào trong Danh mục CẤM của đề bài (đọc nội dung tin nhắn/email/tài liệu, ẩn tiến trình/rootkit/chống gỡ kiểu mã độc, gửi dữ liệu cho bên thứ ba, dùng tên miền người lớn thật để thử nghiệm, thử nghiệm trên máy người khác/trẻ em thật không có sự đồng ý).

---

## 3. Cấu trúc thư mục thống nhất dự kiến

Cả 3 thành viên bám đúng cấu trúc thư mục này để code khớp nhau mượt mà và không xung đột:

```text
KidGuard/
├── server/                     # [Khánh] OGK-Server (FastAPI + Uvicorn TLS)
│   ├── main.py                 # Entrypoint server, middleware CSRF/rate limit, router
│   ├── config.py               # Cấu hình đọc từ biến môi trường (.env)
│   ├── database.py             # SQLAlchemy engine, SQLite WAL, cleanup 90 ngày
│   ├── models.py               # ORM models (1 phụ huynh : n trẻ : m thiết bị)
│   ├── schemas.py              # Pydantic schemas (lược đồ 7 trường F3, cấm URL đầy đủ)
│   ├── security.py             # Argon2id/scrypt, AES-GCM, HMAC-SHA256, session, IDOR
│   ├── ws_manager.py           # Quản lý kết nối WebSocket đẩy lệnh khẩn < 5s
│   ├── routes/                 # /auth, /enroll, /policy, /heartbeat, /events, /commands, /requests, /reports, /audit
│   ├── templates/              # [Đức] Giao diện Dashboard phụ huynh (Jinja2 + HTMX/HTML)
│   └── static/                 # [Đức] CSS/JS/hình minh họa responsive cho desktop & mobile
├── agent/
│   ├── service/                # [Nguyên] OGK-Agent — Windows Service (LocalSystem)
│   │   ├── win_service.py      # pywin32 (win32serviceutil) + SCM Recovery Options
│   │   ├── local_store.py      # SQLite cache tại %ProgramData%\KidGuard\ + DPAPI
│   │   ├── acl_setup.py        # Thiết lập Windows ACL chỉ SYSTEM/Administrators được ghi
│   │   ├── sync_client.py      # HTTPS TLS 1.2+ Cert Pinning, heartbeat 60s, WS, offline queue
│   │   ├── time_enforcer.py    # F1: Quota, lịch 7x48, idle 5p, cảnh báo 10/5/1p, ân hạn 60s, chống chỉnh giờ
│   │   ├── app_controller.py   # F2: Kiểm soát ứng dụng theo tên + SHA-256 (psutil)
│   │   ├── dns_proxy.py        # F2: DNS proxy 127.0.0.1:53, subdomain, DoH, SafeSearch, NT6
│   │   └── ipc_server.py       # Kênh giao tiếp cục bộ (HTTP 127.0.0.1 có token hoặc Named Pipe)
│   └── tray/                   # [Đức] OGK-Agent — Tray UI (quyền user)
│       ├── tray_app.py         # Icon khay luôn hiển thị (NT1), heartbeat với Service (F5)
│       ├── dialogs.py          # Ghép đôi 8 ký tự, cảnh báo ân hạn, pop-up giải thích chặn (NT4), yêu cầu NT3
│       └── transparency_ui.py  # Màn hình 'Hôm nay em đã dùng gì' + nhật ký thay đổi luật (NT5)
├── shared/                     # Hằng số, schema/enum dùng chung giữa Server & Agent
│   └── constants.py            # Event types, command types, NT6 exemptions, policy defaults
├── data/
│   ├── domain_categories.json  # [Khánh] >= 200 tên miền công khai an toàn (6 nhóm + NT6)
│   └── test_domains.json       # [Khánh] Bộ 60 miền kiểm thử theo Phụ lục (an toàn, không chứa web người lớn thật)
├── certs/                      # Chứa script/README hướng dẫn cert (không commit private key thật)
├── scripts/
│   ├── generate_certs.py       # [Khánh] Sinh CA tự ký & TLS cert lab + xuất SHA-256 fingerprint
│   └── install_service.py      # [Nguyên] Cài đặt/gỡ Windows Service & cấu hình Recovery Options
├── tests/
│   ├── test_server.py          # [Khánh] Kiểm thử API, bảo mật F5, HMAC, IDOR, idempotency
│   └── test_agent.py           # [Nguyên] Kiểm thử nghiệm thu F1, F2, SHA-256, SafeSearch, offline
├── README.md                   # Mô tả sản phẩm + [Đức] cập nhật Hướng dẫn cài đặt & Sử dụng
├── PRIVACY.md                  # [Đức] Bảng quyền riêng tư F3 & phạm vi sử dụng hợp pháp
├── task.md                     # Tệp quản lý phân công & quy định commit (tệp này)
├── requirements.txt            # [Khánh] Danh sách thư viện Python 3.11+
├── .env.example                # [Khánh] Biến môi trường mẫu (không chứa secret thật)
└── .gitignore                  # [Khánh] Chặn .venv, __pycache__, .env, *.db, commit_msg.txt
```

---

## 4. Phân chia nhiệm vụ chi tiết (Checklist theo Mã Task)

### Giai đoạn 1 — KHÁNH (`16:00 25/12/2026` → `12:00 26/12/2026`)
**Vai trò:** Nền tảng dự án, `OGK-Server`, Database, Bảo mật F5, API/WebSocket & Bộ dữ liệu phân loại tên miền.

#### K1 — Khởi tạo dự án & Hạ tầng TLS
- [x] **[K1.1]** Thiết lập đúng cấu trúc thư mục dự án (mục 3), tạo `.gitignore` (chặn `.venv/`, `venv/`, `__pycache__/`, `.env`, `*.db`, `*.db-wal`, `*.db-shm`, `commit_msg.txt`, private key sinh cục bộ), `requirements.txt` (Python 3.11+) và `.env.example`.
- [x] **[K1.2]** Viết script `scripts/generate_certs.py` sinh CA tự ký & chứng chỉ máy chủ hỗ trợ **TLS 1.2+** cho môi trường phòng lab, đồng thời xuất mã băm **SHA-256 fingerprint** phục vụ Certificate Pinning ở Agent.

#### K2 — Cơ sở dữ liệu (`SQLite WAL + SQLAlchemy`) & Mã hóa lưu trữ
- [x] **[K2.1]** Cấu hình SQLite chế độ **WAL** (`PRAGMA journal_mode=WAL;`) với SQLAlchemy, đảm bảo mô hình dữ liệu hỗ trợ **`1 phụ huynh : n trẻ : m thiết bị`** (F4).
- [x] **[K2.2]** Thiết kế đầy đủ bảng dữ liệu:
  - `users` (vai trò: `parent`, `child-view`, `admin`; lưu mật khẩu băm, số lần sai, thời điểm khóa tạm 15 phút)
  - `sessions` (mã phiên, user_id, CSRF token, hạn 12 giờ, cờ thu hồi khi đăng xuất)
  - `children` (thông tin trẻ gắn với `parent_id`, độ tuổi/nhóm chính sách mặc định)
  - `devices` (`device_id`, `child_id`, `device_fingerprint`, hash bí mật thiết bị, `policy_version`, `last_heartbeat`, trạng thái thu hồi `revoked`)
  - `enrollment_codes` (mã ghép 8 ký tự, `parent_id`, `child_id`, hạn **10 phút**, trạng thái đã sử dụng)
  - `policies` (`policy_id`, `child_id`, `version`, nội dung JSON: quota ngày thường/cuối tuần, lịch tuần **7×48**, danh sách allow/block app + SHA-256, danh sách miền/nhóm tuổi, ngân sách nhóm ứng dụng, chữ ký toàn vẹn **`hmac_signature`**)
  - `events` (đúng **7 trường bắt buộc F3**: `ts`, `device_id`, `child_id`, `type`, `subject`, `duration_sec`, `policy_id` + `idempotency_key` unique chống trùng)
  - `requests` (yêu cầu `'Xin thêm giờ'` và `'Con nghĩ trang này bị chặn nhầm'`, trạng thái, phản hồi của phụ huynh)
  - `commands` (`lock_now`, `unlock`, `add_15m`, `wipe_local_data`, trạng thái gửi/thực thi)
  - `audit_logs` (ai thực hiện, lúc nào, từ địa chỉ IP nào, giá trị cũ và giá trị mới)
  - `domain_categories` (lưu danh mục phân loại 6 nhóm + danh sách miễn chặn NT6)
- [x] **[K2.3]** Cài đặt tiện ích mã hóa **AES-GCM** cho trường nhạy cảm (khóa đọc từ biến môi trường, tuyệt đối không hardcode) và tác vụ nền tự động xóa sự kiện/dữ liệu quá **90 ngày** (F3, F5).

#### K3 — Xác thực, Phân quyền & Bảo mật Web (F5)
- [x] **[K3.1]** Xác thực phụ huynh: băm mật khẩu bằng **Argon2id hoặc scrypt** (`passlib`/`argon2-cffi`), bắt buộc độ dài tối thiểu **10 ký tự**, khóa tạm **15 phút** sau **5 lần** nhập sai, giới hạn tần suất (rate limit) theo IP.
- [x] **[K3.2]** Quản lý phiên làm việc: Cookie gắn đủ cờ **`HttpOnly`**, **`Secure`**, **`SameSite=Lax`**; hạn phiên **12 giờ**; đăng xuất hủy phiên ngay phía máy chủ; cơ chế chống **CSRF** cho mọi thao tác ghi (`POST`/`PUT`/`PATCH`/`DELETE`).
- [x] **[K3.3]** Phân quyền **3 vai trò (`parent`, `child-view`, `admin`)**, bắt buộc kiểm tra quyền sở hữu ở **tầng truy vấn SQL** để chống **IDOR** (không chỉ ẩn nút ở giao diện).

#### K4 — Hệ thống REST API & WebSocket (`FastAPI + Uvicorn TLS`)
- [x] **[K4.1]** Nhóm `/auth/*` & `/enroll`: đăng ký/đăng nhập/đăng xuất; phụ huynh tạo mã ghép **8 ký tự** (hạn 10 phút — điểm ghi nhận đồng ý theo Nghị định 13/2023); agent gửi mã + `device_fingerprint` nhận `device_id`, **access token 15 phút + refresh token**; endpoint refresh token và thu hồi thiết bị (revocation list khi gỡ thiết bị).
- [x] **[K4.2]** Nhóm `/policy` & `/audit`: CRUD chính sách (quota ngày thường/cuối tuần, lịch tuần 7×48, app/miền, ngân sách nhóm app), tự tăng `policy_version`, ký toàn vẹn **HMAC-SHA256**, tự động ghi `audit_logs` (ai, lúc nào, IP, giá trị cũ/mới); endpoint `GET /audit` cho phép cả `parent` và `child-view` xem (NT5).
- [x] **[K4.3]** Nhóm `/heartbeat` & `/events`:
  - `POST /heartbeat`: nhận trạng thái, quota đã dùng, `policy_version` hiện có; trả `policy_version` mới nhất và danh sách lệnh chờ (chu kỳ 60 giây).
  - `POST /events`: nhận lô sự kiện có kiểm tra **`idempotency_key`** chống đếm trùng; kiểm tra chặt `type` thuộc `{app_start, app_stop, domain_query, blocked_app, blocked_domain, quota_warning, locked, unlock_request, override_granted}` và `subject` **chỉ chứa tên ứng dụng hoặc tên miền cấp hai (cấm URL đầy đủ — NT2)**.
  - `DELETE /children/{child_id}/data`: phục vụ nút **`'Xóa toàn bộ dữ liệu của con tôi'`** — xóa sạch dữ liệu trên server đồng thời xếp lệnh `wipe_local_data` đẩy xuống agent.
- [x] **[K4.4]** Nhóm `/commands`, `/requests`, `/reports` & **`WebSocket /ws/agent/{device_id}`**: đẩy lệnh khẩn (`lock_now`, `unlock`, `add_15m`, `wipe_local_data`) độ trễ **< 5 giây**; API tạo/duyệt yêu cầu `'Xin thêm giờ'` và `'Báo chặn nhầm'`; API tổng hợp báo cáo ngày/tuần, top 10 ứng dụng, top 10 tên miền, số lần bị chặn, hỗ trợ phân trang và rate limit.

#### K5 — Bộ dữ liệu phân loại tên miền (≥ 200 mục), NT6 & Kiểm thử Server
- [x] **[K5.1]** Xây dựng `data/domain_categories.json` tối thiểu **200 tên miền công khai, an toàn** chia đúng **6 nhóm**: *giáo dục, giải trí, mạng xã hội, trò chơi, không phù hợp lứa tuổi (chỉ dùng tên miền mô phỏng trung tính — tuyệt đối cấm tên miền người lớn thật), chưa phân loại*, kèm chính sách mặc định cho trẻ **6–11 tuổi** và danh sách **miễn chặn vĩnh viễn NT6** (cổng thông tin trường học, Tổng đài quốc gia bảo vệ trẻ em **111**, dịch vụ cứu hộ khẩn cấp). Tạo thêm `data/test_domains.json` gồm 60 mục theo Phụ lục (20 giáo dục, 10 giải trí, 8 MXH, 7 trò chơi trực tuyến, 5 điểm cuối DoH, 10 tên miền mô phỏng cần chặn).
- [x] **[K5.2]** Viết và chạy `tests/test_server.py` xác nhận pass toàn bộ: đăng ký/đăng nhập Argon2id + lockout 5 lần, CSRF, chống IDOR 3 vai trò, enrollment 8 ký tự + revocation, HMAC policy, heartbeat, idempotency events (chặn URL đầy đủ), xóa toàn bộ dữ liệu và WebSocket lệnh khẩn. Sau đó tick `[x]` các task đã xong, commit đúng mẫu trên `main`, push GitHub, kiểm tra rồi nhắn **`Xong`** lên group Zalo (trước `12:00` ngày `26/12`).

---

### Giai đoạn 2 — NGUYÊN (`12:00 26/12/2026` → `09:00 27/12/2026`)
**Vai trò:** `OGK-Agent — Windows Service`, Local Cache/ACL, Kết nối TLS Pinning/WS, Bộ đếm F1, Lọc App/DNS F2 & Kênh IPC.

#### N1 — Kho dữ liệu cục bộ, ACL & Chính sách hết hạn
- [x] **[N1.1]** Xây dựng SQLite local cache tại `%ProgramData%\KidGuard\` lưu bản sao chính sách gần nhất (`policy_version` + HMAC), trạng thái quota đã dùng trong ngày và hàng đợi sự kiện ngoại tuyến kèm `idempotency_key`.
- [x] **[N1.2]** Viết `agent/service/acl_setup.py` áp đặt **Windows ACL** (`win32security`/`icacls`) cho thư mục `%ProgramData%\KidGuard\` đảm bảo **chỉ `SYSTEM` và `Administrators` được phép ghi** (tài khoản trẻ không thể sửa đổi/xóa dữ liệu agent). Bảo vệ token/bí mật thiết bị bằng **DPAPI** (`win32crypt`) hoặc AES-GCM không hardcode khóa.
- [x] **[N1.3]** Cài đặt **chính sách hết hạn khi mất kết nối N ngày** (cấu hình rõ `EXPIRE_MODE`: `fail-open` hoặc `fail-closed` sau `N` ngày mất mạng, mặc định chọn rõ 1 phương án và ghi chú lập luận bảo vệ khi vấn đáp).

#### N2 — Kết nối Server, Certificate Pinning, Heartbeat & WebSocket
- [x] **[N2.1]** Cài đặt client HTTPS/WSS dùng **TLS 1.2+** có **Certificate Pinning**: kiểm tra SHA-256 fingerprint của chứng chỉ máy chủ; **từ chối kết nối ngay nếu không khớp**.
- [x] **[N2.2]** Hoàn thiện luồng ghép đôi (`enrollment` gửi mã 8 ký tự + `device_fingerprint`), tự động refresh access token (hạn 15 phút), gửi **heartbeat mỗi 60 giây**, tự động tải `GET /policy` khi lệch `policy_version` và **xác minh chữ ký HMAC-SHA256** (từ chối áp dụng nếu chính sách bị chỉnh sửa trái phép — F4).
- [x] **[N2.3]** Kết nối **WebSocket** nhận lệnh khẩn (`lock_now`, `unlock`, `add_15m`, `wipe_local_data`) có hiệu lực **< 5 giây**. Hoàn thiện **chế độ ngoại tuyến**: tiếp tục áp dụng policy trong bộ nhớ đệm, đếm giờ, đệm sự kiện, và đồng bộ theo lô không trùng lặp (`idempotency_key`) khi có mạng lại. Xử lý lệnh `wipe_local_data` xóa sạch cache cục bộ theo yêu cầu phụ huynh.

#### N3 — F1: Bộ đếm thời gian sử dụng & Policy Enforcer
- [x] **[N3.1]** Thực thi hạn mức sử dụng theo ngày (cấu hình riêng ngày thường & cuối tuần) và ma trận **lịch tuần 7×48** (độ phân giải 30 phút; ngoài khung giờ cho phép khóa phiên trong vòng **≤ 5 giây**).
- [x] **[N3.2]** Đếm thời gian sử dụng thực qua Win32 API (`GetLastInputInfo` + kiểm tra trạng thái khóa màn hình/session lock): **không tính giờ khi máy khóa hoặc không có thao tác quá 5 phút** (độ chính xác sai số ≤ ±30 giây/giờ).
- [ ] **[N3.3]** Phát sự kiện cảnh báo trước **10, 5 và 1 phút**; triển khai **khoảng ân hạn 60 giây** để trẻ kịp lưu bài trước khi khóa phiên. Đảm bảo việc khóa máy **không bao giờ chặn cuộc gọi/chức năng khẩn cấp của hệ điều hành** (NT6).
- [ ] **[N3.4]** **Chống chỉnh đồng hồ hệ thống:** đo thời gian bằng đồng hồ đơn điệu `time.monotonic()` kết hợp đối chiếu giờ server khi heartbeat; thử nghiệm **lùi đồng hồ 3 giờ**, quota không được tăng và sự kiện bất thường phải được ghi nhận. *(Nên có: hỗ trợ bộ đếm ngân sách độc lập theo nhóm ứng dụng, ví dụ học tập không giới hạn / trò chơi 45 phút.)*

#### N4 — F2: Kiểm soát Ứng dụng (`App Controller`)
- [ ] **[N4.1]** Giám sát tiến trình đang chạy bằng `psutil`, đối chiếu đồng thời **tên tiến trình + mã băm SHA-256** của tệp thực thi (đảm bảo đổi tên `notepad.exe` thành `game.exe` vẫn bị nhận diện chính xác).
- [ ] **[N4.2]** Khi phát hiện ứng dụng bị chặn (hoặc hết ngân sách nhóm ứng dụng): kết thúc tiến trình, ghi sự kiện `blocked_app` (đúng lược đồ NT2) và gửi ngay thông báo kèm **lý do + ai đặt luật** qua kênh IPC cho Tray UI hiển thị (NT4, tuyệt đối không chặn im lặng).

#### N5 — F2: DNS Proxy cục bộ (`127.0.0.1:53`) & Cưỡng chế SafeSearch
- [ ] **[N5.1]** Xây dựng DNS Proxy cục bộ lắng nghe tại **`127.0.0.1:53`** (chuyển tiếp truy vấn hợp lệ lên upstream DNS), hỗ trợ chặn theo tên miền và **toàn bộ tên miền con**, áp dụng bảng phân loại 6 nhóm (mặc định trẻ 6–11 tuổi), phát hiện và xử lý các điểm cuối **DoH** trong bộ dữ liệu kiểm thử, và **tuyệt đối miễn chặn danh sách NT6** (cổng trường học, Tổng đài 111, cứu hộ khẩn cấp).
- [ ] **[N5.2]** Cưỡng chế **SafeSearch** của công cụ tìm kiếm bằng bản ghi DNS (ví dụ: ánh xạ Google → `forcesafesearch.google.com`, Bing → `strict.bing.com`, DuckDuckGo → `safe.duckduckgo.com`, YouTube Restricted).
- [ ] **[N5.3]** Ghi sự kiện `domain_query` / `blocked_domain` chỉ lưu **tên miền cấp hai** (tuyệt đối không lưu URL đầy đủ — NT2). Khi chặn web, gửi thông tin lý do + ai đặt luật qua IPC cho Tray UI hiển thị giải thích minh bạch (NT4, không giả vờ lỗi mạng).

#### N6 — Windows Service (`pywin32`), Kênh IPC cục bộ & Kiểm thử Agent
- [ ] **[N6.1]** Đóng gói `OGK-Agent` thành **Windows Service** chạy dưới quyền **`LocalSystem`** bằng `pywin32` (`win32serviceutil`), kèm `scripts/install_service.py` cấu hình **Service Recovery Options** của SCM để tự khởi động lại khi sự cố (tuyệt đối không ẩn tiến trình, không ẩn dịch vụ, không rootkit).
- [ ] **[N6.2]** Mở kênh **IPC cục bộ** (`HTTP 127.0.0.1` có local bearer token hoặc Named Pipe) cho phép Tray UI: lấy thời gian còn lại, nhận sự kiện cảnh báo/bị chặn, gửi yêu cầu `'Xin thêm giờ'` / `'Báo chặn nhầm'`, và đọc dữ liệu báo cáo/audit cục bộ. Cài đặt cơ chế **chống lạm dụng (F5)**: theo dõi heartbeat từ Tray UI; **nếu không thể hiển thị biểu tượng Tray UI, Service phải tự dừng**.
- [ ] **[N6.3]** Viết và chạy `tests/test_agent.py` xác nhận pass các tiêu chí nghiệm thu: đặt quota 3 phút khóa đúng hạn, lịch 7×48 khóa ≤ 5s, lùi đồng hồ 3 giờ không tăng quota, đổi tên `notepad.exe` → `game.exe` vẫn nhận diện đúng qua SHA-256, `nslookup` trả về bản ghi SafeSearch, chặn **≥ 95%** trong bộ 50 tên miền kiểm thử và **0 dương tính giả** trên 20 tên miền giáo dục, đồng bộ sự kiện offline không trùng lặp. Sau đó tick `[x]` các task đã xong, commit đúng mẫu trên `main`, push GitHub, kiểm tra rồi nhắn **`Xong`** lên group Zalo (trước `09:00` ngày `27/12`).

---

### Giai đoạn 3 — ĐỨC (`09:00 27/12/2026` → `23:00 27/12/2026`)
**Vai trò:** `OGK-Agent — Tray UI`, Dashboard Phụ huynh Web Responsive, `PRIVACY.md`, cập nhật mục Cách dùng trong `README.md` & Kiểm thử E2E.

#### D1 — `OGK-Agent — Tray UI` (Chạy trong phiên người dùng, giao tiếp IPC)
- [ ] **[D1.1]** Biểu tượng khay hệ thống **luôn hiển thị** khi agent đang chạy và phát thông báo rõ ràng khi agent khởi động (**NT1**). Duy trì gửi heartbeat định kỳ về Service qua IPC để đáp ứng cơ chế chống chế độ ẩn (F5). Thêm cửa sổ ghép đôi thiết bị bằng **mã 8 ký tự**.
- [ ] **[D1.2]** Hiển thị đồng hồ thời gian sử dụng còn lại, khung giờ cho phép trong ngày, thông báo cảnh báo các mốc **10, 5, 1 phút** và hộp thoại đếm ngược **ân hạn 60 giây** để trẻ lưu bài (F1).
- [ ] **[D1.3]** Triển khai nút **`'Xin thêm giờ'`** và nút **`'Con nghĩ trang này bị chặn nhầm'`** gửi yêu cầu qua IPC → Service → Server; nhận và hiển thị thông báo phản hồi khi phụ huynh duyệt hoặc từ chối (**NT3**).
- [ ] **[D1.4]** Cửa sổ bật lên **giải thích minh bạch** mỗi khi ứng dụng hoặc trang web bị chặn: hiển thị rõ tên ứng dụng/tên miền, lý do bị chặn và **ai là người đặt ra luật đó** (**NT4**).
- [ ] **[D1.5]** Màn hình **`'Hôm nay em đã dùng gì'`** (**F3, NT5**): hiển thị cùng bộ dữ liệu báo cáo mà phụ huynh xem bằng ngôn ngữ thân thiện trẻ em kèm hình ảnh/biểu đồ minh họa, đồng thời có tab cho phép trẻ xem **Nhật ký thay đổi luật của phụ huynh (Audit log)**.

#### D2 — Dashboard Phụ huynh (Web Responsive — Jinja2 + HTMX hoặc HTML/JS nhẹ)
- [ ] **[D2.1]** Giao diện đăng ký/đăng nhập (gắn token **CSRF**, hiển thị cảnh báo khóa 15 phút sau 5 lần nhập sai), hoạt động mượt trên cả trình duyệt **máy tính và điện thoại (responsive)**. Quản lý danh sách nhiều trẻ và nhiều thiết bị (`1 phụ huynh : n trẻ : m thiết bị`), tạo **mã ghép 8 ký tự (đếm ngược hạn 10 phút)** và nút thu hồi thiết bị.
- [ ] **[D2.2]** Trang cấu hình chính sách từ xa: chỉnh hạn mức ngày thường / cuối tuần, **lưới Lịch tuần 7×48 trực quan** (chọn/bỏ khung 30 phút), quản lý danh sách cho phép/chặn ứng dụng (tên + SHA-256), quản lý tên miền / 6 nhóm phân loại (mặc định 6–11 tuổi), và ngân sách nhóm ứng dụng.
- [ ] **[D2.3]** Khu vực **Lệnh khẩn thời gian thực (< 5 giây)**: các nút `'Khóa ngay'`, `'Mở khóa'`, `'Cộng thêm 15 phút'`. Khu vực tiếp nhận và **Duyệt / Từ chối** các yêu cầu `'Xin thêm giờ'` và `'Con nghĩ trang này bị chặn nhầm'` của trẻ kèm ô ghi chú phản hồi.
- [ ] **[D2.4]** Trang **Báo cáo & Kiểm toán**: biểu đồ thời lượng sử dụng theo ngày và theo tuần, **top 10 ứng dụng**, **top 10 tên miền**, tổng số lần bị chặn, bảng **Nhật ký kiểm toán (Audit log)** (ai, lúc nào, IP, giá trị cũ/mới), và nút **`'Xóa toàn bộ dữ liệu của con tôi'`** có xác nhận 2 bước (kích hoạt xóa đồng thời trên server và bộ đệm agent).

#### D3 — Tài liệu Quyền riêng tư (`PRIVACY.md`) & Cập nhật `README.md`
- [ ] **[D3.1]** Tạo tệp `PRIVACY.md` dạng **bảng bắt buộc (F3)**: `Trường dữ liệu | Mục đích | Thời hạn lưu | Ai xem được` (mọi trường không giải thích được mục đích phải loại khỏi lược đồ); bổ sung tuyên bố phạm vi sử dụng hợp pháp, cơ chế đồng ý theo Nghị định 13/2023 và giải thích lựa chọn chính sách hết hạn (`fail-open`/`fail-closed`).
- [ ] **[D3.2]** **Cập nhật hoàn chỉnh mục "Hướng dẫn cài đặt & Sử dụng" trong `README.md`** bằng các câu lệnh thực tế đã kiểm chứng từ đầu đến cuối (yêu cầu môi trường, cài `requirements.txt`, sinh TLS cert & cấu hình `.env`, chạy Server, cài Windows Service & cấu hình ACL/DNS `127.0.0.1`, khởi chạy Tray UI, ghép đôi thiết bị, chạy bộ test).

#### D4 — Kiểm thử tích hợp End-to-End (E2E) & Chốt sản phẩm ngày 27/12
- [ ] **[D4.1]** Chạy kiểm thử toàn trình trên Windows 10/11 đối chiếu từng tiêu chí nghiệm thu **F1–F5 & NT1–NT6**; xử lý toàn bộ lỗi tích hợp phát sinh (ghi rõ từng bug đã fix trong commit message).
- [ ] **[D4.2]** Rà soát repo sạch sẽ (không file rác, không lộ secret/DB cá nhân), tick `[x]` toàn bộ các task đã hoàn thành, commit đúng mẫu trên `main`, push GitHub, kiểm tra rồi nhắn **`Xong`** lên group Zalo **trước `23:00` ngày `27/12/2026`** để cả nhóm sẵn sàng quay video demo ngày `28/12`.

---

## 5. Kế hoạch Quay Video Thuyết trình Demo & Nộp bài (Ngày 28–29/12/2026 — Cả 3 người)

Sau khi Đức nhắn **`Xong`** vào tối 27/12, cả 3 thành viên cùng họp chạy thử và quay video thuyết trình demo (thời lượng mục tiêu **8–10 phút**, chia đều thời lượng trình bày):

### 5.1. Kịch bản phân đoạn quay video demo

| Thứ tự | Người trình bày | Thời lượng | Nội dung demo bắt buộc |
| :---: | :---: | :---: | :--- |
| **1** | **Khánh** | ~3 phút | Giới thiệu mục tiêu đồ án ("Công cụ đồng hành, không phải phần mềm theo dõi lén"), kiến trúc tổng thể & triết lý **NT1–NT6**. Demo bảo mật **F5**: mật khẩu Argon2id/lockout 5 lần, CSRF, chống IDOR 3 vai trò, AES-GCM, chứng chỉ TLS & **HMAC policy**. Demo tạo **mã ghép 8 ký tự (10 phút)** và giới thiệu bảng phân loại **≥ 200 tên miền** cùng danh sách miễn chặn **NT6**. |
| **2** | **Nguyên** | ~3–3.5 phút | Demo `OGK-Agent — Windows Service` (`LocalSystem`, SCM Recovery Options, ACL chỉ SYSTEM/Administrators được ghi). Demo **F1**: đặt quota 3 phút khóa đúng hạn, lịch **7×48** khóa ≤ 5s, **lùi đồng hồ 3 giờ** quota không tăng & ghi log bất thường. Demo **F2**: đổi tên `notepad.exe` → `game.exe` vẫn bị chặn bằng **SHA-256**, `nslookup` trả **SafeSearch**, kết quả kiểm thử bộ 50 miền (**≥ 95% chặn**, **0 dương tính giả** trên 20 miền giáo dục) và **chế độ ngoại tuyến** đồng bộ không trùng lặp. |
| **3** | **Đức** | ~3 phút | Demo **Tray UI**: biểu tượng khay luôn hiện + thông báo khởi động (**NT1**), cảnh báo **10/5/1 phút** & **ân hạn 60 giây**, cửa sổ giải thích lý do + ai đặt luật (**NT4**), gửi nút **`'Xin thêm giờ'`** & **`'Báo chặn nhầm'`** (**NT3**), màn hình **`'Hôm nay em đã dùng gì'`** + xem Audit log (**NT5**). Demo **Dashboard Phụ huynh** trên trình duyệt/điện thoại: **lệnh khẩn < 5 giây** (khóa ngay/mở khóa/+15 phút), duyệt yêu cầu của trẻ, biểu đồ báo cáo, nút **`'Xóa toàn bộ dữ liệu của con tôi'`** và lướt qua `PRIVACY.md`. |

### 5.2. Checklist nộp bài (Ngày 29/12/2026)

- [ ] Toàn bộ mã nguồn hoạt động ổn định trên nhánh `main` của GitHub.
- [ ] Mọi commit trên `main` đều tuân thủ nghiêm ngặt khuôn mẫu (Task đã hoàn thành + Bug đã fix).
- [ ] Đủ 3 tệp tài liệu chuẩn tại thư mục gốc: `README.md` (đã có hướng dẫn sử dụng đầy đủ), `PRIVACY.md` (bảng F3), `task.md` (đã tick hoàn thành).
- [ ] Có đủ dữ liệu nộp kèm: bảng phân loại tên miền ≥ 200 mục + bộ 60 miền kiểm thử trung tính an toàn (không chứa tên miền người lớn thật).
- [ ] Báo cáo đồ án đã đặc tả đầy đủ: vòng đời & giao thức mục 2.3, lựa chọn & bảo vệ chính sách hết hạn (`fail-open`/`fail-closed`), kiến trúc bảo mật F5.
- [ ] Đã xuất bản video thuyết trình demo có mặt/giọng nói đầy đủ cả 3 thành viên (Khánh, Nguyên, Đức).
- [ ] Kiểm tra link repo, báo cáo và video trước khi bấm nộp.
