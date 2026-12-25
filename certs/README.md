# Thư mục chứng chỉ TLS (Môi trường phòng lab)

Thư mục này dùng để lưu CA tự ký (`ca.crt`, `ca.key`), chứng chỉ máy chủ (`server.crt`, `server.key`) và tệp metadata SHA-256 fingerprint được sinh bởi `scripts/generate_certs.py` (nhiệm vụ `[K1.2]`).

> **Lưu ý bảo mật:** Toàn bộ tệp `*.key`, `*.pem`, `*.crt`, `*.srl`, `*.json` trong thư mục này đều đã được đưa vào `.gitignore`. Tuyệt đối không commit khóa riêng tư (private key) lên GitHub.
