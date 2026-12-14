# Secure File Vault

Hệ thống lưu trữ và chia sẻ tệp tin mật theo mô hình Zero-Knowledge, kết hợp mật mã cổ điển, mật mã bất đối xứng (RSA, ECC), truyền tải chunked WebSocket qua kênh Diffie-Hellman, giấu tin LSB trên ảnh PNG và cổng giám sát quản trị.

## Thành phần chính

Hệ thống gồm 4 khối chính dùng chung lớp dữ liệu và mật mã:

| Thành phần | Thư mục / Tệp | Chức năng chính |
|---|---|---|
| Backend REST API | `backend/` | Flask 3 + SQLite, PBKDF2-SHA256 kèm salt, Base64 session token, lockout HTTP 423, Audit Log |
| WebSocket Transfer | `backend/sockets/file_transfer_ws.py` | Server asyncio + `websockets` hỗ trợ từ 3 client đồng thời, DH handshake, AES-GCM chunked, `tamper_test` |
| Desktop Client | `desktop_app/` | PyQt5 tải 6 tệp QtDesigner `.ui` với 4 view (Cipher Lab, Key & Hybrid, File Transfer, Steganography) |
| Web Portal | `backend/templates/` | Trang `/cipher-lab` công khai cho 5 hệ mã cổ điển và cổng `/admin/*` giám sát CPU/RAM qua `psutil` |

## Yêu cầu môi trường

- Python **3.11** hoặc **3.12** (khuyến nghị không dùng 3.13 để tránh lỗi `PyQt5`).
- Các thư viện liệt kê trong [requirements.txt](requirements.txt).

## Cài đặt lần đầu

Thực hiện tại thư mục gốc dự án (`SecureFileVault`):

### Windows (PowerShell)

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
Copy-Item .env.example .env
python scripts/check_env.py
```

### macOS / Linux

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
cp .env.example .env
python scripts/check_env.py
```

Kiểm tra nhanh file `.env` trước khi chạy:

- `FLASK_SECRET_KEY`: thay bằng chuỗi bí mật ngẫu nhiên trên máy cục bộ.
- `ENABLE_ACCOUNT_LOCKOUT=true`, `MAX_FAILED_LOGINS=5`, `LOCKOUT_MINUTES=5`.
- `TELEGRAM_BOT_TOKEN` và `TELEGRAM_CHAT_ID`: điền nếu muốn gửi cảnh báo Telegram thật (để giá trị mẫu sẽ chạy ở chế độ dry-run).

## Tài khoản mẫu (tự động seed khi khởi tạo DB)

| Tên đăng nhập | Mật khẩu | Vai trò | Ghi chú |
|---|---|---|---|
| `admin` | `Admin@123` | `admin` | Truy cập Web Admin Portal và toàn bộ `/api/admin/*` |
| `user1` | `User@123` | `user` | Tài khoản người dùng chuẩn kèm cặp khóa RSA-2048 mẫu |
| `user2` | `User@123` | `user` | Tài khoản người dùng chuẩn kèm khóa ECC SECP256R1 mẫu |

## Lệnh chạy từng dịch vụ

Mở từng terminal riêng đã kích hoạt `.venv` tại thư mục gốc dự án.

### 1. Tạo chứng chỉ SSL tự ký (chỉ chạy trước khi bật HTTPS)

```powershell
.venv\Scripts\python.exe certs/generate_certs.py
```

Lệnh trên sinh hai tệp `certs/cert.pem` và `certs/key.pem` (RSA-2048, `CN=localhost`, SAN `DNS:localhost`, `IP:127.0.0.1`).

### 2. Chạy Flask Backend (HTTP hoặc HTTPS)

Chế độ HTTP mặc định (`http://127.0.0.1:5000`):

```powershell
.venv\Scripts\python.exe -m backend.app
```

Chế độ HTTPS với chứng chỉ tự ký (`https://127.0.0.1:5000`):

```powershell
.venv\Scripts\python.exe -m backend.app --https
```

Tùy chọn đổi host/port:

```powershell
.venv\Scripts\python.exe -m backend.app --host 127.0.0.1 --port 5000 --https
```

Địa chỉ truy cập trên trình duyệt:

- Cipher Lab công khai: `http://127.0.0.1:5000/cipher-lab` (hoặc `https://...`)
- Cổng quản trị Web Admin: `http://127.0.0.1:5000/admin/login`

### 3. Chạy WebSocket File Transfer Server

Mặc định lắng nghe tại `ws://127.0.0.1:8765`:

```powershell
.venv\Scripts\python.exe -m backend.sockets.file_transfer_ws
```

Tùy chọn đổi cổng:

```powershell
.venv\Scripts\python.exe -m backend.sockets.file_transfer_ws --host 127.0.0.1 --port 8765
```

### 4. Chạy ứng dụng Desktop PyQt5

```powershell
.venv\Scripts\python.exe -m desktop_app.main
```

Nếu backend đang chạy chế độ `--https`, có thể cấu hình `API_BASE_URL=https://127.0.0.1:5000` trong `.env` hoặc nhập trực tiếp URL ở màn hình đăng nhập Desktop.

### 5. Chạy bộ kiểm thử tự động (pytest)

Bộ test sử dụng SQLite và thư mục `uploads` tách biệt trong `tmp_path`, không làm ảnh hưởng `vault.db` hay dữ liệu thật:

```powershell
.venv\Scripts\python.exe -m pytest -v
```

Kiểm tra biên dịch cú pháp toàn bộ mã nguồn:

```powershell
.venv\Scripts\python.exe -m compileall -q backend desktop_app tests
```

## Cấu trúc thư mục

- `backend/app.py`: Application factory `create_app()` và CLI `--https`.
- `backend/config.py`: Đọc cấu hình `.env` qua `Config.reload()`.
- `backend/models/models.py`: 6 model SQLAlchemy (`User`, `SessionToken`, `KeyRecord`, `FileRecord`, `FileShare`, `AuditLog`) và `init_db()`.
- `backend/services/`: Lớp xử lý nghiệp vụ tách riêng từng file theo thành viên (không import gộp trong `backend/services/__init__.py`).
- `backend/routes/`: REST API (`/api/*`) và Web Admin routes (`web_admin_bp`).
- `backend/sockets/file_transfer_ws.py`: WebSocket server và client truyền file theo chunk.
- `desktop_app/`: Giao diện PyQt5 (`.ui` QtDesigner, `ApiClient`, `FileTransferWorker`).
- `tests/`: Bộ unit test và integration test (`pytest`).
- `docs/`: Tài liệu hợp đồng API, Postman collection, hướng dẫn ghép code nhóm và báo cáo kiến trúc.
