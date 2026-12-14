# Báo Cáo Kiến Trúc & Triển Khai Hệ Thống Secure File Vault (Phần Của Tài)

## 1. Tổng quan Kiến trúc Hệ thống

Secure File Vault xây dựng theo mô hình Client-Server tách bạch hai kênh giao tiếp. Kênh điều khiển và dữ liệu chuẩn đi qua Flask REST API (HTTP hoặc HTTPS tự ký RSA-2048). Kênh truyền tệp dung lượng lớn chạy song song qua WebSocket bất đồng bộ (`asyncio` + `websockets`) trên cổng `8765`.

Toàn bộ dữ liệu tệp tin áp dụng nguyên tắc **Zero-Knowledge**. Client tự sinh khóa ngẫu nhiên `file_key` (AES-256-GCM), băm SHA-256 trên bản mã, ký số bằng RSA/ECC và bọc `file_key` bằng khóa công khai của chủ sở hữu (`owner_wrapped_key_b64`). Server chỉ lưu bản mã `.enc` trên đĩa, `metadata_b64`, mã băm, chữ ký số và khóa đã bọc. Mọi yêu cầu gửi kèm `file_key` hoặc `plaintext_key` đều bị server chặn ngay với mã lỗi `400 ZERO_KNOWLEDGE_VIOLATION`.

Phía máy chủ tách bạch rõ 3 lớp xử lý (Route -> Service -> Model). Lớp Route (`backend/routes/`) tiếp nhận request HTTP, kiểm tra token qua `@login_required` hoặc `@admin_required` và chuẩn hóa JSON envelope `{"success", "message", "data", "error_code"}`. Lớp Service (`backend/services/` và `backend/sockets/`) xử lý xác thực, mật mã, ký số, giấu tin LSB, giám sát `psutil` và truyền chunk WebSocket. Mỗi module dịch vụ nằm ở một file độc lập và không gom import trong `backend/services/__init__.py`. Lớp Model (`backend/models/models.py`) ánh xạ 6 thực thể SQLAlchemy ORM xuống SQLite, chuẩn hóa thời gian UTC qua `utcnow_naive()` và tự động seed dữ liệu mẫu bằng `init_db(app)`.

Phía người dùng gồm hai giao diện dùng chung backend là Web Portal và Desktop Client. Web Portal (Flask + Jinja2 + Bootstrap 5 + Chart.js) cung cấp `/cipher-lab` công khai để thực hành 5 thuật toán cổ điển và cổng `/admin/*` theo dõi CPU/RAM, người dùng, khóa, file, nhật ký Audit Log. Desktop Client (PyQt5 + QtDesigner `.ui`) gồm `LoginWindow` và `MainWindow` điều hướng 4 màn hình (`CipherLabView`, `KeyCryptoView`, `FileTransferView`, `StegoView`), gọi REST qua `ApiClient` và chạy WebSocket trên nền bằng `QThread FileTransferWorker`.

---

## 2. Bảng Phân tầng 3 Lớp (Route -> Service -> Model)

| Nhóm chức năng | Route Layer (`backend/routes/`) | Service / Socket Layer (`backend/services/`, `backend/sockets/`) | Model Layer (`backend/models/models.py`) |
|---|---|---|---|
| Xác thực & Phiên | `auth_routes.py` (`/api/auth/*`), `helpers.py` | `AuthService` (`auth_service.py`) | `User`, `SessionToken`, `AuditLog` |
| Web Lab & Admin UI | `web_admin_routes.py` (`/`, `/cipher-lab`, `/admin/*`) | `AuthService` (`auth_service.py`) | `User`, `SessionToken`, `AuditLog` |
| Hệ mã cổ điển | `cipher_routes.py` (`/api/ciphers/*`) | `CaesarCipher`, `VigenereCipher`, `RailFenceCipher`, `brute_force_caesar`, `PlayfairCipher`, `TranspositionCipher`, `analyze_character_frequency` | Không ghi DB |
| Khóa bất đối xứng & Lai | `crypto_routes.py` (`/api/crypto/*`) | `RSAService`, `ECCHybridService`, `MonitoringService` | `KeyRecord`, `User`, `AuditLog` |
| Lưu trữ & Chia sẻ File | `file_routes.py` (`/api/files/*`, `/api/users/<username>/public-key`) | `FileSignService`, `FileCryptoShareService`, `RSAService`, `ECCHybridService`, `MonitoringService` | `FileRecord`, `FileShare`, `KeyRecord`, `User`, `AuditLog` |
| Truyền tải Chunked WS | Kết nối trực tiếp `ws://127.0.0.1:8765` | `FileTransferWSServer`, `FileTransferClient`, `FileCryptoShareService` | Lưu blob `.enc` và `.meta.json` trong `UPLOAD_DIR` |
| Quản trị & Stego LSB | `admin_api_routes.py` (`/api/admin/*`, `/api/stego/*`) | `AuthService`, `MonitoringService`, `StegoService` | `User`, `FileRecord`, `KeyRecord`, `AuditLog` |

---

## 3. Danh mục Class và Method chính (Inventory)

### 3.1 Lớp ORM (`backend/models/models.py`)

| Class | Thuộc tính chính | Method |
|---|---|---|
| `User` | `id`, `username`, `email`, `password_hash`, `role`, `is_active`, `failed_login_attempts`, `locked_until`, `created_at` | `is_locked(now)`, `unlock()`, `to_dict()` |
| `SessionToken` | `id`, `token`, `user_id`, `expires_at`, `is_revoked`, `created_at` | `is_valid(now)`, `to_dict()` |
| `KeyRecord` | `id`, `user_id`, `algorithm`, `key_size_or_curve`, `public_key_pem`, `fingerprint`, `status`, `created_at` | `to_dict()` |
| `FileRecord` | `id`, `owner_id`, `original_filename`, `stored_path`, `file_size`, `metadata_b64`, `sha256_hash`, `signature_b64`, `nonce_info`, `owner_wrapped_key_b64`, `verify_status`, `created_at` | `to_dict(include_shares)` |
| `FileShare` | `id`, `file_id`, `recipient_id`, `recipient_wrapped_key_b64`, `is_revoked`, `shared_at`, `revoked_at` | `to_dict()` |
| `AuditLog` | `id`, `user_id`, `username`, `action`, `level`, `ip_address`, `details`, `created_at` | `to_dict()` |

### 3.2 Lớp Service và Socket (`backend/services/`, `backend/sockets/`)

| Module & Class | Method / Hàm công khai | Vai trò |
|---|---|---|
| `AuthService` (`auth_service.py`) | `hash_password`, `verify_password`, `register_user`, `authenticate`, `is_account_locked`, `record_failed_attempt`, `create_session`, `validate_session`, `revoke_session`, `list_users`, `get_user_by_id`, `get_user_by_username`, `unlock_user`, `update_user`, `extract_token_from_request` | Xử lý PBKDF2-SHA256 kèm salt, token Base64, khóa tạm thời (423 `ACCOUNT_LOCKED`) và ghi `AuditLog` |
| `cipher_group1_service.py` | `CaesarCipher`, `VigenereCipher`, `RailFenceCipher`, `brute_force_caesar` | Mã hóa/giải mã nhóm 1 kế thừa `AbstractCipher` và vét cạn 25 khóa Caesar |
| `cipher_group2_service.py` | `PlayfairCipher`, `TranspositionCipher`, `analyze_character_frequency` | Mã hóa/giải mã nhóm 2 kế thừa `AbstractCipher` và thống kê tần suất A-Z |
| `RSAService` (`rsa_service.py`) | `is_probable_prime`, `generate_keypair`, `encrypt`, `decrypt`, `sign_bytes`, `verify_bytes`, `sign_file`, `verify_file`, `export_private_key`, `import_private_key`, `get_key_fingerprint` | Khóa RSA, kiểm tra nguyên tố Miller-Rabin, export/import bảo vệ passphrase, ký/xác minh |
| `ECCHybridService` (`ecc_hybrid_service.py`) | `generate_ecc_keypair`, `ecdsa_sign`, `ecdsa_verify`, `ecdh_derive_shared_key`, `wrap_aes_key_rsa`, `unwrap_aes_key_rsa`, `wrap_aes_key_ecc`, `unwrap_aes_key_ecc`, `hybrid_encrypt_bytes`, `hybrid_decrypt_bytes`, `hybrid_encrypt_file`, `hybrid_decrypt_file`, `benchmark_rsa_vs_ecc` | ECDSA/ECDH, mã hóa lai AES-256-GCM + RSA/ECC, benchmark 4 cấu hình |
| `FileSignService` (`file_sign_service.py`) | `compute_file_sha256`, `compute_bytes_sha256`, `sign_file_manifest`, `verify_file_manifest` | Tính SHA-256 dạng stream, ký và xác minh manifest tệp tin |
| `FileCryptoShareService` (`file_crypto_share_service.py`) | `dh_generate_keypair`, `dh_compute_shared_secret`, `derive_session_key`, `derive_chunk_nonce`, `encrypt_chunk_gcm`, `decrypt_chunk_gcm`, `rewrap_file_key_for_share`, `revoke_file_share` | Thỏa thuận khóa DH, mã hóa AES-GCM từng chunk với nonce 12 byte, bọc lại khóa chia sẻ, thu hồi |
| `StegoService` (`stego_service.py`) | `encode_base64_payload`, `decode_base64_payload`, `calculate_png_capacity_bytes`, `embed_lsb_png`, `extract_lsb_png` | Mã hóa Base64 và nhúng/trích xuất LSB trên PNG (`backup_key` / `watermark`) |
| `MonitoringService` (`monitoring_service.py`) | `collect_system_metrics`, `record_audit_log`, `list_audit_logs`, `export_audit_logs_csv`, `send_telegram_alert`, `check_thresholds_and_alert`, `get_alert_status` | Đọc CPU/RAM/Connections qua `psutil`, lọc/xuất CSV Audit Log, cảnh báo Telegram có rate limit 60s |
| `ScannerLabService` (`scanner_lab_service.py`) | `scan_tcp_ports`, `capture_packet_summary`, `run_low_rate_login_test` | Tiện ích kiểm thử cổng TCP nội bộ, mô tả bắt gói tin lab và kiểm tra lockout |
| `FileTransferWSServer` & `FileTransferClient` (`file_transfer_ws.py`) | `handle_dh_handshake`, `handle_upload_init`, `handle_upload_chunk`, `handle_upload_complete`, `handle_download_chunk`, `start_background`, `stop`, `async_connect_and_handshake`, `async_upload_file_chunked`, `async_download_file_chunked` | Server/Client WebSocket bất đồng bộ truyền file theo chunk, hỗ trợ >= 3 client đồng thời và `tamper_test` |

### 3.3 Lớp Desktop PyQt5 (`desktop_app/`)

| Thành phần | Class chính | Nhiệm vụ |
|---|---|---|
| `desktop_app/services/api_client.py` | `ApiClient`, `ApiError` | Quản lý `requests.Session`, gắn header `Authorization: Bearer <token>`, xử lý SSL và mã lỗi API |
| `desktop_app/services/transfer_worker.py` | `FileTransferWorker(QThread)` | Thực hiện bắt tay DH + mã hóa/giải mã AES-GCM từng chunk qua WebSocket ở luồng nền |
| `desktop_app/ui/login_window.py` | `LoginWindow(QWidget)` | Tải `login_window.ui`, xử lý đăng nhập/đăng ký và hiển thị cảnh báo khóa tài khoản HTTP 423 |
| `desktop_app/ui/main_window.py` | `MainWindow(QMainWindow)` | Tải `main_window.ui`, điều hướng 4 view qua `QStackedWidget`, hiển thị badge HTTP/HTTPS và đăng xuất |
| `desktop_app/ui/views/` | `CipherLabView`, `KeyCryptoView`, `FileTransferView`, `StegoView`, `FrequencyChartWidget` | 4 màn hình nghiệp vụ Câu 1 đến Câu 4 kèm biểu đồ tần suất `QPainter` |

---

## 4. Sơ đồ Tuần tự các Luồng Nghiệp vụ (Mermaid Sequence Diagrams)

### 4.1 Luồng Upload và Download File Zero-Knowledge (WebSocket + REST)

```mermaid
sequenceDiagram
    autonumber
    participant Client as Client (PyQt5 / Test)
    participant WS as FileTransferWSServer
    participant API as Flask File API
    participant DB as SQLite & Disk

    Note over Client,DB: Pha 1 - Upload mã hóa đầu cuối
    Client->>Client: Sinh file_key (32B), base_nonce (8B), mã hóa từng chunk AES-GCM
    Client->>Client: Tính sha256_hash ciphertext, ký số RSA/ECC, bọc owner_wrapped_key_b64
    Client->>WS: JSON dh_hello (p, g, client_public)
    WS-->>Client: JSON dh_ack (session_id, server_public)
    Client->>WS: JSON upload_init (file_id, total_chunks, sha256_hash, nonce_info)
    WS-->>Client: JSON upload_ready (transfer_id)
    loop Mỗi chunk_index từ 0..N-1
        Client->>WS: JSON upload_chunk (transfer_id, chunk_index, data_b64)
        WS-->>Client: JSON upload_progress (received_chunks, percent)
    end
    Client->>WS: JSON upload_complete (transfer_id, sha256_hash, signature_b64)
    WS->>DB: Ghi ciphertext .enc và .meta.json (không lưu file_key)
    WS-->>Client: JSON upload_done (verify_status=VALID)
    Client->>API: POST /api/files/upload (metadata_b64, owner_wrapped_key_b64, sha256_hash, ciphertext)
    API->>DB: Lưu FileRecord và ghi AuditLog FILE_UPLOAD
    API-->>Client: 201 OK (file_id)

    Note over Client,DB: Pha 2 - Download và Kiểm tra toàn vẹn (hoặc Tamper Test)
    Client->>WS: JSON download_init (file_id, chunk_size, tamper_test)
    loop Mỗi chunk_index
        WS-->>Client: JSON download_chunk (data_b64, tampered)
    end
    WS-->>Client: JSON download_done (sha256_hash, nonce_info, signature_b64)
    Client->>Client: Kiểm tra SHA-256 và giải mã AES-GCM theo encrypted_chunk_size
    Client->>API: GET /api/files/{id}/verify
    API->>DB: Đối chiếu SHA-256 trên đĩa, xác minh chữ ký và ghi AuditLog FILE_VERIFY
    API-->>Client: 200 OK (valid, verify_status)
```

### 4.2 Luồng Chia sẻ (Share) và Thu hồi quyền (Revoke) Zero-Knowledge

```mermaid
sequenceDiagram
    autonumber
    participant Owner as Chủ tệp (user1)
    participant API as Flask File API
    participant DB as SQLite (KeyRecord / FileShare)
    participant Recipient as Người nhận (user2)

    Owner->>API: GET /api/users/user2/public-key
    API->>DB: Truy vấn KeyRecord active của user2
    DB-->>API: public_key_pem (ECC/RSA) + fingerprint
    API-->>Owner: 200 OK (public_key_pem)

    Owner->>Owner: Giải bọc owner_wrapped_key bằng khóa riêng của owner
    Owner->>Owner: Bọc lại file_key bằng public_key_pem của user2 (ECDH/RSA-OAEP)
    Owner->>API: POST /api/files/{id}/share (recipient_username, recipient_wrapped_key_b64)
    API->>API: Kiểm tra Zero-Knowledge (chặn nếu có file_key rõ)
    API->>DB: Tạo/Cập nhật FileShare (is_revoked=false) và AuditLog FILE_SHARE
    API-->>Owner: 201 Created (share)

    Recipient->>API: GET /api/files/{id}/download?format=json
    API->>DB: Kiểm tra FileShare active của user2
    API->>DB: Ghi AuditLog FILE_DOWNLOAD
    API-->>Recipient: 200 OK (ciphertext_b64, recipient_wrapped_key_b64)
    Recipient->>Recipient: Giải bọc khóa bằng khóa riêng user2 và giải mã AES-GCM

    Owner->>API: POST /api/files/{id}/revoke (recipient_username=user2)
    API->>DB: Cập nhật FileShare (is_revoked=true, revoked_at) và AuditLog FILE_REVOKE
    API-->>Owner: 200 OK (is_revoked=true)

    Recipient->>API: GET /api/files/{id}/download
    API->>DB: Không còn FileShare active cho user2
    API-->>Recipient: 403 ACCESS_DENIED
```

### 4.3 Luồng Xác thực, Khóa tài khoản (423) và Giám sát Admin

```mermaid
sequenceDiagram
    autonumber
    participant Client as Client / Web Browser
    participant Auth as AuthRoutes & AuthService
    participant AdminAPI as AdminAPIRoutes & MonitoringService
    participant DB as SQLite (User / SessionToken / AuditLog)

    Client->>Auth: POST /api/auth/login (username, wrong_password)
    Auth->>DB: Tăng failed_login_attempts, ghi AuditLog LOGIN_FAILED
    alt Đạt ngưỡng MAX_FAILED_LOGINS (5 lần)
        Auth->>DB: Đặt locked_until = now + LOCKOUT_MINUTES, ghi AuditLog ACCOUNT_LOCKED
        Auth-->>Client: 423 ACCOUNT_LOCKED
    else Chưa đạt ngưỡng
        Auth-->>Client: 401 INVALID_CREDENTIALS
    end

    Client->>Auth: POST /api/auth/login (admin, Admin@123)
    Auth->>DB: Kiểm tra PBKDF2-SHA256 hash, tạo SessionToken Base64, ghi LOGIN_SUCCESS
    Auth-->>Client: 200 OK (Bearer token / Flask session)

    Client->>AdminAPI: PATCH /api/admin/users/{id} (unlock=true)
    AdminAPI->>DB: Xóa locked_until, đặt failed_login_attempts=0, ghi ADMIN_USER_UPDATE
    AdminAPI-->>Client: 200 OK (user unlocked)

    loop Polling mỗi 4 giây trên Dashboard
        Client->>AdminAPI: GET /api/admin/monitoring
        AdminAPI->>AdminAPI: collect_system_metrics() qua psutil + check_thresholds_and_alert()
        AdminAPI-->>Client: 200 OK (cpu_percent, ram_percent, connections_count, stats)
        Client->>AdminAPI: GET /api/admin/alerts
        AdminAPI-->>Client: 200 OK (rate_limit 60s, lịch sử cảnh báo Telegram/dry-run)
    end
```

---

## 5. Bảng Kịch bản Kiểm thử End-to-End (Test Case Inventory)

| Mã TC | Nhóm chức năng | Tệp kiểm thử (`tests/`) | Kịch bản & Điều kiện kiểm tra | Kết quả mong đợi |
|---|---|---|---|---|
| `TC-01` | ORM Models & Seed | `test_models_and_auth.py` | Khởi tạo DB cô lập trong `tmp_path`, kiểm tra `User`, `KeyRecord`, `FileRecord`, `FileShare`, `AuditLog` | Seed đủ 3 user mẫu, `to_dict()` ẩn `password_hash`, `FileRecord` không chứa `file_key` |
| `TC-02` | PBKDF2 + Salt | `test_models_and_auth.py` | Băm cùng 1 mật khẩu 2 lần bằng `AuthService.hash_password` | Sinh 2 salt và 2 chuỗi hash khác nhau, `verify_password` đúng/sai chính xác |
| `TC-03` | Auth & Session Base64 | `test_models_and_auth.py` | Đăng ký `POST /api/auth/register`, đăng nhập `/login`, gọi `/me`, đăng xuất `/logout` | Token là Base64 hợp lệ lưu ở `SessionToken`, sau `/logout` bị thu hồi và trả `401` |
| `TC-04` | Lockout 423 & Unlock | `test_models_and_auth.py` | Đăng nhập sai 5 lần liên tiếp khi `ENABLE_ACCOUNT_LOCKOUT=true`, rồi admin mở khóa | Lần thứ 5 và lần nhập đúng tiếp theo trả `423 ACCOUNT_LOCKED`, ghi `AuditLog`, sau `PATCH unlock=true` đăng nhập `200` |
| `TC-05` | 5 Hệ mã cổ điển & Crack | `test_ciphers_and_crypto_mocks.py` | Kiểm thử `Caesar`, `Vigenere`, `RailFence`, `Playfair`, `Transposition`, `brute_force_caesar`, `analyze_character_frequency` | Mã hóa/giải mã khôi phục đúng bản rõ, brute-force trả 25 kết quả, tần suất trả đủ 26 chữ cái |
| `TC-06` | RSA & Passphrase Export | `test_ciphers_and_crypto_mocks.py` | Sinh khóa RSA + fingerprint `AA:BB:...`, export/import bảo vệ passphrase, ký/xác minh file | Nhập đúng passphrase khôi phục khóa, sai passphrase báo lỗi, sửa nội dung file làm `verify_file` trả `False` |
| `TC-07` | ECC, Hybrid & Benchmark | `test_ciphers_and_crypto_mocks.py` | ECDSA, ECDH derive key 32B, hybrid AES+RSA/ECC, `benchmark_rsa_vs_ecc` qua service và API | Bản giải mã khớp 100%, bảng benchmark có đủ 6 cột chuẩn cho RSA-2048/3072 và ECC-P256/P384 |
| `TC-08` | PNG LSB Steganography | `test_ciphers_and_crypto_mocks.py` | Nhúng/trích xuất chế độ `backup_key` và `watermark` kèm Base64 trên ảnh PNG (service + API) | Trích xuất khôi phục đúng payload, vượt dung lượng báo `ValueError` / `400` |
| `TC-09` | Zero-Knowledge Upload/Download | `test_files_and_admin_api.py` | Upload có `file_key` bị chặn; upload ciphertext multipart/JSON; tải nhị phân và `?format=json` | Từ chối `400 ZERO_KNOWLEDGE_VIOLATION` nếu có `file_key`, trên đĩa chỉ có ciphertext, ghi `FILE_UPLOAD` & `FILE_DOWNLOAD` |
| `TC-10` | Share, Revoke & Verify | `test_files_and_admin_api.py` | Tra public key `user2`, re-wrap khóa, share, tải, verify hợp lệ, revoke, tamper trên đĩa | Sau `revoke` user2 nhận `403 ACCESS_DENIED`; sửa byte trên đĩa làm `/verify` trả `TAMPERED` |
| `TC-11` | Admin Monitoring & CSV | `test_files_and_admin_api.py` | Kiểm tra `401`/`403`, `/api/admin/monitoring`, `/api/admin/alerts` rate limit, CRUD user, `/api/admin/audit-logs?format=csv` | User thường bị `403 FORBIDDEN`, alert lặp trong 60s bị `rate_limited`, CSV xuất đúng header và các dòng lọc |
| `TC-12` | Web UI & 3 Concurrent WS Clients | `test_web_and_ws.py` | Kiểm tra route `/`, `/cipher-lab`, `/admin/login`, `/admin/dashboard`; 3 client WS kết nối đồng thời | 3 client bắt tay DH, upload nhiều chunk AES-GCM song song, tải về giải mã khớp 100%, `tamper_test=True` phát hiện giả mạo |
