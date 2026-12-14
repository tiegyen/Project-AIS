# Báo Cáo Triển Khai & Hướng Dẫn Ghép Code Nhóm (Secure File Vault)

Tài liệu này giúp 4 thành viên còn lại đối chiếu nhanh giữa phần **Thành viên 1 (Tài)** đã hoàn thiện và các vị trí đang đặt **Mock/Stub** để các bạn tự cài đặt thuật toán thật trên nhánh riêng.

---

## 1. Phạm vi Tài đã làm xong (Code thật) vs. Phần đang để Mock chờ nhóm ghép

### A. Phần code thật đã hoàn thiện (Tài phụ trách)

| Thành phần | Tệp mã nguồn | Chức năng thật đã cài đặt |
|---|---|---|
| Cấu hình & DB | `backend/config.py`, `backend/models/models.py` | Đọc `.env`, 6 lớp OOP SQLAlchemy (`User`, `SessionToken`, `KeyRecord`, `FileRecord`, `FileShare`, `AuditLog`), `init_db(app)` seed dữ liệu mẫu |
| Xác thực & Phiên | `backend/services/auth_service.py` | Đăng ký, băm mật khẩu `pbkdf2:sha256` kèm salt, tạo/thu hồi token phiên Base64, khóa tài khoản tạm thời (HTTP `423 ACCOUNT_LOCKED`), ghi `AuditLog` |
| REST API Router | `backend/routes/auth_routes.py`, `cipher_routes.py`, `crypto_routes.py`, `file_routes.py`, `admin_api_routes.py`, `helpers.py` | Đầy đủ endpoint REST chuẩn hóa JSON envelope, chặn gửi `file_key` rõ (Zero-Knowledge), phân quyền `admin`/`user`, upload/download tệp Câu 1 & share/revoke Câu 3 |
| SSL/TLS HTTPS | `certs/generate_certs.py`, `backend/app.py` | Sinh chứng chỉ tự ký RSA-2048 (`certs/cert.pem`, `certs/key.pem`), chạy Flask HTTP/HTTPS với `use_reloader=False` |
| Web UI | `backend/routes/web_admin_routes.py`, `backend/templates/*`, `backend/static/*` | Cipher Lab + 5 màn hình Web Admin (Bootstrap 5 + Chart.js tông Dark Navy) |
| Desktop App | `desktop_app/*`, `desktop_app/ui/designer/*.ui` | PyQt5 + 6 file `.ui` QtDesigner, `ApiClient` (`requests`), `FileTransferWorker` (`QThread` WebSocket), biểu đồ `QPainter` |

### B. Phần đang để Mock/Stub chờ nhóm tự cài đặt (đã gắn `# TODO: [Cau X - Thanh vien]`)

| Câu | Tệp cần thay code thật | Thành viên phụ trách | Trạng thái hiện tại |
|---|---|---|---|
| Câu 1 | `backend/services/cipher_group1_service.py` | TV2 Câu 1 (Thơ / Tú Anh) | Mock `[MOCK-CAESAR-ENC]` / `[MOCK-VIGENERE-ENC]` / `[MOCK-RAILFENCE-ENC]` + 25 dòng vét cạn giả |
| Câu 1 | `backend/services/cipher_group2_service.py` | TV3 Câu 1 (Thơ / Tú Anh) | Mock `[MOCK-PLAYFAIR-ENC]` / `[MOCK-TRANSPOSITION-ENC]` + bảng tần suất A-Z tĩnh 100 chữ |
| Câu 2 | `backend/services/rsa_service.py` | TV1 Câu 2 (Thư / Nhi) | Mock kiểm tra nguyên tố, PEM mẫu, chữ ký gắn tag `[MOCK-RSA-SIG]`, export/import bundle mock |
| Câu 2 | `backend/services/ecc_hybrid_service.py` | TV2 Câu 2 (Thư / Nhi) | Mock ECDSA/ECDH, wrap AES key, mã hóa lai `[MOCK-HYBRID]`, bảng benchmark 5 cột tĩnh |
| Câu 3 | `backend/services/file_sign_service.py` | TV1 Câu 3 (Thư / Nhi / Thơ) | Giữ SHA-256 thật cho `file_routes.py`; `sign_file_manifest` và `verify_file_manifest` trả mock `[MOCK-MANIFEST-SIG]` |
| Câu 3 | `backend/sockets/file_transfer_ws.py` | TV2 Câu 3 (Thư / Nhi / Thơ) | WebSocket Mock Server/Client hỗ trợ >= 3 client đồng thời gửi/nhận chunk và mô phỏng `tamper_test` (chưa dùng DH/GCM thật ở server/client mẫu) |
| Câu 3 | `backend/services/file_crypto_share_service.py` | TV3 Câu 3 (Thư / Nhi / Thơ) | Mock DH, nonce, `[MOCK-GCM]`, `[MOCK-REWRAP]`; giữ cập nhật `FileShare.is_revoked` trong DB |
| Câu 4 | `backend/services/stego_service.py` | TV1 Câu 4 | Base64 + kiểm tra định dạng/dung lượng PNG; `embed_lsb_png` copy ảnh gốc, `extract_lsb_png` trả `[MOCK]` |
| Câu 4 | `backend/services/monitoring_service.py` | TV3 Câu 4 | `collect_system_metrics` và `send_telegram_alert` trả mock tĩnh; giữ truy vấn và xuất CSV `AuditLog` thật |
| Câu 4 | `backend/services/scanner_lab_service.py` | TV4 Câu 4 | Stub trả kết quả quét cổng, bắt gói tin và đo tốc độ dò mật khẩu mẫu |

---

## 2. Tổng quan giao diện Web & Desktop đã dựng

### Tài khoản test mặc định (tự seed khi khởi tạo DB)
- Quản trị (`admin`): `admin` / `Admin@123`
- Người dùng 1 (`user`): `user1` / `User@123`
- Người dùng 2 (`user2`): `user2` / `User@123`

### Giao diện Web Flask (`https://127.0.0.1:5000`)

| Đường dẫn URL | Template Jinja2 | Chức năng chính |
|---|---|---|
| `/` -> `/cipher-lab` | `templates/cipher_lab.html` | Mã hóa/giải mã 5 thuật toán cổ điển, bẻ khóa Caesar vét cạn, biểu đồ cột tần suất Chart.js |
| `/admin/login` | `templates/admin/login.html` | Đăng nhập quản trị viên, hiển thị thông báo khóa tạm thời HTTP 423 |
| `/admin/dashboard` | `templates/admin/dashboard.html` | KPI CPU/RAM/Kết nối, biểu đồ thời gian thực, bảng cảnh báo Telegram & Rate Limit |
| `/admin/users` | `templates/admin/users.html` | Tìm kiếm, tạo tài khoản, đổi role, mở khóa tài khoản bị tạm khóa |
| `/admin/keys` | `templates/admin/keys.html` | Danh sách khóa RSA/ECC, vân tay SHA-256 (`AA:BB:...`), xem Public Key PEM, thu hồi |
| `/admin/files` | `templates/admin/files.html` | Danh sách bản mã trên server, xem metadata Base64, SHA-256, danh sách chia sẻ & thu hồi |
| `/admin/audit-logs` | `templates/admin/audit_logs.html` | Lọc nhật ký theo hành động/mức độ/tên đăng nhập và xuất file CSV |

### Giao diện Desktop PyQt5 (`python -m desktop_app.main`)

| Thành phần | Tệp `.ui` QtDesigner | Lớp Python |
|---|---|---|
| Cửa sổ đăng nhập | `desktop_app/ui/designer/login_window.ui` | `LoginWindow` (`login_window.py`) |
| Khung chính + Menu | `desktop_app/ui/designer/main_window.ui` | `MainWindow` (`main_window.py`) |
| Tab 1: Cipher Lab | `desktop_app/ui/designer/cipher_lab_view.ui` | `CipherLabView` + `FrequencyChartWidget` (`QPainter`) |
| Tab 2: Khóa & Mã hóa lai | `desktop_app/ui/designer/key_crypto_view.ui` | `KeyCryptoView` (`key_crypto_view.py`) |
| Tab 3: Truyền & Chia sẻ tệp | `desktop_app/ui/designer/file_transfer_view.ui` | `FileTransferView` + `FileTransferWorker` (`QThread`) |
| Tab 4: Giấu tin LSB PNG | `desktop_app/ui/designer/stego_view.ui` | `StegoView` (`stego_view.py`) |

---

## 3. Biểu đồ Sequence Diagram bám sát code thật

### (a) Đăng nhập, khóa tài khoản tạm thời & ghi Audit Log
```mermaid
sequenceDiagram
    actor User as Nguoi dung
    participant UI as LoginWindow / admin_login
    participant API as ApiClient.login
    participant Route as auth_routes.login
    participant Auth as AuthService.authenticate
    participant DB as SQLite (User, SessionToken, AuditLog)

    User->>UI: Nhap username, password
    UI->>API: login(username, password)
    API->>Route: POST /api/auth/login
    Route->>Auth: authenticate(username, password, ip)
    Auth->>DB: Truy van User theo username
    alt Dang bi khoa locked_until > now
        Auth->>DB: Ghi AuditLog (LOGIN_FAILED)
        Auth-->>Route: AuthError(423, ACCOUNT_LOCKED)
        Route-->>UI: HTTP 423 + thong bao khoa
    else Sai mat khau (check_password_hash = False)
        Auth->>DB: Tang failed_login_attempts (+ dat locked_until neu dat nguong)
        Auth->>DB: Ghi AuditLog (LOGIN_FAILED / ACCOUNT_LOCKED)
        Auth-->>Route: AuthError(401 / 423)
        Route-->>UI: HTTP 401 / 423
    else Dung mat khau
        Auth->>DB: Reset failed_login_attempts, tao SessionToken Base64
        Auth->>DB: Ghi AuditLog (LOGIN_SUCCESS)
        Auth-->>Route: {token, expires_at, user}
        Route-->>UI: HTTP 200 + luu Bearer/Session
    end
```

### (b) Cipher Lab (Mã hóa/Giải mã, Vét cạn Caesar & Phân tích tần suất)
```mermaid
sequenceDiagram
    actor Student as Nguoi dung
    participant UI as cipher_lab.js / CipherLabView
    participant Route as cipher_routes.py
    participant G1 as cipher_group1_service.py
    participant G2 as cipher_group2_service.py

    Student->>UI: Chon thuat toan, nhap van ban + khoa
    alt caesar | vigenere | rail_fence
        UI->>Route: POST /api/ciphers/encrypt
        Route->>G1: CaesarCipher / VigenereCipher / RailFenceCipher.encrypt()
        G1-->>Route: Chuoi [MOCK-...] (hoac ban ma that sau khi ghep)
    else playfair | transposition
        UI->>Route: POST /api/ciphers/encrypt
        Route->>G2: PlayfairCipher / TranspositionCipher.encrypt()
        G2-->>Route: Chuoi [MOCK-...] (hoac ban ma that sau khi ghep)
    end
    Route-->>UI: HTTP 200 {ciphertext, result}

    Student->>UI: Bam Ve bieu do / Vet can Caesar
    UI->>Route: POST /api/ciphers/frequency
    Route->>G2: analyze_character_frequency(text)
    G2-->>Route: {total_letters, frequencies[26]}
    Route-->>UI: Render bieu do cot Chart.js / QPainter
    UI->>Route: POST /api/ciphers/caesar-crack
    Route->>G1: brute_force_caesar(ciphertext)
    G1-->>Route: Danh sach 25 khoa + best
```

### (c) Quản lý khóa RSA/ECC, Xuất/Nhập khóa & Ký/Xác minh tệp
```mermaid
sequenceDiagram
    actor Owner as Chu so huu
    participant UI as KeyCryptoView
    participant API as ApiClient
    participant Route as crypto_routes.py
    participant RSA as RSAService
    participant ECC as ECCHybridService
    participant DB as SQLite (KeyRecord, AuditLog)

    Owner->>UI: Sinh cap khoa (RSA / ECC)
    UI->>API: generate_key(algo, size_or_curve)
    API->>Route: POST /api/crypto/keys
    alt algo == RSA
        Route->>RSA: generate_keypair(bits)
        RSA-->>Route: {public_key_pem, private_key_pem, fingerprint}
    else algo == ECC
        Route->>ECC: generate_ecc_keypair(curve)
        ECC-->>Route: {public_key_pem, private_key_pem, fingerprint}
    end
    Route->>DB: Luu KeyRecord (chi luu public_key_pem + fingerprint)
    Route->>DB: Ghi AuditLog (KEY_GENERATE)
    Route-->>UI: HTTP 201 + hien thi van tay SHA-256

    Owner->>UI: Xuat / Nhap khoa rieng kem passphrase
    UI->>Route: POST /api/crypto/keys/export (hoac /import)
    Route->>RSA: export_private_key / import_private_key
    RSA-->>Route: Bundle JSON / private_key_pem

    Owner->>UI: Ky & Xac minh tep
    UI->>Route: POST /api/crypto/sign -> POST /api/crypto/verify
    Route->>RSA: sign_bytes / verify_bytes (hoac ECC ecdsa_sign/verify)
    Route-->>UI: {signature_b64} / {valid: true|false}
```

### (d) Tải lên chunk WebSocket, Tải về xác minh & Chia sẻ/Thu hồi quyền
```mermaid
sequenceDiagram
    actor A as Chu tep (user1)
    actor B as Nguoi nhan (user2)
    participant UI as FileTransferView
    participant WS as FileTransferWorker -> file_transfer_ws.py
    participant REST as file_routes.py
    participant Svc as FileSignService / FileCryptoShareService
    participant DB as SQLite (FileRecord, FileShare, AuditLog)

    A->>UI: Chon tep + bam WS Upload
    UI->>WS: dh_hello -> dh_ack -> upload_init -> upload_chunk* -> upload_complete
    WS-->>UI: Tien do %, SHA-256, verify_status
    UI->>REST: POST /api/files/upload (gui ciphertext_b64, metadata_b64, owner_wrapped_key_b64)
    REST->>Svc: FileSignService.compute_file_sha256(stored_path)
    REST->>DB: Luu FileRecord (Zero-Knowledge) + AuditLog(FILE_UPLOAD)

    A->>UI: Chia se cho user2
    UI->>REST: GET /api/users/user2/public-key
    REST-->>UI: {public_key_pem, fingerprint}
    UI->>REST: POST /api/files/<id>/share {recipient_username, recipient_wrapped_key_b64}
    REST->>DB: Luu FileShare + AuditLog(FILE_SHARE)

    B->>UI: Tai ve & Kiem tra toan ven
    UI->>WS: download_init (tamper_test=true|false) -> download_chunk* -> download_done
    UI->>REST: GET /api/files/<id>/verify
    REST->>Svc: compute_file_sha256 + RSA/ECC verify_bytes
    REST-->>UI: {valid, hash_match, verify_status} (Hien canh bao DO neu sai)

    A->>UI: Thu hoi quyen user2
    UI->>REST: POST /api/files/<id>/revoke {recipient_username: user2}
    REST->>DB: Cap nhat FileShare.is_revoked=True + AuditLog(FILE_REVOKE)
```

### (e) Web Admin Monitoring & Steganography PNG
```mermaid
sequenceDiagram
    actor Admin as Quan tri vien
    participant Dash as admin/dashboard.html (admin_dashboard.js)
    participant StegoUI as StegoView
    participant Route as admin_api_routes.py
    participant Mon as MonitoringService
    participant Stego as StegoService
    participant DB as SQLite (AuditLog)

    loop Polling moi 4 giay
        Dash->>Route: GET /api/admin/monitoring & GET /api/admin/alerts
        Route->>Mon: collect_system_metrics() + check_thresholds_and_alert() + get_alert_status()
        Mon-->>Route: Metrics + Alerts ([MOCK] cho den khi nhom thay psutil/Telegram)
        Route-->>Dash: Cap nhat KPI, Chart.js va bang canh bao
    end

    Dash->>Route: GET /api/admin/audit-logs?format=csv
    Route->>Mon: export_audit_logs_csv()
    Mon->>DB: Truy van AuditLog that
    Route-->>Dash: Tai ve audit_logs.csv

    Admin->>StegoUI: Chon anh PNG + nhap secret + mode (backup_key/watermark)
    StegoUI->>Route: POST /api/stego/encode
    Route->>Stego: encode_base64_payload + embed_lsb_png
    Route->>Mon: record_audit_log(STEGO_ENCODE)
    Route-->>StegoUI: {stego_image_b64, capacity_bytes, embedded_bytes}
```

---

## 4. Hướng dẫn ghép code cho từng thành viên (Câu 1 đến Câu 4)

Nguyên tắc chung: **Giữ nguyên tên file, tên class, tên method và định dạng trả về**; chỉ thay phần thân có gắn `# TODO: [Cau X - Thanh vien] tu cai dat thuat toan that tai day`.

1. **Câu 1 - Nhóm Cipher 1** (`backend/services/cipher_group1_service.py`):
   - Giữ kế thừa `AbstractCipher` từ `backend/services/cipher_base.py`.
   - Thay nội dung `CaesarCipher`, `VigenereCipher`, `RailFenceCipher` (hàm `encrypt(plaintext, key) -> str` và `decrypt(ciphertext, key) -> str`) và `brute_force_caesar(ciphertext) -> list[dict]` trả 25 phần tử có các khóa `shift`, `plaintext`, `score`.
2. **Câu 1 - Nhóm Cipher 2** (`backend/services/cipher_group2_service.py`):
   - Thay nội dung `PlayfairCipher`, `TranspositionCipher` (hàm `encrypt`, `decrypt`) và `analyze_character_frequency(text) -> dict` trả đúng dạng `{"total_letters": int, "frequencies": [{"char": "A", "count": int, "percent": float}, ...]}` đủ 26 chữ `A`-`Z`.
3. **Câu 2 - RSA** (`backend/services/rsa_service.py`):
   - Tự cài Miller-Rabin (`is_probable_prime`), Euclid mở rộng, `pow(m, e, n)` / `pow(c, d, n)` trong `generate_keypair`, `encrypt`, `decrypt`, `sign_bytes`, `verify_bytes`, `sign_file`, `verify_file`, `export_private_key`, `import_private_key`, `get_key_fingerprint`.
   - Giữ khóa trả về của `generate_keypair`: `algorithm`, `bits`, `public_key`, `private_key`, `public_key_pem`, `private_key_pem`, `fingerprint`.
4. **Câu 2 - ECC & Mã hóa lai** (`backend/services/ecc_hybrid_service.py`):
   - Dùng `cryptography` cài thật `generate_ecc_keypair`, `ecdsa_sign`, `ecdsa_verify`, `ecdh_derive_shared_key`, `wrap_aes_key_rsa`/`ecc`, `hybrid_encrypt_bytes`/`decrypt_bytes`, `hybrid_encrypt_file`/`decrypt_file`.
   - Hàm `benchmark_rsa_vs_ecc(iterations)` đo thời gian thực tế và trả danh sách dict có đủ khóa: `algorithm`, `key_size_bits`, `keygen_ms`, `sign_ms`, `verify_ms`, `equivalent_security`.
5. **Câu 3 - Chữ ký, Truyền chunk WebSocket & DH/AES-GCM**:
   - `backend/services/file_sign_service.py`: thay `sign_file_manifest`, `verify_file_manifest` gọi chữ ký thật từ Câu 2.
   - `backend/services/file_crypto_share_service.py`: tự cài Diffie-Hellman chuẩn RFC 3526 (`dh_generate_keypair`, `dh_compute_shared_secret`, `derive_session_key`), nonce theo chunk (`derive_chunk_nonce`), `encrypt_chunk_gcm`/`decrypt_chunk_gcm` bằng AES-GCM thật, và `rewrap_file_key_for_share` (không gửi `file_key` rõ lên server).
   - `backend/sockets/file_transfer_ws.py`: tích hợp xác thực DH thật vào `handle_dh_handshake` và `FileTransferClient.async_connect_and_handshake` trên giao thức frame JSON hiện có.
6. **Câu 4 - Stego, Monitoring & Scanner Lab**:
   - `backend/services/stego_service.py`: cài thật thao tác bit LSB trên kênh RGB trong `embed_lsb_png` và `extract_lsb_png` (lưu ý trên Pillow mới dùng `list(img.getdata())` -> nên dùng `img.get_flattened_data()` hoặc truy cập pixel trực tiếp tránh deprecation warning).
   - `backend/services/monitoring_service.py`: dùng `psutil` thật trong `collect_system_metrics`, cài gửi Telegram Bot thật kèm `cooldown_seconds` trong `send_telegram_alert` và `check_thresholds_and_alert`.
   - `backend/services/scanner_lab_service.py`: cài `socket` scan cổng, Scapy bắt gói tin HTTP vs HTTPS và script đo thử dò mật khẩu trong lab nội bộ.

### Lệnh chạy thử toàn hệ thống bằng `.venv`
```powershell
cd E:\WorkSpace\SecureFileVault

# 1. Sinh chung chi SSL tu ky (neu chua co)
.\.venv\Scripts\python.exe certs/generate_certs.py

# 2. Chay Flask Web + REST API (tu bat HTTPS neu da co cert)
.\.venv\Scripts\python.exe -m backend.app --https

# 3. Chay WebSocket Server (terminal thu 2)
.\.venv\Scripts\python.exe -m backend.sockets.file_transfer_ws

# 4. Chay Desktop App PyQt5 (terminal thu 3)
.\.venv\Scripts\python.exe -m desktop_app.main

# 5. Chay kiem thu don vi & tich hop
.\.venv\Scripts\python.exe -m pytest -v
```
