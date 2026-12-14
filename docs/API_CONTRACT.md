# API Contract & WebSocket Protocol (Secure File Vault)

Tài liệu này mô tả đầy đủ các REST endpoint, định dạng JSON phản hồi, mã lỗi chuẩn và giao thức WebSocket truyền file theo chunk.

## 1. Quy ước chung cho REST API

### Base URL & Xác thực

- HTTP dev: `http://127.0.0.1:5000`
- HTTPS local: `https://127.0.0.1:5000`
- Xác thực hỗ trợ hai hình thức đồng thời:
  1. HTTP Header `Authorization: Bearer <token_base64>` (dùng cho Desktop PyQt5 và Postman).
  2. Flask session cookie chứa `session["auth_token"]` (dùng cho Web Admin Portal).

### JSON Envelope chuẩn

Mọi API trả JSON (trừ trường hợp tải tệp nhị phân, ảnh PNG hoặc CSV) tuân theo cấu trúc:

```json
{
  "success": true,
  "message": "Mô tả kết quả",
  "data": {},
  "error_code": null
}
```

Khi có lỗi:

```json
{
  "success": false,
  "message": "Mô tả lỗi chi tiết",
  "data": null,
  "error_code": "ERROR_CODE"
}
```

### Danh sách Error Codes

| `error_code` | HTTP Status | Ngữ cảnh phát sinh |
|---|---|---|
| `UNAUTHORIZED` | 401 | Thiếu token, token không hợp lệ, hết hạn hoặc đã logout |
| `INVALID_CREDENTIALS` | 401 | Sai username hoặc mật khẩu |
| `FORBIDDEN` | 403 | Không phải admin khi gọi `/api/admin/*`, hoặc không phải owner |
| `ACCOUNT_DISABLED` | 403 | Tài khoản bị vô hiệu hóa (`is_active=false`) |
| `ACCESS_DENIED` | 403 | Không có quyền tải file hoặc quyền chia sẻ đã bị thu hồi |
| `NOT_FOUND` | 404 | Endpoint `/api/*` không tồn tại |
| `USER_NOT_FOUND` | 404 | Không tìm thấy user theo ID hoặc username |
| `KEY_NOT_FOUND` | 404 | Không tìm thấy `KeyRecord` hoặc key không ở trạng thái active |
| `PUBLIC_KEY_NOT_FOUND` | 404 | User đích chưa có public key active |
| `FILE_NOT_FOUND` | 404 | Không tìm thấy `FileRecord` |
| `FILE_MISSING_ON_DISK` | 404 | Tệp ciphertext trên ổ đĩa bị thiếu |
| `SHARE_NOT_FOUND` | 404 | Không tìm thấy bản ghi `FileShare` tương ứng |
| `METHOD_NOT_ALLOWED` | 405 | Sai phương thức HTTP |
| `USER_EXISTS` | 409 | Tên đăng nhập đã tồn tại khi đăng ký |
| `PAYLOAD_TOO_LARGE` | 413 | Kích thước request vượt ngưỡng `MAX_CONTENT_LENGTH` (50 MB) |
| `ACCOUNT_LOCKED` | 423 | Tài khoản đang bị tạm khóa do đăng nhập sai quá ngưỡng |
| `INVALID_INPUT` | 400 | Thiếu trường bắt buộc hoặc định dạng Base64/tham số sai |
| `INVALID_ROLE` | 400 | Role không nằm trong `{user, admin}` |
| `UNSUPPORTED_CIPHER` | 400 | Thuật toán cổ điển không nằm trong 5 hệ hỗ trợ |
| `INVALID_CIPHER_KEY` | 400 | Khóa không hợp lệ với thuật toán cổ điển |
| `UNSUPPORTED_ALGORITHM` | 400 | Thuật toán bất đối xứng không phải `RSA` hoặc `ECC` |
| `INVALID_KEY_SIZE` | 400 | Độ dài khóa RSA nhỏ hơn 1024 bit |
| `INVALID_CURVE` | 400 | Đường cong ECC không hỗ trợ |
| `PRIVATE_KEY_REQUIRED` | 400 | Thiếu `private_key_pem` và không có key trong cache phiên |
| `EXPORT_FAILED` | 400 | Lỗi mã hóa khóa riêng khi export |
| `INVALID_PASSPHRASE` | 400 | Sai passphrase hoặc bundle khóa riêng bị hỏng |
| `SIGN_FAILED` | 400 | Lỗi ký số |
| `HYBRID_ENCRYPT_FAILED` | 400 | Lỗi mã hóa lai |
| `HYBRID_DECRYPT_FAILED` | 400 | Lỗi giải mã lai |
| `ZERO_KNOWLEDGE_VIOLATION` | 400 | Client gửi nhầm `file_key` hoặc `plaintext_key` lên server |
| `STEGO_ENCODE_FAILED` | 400 | Ảnh cover không đủ dung lượng LSB hoặc chế độ không hợp lệ |
| `STEGO_DECODE_FAILED` | 400 | Ảnh PNG không chứa header LSB hợp lệ |

---

## 2. Authentication (`/api/auth/*`)

### `POST /api/auth/register`
- **Auth**: Công khai.
- **Request JSON**:
  ```json
  {
    "username": "alice",
    "email": "alice@example.com",
    "password": "StrongPassword@123"
  }
  ```
- **Response `201`**: `data: { "user": { "id", "username", "email", "role", "is_active", "failed_login_attempts", "is_locked", "locked_until", "created_at" } }`

### `POST /api/auth/login`
- **Auth**: Công khai.
- **Request JSON**: `{"username": "user1", "password": "User@123"}`
- **Response `200`**: `data: { "token": "<base64_32B>", "expires_at": "<iso8601>", "user": { ... } }`
- **Error đặc biệt**: `423 ACCOUNT_LOCKED` khi vượt quá `MAX_FAILED_LOGINS` (khi `ENABLE_ACCOUNT_LOCKOUT=true`).

### `POST /api/auth/logout`
- **Auth**: `login_required`.
- **Response `200`**: `data: { "revoked": true }`

### `GET /api/auth/me`
- **Auth**: `login_required`.
- **Response `200`**: `data: { "user": { ... } }`

---

## 3. Classical Ciphers (`/api/ciphers/*`)

Các endpoint này mở công khai phục vụ Cipher Lab. Giá trị `algorithm` hỗ trợ: `caesar`, `vigenere`, `rail_fence` (hoặc `rail-fence`, `railfence`), `playfair`, `transposition`.

### `POST /api/ciphers/encrypt`
- **Request JSON**: `{"algorithm": "caesar", "plaintext": "HELLO", "key": 3}` (chấp nhận `text` thay `plaintext`).
- **Response `200`**: `data: { "algorithm": "caesar", "ciphertext": "KHOOR", "result": "KHOOR" }`

### `POST /api/ciphers/decrypt`
- **Request JSON**: `{"algorithm": "caesar", "ciphertext": "KHOOR", "key": 3}` (chấp nhận `text` thay `ciphertext`).
- **Response `200`**: `data: { "algorithm": "caesar", "plaintext": "HELLO", "result": "HELLO" }`

### `POST /api/ciphers/caesar-crack`
- **Request JSON**: `{"ciphertext": "KHOOR ZRUOG"}`
- **Response `200`**: `data: { "candidates": [{"shift": 3, "plaintext": "HELLO WORLD", "score": ...}, ...], "best": { ... } }` (đủ 25 phép dịch chuyển `1..25`).

### `POST /api/ciphers/frequency`
- **Request JSON**: `{"text": "SECURE FILE VAULT"}`
- **Response `200`**: `data: { "total_letters": 15, "frequencies": [{"char": "A", "count": 1, "percent": 6.67}, ...] }`

---

## 4. Keys, Signatures, Hybrid Crypto & Benchmark (`/api/crypto/*`)

Tất cả endpoint nhóm này yêu cầu `login_required`.

### `GET /api/crypto/keys`
- **Query params**: `username` (tùy chọn), `algorithm` (`RSA` hoặc `ECC`), `scope=mine` (admin chỉ xem khóa của mình).
- **Response `200`**: `data: { "keys": [ { "id", "user_id", "owner_username", "algorithm", "key_size_or_curve", "public_key_pem", "fingerprint", "status", "created_at" } ] }`

### `POST /api/crypto/keys`
- **Request JSON (RSA)**: `{"algorithm": "RSA", "key_size": 2048}` (tối thiểu 1024).
- **Request JSON (ECC)**: `{"algorithm": "ECC", "curve": "SECP256R1"}` (hỗ trợ `SECP256R1`, `SECP384R1`, `SECP521R1`).
- **Response `201`**: `data: { "key_record": {...}, "algorithm": "RSA", "public_key_pem": "...", "private_key_pem": "...", "fingerprint": "AA:BB:..." }`

### `POST /api/crypto/keys/export`
- **Request JSON**: `{"private_key_pem": "...", "passphrase": "..."}` (hoặc truyền `key_id` sinh trong cùng phiên).
- **Response `200`**: `data: { "format": "SFV-ENC-KEY-V1", "algorithm": "RSA", "kdf": "PBKDF2-HMAC-SHA256", "iterations": 100000, "salt_b64": "...", "nonce_b64": "...", "ciphertext_b64": "...", "encrypted_bundle": {...} }`

### `POST /api/crypto/keys/import`
- **Request JSON**: `{"encrypted_bundle": {...}, "passphrase": "...", "register_public": false}`
- **Response `200`**: `data: { "private_key": {"private_key_pem": "..."}, "key_record": null }`

### `POST /api/crypto/keys/<int:key_id>/revoke`
- **Auth**: Chủ sở hữu key hoặc admin.
- **Response `200`**: `data: { "key_record": { ..., "status": "revoked" } }`

### `POST /api/crypto/sign`
- **Request JSON**: `{"algorithm": "RSA"|"ECC", "private_key_pem": "...", "data": "..."}` (chấp nhận `data_b64` hoặc `digest_hex`, hoặc `key_id`).
- **Response `200`**: `data: { "algorithm": "ECC", "signature_b64": "...", "digest_sha256": "..." }`

### `POST /api/crypto/verify`
- **Request JSON**: `{"algorithm": "RSA"|"ECC", "public_key_pem": "...", "data": "...", "signature_b64": "..."}` (hoặc `key_id`, `data_b64`, `digest_hex`).
- **Response `200`**: `data: { "valid": true, "algorithm": "ECC" }`

### `POST /api/crypto/hybrid/encrypt`
- **Request JSON**: `{"scheme": "RSA"|"ECC", "plaintext": "..."}` kèm 1 trong các trường khóa nhận: `recipient_public_key_pem`, `key_id`, hoặc `recipient_username`. Có thể dùng `plaintext_b64`.
- **Response `200`**: `data: { "scheme": "...", "nonce_b64": "...", "ciphertext_b64": "...", "wrapped_key_b64": "...", "encrypted_bundle": {...} }` (ECC có thêm `ephemeral_public_pem`, `wrap_nonce_b64`).

### `POST /api/crypto/hybrid/decrypt`
- **Request JSON**: `{"private_key_pem": "...", "encrypted_bundle": {...}}`
- **Response `200`**: `data: { "plaintext": "...", "plaintext_b64": "..." }`

### `GET /api/crypto/benchmark`
- **Query params**: `iterations` (`1..10`, mặc định `2`).
- **Response `200`**: `data: { "benchmarks": [...], "rows": [{"algorithm", "key_size_bits", "keygen_ms", "sign_ms", "verify_ms", "equivalent_security"}, ...] }`

---

## 5. Zero-Knowledge Files & Sharing (`/api/files/*`, `/api/users/<username>/public-key`)

Tất cả endpoint nhóm này yêu cầu `login_required`. Server chỉ lưu ciphertext, `metadata_b64`, `owner_wrapped_key_b64` và `recipient_wrapped_key_b64`. Nếu gửi `file_key` hoặc `plaintext_key`, server từ chối `400 ZERO_KNOWLEDGE_VIOLATION`.

### `POST /api/files/upload`
- **Kiểu dữ liệu**: `multipart/form-data` (trường `file` + form fields) hoặc `application/json` (trường `ciphertext_b64` + fields).
- **Trường đi kèm**: `original_filename`, `metadata_b64`, `sha256_hash`, `signature_b64`, `nonce_info`, `owner_wrapped_key_b64`, `verify_status`.
- **Response `201`**: `data: { "id", "owner_id", "owner_username", "original_filename", "stored_path", "file_size", "metadata_b64", "sha256_hash", "signature_b64", "nonce_info", "owner_wrapped_key_b64", "verify_status", "created_at", "file": {...} }`

### `GET /api/files`
- **Query params**: `scope=mine` (admin chỉ xem file của mình). User thường chỉ thấy file sở hữu và file được chia sẻ chưa thu hồi (`is_revoked=false`).
- **Response `200`**: `data: { "files": [...] }` (mỗi mục có thêm `access_role`: `owner` | `recipient` | `admin`).

### `GET /api/files/<int:file_id>/download`
- **Auth**: Owner hoặc recipient có share đang hoạt động (`is_revoked=false`).
- **Mặc định**: Trả nhị phân `application/octet-stream` kèm header `Content-Disposition`, `X-File-SHA256`, `X-Verify-Status`.
- **Với `?format=json`**: Trả JSON `data: { "file": {...}, "ciphertext_b64": "...", "wrapped_key_b64": "..." }`.

### `DELETE /api/files/<int:file_id>`
- **Auth**: Chỉ owner hoặc admin.
- **Response `200`**: `data: { "deleted_id": <id> }`

### `POST /api/files/<int:file_id>/share`
- **Auth**: Chỉ owner của tệp.
- **Request JSON**: `{"recipient_username": "user2", "recipient_wrapped_key_b64": "<b64>"}` (hoặc `recipient_id`).
- **Response `201`**: `data: { "share": {"id", "file_id", "recipient_id", "recipient_username", "recipient_wrapped_key_b64", "is_revoked", "shared_at", "revoked_at"} }`

### `POST /api/files/<int:file_id>/revoke`
- **Auth**: Owner của tệp hoặc admin.
- **Request JSON**: một trong `share_id`, `recipient_id`, hoặc `recipient_username`.
- **Response `200`**: `data: { "share": { ..., "is_revoked": true, "revoked_at": "..." } }`

### `GET /api/files/<int:file_id>/verify`
- **Query params**: `public_key_pem` (tùy chọn).
- **Response `200`**: `data: { "file_id", "valid", "sha256_expected", "sha256_actual", "hash_match", "signature_valid", "verify_status" }` (`VALID` | `TAMPERED` | `INVALID` | `PENDING`).

### `GET /api/users/<username>/public-key`
- **Query params**: `algorithm` (`RSA` hoặc `ECC`, tùy chọn).
- **Response `200`**: `data: { "username", "user_id", "public_key": {...}, "keys": [...], "public_key_pem": "...", "fingerprint": "..." }`

---

## 6. Admin API & Steganography (`/api/admin/*`, `/api/stego/*`)

### `GET /api/admin/users` (`admin_required`)
- **Query params**: `search` (lọc theo `username` hoặc `email`).
- **Response `200`**: `data: { "users": [...] }`

### `POST /api/admin/users` (`admin_required`)
- **Request JSON**: `{"username": "...", "password": "...", "role": "user"|"admin", "email": "..."}`
- **Response `201`**: `data: { "user": {...} }`

### `PATCH /api/admin/users/<int:user_id>` (`admin_required`)
- **Request JSON**: `{"role": "user"|"admin", "is_active": true|false, "unlock": true}` (các trường tùy chọn).
- **Response `200`**: `data: { "user": {...} }`

### `GET /api/admin/monitoring` (`admin_required`)
- **Response `200`**: `data: { "metrics": {"cpu_percent", "ram_percent", "ram_used_mb", "ram_total_mb", "connections_count", "active_connections", "timestamp"}, "stats": {"total_users", "locked_users", "total_files", "total_keys"} }`

### `GET /api/admin/audit-logs` (`admin_required`)
- **Query params**: `action`, `level`, `username`, `limit` (`1..1000`, mặc định `100`), `format=csv`.
- **Response `200` (JSON)**: `data: { "logs": [...], "total": <int> }`
- **Response `200` (`?format=csv`)**: `text/csv; charset=utf-8` (`attachment; filename=audit_logs.csv`).

### `GET /api/admin/alerts` (`admin_required`)
- **Response `200`**: `data: { "config": {...}, "telegram": {"configured", "chat_id"}, "rate_limit": {"cooldown_seconds", "rule"}, "alerts": [...] }`

### `POST /api/stego/encode` (`login_required`)
- **Input**: `multipart/form-data` (`image`, `mode`, `secret`, `use_base64`) hoặc JSON (`image_b64`, `mode`: `backup_key` | `watermark`, `secret` | `payload`, `use_base64`: bool).
- **Query params**: `?format=png` trả nhị phân `image/png`; mặc định trả JSON `data: { "stego_image_b64", "mode", "use_base64", "embedded_bytes", "capacity_bytes", "utilization_percent" }`.

### `POST /api/stego/decode` (`login_required`)
- **Input**: `multipart/form-data` (`image`, `decode_base64`) hoặc JSON (`image_b64`, `decode_base64`: bool).
- **Response `200`**: `data: { "decoded": {...}, "decoded_payload": {...}, "raw_text": "...", "raw_b64": "..." }`

---

## 7. Web Routes (`web_admin_bp`)

| Route | Phương thức | Mô tả |
|---|---|---|
| `/` | `GET` | Chuyển hướng `302` tới `/cipher-lab` |
| `/cipher-lab` | `GET` | Giao diện Cipher Lab (công khai) |
| `/admin/login` | `GET`, `POST` | Đăng nhập quản trị viên vào Flask session |
| `/admin/logout` | `GET`, `POST` | Thu hồi token, xóa session và chuyển về `/admin/login` |
| `/admin/dashboard` | `GET` | Trang giám sát CPU/RAM/Connections & cảnh báo (`admin` session) |
| `/admin/users` | `GET` | Quản lý tài khoản và mở khóa user (`admin` session) |
| `/admin/keys` | `GET` | Danh sách public key RSA/ECC và thu hồi (`admin` session) |
| `/admin/files` | `GET` | Quản lý tệp mã hóa Zero-Knowledge và lượt chia sẻ (`admin` session) |
| `/admin/audit-logs` | `GET` | Tra cứu nhật ký Audit Log và tải CSV (`admin` session) |

---

## 8. WebSocket Protocol (`ws://127.0.0.1:8765`)

Cài đặt tại `backend/sockets/file_transfer_ws.py`, trao đổi các khung dữ liệu JSON có trường `"type"`.

### 8.1 Bắt tay Diffie-Hellman (Client -> Server -> Client)

**Client gửi `dh_hello`:**
```json
{
  "type": "dh_hello",
  "p": "<decimal_or_hex_modulus>",
  "g": 2,
  "client_public": "<decimal_or_hex_A>"
}
```

**Server trả `dh_ack`:**
```json
{
  "type": "dh_ack",
  "session_id": "<uuid_hex>",
  "server_public": "<decimal_B>",
  "p": "<decimal_p>",
  "g": 2,
  "status": "ok"
}
```

### 8.2 Upload theo chunk

1. **Client -> `upload_init`**:
   ```json
   {
     "type": "upload_init",
     "file_id": "<id>",
     "filename": "secret.pdf",
     "total_chunks": 5,
     "file_size": 5200,
     "metadata_b64": "<b64>",
     "owner_wrapped_key_b64": "<b64>",
     "nonce_info": "{\"base_nonce_b64\":\"...\"}",
     "sha256_hash": "<hex64>",
     "signature_b64": "<b64>"
   }
   ```
   **Server -> `upload_ready`**: `{"type": "upload_ready", "transfer_id": "<uuid>", "file_id": "<id>", "total_chunks": 5}`

2. **Client -> `upload_chunk`** (lặp cho từng `chunk_index` từ `0` đến `total_chunks - 1`):
   ```json
   {
     "type": "upload_chunk",
     "transfer_id": "<uuid>",
     "file_id": "<id>",
     "chunk_index": 0,
     "total_chunks": 5,
     "data_b64": "<base64_ciphertext_chunk>"
   }
   ```
   **Server -> `upload_progress`**: `{"type": "upload_progress", "transfer_id": "<uuid>", "file_id": "<id>", "chunk_index": 0, "received_chunks": 1, "total_chunks": 5, "percent": 20}`

3. **Client -> `upload_complete`**:
   ```json
   {
     "type": "upload_complete",
     "transfer_id": "<uuid>",
     "file_id": "<id>",
     "sha256_hash": "<hex64>",
     "signature_b64": "<b64>"
   }
   ```
   **Server -> `upload_done`**: `{"type": "upload_done", "transfer_id": "<uuid>", "file_id": "<id>", "stored_path": "...", "bytes_written": 5200, "sha256_hash": "...", "total_chunks": 5, "verify_status": "VALID", "status": "ok"}`

### 8.3 Download theo chunk (kèm `tamper_test`)

1. **Client -> `download_init`**:
   ```json
   {
     "type": "download_init",
     "file_id": "<id>",
     "chunk_size": 65536,
     "tamper_test": false
   }
   ```
2. **Server gửi luồng `download_chunk`**:
   ```json
   {
     "type": "download_chunk",
     "file_id": "<id>",
     "chunk_index": 0,
     "total_chunks": 5,
     "data_b64": "<base64_chunk>",
     "tampered": false
   }
   ```
   Khi `tamper_test: true`, server đảo bit byte đầu tiên của `chunk_index = 0` và gắn `"tampered": true` để client kiểm tra phát hiện sai lệch SHA-256 / AES-GCM tag.
3. **Server kết thúc bằng `download_done`**:
   ```json
   {
     "type": "download_done",
     "file_id": "<id>",
     "filename": "secret.pdf",
     "file_size": 5200,
     "total_chunks": 5,
     "sha256_hash": "<hex64>",
     "signature_b64": "<b64>",
     "metadata_b64": "<b64>",
     "owner_wrapped_key_b64": "<b64>",
     "nonce_info": "...",
     "tamper_test": false,
     "tampered": false,
     "status": "ok"
   }
   ```

### 8.4 Khung lỗi WebSocket

```json
{
  "type": "error",
  "error_code": "FILE_NOT_FOUND",
  "message": "File '...' not found."
}
```
Mã lỗi WS gồm: `INVALID_JSON`, `TRANSFER_NOT_FOUND`, `FILE_NOT_FOUND`, `UNKNOWN_FRAME`.
