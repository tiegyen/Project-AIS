# Hướng Dẫn Tích Hợp Thuật Toán Nhóm (Câu 1 đến Câu 4)

Tài liệu này giúp từng thành viên thay thế phần code nền (baseline/mock có đánh dấu `# TODO: [Cau X] thay bang thuat toan that`) bằng thuật toán hoàn chỉnh của mình mà không làm hỏng REST API, Web Admin, Desktop PyQt5 hay bộ kiểm thử `pytest`.

## Quy tắc bắt buộc khi ghép code

1. **Giữ nguyên tên class, tên hàm và chữ ký tham số**: Toàn bộ `backend/routes/` và `tests/` gọi trực tiếp các method đang có. Đổi tên hàm hoặc bỏ tham số mặc định sẽ làm gãy API.
2. **Không import chéo vào `backend/services/__init__.py`**: File này phải luôn trống import để tránh xung đột merge giữa 5 thành viên.
3. **Giữ nguyên các khóa trong dictionary trả về**: Có thể thêm khóa phụ nếu cần, nhưng phải giữ nguyên toàn bộ khóa đang được API và UI đọc.
4. **Kiểm tra lại bằng pytest sau khi sửa**:
   ```powershell
   .venv\Scripts\python.exe -m pytest -v
   ```

---

## Phân công chi tiết theo từng câu

### Câu 1: Hệ mã cổ điển (Thơ / Tú Anh)

#### 1. `backend/services/cipher_group1_service.py`
Kế thừa lớp trừu tượng `AbstractCipher` từ `backend/services/cipher_base.py`.

| Thành phần | Chữ ký cần giữ nguyên | Yêu cầu đầu ra & Ràng buộc |
|---|---|---|
| `CaesarCipher` | `encrypt(self, plaintext: str, key: Any) -> str`, `decrypt(self, ciphertext: str, key: Any) -> str` | Tự cài phép dịch vòng A-Z/a-z, báo `ValueError` khi `key` không phải số nguyên |
| `VigenereCipher` | `encrypt(self, plaintext: str, key: Any) -> str`, `decrypt(self, ciphertext: str, key: Any) -> str` | Tự cài khóa lặp chữ cái, giữ nguyên ký tự không phải chữ cái, báo `ValueError` khi khóa rỗng |
| `RailFenceCipher` | `encrypt(self, plaintext: str, key: Any) -> str`, `decrypt(self, ciphertext: str, key: Any) -> str` | Tự cài zigzag theo số ray >= 1, báo `ValueError` khi `key < 1` |
| `brute_force_caesar` | `brute_force_caesar(ciphertext: str) -> list[dict[str, Any]]` | Trả đủ 25 phần tử (`shift` từ 1 đến 25), mỗi phần tử gồm `shift`, `plaintext`, `score` sắp xếp giảm dần theo `score` |

#### 2. `backend/services/cipher_group2_service.py`
Kế thừa `AbstractCipher` từ `backend/services/cipher_base.py`.

| Thành phần | Chữ ký cần giữ nguyên | Yêu cầu đầu ra & Ràng buộc |
|---|---|---|
| `PlayfairCipher` | `encrypt(self, plaintext: str, key: Any) -> str`, `decrypt(self, ciphertext: str, key: Any) -> str` | Ma trận 5x5 gộp `I/J`, xử lý trùng ký tự trong digraph, báo `ValueError` nếu khóa không có chữ cái |
| `TranspositionCipher` | `encrypt(self, plaintext: str, key: Any) -> str`, `decrypt(self, ciphertext: str, key: Any) -> str` | Hoán vị cột theo khóa chuỗi hoặc số cột, báo `ValueError` nếu khóa rỗng |
| `analyze_character_frequency` | `analyze_character_frequency(text: str) -> dict[str, Any]` | Trả về `{"total_letters": int, "frequencies": [{"char": "A", "count": int, "percent": float}, ...]}` đủ 26 chữ `A..Z` |

---

### Câu 2: RSA tự cài đặt, ECC & Mã hóa lai (Thư / Nhi)

#### 1. `backend/services/rsa_service.py` (`RSAService`)
Ràng buộc học thuật: phải tự cài đặt kiểm tra nguyên tố Miller-Rabin, sinh số nguyên tố lớn `p`, `q`, tính `phi(n)`, nghịch đảo modulo `d`, lũy thừa modulo `pow(m, e, n)` / `pow(c, d, n)` và lược đồ padding OAEP/PSS thay cho lời gọi thư viện `rsa.*` hiện có ở bản nền.

| Method | Chữ ký cần giữ nguyên | Lưu ý tích hợp với Route & DB |
|---|---|---|
| `is_probable_prime` | `(self, n: int, rounds: int = 40) -> bool` | Kiểm tra số nguyên tố xác suất k vòng Miller-Rabin |
| `generate_keypair` | `(self, bits: int = 2048) -> dict[str, Any]` | Phải trả về đủ khóa: `algorithm`, `bits`, `public_key` (`(e, n)`), `private_key` (`(d, n)`), `public_key_pem`, `private_key_pem`, `fingerprint` (`AA:BB:...`) |
| `encrypt` / `decrypt` | `(self, data: bytes, public_key: Any) -> bytes` và `(self, ciphertext: bytes, private_key: Any) -> bytes` | Phải chấp nhận cả tuple `(e, n)` / `(d, n)` lẫn PEM string/bytes |
| `sign_bytes` / `verify_bytes` | `(self, data: bytes, private_key: Any) -> bytes` và `(self, data: bytes, signature: bytes, public_key: Any) -> bool` | Route `/api/crypto/sign`, `/api/crypto/verify` và `/api/files/<id>/verify` gọi trực tiếp hai hàm này |
| `sign_file` / `verify_file` | `(self, file_path: str, private_key: Any) -> bytes` và `(self, file_path: str, signature: bytes, public_key: Any) -> bool` | Băm SHA-256 dạng stream cho tệp tin rồi ký/xác minh |
| `export_private_key` / `import_private_key` | `(self, private_key, password: str, output_path: str \| None = None) -> dict[str, Any]` và `(self, input_data, password: str) -> dict[str, Any]` | Mã hóa khóa riêng bằng KDF từ passphrase + AES-GCM; ném `ValueError` khi sai passphrase hoặc hỏng JSON |
| `get_key_fingerprint` | `(self, public_key: Any) -> str` | Trả chuỗi SHA-256 dạng cặp hex viết hoa phân cách dấu `:` (`AA:BB:...`) |

#### 2. `backend/services/ecc_hybrid_service.py` (`ECCHybridService`)
Được phép dùng thư viện `cryptography` cho ECC (ECDSA/ECDH) và AES-GCM.

| Method | Chữ ký cần giữ nguyên | Lưu ý tích hợp |
|---|---|---|
| `generate_ecc_keypair` | `(self, curve: str = "SECP256R1") -> dict[str, Any]` | Trả cả bytes (`public_pem`, `private_pem`) và string (`public_key_pem`, `private_key_pem`), kèm `algorithm`, `curve`, `fingerprint` |
| `ecdsa_sign` / `ecdsa_verify` | `(self, data: bytes, private_pem: bytes \| str) -> bytes` và `(self, data: bytes, signature: bytes, public_pem: bytes \| str) -> bool` | Không ném exception ra ngoài ở `ecdsa_verify`, trả `False` nếu chữ ký sai |
| `ecdh_derive_shared_key` | `(self, private_pem, peer_public_pem, salt: bytes \| None = None) -> bytes` | Trả về khóa đối xứng 32 byte qua ECDH + HKDF-SHA256 |
| `wrap_aes_key_rsa` / `unwrap_aes_key_rsa` | `(self, aes_key: bytes, recipient_rsa_pub: Any) -> bytes` và ngược lại | Gọi qua `RSAService.encrypt` / `decrypt` để bọc khóa AES bằng RSA tự cài |
| `wrap_aes_key_ecc` / `unwrap_aes_key_ecc` | `(self, aes_key: bytes, recipient_ecc_pub_pem) -> dict[str, bytes]` và ngược lại | Dùng ECDH tạm thời (ephemeral key) + AES-GCM key wrap |
| `hybrid_encrypt_bytes` / `hybrid_decrypt_bytes` | `(self, plaintext: bytes, recipient_pub: Any, scheme: str = "RSA") -> dict[str, Any]` và ngược lại | Bundle trả về phải giữ các trường `scheme`, `nonce_b64`, `ciphertext_b64`, `wrapped_key_b64` (và `ephemeral_public_pem`, `wrap_nonce_b64` cho ECC) |
| `hybrid_encrypt_file` / `hybrid_decrypt_file` | `(self, input_path: str, output_path: str, recipient_pub: Any, scheme: str = "RSA") -> dict[str, Any]` | Mã hóa file trực tiếp ra `output_path` |
| `benchmark_rsa_vs_ecc` | `(self, iterations: int = 3) -> list[dict[str, Any]]` | Mỗi dòng bắt buộc có 6 khóa: `algorithm`, `key_size_bits`, `keygen_ms`, `sign_ms`, `verify_ms`, `equivalent_security` |

---

### Câu 3: Ký số tệp, Truyền WebSocket & Chia sẻ Zero-Knowledge (Thư / Nhi / Thơ)

#### 1. `backend/services/file_sign_service.py` (`FileSignService`)
- `compute_file_sha256(self, file_path: str) -> str`: đọc stream từng khối 64 KB và trả hex SHA-256 (64 ký tự).
- `sign_file_manifest(self, file_hash_hex: str, metadata: dict[str, Any], private_key: Any, algorithm: str = "RSA") -> dict[str, Any]`: ký canonical JSON của hash + metadata, trả về `algorithm`, `sha256_hash`, `metadata`, `signature_b64`.
- `verify_file_manifest(self, file_hash_hex: str, manifest: dict[str, Any], public_key: Any) -> bool`: đối chiếu SHA-256 và xác minh chữ ký số.

#### 2. `backend/services/file_crypto_share_service.py` (`FileCryptoShareService`)
Ràng buộc học thuật: tự cài phép toán Diffie-Hellman (không thay bằng thư viện ngoài), không bao giờ gửi `file_key` rõ lên server.
- `dh_generate_keypair(self, p: int | None = None, g: int = DEFAULT_DH_GENERATOR) -> tuple[int, int]`
- `dh_compute_shared_secret(self, private_exp: int, peer_public: int, p: int | None = None) -> int`
- `derive_session_key(self, shared_secret: int) -> bytes` (32 byte)
- `derive_chunk_nonce(self, base_nonce_8b: bytes, chunk_index: int) -> bytes` (12 byte: 8 byte base + 4 byte index big-endian)
- `encrypt_chunk_gcm` / `decrypt_chunk_gcm`: giữ nguyên thứ tự tham số `(file_key, base_nonce_8b, chunk_index, data, aad=b"")`
- `rewrap_file_key_for_share`: chạy phía client để giải bọc `owner_wrapped_key` bằng `owner_private_key`, rồi bọc lại bằng `recipient_public_key`
- `revoke_file_share(self, file_id: str | int, recipient_user_id: int) -> bool`: đánh dấu `FileShare.is_revoked = True`

#### 3. `backend/sockets/file_transfer_ws.py` (`FileTransferWSServer`, `FileTransferClient`)
- Khi nâng cấp luồng mã hóa kênh truyền (ví dụ bọc từng khung bằng `session_key` sau bước `dh_hello`/`dh_ack`), cần giữ nguyên tên `type` của các khung JSON (`dh_hello`, `dh_ack`, `upload_init`, `upload_ready`, `upload_chunk`, `upload_progress`, `upload_complete`, `upload_done`, `download_init`, `download_chunk`, `download_done`, `error`) để giữ tương thích với `FileTransferWorker` của Desktop UI và bài test 3 client đồng thời.
- Giữ tham số `upload_dir` ở `FileTransferWSServer.__init__` và phương thức `start_background(host, port)` phục vụ kiểm thử tự động.

---

### Câu 4: Steganography, Monitoring, Telegram & Lab Scanner

#### 1. `backend/services/stego_service.py` (`StegoService`)
- `encode_base64_payload` / `decode_base64_payload`: mã hóa và giải mã UTF-8 JSON Base64.
- `calculate_png_capacity_bytes(self, image_path: str) -> int`: tính dung lượng tối đa (byte) theo số pixel RGB (trừ 4 byte header độ dài).
- `embed_lsb_png(self, cover_png_path: str, secret_data: bytes | str, output_png_path: str, mode: str = "backup_key") -> dict[str, Any]`: hỗ trợ hai giá trị `mode` là `"backup_key"` và `"watermark"`, lưu ảnh đầu ra định dạng PNG lossless, trả về `output_path`, `mode`, `embedded_bytes`, `capacity_bytes`, `utilization_percent`.
- `extract_lsb_png(self, stego_png_path: str) -> bytes`: đọc 4 byte header độ dài rồi trích xuất đúng số byte đã giấu.

#### 2. `backend/services/monitoring_service.py` (`MonitoringService`)
- `collect_system_metrics(self) -> dict[str, Any]`: giữ các khóa `cpu_percent`, `ram_percent`, `ram_used_mb`, `ram_total_mb`, `connections_count`, `active_connections`, `timestamp`. Cần bọc `psutil.net_connections` trong `try/except (psutil.AccessDenied, PermissionError, OSError)` để chạy ổn định trên môi trường không có quyền Administrator.
- `record_audit_log`, `list_audit_logs`, `export_audit_logs_csv`: thao tác trực tiếp trên model `AuditLog`.
- `send_telegram_alert(self, message: str, category: str = "general", cooldown_seconds: int = 60) -> bool`: giữ cơ chế rate-limit theo `category` và khóa `alerts` trong `get_alert_status()`.
- `check_thresholds_and_alert(self) -> list[str]`: kiểm tra ngưỡng `CPU_THRESHOLD` / `RAM_THRESHOLD` và phát cảnh báo.

#### 3. `backend/services/scanner_lab_service.py` (`ScannerLabService`)
- Chỉ cho phép quét trong phạm vi máy lab nội bộ (`127.0.0.1`, `localhost`, `::1` hoặc dải mạng lab được cấp phép).
- Khi thay `capture_packet_summary` bằng `scapy.all.sniff`, cần kiểm tra quyền Npcap trên Windows và bắt ngoại lệ để tránh làm sập ứng dụng khi chạy không có quyền admin.
