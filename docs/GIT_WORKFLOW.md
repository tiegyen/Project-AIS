# Quy Trình Làm Việc Git Nhóm 5 Thành Viên (Secure File Vault)

Tài liệu này hướng dẫn 5 thành viên (**Tài**, **Thơ**, **Tú Anh**, **Thư**, **Nhi**) phối hợp trên Git để hạn chế xung đột mã nguồn (merge conflict) và tránh lộ khóa bí mật.

---

## 1. Cấu trúc nhánh (Branch Model)

- `main`: Nhánh ổn định dùng để demo và đóng gói nộp bài. Tuyệt đối không push trực tiếp lên `main`.
- `dev`: Nhánh tích hợp chung của cả nhóm. Tất cả tính năng mới đều tạo Pull Request (PR) vào `dev` trước.
- Nhánh cá nhân (`feat/...`, `fix/...`, `docs/...`): Luôn tách từ `dev` mới nhất.

---

## 2. Quy ước đặt tên nhánh

Sử dụng chữ thường, nối từ bằng dấu gạch ngang (`-`), không dấu tiếng Việt:

- `feat/<ten>-<chuc-nang>`: Thêm tính năng hoặc module mới.
- `fix/<ten>-<loi>`: Sửa lỗi.
- `docs/<ten>-<noi-dung>`: Cập nhật tài liệu, báo cáo, slide, sơ đồ.

Ví dụ cho 5 thành viên:
- `feat/tai-auth-flask-ui`
- `feat/tho-cipher-caesar-vigenere`
- `feat/tuanh-playfair-freq`
- `feat/thu-rsa-miller-rabin`
- `feat/nhi-ecc-hybrid-benchmark`
- `fix/thu-chunk-nonce-validation`
- `docs/tuanh-security-analysis`

---

## 3. Quy ước thông điệp Commit

Viết theo dạng `<type>: <mô tả ngắn hành động>`, ưu tiên động từ nguyên mẫu:

- `feat:`: Thêm chức năng mới. Ví dụ: `feat: implement Miller-Rabin primality test for RSA`
- `fix:`: Sửa lỗi logic hoặc giao diện. Ví dụ: `fix: validate chunk index before AES-GCM decrypt`
- `docs:`: Sửa tài liệu, README, hướng dẫn. Ví dụ: `docs: add sequence diagrams for upload and share flows`
- `test:` / `refactor:` / `chore:` (tùy chọn): Bổ sung unit test, tối ưu cấu trúc, cập nhật cấu hình.

---

## 4. Phân quyền file theo đầu việc (Tránh conflict)

Mỗi thành viên chỉ chỉnh sửa đúng file được giao dưới đây. Không sửa chéo file backend của người khác nếu chưa trao đổi trước.

| Thành viên / Nhiệm vụ | File sở hữu chính |
|---|---|
| Câu 1 (Tài): Auth, Session, Flask & Toàn bộ UI | `backend/services/auth_service.py`, `backend/config.py`, thư mục UI/Route |
| Câu 1 (Nhóm Cipher 1): Caesar, Vigenère, Rail Fence, Brute-force | `backend/services/cipher_group1_service.py` |
| Câu 1 (Nhóm Cipher 2): Playfair, Transposition, Tần suất | `backend/services/cipher_group2_service.py` |
| Câu 2 (Nhóm RSA): Miller-Rabin, RSA, Quản lý khóa, Ký/Xác minh | `backend/services/rsa_service.py` |
| Câu 2 (Nhóm ECC): ECDSA/ECDH, Mã hóa lai, Benchmark | `backend/services/ecc_hybrid_service.py` |
| Câu 3 (Tích hợp chữ ký): SHA-256, Ký/Xác minh manifest | `backend/services/file_sign_service.py` |
| Câu 3 (Mạng Socket/WS): Server/Client truyền chunk | `backend/sockets/file_transfer_ws.py` |
| Câu 3 (Bảo mật kênh & Chia sẻ): DH, AES-GCM, Nonce, Share/Revoke | `backend/services/file_crypto_share_service.py` |
| Câu 4 (Task 1): Base64, Steganography LSB PNG | `backend/services/stego_service.py` |
| Câu 4 (Task 3): psutil, Audit Log, Telegram, Rate Limit | `backend/services/monitoring_service.py` |
| Câu 4 (Task 4): Port Scanner, Scapy, Lab test | `backend/services/scanner_lab_service.py` |

Quy tắc bảo mật và file dùng chung:
1. Sau khi clone repo, copy `.env.example` thành `.env` trên máy cá nhân rồi điền token/khóa riêng. Không bao giờ commit `.env`, `*.db`, `*.sqlite3`, `certs/*.pem`, `certs/*.key`, `uploads/*`, `logs/*.log`.
2. Không gom import tất cả service vào `backend/services/__init__.py`. Mỗi module cần dùng service nào thì import thẳng từ file đó (ví dụ: `from backend.services.auth_service import AuthService`).
3. Chỉ người phụ trách chung (Tài) hoặc người được thống nhất mới cập nhật `requirements.txt` và `backend/config.py`.

---

## 5. Quy trình 6 bước làm việc và Pull Request

### Bước 1: Clone repo và tạo `.env` cục bộ (chỉ làm lần đầu)
```bash
git clone https://github.com/tiegyen/Project-AIS.git
cd Project-AIS
cp .env.example .env
```

### Bước 2: Kéo nhánh `dev` mới nhất và tạo nhánh cá nhân
```bash
git checkout dev
git pull origin dev
git checkout -b feat/ten-chuc-nang
```

### Bước 3: Code và kiểm tra trước khi commit
```bash
git status
python -m compileall -q backend
```
Đảm bảo danh sách file thay đổi không có `.env`, file `.db`, khóa riêng hoặc ảnh upload thử nghiệm.

### Bước 4: Commit đúng chuẩn
```bash
git add backend/services/ten_file_cua_ban.py
git commit -m "feat: mo ta ngan gon chuc nang"
```

### Bước 5: Đồng bộ với `dev` rồi mới push
```bash
git fetch origin
git rebase origin/dev
git push -u origin feat/ten-chuc-nang
```
Nếu có conflict khi rebase, giải quyết cục bộ trên máy, chạy lại test rồi `git rebase --continue`.

### Bước 6: Mở Pull Request vào `dev` trước khi merge vào `main`
1. Trên GitHub/GitLab, tạo Pull Request với **base = `dev`** và **compare = `feat/ten-chuc-nang`**.
2. Tag ít nhất 1 thành viên liên quan (hoặc Tài nếu có đụng API/UI) review và test.
3. Sau khi toàn bộ tính năng trên `dev` chạy ổn định cho từng mốc (Câu 1, 2, 3, 4), nhóm trưởng mới tạo PR từ **`dev` vào `main`**.

---

## 6. Xử lý nhanh các lỗi thường gặp

- **Lỡ `git add .env` hoặc khóa bí mật trước khi commit**:
  ```bash
  git restore --staged .env
  ```
- **Lỡ sửa nhầm file của thành viên khác khi chưa commit**:
  ```bash
  git checkout -- backend/services/file_nguoi_khac.py
  ```
- **Muốn kiểm tra file nào đang bị `.gitignore` chặn**:
  ```bash
  git status --ignored
  ```
