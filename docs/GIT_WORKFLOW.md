# Quy Trình Làm Việc Git Nhóm 5 Thành Viên (Secure File Vault)

Tài liệu này quy định cách làm việc trên Git cho 5 thành viên (**Tài**, **Thơ**, **Thư**, **Nhi**, **Tú Anh**) theo thống nhất của trưởng nhóm.

---

## 1. Nguyên tắc bắt buộc về nhánh

- Tuyệt đối **không** chỉnh sửa trực tiếp, không `git push`, không tạo Pull Request vào nhánh `main`.
- Không sử dụng nhánh trung gian `dev`.
- Mọi thành viên đều rẽ nhánh cá nhân trực tiếp từ `main`:
  - Tên nhánh cá nhân theo mẫu: **`<Ten>-Mem<So>-Ex<Cau>`**
  - Ví dụ:
    - Thành viên 1 (Tài, Câu 1 + UI): `Tai-Mem01-Ex01`
    - Thành viên 2 (Thơ, Câu 1/3): `Tho-Mem02-Ex01`
    - Thành viên 3 (Thư, Câu 2/3): `Thu-Mem03-Ex02`
    - Thành viên 4 (Nhi, Câu 2/3): `Nhi-Mem04-Ex03`
    - Thành viên 5 (Tú Anh, Câu 1/4): `TuAnh-Mem05-Ex04`
- Khi làm xong và cần gửi cho nhóm xem hoặc ghép code:
  - Tạo thêm nhánh hậu tố **`-ToView`** từ nhánh cá nhân (ví dụ: `Tai-Mem01-Ex01-ToView`, `Thu-Mem03-Ex02-ToView`).
  - Push nhánh `-ToView` lên remote để thành viên khác `git fetch` và `git checkout` về xem.
- Không sửa code trực tiếp trên nhánh đang làm của thành viên khác.

---

## 2. Quy ước thông điệp Commit

Viết ngắn gọn theo mẫu `<type>: <mô tả hành động>`:
- `feat:`: Thêm chức năng mới (ví dụ: `feat: implement custom Miller-Rabin RSA keygen`)
- `fix:`: Sửa lỗi (ví dụ: `fix: check SHA-256 mismatch when downloading chunk`)
- `docs:`: Cập nhật tài liệu, báo cáo (ví dụ: `docs: add team integration guide`)
- `test:` / `chore:`: Thêm unit test hoặc cập nhật cấu hình môi trường.

---

## 3. Phân quyền file (Tránh merge conflict)

Mỗi thành viên chỉ sửa đúng file service/socket được giao; không sửa chéo file của bạn khác khi chưa thống nhất:

| Thành viên / Nhiệm vụ | File sở hữu chính |
|---|---|
| Tài (Mem 01): Flask Core, Auth, Toàn bộ Web & Desktop UI, SSL | `backend/models/`, `backend/services/auth_service.py`, `backend/routes/`, `backend/templates/`, `backend/static/`, `desktop_app/`, `certs/generate_certs.py` |
| Câu 1 (Nhóm Cipher 1): Caesar, Vigenère, Rail Fence, Brute-force | `backend/services/cipher_group1_service.py` |
| Câu 1 (Nhóm Cipher 2): Playfair, Transposition, Tần suất | `backend/services/cipher_group2_service.py` |
| Câu 2 (Nhóm RSA): Miller-Rabin, RSA, Quản lý khóa, Ký/Xác minh | `backend/services/rsa_service.py` |
| Câu 2 (Nhóm ECC): ECDSA/ECDH, Mã hóa lai, Benchmark | `backend/services/ecc_hybrid_service.py` |
| Câu 3 (Chữ ký tệp): Ký/Xác minh manifest SHA-256 | `backend/services/file_sign_service.py` |
| Câu 3 (WebSocket): Server/Client truyền chunk | `backend/sockets/file_transfer_ws.py` |
| Câu 3 (DH, AES-GCM, Chia sẻ): DH, GCM, Nonce, Re-wrap khóa | `backend/services/file_crypto_share_service.py` |
| Câu 4 (Task 1): Base64, Steganography LSB PNG | `backend/services/stego_service.py` |
| Câu 4 (Task 3): psutil, Audit Log, Telegram, Rate Limit | `backend/services/monitoring_service.py` |
| Câu 4 (Task 4): Port Scanner, Scapy, Lab test | `backend/services/scanner_lab_service.py` |

Quy tắc file dùng chung và bảo mật:
1. Không gom import tất cả service vào `backend/services/__init__.py`. Mỗi file import trực tiếp module cần dùng.
2. Luôn giữ bản copy `.env` cục bộ từ `.env.example`. Không bao giờ commit `.env`, `*.db`, `*.sqlite3`, `certs/*.pem`, `certs/*.key`, `uploads/*` (ngoại trừ `.gitkeep`), `logs/*.log`.

---

## 4. Các bước làm việc hằng ngày

### Bước 1: Clone repo và cấu hình `.env` (lần đầu)
```bash
git clone https://github.com/tiegyen/Project-AIS.git
cd Project-AIS
cp .env.example .env
```

### Bước 2: Tạo nhánh cá nhân từ `main`
```bash
git checkout main
git pull origin main
git checkout -b TenBan-MemXX-ExYY
```

### Bước 3: Code và kiểm tra trước khi commit
```bash
git status
python -m compileall -q backend desktop_app tests
python -m pytest -v
```
Kiểm tra `git status` để chắc chắn không dính `.env`, `*.db`, khóa riêng hay tệp upload thử nghiệm.

### Bước 4: Commit và đẩy nhánh cá nhân
```bash
git add backend/services/ten_file_cua_ban.py
git commit -m "feat: mo ta ngan gon chuc nang"
git push -u origin TenBan-MemXX-ExYY
```

### Bước 5: Tạo nhánh `-ToView` khi hoàn thành để nhóm xem
```bash
git checkout -b TenBan-MemXX-ExYY-ToView
git push -u origin TenBan-MemXX-ExYY-ToView
```
Sau khi push xong nhánh `-ToView`, quay lại nhánh làm việc chính (`git checkout TenBan-MemXX-ExYY`) và gửi tên nhánh `-ToView` lên nhóm.

### Bước 6: Xem code từ nhánh `-ToView` của thành viên khác
```bash
git fetch origin
git checkout -b preview-tai origin/Tai-Mem01-Ex01-ToView
```

---

## 5. Xử lý nhanh sự cố
- Lỡ `git add .env` trước khi commit: `git restore --staged .env`
- Lỡ sửa nhầm file của thành viên khác: `git checkout -- duong_dan_file`
- Kiểm tra file bị `.gitignore` bỏ qua: `git status --ignored`
