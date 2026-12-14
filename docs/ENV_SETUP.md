# Hướng Dẫn Cài Đặt Môi Trường Nhóm (Secure File Vault)

Tài liệu này giúp 5 thành viên cài đặt đồng nhất môi trường Python 3.11 hoặc 3.12 sau khi clone repo về máy.

---

## 1. Yêu cầu Python

- Cài **Python 3.11** hoặc **Python 3.12** (khuyến nghị không dùng 3.13 trở lên để tránh lỗi biên dịch với `PyQt5`).
- Kiểm tra phiên bản trên máy:
  ```bash
  python --version
  ```

---

## 2. Clone repo và tạo môi trường ảo `.venv`

```bash
git clone https://github.com/tiegyen/Project-AIS.git
cd Project-AIS
```

### Windows (PowerShell)
```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
```
Nếu PowerShell báo lỗi chặn chạy script, chạy lệnh sau một lần rồi kích hoạt lại:
```powershell
Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
```

### macOS / Linux
```bash
python3 -m venv .venv
source .venv/bin/activate
```

---

## 3. Cài thư viện và tạo file `.env`

Sau khi dấu nhắc terminal hiện tiền tố `(.venv)`, chạy các lệnh sau:

```bash
python -m pip install --upgrade pip
pip install -r requirements.txt
```

Tạo file biến môi trường cục bộ từ mẫu:
- Windows PowerShell:
  ```powershell
  Copy-Item .env.example .env
  ```
- macOS / Linux:
  ```bash
  cp .env.example .env
  ```

Mở `.env` để điền `FLASK_SECRET_KEY`, `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID` trên máy cá nhân (không commit `.env` lên Git).

---

## 4. Lưu ý riêng cho task Scapy / Port Scanner (Câu 4 trên Windows)

Thành viên làm task kiểm thử mạng trong lab bằng **Scapy** trên Windows cần cài thêm driver bắt gói tin:
1. Tải và cài **Npcap** tại `https://npcap.com/`.
2. Trong trình cài đặt, bắt buộc tích chọn **Install Npcap in WinPcap API-compatible Mode**.
3. Mở terminal bằng quyền **Administrator** khi chạy script bắt gói tin hoặc quét cổng trong mạng lab nội bộ.

---

## 5. Quy ước cổng mặc định

| Dịch vụ | Biến trong `.env` | Cổng mặc định |
|---|---|---|
| Flask Web Admin & REST API (Câu 1, 4) | `FLASK_PORT` | `5000` |
| Socket / WebSocket truyền file theo chunk (Câu 3) | `WS_PORT` | `8765` |

---

## 6. Tự kiểm tra môi trường trước khi code

Chạy lệnh sau tại thư mục gốc dự án:
```bash
python scripts/check_env.py
```
Nếu tất cả mục hiển thị `PASS`, máy của bạn đã sẵn sàng chạy và tích hợp code chung của nhóm.
