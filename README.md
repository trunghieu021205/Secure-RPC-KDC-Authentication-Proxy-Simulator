# Secure RPC and KDC Authentication Proxy Simulator

## Thông tin sinh viên

- Họ và tên: Nguyễn Trung Hiếu
- MSSV: N23DCCN088

## Mục tiêu

Mô phỏng KDC cấp session key và ticket gắn với nonce client. RPC qua TCP dùng AES-256-CBC để mã hóa payload, HMAC-SHA256 để kiểm tra toàn vẹn và nonce để từ chối replay.

## Công nghệ

- Python 3.10 trở lên
- PyCryptodome
- TCP sockets

## Cài đặt

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

## Chạy

```powershell
python secure_rpc.py
```

## Kiểm thử

```powershell
python -m pytest -q
```
