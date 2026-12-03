"""Điểm khởi chạy CLI trực tiếp từ thư mục mã nguồn (không cần cài gói wheel).

Cách dùng trong dòng lệnh (PowerShell / Linux Bash):
    python main.py --help
    python main.py \
      --chain ./server_chain.pem \
      --trust-store ./root_ca.pem \
      --hostname api.demo.local \
      --eval-time 2030-01-15T12:00:00Z \
      --clock-skew 0
"""

from __future__ import annotations

import sys
from pathlib import Path

# Đưa thư mục src/ vào đầu đường dẫn tìm kiếm module của Python
# Điều này giải quyết vấn đề: Cho phép chạy trực tiếp main.py mà không cần
# phải chạy `pip install -e .` trước.
sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))

from x509_validator.cli import main  # noqa: E402


if __name__ == "__main__":
    # Chạy hàm main và thoát với exit code tương ứng (0: ACCEPT, 1: REJECT, 2: Lỗi CLI)
    raise SystemExit(main())
