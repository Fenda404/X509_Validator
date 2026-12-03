"""File chạy CLI trực tiếp từ thư mục mã nguồn (không cần cài gói)."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))

from x509_validator import chay_cli


if __name__ == "__main__":
    raise SystemExit(chay_cli())
