"""Giao diện dòng lệnh (CLI) cho bộ xác minh danh tính máy chủ X.509.

Cung cấp lệnh CLI:
    x509-validate \
      --chain ./server_chain.pem \
      --trust-store ./root_ca.pem \
      --hostname api.demo.local \
      --eval-time 2030-01-15T12:00:00Z \
      --clock-skew 0

Mã thoát (Exit codes):
- 0: Xác minh hợp lệ (ACCEPT).
- 1: Chứng thư bị từ chối ở ít nhất 1 trong 4 pha (REJECT).
- 2: Lỗi đầu vào CLI hoặc cấu hình (file không tìm thấy, trust store rỗng/hỏng, múi giờ không hợp lệ).
"""

from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

from cryptography import x509

from .models import ErrorCode, ValidatorConfig
from .validator import X509ServerValidator


def parse_iso_utc(value: str) -> datetime:
    """Chuyển chuỗi thời gian ISO-8601 (có Z hoặc offset) sang đối tượng datetime UTC.
    
    Giải quyết vấn đề:
    - Chuẩn hóa các biểu diễn thời gian khác nhau (ví dụ: "2030-01-15T12:00:00Z" hoặc "+07:00")
      về chuẩn UTC duy nhất.
    - Bắt buộc phải có thông tin múi giờ (Timezone-aware), từ chối thời gian "ngây thơ" (Naive datetime)
      để tránh sai lệch do timezone cục bộ của máy người dùng.
    """
    normalized = value[:-1] + "+00:00" if value.endswith(("Z", "z")) else value
    parsed = datetime.fromisoformat(normalized)
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError("--eval-time phải có Z hoặc offset múi giờ (ví dụ: 2030-01-15T12:00:00Z).")
    return parsed.astimezone(timezone.utc)


def _emit_cli_error(
    code: str,
    message: str,
    *,
    target_hostname: str | None = None,
    eval_time_utc: str | None = None,
    clock_skew_seconds: int | None = None,
) -> None:
    """In lỗi cấu hình CLI ra stdout theo đúng JSON schema của ValidationResult.
    
    Giải quyết vấn đề:
    - Đảm bảo tính nhất quán của giao diện API: Bất kể chương trình kết thúc ở khâu nào
      (ngay cả khi lỗi đọc file trước khi vào Validator), client vẫn nhận được cấu trúc
      JSON đồng nhất có decision, flags, primary_error, error_codes, latency_ms.
    """
    payload = {
        "decision": "REJECT",
        "accept": False,
        "flags": {
            "chain_ok": False,
            "time_ok": False,
            "name_ok": False,
            "usage_ok": False,
        },
        "primary_error": code,
        "error_codes": [code],
        "target_hostname": target_hostname,
        "eval_time_utc": eval_time_utc,
        "clock_skew_seconds": clock_skew_seconds,
        "latency_ms": 0.0,
        "details": {
            "cli": {
                "ok": False,
                "error_codes": [code],
                "messages": [message],
            }
        },
    }
    print(json.dumps(payload, indent=2, ensure_ascii=False))


def main(argv: list[str] | None = None) -> int:
    """Hàm thực thi chính của CLI: Phân giải tham số, kiểm tra file và kích hoạt xác minh."""
    parser = argparse.ArgumentParser(
        description="X.509 Server Identity Validator (Đề tài 31 - fail-closed)"
    )
    # Tham số bắt buộc: file chuỗi chứng chỉ máy chủ
    parser.add_argument(
        "--chain", required=True,
        help="File chuỗi chứng chỉ PEM (leaf trước) hoặc 1 file chứng chỉ DER.",
    )
    # Tham số bắt buộc: file trust store chứa Root CA tin cậy
    parser.add_argument(
        "--trust-store", required=True,
        help="File PEM chứa các chứng chỉ Root CA tin cậy.",
    )
    # Tham số bắt buộc: tên miền hoặc địa chỉ IP cần xác minh
    parser.add_argument(
        "--hostname", required=True,
        help="Tên miền DNS hoặc địa chỉ IP của máy chủ đích.",
    )
    # Tham số tùy chọn: mốc thời gian đánh giá (ISO-8601)
    parser.add_argument(
        "--eval-time", default=None,
        help="Mốc thời gian đánh giá ISO-8601 (ví dụ: 2030-01-15T12:00:00Z). Mặc định là hiện tại.",
    )
    # Tham số tùy chọn: dung sai đồng hồ cho phép (0..300 giây)
    parser.add_argument(
        "--clock-skew", type=int, default=0,
        help="Sai số đồng hồ cho phép tính bằng giây (0..300, mặc định: 0).",
    )
    args = parser.parse_args(argv)

    eval_time: datetime | None = None
    eval_time_iso: str | None = None

    try:
        # 1. Kiểm tra tham số thời gian và dung sai đồng hồ trước
        if args.eval_time:
            eval_time = parse_iso_utc(args.eval_time)
            eval_time_iso = eval_time.isoformat()

        if isinstance(args.clock_skew, bool) or not 0 <= args.clock_skew <= ValidatorConfig.MAX_CLOCK_SKEW_SECONDS:
            raise ValueError(
                f"--clock-skew phải nằm trong khoảng 0..{ValidatorConfig.MAX_CLOCK_SKEW_SECONDS}."
            )

        trust_path = Path(args.trust_store)
        chain_path = Path(args.chain)

        # 2. Kiểm tra sự tồn tại của file Trust Store
        if not trust_path.is_file():
            _emit_cli_error(
                ErrorCode.ERR_TRUST_STORE_NOT_FOUND.value,
                f"Trust store file not found: {trust_path}",
                target_hostname=args.hostname,
                eval_time_utc=eval_time_iso,
                clock_skew_seconds=args.clock_skew,
            )
            return 2

        # 3. Kiểm tra sự tồn tại của file chuỗi chứng chỉ
        if not chain_path.is_file():
            _emit_cli_error(
                ErrorCode.ERR_CERT_FILE_NOT_FOUND.value,
                f"Certificate chain file not found: {chain_path}",
                target_hostname=args.hostname,
                eval_time_utc=eval_time_iso,
                clock_skew_seconds=args.clock_skew,
            )
            return 2

        # 4. Đọc và phân giải nội dung Trust Store
        trust_data = trust_path.read_bytes()
        if not trust_data.strip():
            _emit_cli_error(
                ErrorCode.ERR_TRUST_STORE_EMPTY.value,
                "Trust store file is empty.",
                target_hostname=args.hostname,
                eval_time_utc=eval_time_iso,
                clock_skew_seconds=args.clock_skew,
            )
            return 2

        try:
            trust_certs = tuple(x509.load_pem_x509_certificates(trust_data))
        except ValueError as exc:
            _emit_cli_error(
                ErrorCode.ERR_TRUST_STORE_INVALID.value,
                f"Trust store is not a valid PEM bundle: {exc}",
                target_hostname=args.hostname,
                eval_time_utc=eval_time_iso,
                clock_skew_seconds=args.clock_skew,
            )
            return 2

        if not trust_certs:
            _emit_cli_error(
                ErrorCode.ERR_TRUST_STORE_EMPTY.value,
                "Trust store does not contain any PEM certificates.",
                target_hostname=args.hostname,
                eval_time_utc=eval_time_iso,
                clock_skew_seconds=args.clock_skew,
            )
            return 2

        # 5. Đọc chuỗi chứng chỉ máy chủ
        chain_bytes = chain_path.read_bytes()
        config = ValidatorConfig(
            trust_store=trust_certs,
            eval_time=eval_time,
            clock_skew_seconds=args.clock_skew,
        )

    except FileNotFoundError as exc:
        _emit_cli_error(
            ErrorCode.ERR_FILE_NOT_FOUND.value,
            str(exc),
            target_hostname=args.hostname,
            eval_time_utc=eval_time_iso,
            clock_skew_seconds=args.clock_skew,
        )
        return 2
    except (OSError, ValueError, TypeError) as exc:
        _emit_cli_error(
            ErrorCode.ERR_INVALID_CONFIGURATION.value,
            str(exc),
            target_hostname=args.hostname,
            eval_time_utc=eval_time_iso,
            clock_skew_seconds=args.clock_skew,
        )
        return 2

    # 6. Kích hoạt bộ xác minh X509ServerValidator
    result = X509ServerValidator(config).validate(chain_bytes, args.hostname)
    print(result.to_json())
    return 0 if result.accept else 1
