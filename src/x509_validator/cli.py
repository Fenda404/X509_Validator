"""Giao diện dòng lệnh (CLI) cho bộ xác minh danh tính máy chủ X.509.

[TÓM TẮT CẤU TRÚC HÀM]
- phan_tich_thoi_gian_iso_utc() : Chuyển chuỗi ISO-8601 có múi giờ sang datetime UTC.
- _in_loi_cli_theo_json()       : Xuất lỗi CLI đúng JSON schema của ValidationResult.
- chay_cli() [HÀM QUAN TRỌNG]   : Điểm vào chính CLI (--chain, --trust-store, --hostname,
                                  --eval-time, --clock-skew), trả exit code 0 / 1 / 2.
"""

from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

from cryptography import x509

from .models import ErrorCode, ValidatorConfig
from .validator import X509ServerValidator


# [HÀM PHỤ TRỢ CLI]
def phan_tich_thoi_gian_iso_utc(value: str) -> datetime:
    """
    [HÀM PHỤ TRỢ CLI] Chuyển chuỗi thời gian ISO-8601 (có 'Z' hoặc offset) sang datetime UTC.

    - Bắt buộc chuỗi đầu vào phải kèm múi giờ để tránh sai lệch đánh giá thời hạn.
    """
    normalized = value[:-1] + "+00:00" if value.endswith(("Z", "z")) else value
    parsed = datetime.fromisoformat(normalized)
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError(
            "--eval-time phải có Z hoặc offset múi giờ (ví dụ: 2030-01-15T12:00:00Z)."
        )
    return parsed.astimezone(timezone.utc)


def _in_loi_cli_theo_json(
    code: str,
    message: str,
    *,
    target_hostname: str | None = None,
    eval_time_utc: str | None = None,
    clock_skew_seconds: int | None = None,
) -> None:
    """In lỗi đầu vào/cấu hình CLI theo đúng JSON schema của ValidationResult."""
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


# [HÀM QUAN TRỌNG - ĐIỂM VÀO GIAO DIỆN DÒNG LỆNH CLI]
def chay_cli(argv: list[str] | None = None) -> int:
    """
    [HÀM QUAN TRỌNG] Điểm vào chính của CLI xác minh X.509.

    - Kiểm tra tham số đầu vào (--eval-time, --clock-skew, file trust-store, file chain).
    - Khởi tạo ValidatorConfig và gọi X509ServerValidator.xac_minh_danh_tinh().
    - In kết quả JSON và trả về mã thoát:
        + 0: Hợp lệ (ACCEPT).
        + 1: Từ chối ở ít nhất 1 trong 4 pha (REJECT).
        + 2: Lỗi tham số / tập tin đầu vào CLI.
    """
    parser = argparse.ArgumentParser(
        description="X.509 Server Identity Validator (Đề tài 31 - fail-closed)"
    )
    parser.add_argument(
        "--chain",
        required=True,
        help="File chuỗi chứng chỉ PEM (leaf trước) hoặc 1 file chứng chỉ DER.",
    )
    parser.add_argument(
        "--trust-store",
        required=True,
        help="File PEM chứa các chứng chỉ Root CA tin cậy.",
    )
    parser.add_argument(
        "--hostname",
        required=True,
        help="Tên miền DNS hoặc địa chỉ IP của máy chủ đích.",
    )
    parser.add_argument(
        "--eval-time",
        default=None,
        help="Mốc thời gian đánh giá ISO-8601 (ví dụ: 2030-01-15T12:00:00Z). Mặc định là hiện tại.",
    )
    parser.add_argument(
        "--clock-skew",
        type=int,
        default=0,
        help="Sai số đồng hồ cho phép tính bằng giây (0..300, mặc định: 0).",
    )
    args = parser.parse_args(argv)

    eval_time: datetime | None = None
    eval_time_iso: str | None = None

    try:
        # Kiểm tra --eval-time và --clock-skew trước để giữ thông tin trong JSON nếu lỗi file
        if args.eval_time:
            eval_time = phan_tich_thoi_gian_iso_utc(args.eval_time)
            eval_time_iso = eval_time.isoformat()

        if (
            isinstance(args.clock_skew, bool)
            or not 0 <= args.clock_skew <= ValidatorConfig.MAX_CLOCK_SKEW_SECONDS
        ):
            raise ValueError(
                f"--clock-skew phải nằm trong khoảng 0..{ValidatorConfig.MAX_CLOCK_SKEW_SECONDS}."
            )

        trust_path = Path(args.trust_store)
        chain_path = Path(args.chain)

        if not trust_path.is_file():
            _in_loi_cli_theo_json(
                ErrorCode.ERR_TRUST_STORE_NOT_FOUND.value,
                f"Không tìm thấy tập tin trust store: {trust_path}",
                target_hostname=args.hostname,
                eval_time_utc=eval_time_iso,
                clock_skew_seconds=args.clock_skew,
            )
            return 2

        if not chain_path.is_file():
            _in_loi_cli_theo_json(
                ErrorCode.ERR_CERT_FILE_NOT_FOUND.value,
                f"Không tìm thấy tập tin chuỗi chứng chỉ: {chain_path}",
                target_hostname=args.hostname,
                eval_time_utc=eval_time_iso,
                clock_skew_seconds=args.clock_skew,
            )
            return 2

        trust_data = trust_path.read_bytes()
        if not trust_data.strip():
            _in_loi_cli_theo_json(
                ErrorCode.ERR_TRUST_STORE_EMPTY.value,
                "Tập tin trust store bị rỗng.",
                target_hostname=args.hostname,
                eval_time_utc=eval_time_iso,
                clock_skew_seconds=args.clock_skew,
            )
            return 2

        try:
            trust_certs = tuple(x509.load_pem_x509_certificates(trust_data))
        except ValueError as exc:
            _in_loi_cli_theo_json(
                ErrorCode.ERR_TRUST_STORE_INVALID.value,
                f"Trust store không đúng định dạng PEM hợp lệ: {exc}",
                target_hostname=args.hostname,
                eval_time_utc=eval_time_iso,
                clock_skew_seconds=args.clock_skew,
            )
            return 2

        if not trust_certs:
            _in_loi_cli_theo_json(
                ErrorCode.ERR_TRUST_STORE_EMPTY.value,
                "Trust store không chứa bất kỳ chứng chỉ PEM nào.",
                target_hostname=args.hostname,
                eval_time_utc=eval_time_iso,
                clock_skew_seconds=args.clock_skew,
            )
            return 2

        chain_bytes = chain_path.read_bytes()
        config = ValidatorConfig(
            trust_store=trust_certs,
            eval_time=eval_time,
            clock_skew_seconds=args.clock_skew,
        )

    except FileNotFoundError as exc:
        _in_loi_cli_theo_json(
            ErrorCode.ERR_FILE_NOT_FOUND.value,
            str(exc),
            target_hostname=args.hostname,
            eval_time_utc=eval_time_iso,
            clock_skew_seconds=args.clock_skew,
        )
        return 2
    except (OSError, ValueError, TypeError) as exc:
        _in_loi_cli_theo_json(
            ErrorCode.ERR_INVALID_CONFIGURATION.value,
            str(exc),
            target_hostname=args.hostname,
            eval_time_utc=eval_time_iso,
            clock_skew_seconds=args.clock_skew,
        )
        return 2

    result = X509ServerValidator(config).xac_minh_danh_tinh(chain_bytes, args.hostname)
    print(result.xuat_chuoi_json())
    return 0 if result.accept else 1
