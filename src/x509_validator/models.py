"""Định nghĩa mã lỗi, cấu hình và kết quả cho bộ xác minh danh tính máy chủ X.509.

[TÓM TẮT CẤU TRÚC FILE]
- ErrorCode: 32 mã lỗi có cấu trúc chia theo 5 nhóm (Đầu vào, Pha 1 chain_ok,
  Pha 2 time_ok, Pha 3 name_ok, Pha 4 usage_ok, Hệ thống fail-closed).
- ValidatorConfig: Cấu hình Trust Store, mốc thời gian đánh giá, dung sai clock_skew,
  chính sách độ mạnh thuật toán (RSA/EC) và wildcard.
  + Hàm quan trọng: lay_moc_thoi_gian_danh_gia_utc()
- CheckDetail: Kết quả chi tiết của từng pha kiểm tra độc lập.
  + Hàm: chuyen_thanh_dict()
- ValidationResult: Kết quả tổng hợp theo biểu thức
  Accept = chain_ok AND time_ok AND name_ok AND usage_ok.
  + Thuộc tính: quyet_dinh ("ACCEPT" / "REJECT")
  + Hàm: chuyen_thanh_dict(), xuat_chuoi_json()
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from cryptography import x509


class ErrorCode(str, Enum):
    """Mã lỗi có cấu trúc, mặc định từ chối (fail-closed) khi có bất kỳ lỗi nào."""

    OK = "OK"

    # Lỗi đầu vào và cấu hình
    ERR_EMPTY_CHAIN = "ERR_EMPTY_CHAIN"
    ERR_INVALID_CERT_FORMAT = "ERR_INVALID_CERT_FORMAT"
    ERR_INVALID_HOSTNAME = "ERR_INVALID_HOSTNAME"
    ERR_INVALID_CONFIGURATION = "ERR_INVALID_CONFIGURATION"
    ERR_TRUST_STORE_EMPTY = "ERR_TRUST_STORE_EMPTY"
    ERR_TRUST_STORE_NOT_FOUND = "ERR_TRUST_STORE_NOT_FOUND"
    ERR_TRUST_STORE_INVALID = "ERR_TRUST_STORE_INVALID"
    ERR_CERT_FILE_NOT_FOUND = "ERR_CERT_FILE_NOT_FOUND"
    ERR_FILE_NOT_FOUND = "ERR_FILE_NOT_FOUND"
    ERR_PKI_ENGINE_ERROR = "ERR_PKI_ENGINE_ERROR"

    # Pha 1: Xác minh chuỗi chứng chỉ (chain_ok)
    ERR_UNTRUSTED_ROOT = "ERR_UNTRUSTED_ROOT"
    ERR_CHAIN_INCOMPLETE = "ERR_CHAIN_INCOMPLETE"
    ERR_INVALID_SIGNATURE = "ERR_INVALID_SIGNATURE"
    ERR_INVALID_CA = "ERR_INVALID_CA"
    ERR_MISSING_BASIC_CONSTRAINTS_CA = "ERR_MISSING_BASIC_CONSTRAINTS_CA"
    ERR_PATH_LEN_EXCEEDED = "ERR_PATH_LEN_EXCEEDED"
    ERR_CA_MISSING_KEY_CERT_SIGN = "ERR_CA_MISSING_KEY_CERT_SIGN"
    ERR_UNSUPPORTED_CRITICAL_EXTENSION = "ERR_UNSUPPORTED_CRITICAL_EXTENSION"
    ERR_NAME_CONSTRAINT_VIOLATION = "ERR_NAME_CONSTRAINT_VIOLATION"
    ERR_PATH_VALIDATION_FAILED = "ERR_PATH_VALIDATION_FAILED"
    ERR_WEAK_ALGORITHM = "ERR_WEAK_ALGORITHM"

    # Pha 2: Kiểm tra thời hạn (time_ok)
    ERR_CERT_EXPIRED = "ERR_CERT_EXPIRED"
    ERR_CERT_NOT_YET_VALID = "ERR_CERT_NOT_YET_VALID"
    ERR_INVALID_VALIDITY_INTERVAL = "ERR_INVALID_VALIDITY_INTERVAL"

    # Pha 3: Kiểm tra danh tính máy chủ / SAN (name_ok)
    ERR_MISSING_SAN = "ERR_MISSING_SAN"
    ERR_HOSTNAME_MISMATCH = "ERR_HOSTNAME_MISMATCH"
    ERR_IP_MISMATCH = "ERR_IP_MISMATCH"

    # Pha 4: Kiểm tra mục đích sử dụng (usage_ok)
    ERR_LEAF_IS_CA = "ERR_LEAF_IS_CA"
    ERR_MISSING_EKU_SERVER_AUTH = "ERR_MISSING_EKU_SERVER_AUTH"
    ERR_INTERMEDIATE_EKU_SCOPE = "ERR_INTERMEDIATE_EKU_SCOPE"
    ERR_INVALID_KEY_USAGE = "ERR_INVALID_KEY_USAGE"

    # Lỗi hệ thống không mong đợi (fail-closed)
    ERR_INTERNAL_FAIL_CLOSED = "ERR_INTERNAL_FAIL_CLOSED"


@dataclass(frozen=True)
class ValidatorConfig:
    """Cấu hình trust store, mốc thời gian đánh giá và chính sách kiểm tra X.509."""

    trust_store: tuple[x509.Certificate, ...]
    eval_time: datetime | None = None
    clock_skew_seconds: int = 0
    min_rsa_bits: int = 2048
    min_ec_bits: int = 256
    allow_wildcard: bool = True
    require_key_usage_on_leaf: bool = True

    # Chính sách của bài: cho phép lệch đồng hồ tối đa 300 giây (5 phút)
    MAX_CLOCK_SKEW_SECONDS = 300

    def __post_init__(self) -> None:
        """Kiểm tra tính hợp lệ của toàn bộ cấu hình đầu vào ngay khi khởi tạo."""
        certs = tuple(self.trust_store)
        if any(not isinstance(c, x509.Certificate) for c in certs):
            raise ValueError("trust_store chỉ được chứa các đối tượng X.509 Certificate.")
        object.__setattr__(self, "trust_store", certs)

        if (
            isinstance(self.clock_skew_seconds, bool)
            or not isinstance(self.clock_skew_seconds, int)
            or not 0 <= self.clock_skew_seconds <= self.MAX_CLOCK_SKEW_SECONDS
        ):
            raise ValueError(
                f"clock_skew_seconds phải nằm trong khoảng 0..{self.MAX_CLOCK_SKEW_SECONDS}."
            )

        if self.eval_time is not None:
            if not isinstance(self.eval_time, datetime):
                raise ValueError("eval_time phải là đối tượng datetime.")
            if self.eval_time.tzinfo is None or self.eval_time.utcoffset() is None:
                raise ValueError("eval_time bắt buộc phải có múi giờ (UTC/offset).")

        if self.min_rsa_bits < 2048:
            raise ValueError("min_rsa_bits tối thiểu là 2048 bit.")
        if self.min_ec_bits < 224:
            raise ValueError("min_ec_bits tối thiểu là 224 bit.")

    # [HÀM HỖ TRỢ QUAN TRỌNG - THỜI GIAN ĐÁNH GIÁ]
    def lay_moc_thoi_gian_danh_gia_utc(self) -> datetime:
        """
        [HÀM HỖ TRỢ QUAN TRỌNG] Lấy mốc thời gian đánh giá chuẩn hóa về múi giờ UTC.

        - Nếu người dùng không truyền eval_time: lấy thời gian hệ thống hiện tại (UTC).
        - Nếu có eval_time: chuyển đổi sang UTC để pha kiem_tra_thoi_han_hieu_luc()
          so sánh đồng nhất với NotBefore / NotAfter của chứng chỉ.
        """
        if self.eval_time is None:
            return datetime.now(timezone.utc)
        return self.eval_time.astimezone(timezone.utc)


@dataclass
class CheckDetail:
    """Kết quả chi tiết của một pha kiểm tra (chain / time / name / usage)."""

    ok: bool
    error_codes: list[ErrorCode] = field(default_factory=list)
    messages: list[str] = field(default_factory=list)

    def chuyen_thanh_dict(self) -> dict[str, Any]:
        """Chuyển kết quả chi tiết của pha kiểm tra sang dictionary chuẩn JSON."""
        return {
            "ok": self.ok,
            "error_codes": [code.value for code in self.error_codes],
            "messages": list(self.messages),
        }


@dataclass
class ValidationResult:
    """Kết quả cuối cùng theo biểu thức Accept = chain_ok AND time_ok AND name_ok AND usage_ok."""

    accept: bool
    chain_ok: bool
    time_ok: bool
    name_ok: bool
    usage_ok: bool
    primary_error: ErrorCode
    error_codes: list[ErrorCode]
    details: dict[str, CheckDetail]
    target_hostname: str
    eval_time_utc: str
    clock_skew_seconds: int
    latency_ms: float

    @property
    def quyet_dinh(self) -> str:
        """Trả về quyết định cuối cùng dạng chuỗi: 'ACCEPT' hoặc 'REJECT'."""
        return "ACCEPT" if self.accept else "REJECT"

    def chuyen_thanh_dict(self) -> dict[str, Any]:
        """Chuyển toàn bộ kết quả xác minh sang dictionary theo JSON schema thống nhất."""
        return {
            "decision": self.quyet_dinh,
            "accept": self.accept,
            "flags": {
                "chain_ok": self.chain_ok,
                "time_ok": self.time_ok,
                "name_ok": self.name_ok,
                "usage_ok": self.usage_ok,
            },
            "primary_error": self.primary_error.value,
            "error_codes": [code.value for code in self.error_codes],
            "target_hostname": self.target_hostname,
            "eval_time_utc": self.eval_time_utc,
            "clock_skew_seconds": self.clock_skew_seconds,
            "latency_ms": round(self.latency_ms, 4),
            "details": {
                name: detail.chuyen_thanh_dict()
                for name, detail in self.details.items()
            },
        }

    # [HÀM ĐỊNH DẠNG ĐẦU RA]
    def xuat_chuoi_json(self, indent: int = 2) -> str:
        """Xuất toàn bộ kết quả xác minh sang chuỗi JSON UTF-8 dễ đọc."""
        return json.dumps(self.chuyen_thanh_dict(), indent=indent, ensure_ascii=False)
