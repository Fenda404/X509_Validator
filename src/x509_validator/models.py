"""Định nghĩa mã lỗi, cấu hình và kết quả cho bộ xác minh X.509.

Tài liệu tham khảo tiêu chuẩn:
- RFC 5280: Internet X.509 Public Key Infrastructure Certificate and CRL Profile.
- RFC 9525: Service Identity in TLS.
- RFC 8446: The Transport Layer Security (TLS) Protocol Version 1.3.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from cryptography import x509


class ErrorCode(str, Enum):
    """Tập hợp 32 mã lỗi có cấu trúc, mặc định từ chối khi có bất kỳ lỗi nào.
    
    Mục đích:
    - Cung cấp mã lỗi phân cấp, rõ ràng cho hệ thống giám sát và tích hợp API.
    - Đảm bảo tính minh bạch theo nguyên tắc fail-closed: lỗi nào cũng có định danh duy nhất.
    """

    # Trạng thái thành công tuyệt đối (chỉ đạt được khi cả 4 pha đều PASS)
    OK = "OK"

    # =========================================================================
    # Nhóm 1: Lỗi đầu vào, đọc tập tin và cấu hình (Input & Configuration Errors)
    # =========================================================================
    # Chuỗi chứng chỉ rỗng hoặc không chứa chứng chỉ nào
    ERR_EMPTY_CHAIN = "ERR_EMPTY_CHAIN"
    # Dữ liệu chứng chỉ không thể phân giải theo chuẩn PEM hoặc DER
    ERR_INVALID_CERT_FORMAT = "ERR_INVALID_CERT_FORMAT"
    # Tên miền hoặc địa chỉ IP đích rỗng, chứa ký tự trắng hoặc không hợp lệ
    ERR_INVALID_HOSTNAME = "ERR_INVALID_HOSTNAME"
    # Cấu hình sai (ví dụ: eval_time thiếu múi giờ, clock_skew âm hoặc vượt quá 300s)
    ERR_INVALID_CONFIGURATION = "ERR_INVALID_CONFIGURATION"
    # File trust store rỗng hoặc không chứa chứng chỉ PEM nào
    ERR_TRUST_STORE_EMPTY = "ERR_TRUST_STORE_EMPTY"
    # Đường dẫn file trust store không tồn tại trên hệ thống
    ERR_TRUST_STORE_NOT_FOUND = "ERR_TRUST_STORE_NOT_FOUND"
    # Nội dung trust store bị hỏng, không đúng định dạng bundle chứng chỉ X.509 PEM
    ERR_TRUST_STORE_INVALID = "ERR_TRUST_STORE_INVALID"
    # File chuỗi chứng chỉ máy chủ không tồn tại trên hệ thống
    ERR_CERT_FILE_NOT_FOUND = "ERR_CERT_FILE_NOT_FOUND"
    # Lỗi chung khi tập tin yêu cầu không tìm thấy
    ERR_FILE_NOT_FOUND = "ERR_FILE_NOT_FOUND"
    # Lỗi nội bộ của PKI engine (OpenSSL library error, OS error)
    ERR_PKI_ENGINE_ERROR = "ERR_PKI_ENGINE_ERROR"

    # =========================================================================
    # Nhóm 2: Pha 1 - Xác minh chuỗi chứng chỉ PKIX (chain_ok)
    # =========================================================================
    # Root CA ký chuỗi này không nằm trong danh sách Trust Store tin cậy
    ERR_UNTRUSTED_ROOT = "ERR_UNTRUSTED_ROOT"
    # Chuỗi chứng chỉ bị thiếu mắt xích (ví dụ: thiếu Intermediate CA để nối tới Root)
    ERR_CHAIN_INCOMPLETE = "ERR_CHAIN_INCOMPLETE"
    # Chữ ký số mã hóa không khớp (dữ liệu bị giả mạo, bit-flip hoặc sai khóa ký)
    ERR_INVALID_SIGNATURE = "ERR_INVALID_SIGNATURE"
    # Chứng chỉ CA trung gian không hợp lệ (ví dụ: cờ is_ca=False)
    ERR_INVALID_CA = "ERR_INVALID_CA"
    # Chứng chỉ CA thiếu hoàn toàn phần mở rộng BasicConstraints
    ERR_MISSING_BASIC_CONSTRAINTS_CA = "ERR_MISSING_BASIC_CONSTRAINTS_CA"
    # Chuỗi vượt quá giới hạn độ dài cho phép bởi pathLengthConstraint của CA cấp trên
    ERR_PATH_LEN_EXCEEDED = "ERR_PATH_LEN_EXCEEDED"
    # Chứng chỉ CA thiếu quyền ký chứng chỉ khác trong KeyUsage (keyCertSign=False)
    ERR_CA_MISSING_KEY_CERT_SIGN = "ERR_CA_MISSING_KEY_CERT_SIGN"
    # Chứng chỉ chứa phần mở rộng quan trọng (critical extension) mà bộ xác minh không hiểu
    ERR_UNSUPPORTED_CRITICAL_EXTENSION = "ERR_UNSUPPORTED_CRITICAL_EXTENSION"
    # Vi phạm ràng buộc không gian tên miền do CA cấp trên áp đặt (NameConstraints)
    ERR_NAME_CONSTRAINT_VIOLATION = "ERR_NAME_CONSTRAINT_VIOLATION"
    # Lỗi xác thực đường dẫn PKIX chung theo tiêu chuẩn RFC 5280
    ERR_PATH_VALIDATION_FAILED = "ERR_PATH_VALIDATION_FAILED"
    # Sử dụng thuật toán hoặc độ dài khóa quá yếu (RSA < 2048-bit, SHA-1, MD5, SHA-224)
    ERR_WEAK_ALGORITHM = "ERR_WEAK_ALGORITHM"

    # =========================================================================
    # Nhóm 3: Pha 2 - Kiểm tra thời hạn hiệu lực (time_ok)
    # =========================================================================
    # Chứng chỉ đã quá hạn (thời gian đánh giá vượt quá NotAfter + clock_skew)
    ERR_CERT_EXPIRED = "ERR_CERT_EXPIRED"
    # Chứng chỉ chưa đến thời điểm có hiệu lực (thời gian đánh giá < NotBefore - clock_skew)
    ERR_CERT_NOT_YET_VALID = "ERR_CERT_NOT_YET_VALID"
    # Khoảng thời gian bất thường nghịch đảo: NotBefore > NotAfter (vi phạm cơ bản)
    ERR_INVALID_VALIDITY_INTERVAL = "ERR_INVALID_VALIDITY_INTERVAL"

    # =========================================================================
    # Nhóm 4: Pha 3 - Kiểm tra định danh máy chủ / SAN (name_ok)
    # =========================================================================
    # Leaf thiếu phần mở rộng SubjectAlternativeName (SAN) - RFC 9525 cấm fallback về CN
    ERR_MISSING_SAN = "ERR_MISSING_SAN"
    # Tên miền truy vấn không khớp với bất kỳ mục dNSName nào trong SAN
    ERR_HOSTNAME_MISMATCH = "ERR_HOSTNAME_MISMATCH"
    # Địa chỉ IP truy vấn không khớp với bất kỳ mục iPAddress nào trong SAN
    ERR_IP_MISMATCH = "ERR_IP_MISMATCH"

    # =========================================================================
    # Nhóm 5: Pha 4 - Kiểm tra mục đích sử dụng máy chủ (usage_ok)
    # =========================================================================
    # Chứng chỉ máy chủ (leaf) lại tự nhận là CA (BasicConstraints CA=TRUE) -> Nguy hiểm!
    ERR_LEAF_IS_CA = "ERR_LEAF_IS_CA"
    # Leaf thiếu mục đích xác thực máy chủ id-kp-serverAuth trong ExtendedKeyUsage
    ERR_MISSING_EKU_SERVER_AUTH = "ERR_MISSING_EKU_SERVER_AUTH"
    # CA trung gian bị giới hạn EKU nhưng không cho phép cấp phát serverAuth
    ERR_INTERMEDIATE_EKU_SCOPE = "ERR_INTERMEDIATE_EKU_SCOPE"
    # KeyUsage không phù hợp profile TLS 1.3 (thiếu digitalSignature hoặc RSA chỉ có keyEncipherment)
    ERR_INVALID_KEY_USAGE = "ERR_INVALID_KEY_USAGE"

    # =========================================================================
    # Nhóm 6: Lỗi hệ thống bảo vệ fail-closed (System Fail-Closed)
    # =========================================================================
    # Bất kỳ ngoại lệ không lường trước nào xảy ra trong quá trình xác minh
    ERR_INTERNAL_FAIL_CLOSED = "ERR_INTERNAL_FAIL_CLOSED"


@dataclass(frozen=True)
class ValidatorConfig:
    """Cấu hình kho tin cậy, mốc thời gian đánh giá và các chính sách bảo mật.
    
    Lớp này là immutable (frozen=True) để ngăn ngừa việc sửa đổi cấu hình
    trong lúc đang chạy kiểm tra, đảm bảo an toàn luồng và tính toàn vẹn.
    """

    # Bộ sưu tập các chứng chỉ Root CA đóng vai trò là Neo Tin Cậy (Trust Anchors)
    trust_store: tuple[x509.Certificate, ...]
    # Mốc thời gian đánh giá có kèm múi giờ (mặc định là None -> dùng thời gian UTC hiện tại)
    eval_time: datetime | None = None
    # Dung sai đồng hồ tính bằng giây giữa máy khách và máy chủ (cho phép: 0..300s)
    clock_skew_seconds: int = 0
    # Kích thước khóa RSA tối thiểu cho phép (tiêu chuẩn khuyến nghị: tối thiểu 2048-bit)
    min_rsa_bits: int = 2048
    # Kích thước khóa đường cong Elliptic (EC) tối thiểu cho phép (mặc định: 256-bit)
    min_ec_bits: int = 256
    # Cho phép so khớp tên miền sử dụng ký tự đại diện (Wildcard: ví dụ *.demo.local)
    allow_wildcard: bool = True
    # Yêu cầu bắt buộc phải có phần mở rộng KeyUsage trên chứng chỉ leaf
    require_key_usage_on_leaf: bool = True

    # Giới hạn trần sai lệch đồng hồ tối đa theo chính sách đề tài: 300 giây (5 phút)
    MAX_CLOCK_SKEW_SECONDS = 300

    def __post_init__(self) -> None:
        """Kiểm tra tính hợp lệ của mọi tham số cấu hình ngay khi đối tượng được tạo."""
        # Chuyển trust_store về tuple bất biến và kiểm tra kiểu đối tượng
        certs = tuple(self.trust_store)
        if any(not isinstance(c, x509.Certificate) for c in certs):
            raise ValueError("trust_store chỉ được chứa các đối tượng X.509 Certificate.")
        object.__setattr__(self, "trust_store", certs)

        # Kiểm tra clock_skew: không được là kiểu bool, phải là int trong khoảng [0, 300]
        if (
            isinstance(self.clock_skew_seconds, bool)
            or not isinstance(self.clock_skew_seconds, int)
            or not 0 <= self.clock_skew_seconds <= self.MAX_CLOCK_SKEW_SECONDS
        ):
            raise ValueError(
                f"clock_skew_seconds phải nằm trong khoảng 0..{self.MAX_CLOCK_SKEW_SECONDS}."
            )

        # Kiểm tra eval_time: nếu có truyền thì bắt buộc phải là datetime và có thông tin múi giờ
        if self.eval_time is not None:
            if not isinstance(self.eval_time, datetime):
                raise ValueError("eval_time phải là đối tượng datetime.")
            if self.eval_time.tzinfo is None or self.eval_time.utcoffset() is None:
                raise ValueError("eval_time bắt buộc phải có múi giờ (UTC/offset).")

        # Kiểm tra chính sách độ dài khóa tối thiểu để ngăn ngừa thuật toán yếu
        if self.min_rsa_bits < 2048:
            raise ValueError("min_rsa_bits tối thiểu là 2048 bit.")
        if self.min_ec_bits < 224:
            raise ValueError("min_ec_bits tối thiểu là 224 bit.")

    def effective_eval_time(self) -> datetime:
        """Lấy mốc thời gian đánh giá thực tế được chuẩn hóa về múi giờ UTC.
        
        Giải quyết vấn đề:
        - Đồng nhất múi giờ của mọi so sánh thời gian, triệt tiêu lỗi lệch múi giờ cục bộ.
        - Nếu người dùng không chỉ định, lấy chính xác thời gian UTC tại thời điểm gọi.
        """
        if self.eval_time is None:
            return datetime.now(timezone.utc)
        return self.eval_time.astimezone(timezone.utc)


@dataclass
class CheckDetail:
    """Kết quả chi tiết thu được từ một pha kiểm tra độc lập.
    
    Thuộc tính:
    - ok: Cờ boolean cho biết pha này đạt (True) hay thất bại (False).
    - error_codes: Danh sách các mã lỗi phát hiện được trong pha này.
    - messages: Danh sách thông điệp giải thích ngữ cảnh chi tiết của từng lỗi.
    """

    ok: bool
    error_codes: list[ErrorCode] = field(default_factory=list)
    messages: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Chuyển đổi thông tin pha kiểm tra thành dạng dictionary chuẩn."""
        return {
            "ok": self.ok,
            "error_codes": [code.value for code in self.error_codes],
            "messages": list(self.messages),
        }


@dataclass
class ValidationResult:
    """Kết quả xác minh toàn diện của bộ Validator theo biểu thức Accept = chain_ok ∧ time_ok ∧ name_ok ∧ usage_ok.
    
    Lớp này gói gọn:
    - Quyết định cuối cùng (ACCEPT / REJECT)
    - Trạng thái của 4 pha kiểm tra độc lập
    - Mã lỗi chính đại diện (primary_error) và danh sách tất cả các mã lỗi
    - Báo cáo chi tiết cho từng pha
    - Thông tin đánh giá (hostname, eval_time, clock_skew)
    - Độ trễ đo lường được (latency_ms) phục vụ thực nghiệm và benchmark
    """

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
    def decision(self) -> str:
        """Chuỗi định danh quyết định chuẩn: ACCEPT hoặc REJECT."""
        return "ACCEPT" if self.accept else "REJECT"

    def to_dict(self) -> dict[str, Any]:
        """Chuyển đổi toàn bộ kết quả xác minh sang cấu trúc dictionary có phân cấp rõ ràng."""
        return {
            "decision": self.decision,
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
            "details": {name: detail.to_dict() for name, detail in self.details.items()},
        }

    def to_json(self, indent: int = 2) -> str:
        """Xuất kết quả ra chuỗi JSON định dạng đẹp (pretty-printed) có hỗ trợ Unicode."""
        return json.dumps(self.to_dict(), indent=indent, ensure_ascii=False)
