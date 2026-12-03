"""Bộ điều phối chính X509ServerValidator theo nguyên tắc Fail-Closed.

Nhiệm vụ trọng tâm:
1. Nhận chuỗi chứng chỉ máy chủ, Trust Store, hostname đích và mốc thời gian đánh giá.
2. Thực thi độc lập 4 pha kiểm tra theo mô hình mô-đun hóa:
   - Pha 1: check_chain() -> Xác thực chuỗi PKIX & độ mạnh thuật toán.
   - Pha 2: check_time()  -> Xác thực thời hạn hiệu lực & dung sai clock_skew.
   - Pha 3: check_name()  -> Xác thực danh tính máy chủ theo RFC 9525 (SAN only).
   - Pha 4: check_usage() -> Xác thực profile máy chủ TLS 1.3 (EKU & KeyUsage).
3. Tổng hợp kết quả theo biểu thức logic: Accept = chain_ok ∧ time_ok ∧ name_ok ∧ usage_ok.
4. Áp dụng nguyên tắc Fail-Closed: Bất kỳ lỗi nào phát sinh (kể cả exception hệ thống)
   đều dẫn đến quyết định REJECT an toàn, không để lọt rủi ro bảo mật.
"""

from __future__ import annotations

import time
from collections.abc import Sequence

from cryptography import x509
from cryptography.hazmat.primitives import hashes

from .checks import check_chain, check_name, check_time, check_usage
from .models import CheckDetail, ErrorCode, ValidationResult, ValidatorConfig


class X509ServerValidator:
    """Lớp điều phối trung tâm xác minh danh tính máy chủ X.509 phía client."""

    def __init__(self, config: ValidatorConfig) -> None:
        # Lưu trữ cấu hình bất biến (trust_store, eval_time, clock_skew, thuật toán tối thiểu)
        self.config = config

    @staticmethod
    def load_pem_chain(pem_bytes: bytes) -> list[x509.Certificate]:
        """Nạp chuỗi chứng chỉ từ dữ liệu nhị phân (hỗ trợ cả gói PEM bundle hoặc 1 chứng chỉ DER).
        
        Giải quyết vấn đề:
        - Xử lý linh hoạt các định dạng đầu vào phổ biến trong thực tế mạng:
          + File .pem chứa nhiều block -----BEGIN CERTIFICATE----- liên tiếp (leaf đứng đầu).
          + File .der nhị phân nhúng chứng chỉ đơn lẻ (thường gặp trong các thiết bị nhúng).
        - Ngăn chặn dữ liệu rỗng hoặc sai cú pháp gây sập chương trình.
        """
        # 1. Kiểm tra dữ liệu đầu vào: phải là bytes/bytearray và không được rỗng
        if not isinstance(pem_bytes, (bytes, bytearray)) or not pem_bytes:
            raise ValueError("Certificate input is empty.")
        raw = bytes(pem_bytes)

        # 2. Thử giải mã dưới dạng gói PEM (có thể chứa 1 hoặc nhiều chứng chỉ)
        try:
            certs = x509.load_pem_x509_certificates(raw)
            if certs:
                return certs
        except ValueError:
            pass  # Nếu không phải PEM hợp lệ, chuyển tiếp sang thử nghiệm giải mã DER

        # 3. Thử giải mã dưới dạng chứng chỉ nhị phân DER đơn lẻ
        try:
            return [x509.load_der_x509_certificate(raw)]
        except ValueError as exc:
            # Bắt lỗi khi dữ liệu không thuộc bất kỳ định dạng chuẩn X.509 nào
            raise ValueError("Input is neither a valid PEM chain nor a DER certificate.") from exc

    def validate(
        self,
        chain_input: Sequence[x509.Certificate] | bytes,
        target_hostname: str,
    ) -> ValidationResult:
        """Thực thi 4 pha kiểm tra độc lập và kết hợp quyết định theo logic Accept = chain ∧ time ∧ name ∧ usage.
        
        Quy trình xử lý từng bước:
        Bước 1: Bấm giờ để đo độ trễ latency_ms phục vụ thực nghiệm và benchmark.
        Bước 2: Phân giải đầu vào (nếu là bytes thì load_pem_chain) và kiểm tra danh sách chứng chỉ.
        Bước 3: Thực hiện Pha 1 (check_chain) để lấy kết quả và đường dẫn xác minh (verified_path).
        Bước 4: Loại trừ Trust Anchor khỏi tập chứng chỉ cần kiểm tra thời hạn theo chuẩn RFC 5280.
        Bước 5: Thực hiện Pha 2 (check_time), Pha 3 (check_name), Pha 4 (check_usage).
        Bước 6: Tổng hợp quyết định logic và đóng gói đối tượng ValidationResult.
        Bước 7: Bọc khối try-except toàn cục để đảm bảo nguyên tắc fail-closed.
        """
        # Bắt đầu bấm giờ đo độ trễ bằng đồng hồ có độ chính xác cao (perf_counter)
        start = time.perf_counter()
        
        # Chuẩn hóa mốc thời gian đánh giá sang UTC dạng chuỗi ISO-8601
        eval_time = self.config.effective_eval_time()
        eval_time_iso = eval_time.isoformat()

        try:
            # -----------------------------------------------------------------
            # Bước 1: Xử lý và chuẩn hóa chuỗi chứng chỉ đầu vào
            # -----------------------------------------------------------------
            if isinstance(chain_input, (bytes, bytearray)):
                try:
                    chain = self.load_pem_chain(bytes(chain_input))
                except (ValueError, TypeError) as exc:
                    # Nếu giải mã thất bại -> Từ chối ngay lập tức (fail-closed)
                    return self._fail(
                        start,
                        target_hostname,
                        eval_time_iso,
                        ErrorCode.ERR_INVALID_CERT_FORMAT,
                        f"Could not parse certificate input: {exc}",
                        section="parse",
                    )
            else:
                chain = list(chain_input)

            # Kiểm tra nếu chuỗi chứng chỉ rỗng -> Không thể xác thực danh tính
            if not chain:
                return self._fail(
                    start,
                    target_hostname,
                    eval_time_iso,
                    ErrorCode.ERR_EMPTY_CHAIN,
                    "Certificate chain is empty.",
                    section="chain",
                )

            # Đảm bảo mọi phần tử trong chuỗi đều là đối tượng x509.Certificate chuẩn
            if any(not isinstance(c, x509.Certificate) for c in chain):
                return self._fail(
                    start,
                    target_hostname,
                    eval_time_iso,
                    ErrorCode.ERR_INVALID_CERT_FORMAT,
                    "chain_input must contain only cryptography.x509.Certificate objects.",
                    section="parse",
                )

            # Theo quy ước chuẩn TLS: Phần tử đầu tiên (index 0) luôn là chứng chỉ máy chủ (leaf)
            leaf = chain[0]

            # -----------------------------------------------------------------
            # Bước 2: Thực thi Pha 1 - Xác minh đường dẫn PKIX & Độ mạnh thuật toán
            # -----------------------------------------------------------------
            chain_detail, verified_path = check_chain(chain, self.config)

            # -----------------------------------------------------------------
            # Bước 3: Xác định tập chứng chỉ cần kiểm tra thời hạn (RFC 5280)
            # Theo RFC 5280 mục 6.1: Trust Anchor (Root CA) được người dùng tin cậy
            # cục bộ nên không bị từ chối do thời hạn NotBefore/NotAfter. Do đó,
            # loại trừ phần tử cuối cùng (Trust Anchor) nếu đường dẫn được dựng thành công.
            # -----------------------------------------------------------------
            if verified_path:
                time_certs = verified_path[:-1] if len(verified_path) > 1 else verified_path
            else:
                # Nếu dựng chuỗi chưa thành công, lọc bỏ các chứng chỉ trùng với Trust Store
                trust_fps = {c.fingerprint(hashes.SHA256()) for c in self.config.trust_store}
                time_certs = [
                    c for c in chain if c.fingerprint(hashes.SHA256()) not in trust_fps
                ]
                if not time_certs:
                    time_certs = [leaf]

            # -----------------------------------------------------------------
            # Bước 4: Thực thi Pha 2, 3 và 4
            # -----------------------------------------------------------------
            # Pha 2: Kiểm tra thời hạn hiệu lực và dung sai clock_skew
            time_detail = check_time(time_certs, self.config)
            # Pha 3: So khớp danh tính máy chủ với SubjectAlternativeName (RFC 9525)
            name_detail = check_name(leaf, target_hostname, self.config)
            # Pha 4: Kiểm tra profile máy chủ TLS 1.3 (EKU serverAuth, KeyUsage)
            usage_detail = check_usage(leaf, self.config, verified_path or None)

            # -----------------------------------------------------------------
            # Bước 5: Tổng hợp quyết định logic theo quy tắc AND 4 pha
            # Biểu thức: Accept = chain_ok ∧ time_ok ∧ name_ok ∧ usage_ok
            # -----------------------------------------------------------------
            accept = (
                chain_detail.ok
                and time_detail.ok
                and name_detail.ok
                and usage_detail.ok
            )

            # Gom tất cả các mã lỗi từ 4 pha (loại bỏ trùng lặp và giữ thứ tự phát hiện)
            all_errors: list[ErrorCode] = []
            for detail in (chain_detail, time_detail, name_detail, usage_detail):
                for code in detail.error_codes:
                    if code not in all_errors:
                        all_errors.append(code)

            # -----------------------------------------------------------------
            # Bước 6: Đóng gói kết quả hoàn chỉnh vào ValidationResult
            # -----------------------------------------------------------------
            return ValidationResult(
                accept=accept,
                chain_ok=chain_detail.ok,
                time_ok=time_detail.ok,
                name_ok=name_detail.ok,
                usage_ok=usage_detail.ok,
                primary_error=ErrorCode.OK if accept else all_errors[0],
                error_codes=all_errors,
                details={
                    "chain": chain_detail,
                    "time": time_detail,
                    "name": name_detail,
                    "usage": usage_detail,
                },
                target_hostname=target_hostname if isinstance(target_hostname, str) else str(target_hostname),
                eval_time_utc=eval_time_iso,
                clock_skew_seconds=self.config.clock_skew_seconds,
                latency_ms=(time.perf_counter() - start) * 1000.0,
            )

        except Exception as exc:
            # -----------------------------------------------------------------
            # Cơ chế bảo vệ Fail-Closed tối hậu: Bắt mọi lỗi ngoại lệ bất ngờ
            # Không bao giờ để ngoại lệ làm lộ lọt thông tin hoặc cho phép bypass!
            # -----------------------------------------------------------------
            return self._fail(
                start,
                target_hostname,
                eval_time_iso,
                ErrorCode.ERR_INTERNAL_FAIL_CLOSED,
                f"Unexpected error (fail-closed): {type(exc).__name__}.",
                section="internal",
            )

    def _fail(
        self,
        start: float,
        target_hostname: str,
        eval_time_iso: str,
        error_code: ErrorCode,
        message: str,
        *,
        section: str,
    ) -> ValidationResult:
        """Hàm trợ giúp tạo nhanh kết quả REJECT đồng nhất khi xảy ra lỗi sớm ở tiền xử lý."""
        detail = CheckDetail(False, [error_code], [message])
        return ValidationResult(
            accept=False,
            chain_ok=False,
            time_ok=False,
            name_ok=False,
            usage_ok=False,
            primary_error=error_code,
            error_codes=[error_code],
            details={section: detail},
            target_hostname=target_hostname if isinstance(target_hostname, str) else str(target_hostname),
            eval_time_utc=eval_time_iso,
            clock_skew_seconds=self.config.clock_skew_seconds,
            latency_ms=(time.perf_counter() - start) * 1000.0,
        )
