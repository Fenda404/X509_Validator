"""Bộ điều phối chính X509ServerValidator theo nguyên tắc fail-closed.

[TÓM TẮT LUỒNG XÁC MINH]
Hàm quan trọng nhất: X509ServerValidator.xac_minh_danh_tinh(chain_input, target_hostname)
Thực thi tuần tự nhưng độc lập 4 pha kiểm tra X.509:
  1. Pha 1 (chain_ok) : kiem_tra_chuoi_chung_chi()   -> Đường dẫn PKIX, chữ ký, CA, thuật toán.
  2. Pha 2 (time_ok)  : kiem_tra_thoi_han_hieu_luc() -> Thời hạn NotBefore/NotAfter & clock_skew.
  3. Pha 3 (name_ok)  : kiem_tra_danh_tinh_may_chu() -> SAN (DNS/IP), IDNA, wildcard 1 nhãn.
  4. Pha 4 (usage_ok) : kiem_tra_muc_dich_su_dung()  -> CA=False, EKU serverAuth, KeyUsage TLS 1.3.

Quyết định cuối cùng: Accept = chain_ok AND time_ok AND name_ok AND usage_ok.
Mọi lỗi định dạng, chuỗi rỗng hoặc ngoại lệ bất ngờ đều kích hoạt fail-closed (REJECT).
"""

from __future__ import annotations

import time
from collections.abc import Sequence

from cryptography import x509
from cryptography.hazmat.primitives import hashes

from .checks import (
    kiem_tra_chuoi_chung_chi,
    kiem_tra_danh_tinh_may_chu,
    kiem_tra_muc_dich_su_dung,
    kiem_tra_thoi_han_hieu_luc,
)
from .models import CheckDetail, ErrorCode, ValidationResult, ValidatorConfig


class X509ServerValidator:
    """Chạy độc lập 4 pha chain, time, name, usage và tổng hợp kết quả fail-closed."""

    def __init__(self, config: ValidatorConfig) -> None:
        self.config = config

    # [HÀM QUAN TRỌNG - TIỀN XỬ LÝ NẠP CHỨNG CHỈ]
    @staticmethod
    def nap_chuoi_chung_chi(pem_bytes: bytes) -> list[x509.Certificate]:
        """
        [HÀM QUAN TRỌNG] Nạp chuỗi chứng chỉ PEM (leaf đứng đầu) hoặc 1 chứng chỉ DER đơn lẻ.

        - Đầu vào: Chuỗi byte của file PEM (có thể chứa nhiều chứng chỉ) hoặc DER.
        - Đầu ra: Danh sách các đối tượng cryptography.x509.Certificate.
        - Ngoại lệ: ValueError nếu dữ liệu rỗng hoặc không đúng định dạng PEM/DER.
        """
        if not isinstance(pem_bytes, (bytes, bytearray)) or not pem_bytes:
            raise ValueError("Dữ liệu chứng chỉ đầu vào bị rỗng.")
        raw = bytes(pem_bytes)
        try:
            certs = x509.load_pem_x509_certificates(raw)
            if certs:
                return certs
        except ValueError:
            pass
        try:
            return [x509.load_der_x509_certificate(raw)]
        except ValueError as exc:
            raise ValueError(
                "Dữ liệu đầu vào không phải chuỗi PEM hợp lệ hay chứng chỉ DER."
            ) from exc

    # [HÀM QUAN TRỌNG NHẤT - ĐIỀU PHỐI TOÀN BỘ XÁC MINH X.509]
    def xac_minh_danh_tinh(
        self,
        chain_input: Sequence[x509.Certificate] | bytes,
        target_hostname: str,
    ) -> ValidationResult:
        """
        [HÀM QUAN TRỌNG NHẤT] Thực thi 4 pha kiểm tra X.509 và kết hợp theo
        biểu thức trọng tâm: Accept = chain_ok AND time_ok AND name_ok AND usage_ok.

        - Các bước xử lý:
            1. Phân tích & chuẩn hóa chuỗi chứng chỉ đầu vào (bytes PEM/DER hoặc Sequence).
            2. Chạy Pha 1: kiem_tra_chuoi_chung_chi() -> chain_ok, verified_path.
            3. Loại trừ Trust Anchor khỏi danh sách kiểm tra thời hạn theo RFC 5280.
            4. Chạy Pha 2: kiem_tra_thoi_han_hieu_luc() -> time_ok.
            5. Chạy Pha 3: kiem_tra_danh_tinh_may_chu() -> name_ok.
            6. Chạy Pha 4: kiem_tra_muc_dich_su_dung() -> usage_ok.
            7. Tổng hợp toàn bộ mã lỗi, đo độ trễ latency_ms và trả về ValidationResult.
        """
        start = time.perf_counter()
        eval_time = self.config.lay_moc_thoi_gian_danh_gia_utc()
        eval_time_iso = eval_time.isoformat()

        try:
            if isinstance(chain_input, (bytes, bytearray)):
                try:
                    chain = self.nap_chuoi_chung_chi(bytes(chain_input))
                except (ValueError, TypeError) as exc:
                    return self._tao_ket_qua_tu_choi(
                        start,
                        target_hostname,
                        eval_time_iso,
                        ErrorCode.ERR_INVALID_CERT_FORMAT,
                        f"Không thể phân tích cú pháp chứng chỉ đầu vào: {exc}",
                        section="parse",
                    )
            else:
                chain = list(chain_input)

            if not chain:
                return self._tao_ket_qua_tu_choi(
                    start,
                    target_hostname,
                    eval_time_iso,
                    ErrorCode.ERR_EMPTY_CHAIN,
                    "Chuỗi chứng chỉ bị rỗng.",
                    section="chain",
                )

            if any(not isinstance(c, x509.Certificate) for c in chain):
                return self._tao_ket_qua_tu_choi(
                    start,
                    target_hostname,
                    eval_time_iso,
                    ErrorCode.ERR_INVALID_CERT_FORMAT,
                    "chain_input chỉ được chứa các đối tượng cryptography.x509.Certificate.",
                    section="parse",
                )

            leaf = chain[0]
            chain_detail, verified_path = kiem_tra_chuoi_chung_chi(chain, self.config)

            # Loại trừ Trust Anchor (phần tử cuối) khỏi kiểm tra thời hạn theo RFC 5280
            if verified_path:
                time_certs = (
                    verified_path[:-1] if len(verified_path) > 1 else verified_path
                )
            else:
                trust_fps = {
                    c.fingerprint(hashes.SHA256()) for c in self.config.trust_store
                }
                time_certs = [
                    c for c in chain if c.fingerprint(hashes.SHA256()) not in trust_fps
                ]
                if not time_certs:
                    time_certs = [leaf]

            time_detail = kiem_tra_thoi_han_hieu_luc(time_certs, self.config)
            name_detail = kiem_tra_danh_tinh_may_chu(leaf, target_hostname, self.config)
            usage_detail = kiem_tra_muc_dich_su_dung(
                leaf, self.config, verified_path or None
            )

            accept = (
                chain_detail.ok
                and time_detail.ok
                and name_detail.ok
                and usage_detail.ok
            )

            all_errors: list[ErrorCode] = []
            for detail in (chain_detail, time_detail, name_detail, usage_detail):
                for code in detail.error_codes:
                    if code not in all_errors:
                        all_errors.append(code)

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
                target_hostname=(
                    target_hostname
                    if isinstance(target_hostname, str)
                    else str(target_hostname)
                ),
                eval_time_utc=eval_time_iso,
                clock_skew_seconds=self.config.clock_skew_seconds,
                latency_ms=(time.perf_counter() - start) * 1000.0,
            )

        except Exception as exc:
            return self._tao_ket_qua_tu_choi(
                start,
                target_hostname,
                eval_time_iso,
                ErrorCode.ERR_INTERNAL_FAIL_CLOSED,
                f"Lỗi hệ thống không mong đợi (fail-closed): {type(exc).__name__}.",
                section="internal",
            )

    def _tao_ket_qua_tu_choi(
        self,
        start: float,
        target_hostname: str,
        eval_time_iso: str,
        error_code: ErrorCode,
        message: str,
        *,
        section: str,
    ) -> ValidationResult:
        """Hàm nội bộ tạo đối tượng ValidationResult từ chối (REJECT) theo nguyên tắc fail-closed."""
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
            target_hostname=(
                target_hostname
                if isinstance(target_hostname, str)
                else str(target_hostname)
            ),
            eval_time_utc=eval_time_iso,
            clock_skew_seconds=self.config.clock_skew_seconds,
            latency_ms=(time.perf_counter() - start) * 1000.0,
        )
