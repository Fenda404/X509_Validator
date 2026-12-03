"""Bốn pha kiểm tra X.509 độc lập: chain_ok, time_ok, name_ok và usage_ok.

================================================================================
BẢNG TỔNG HỢP: X.509 CẦN CHECK GÌ <-> HÀM NÀO DÙNG ĐỂ CHECK CÁI ĐÓ
================================================================================
1. PHA 1 - XÁC MINH CHUỖI CHỨNG CHỈ & THUẬT TOÁN (chain_ok):
   - Hàm chính [QUAN TRỌNG]: kiem_tra_chuoi_chung_chi(chain, config)
     + Check chữ ký số toàn chuỗi & neo tin cậy tới Trust Anchor (OpenSSL X509_STRICT).
     + Check BasicConstraints, pathLenConstraint, KeyUsage.keyCertSign của CA.
     + Check NameConstraints (permitted/excluded subtrees) & Critical Extensions.
   - Hàm phụ trợ phân loại lỗi Pha 1:
     + _anh_xa_ma_loi_duong_dan_openssl() : Ánh xạ mã lỗi OpenSSL sang ErrorCode.
     + _phan_loai_loi_ca_khong_hop_le()  : Check cụ thể lỗi CA (thiếu BC, CA=False, thiếu keyCertSign).
     + _phan_loai_chuoi_thieu_issuer()   : Phân biệt thiếu chứng chỉ trung gian vs sai chữ ký.
   - Hàm kiểm tra độ mạnh mật mã [QUAN TRỌNG]:
     + kiem_tra_do_manh_thuat_toan()     : Check độ dài khóa (RSA >= 2048, EC >= 256, Ed25519/Ed448)
                                           và hàm băm chữ ký (SHA-256 / SHA-384 / SHA-512).

2. PHA 2 - KIỂM TRA THỜI HẠN HIỆU LỰC (time_ok):
   - Hàm chính [QUAN TRỌNG]: kiem_tra_thoi_han_hieu_luc(certs, config)
     + Check khoảng hiệu lực hợp lệ (NotBefore <= NotAfter).
     + Check NotBefore - clock_skew <= eval_time <= NotAfter + clock_skew
       trên leaf và toàn bộ CA trung gian (miễn kiểm tra Trust Anchor theo RFC 5280).

3. PHA 3 - KIỂM TRA DANH TÍNH MÁY CHỦ / SERVICE IDENTITY (name_ok):
   - Hàm chính [QUAN TRỌNG]: kiem_tra_danh_tinh_may_chu(leaf, target_hostname, config)
     + Check sự tồn tại của extension SubjectAlternativeName (SAN) — không fallback sang CN.
     + Check khớp địa chỉ IPv4/IPv6 đích với SAN iPAddress.
     + Check khớp tên miền DNS đích với SAN dNSName.
   - Hàm phụ trợ Pha 3:
     + _chuan_hoa_ten_mien_dns()         : Chuẩn hóa tên miền quốc tế theo IDNA/UTS-46.
     + _so_khop_mau_ten_mien_dns()       : So khớp tên miền chính xác & Wildcard 1 nhãn (*.domain).

4. PHA 4 - KIỂM TRA MỤC ĐÍCH SỬ DỤNG / TLS 1.3 PROFILE (usage_ok):
   - Hàm chính [QUAN TRỌNG]: kiem_tra_muc_dich_su_dung(leaf, config, verified_path)
     + Check leaf không phải CA (BasicConstraints.ca phải là False).
     + Check leaf có ExtendedKeyUsage chứa id-kp-serverAuth.
     + Check leaf có KeyUsage.digitalSignature = True (bắt buộc cho TLS 1.3).
     + Check các CA trung gian nếu có EKU thì phải cho phép serverAuth hoặc anyExtendedKeyUsage.
================================================================================
"""

from __future__ import annotations

import ipaddress
from collections.abc import Sequence
from datetime import datetime, timedelta

import idna
from OpenSSL import crypto
from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID

from .models import CheckDetail, ErrorCode, ValidatorConfig
from .openssl_compat import (
    X509_VERIFY_ERROR_REASONS,
    lay_co_nghiem_ngat_bo_qua_thoi_gian,
)

ALLOWED_HASH_NAMES = {"sha256", "sha384", "sha512"}

_REASON_TO_ERROR = {
    "UNABLE_TO_GET_ISSUER_CERT": ErrorCode.ERR_CHAIN_INCOMPLETE,
    "CERT_SIGNATURE_FAILURE": ErrorCode.ERR_INVALID_SIGNATURE,
    "DEPTH_ZERO_SELF_SIGNED_CERT": ErrorCode.ERR_UNTRUSTED_ROOT,
    "SELF_SIGNED_CERT_IN_CHAIN": ErrorCode.ERR_UNTRUSTED_ROOT,
    "UNABLE_TO_GET_ISSUER_CERT_LOCALLY": ErrorCode.ERR_CHAIN_INCOMPLETE,
    "UNABLE_TO_VERIFY_LEAF_SIGNATURE": ErrorCode.ERR_CHAIN_INCOMPLETE,
    "PATH_LENGTH_EXCEEDED": ErrorCode.ERR_PATH_LEN_EXCEEDED,
    "CERT_UNTRUSTED": ErrorCode.ERR_UNTRUSTED_ROOT,
    "KEYUSAGE_NO_CERTSIGN": ErrorCode.ERR_CA_MISSING_KEY_CERT_SIGN,
    "UNHANDLED_CRITICAL_EXTENSION": ErrorCode.ERR_UNSUPPORTED_CRITICAL_EXTENSION,
    "PERMITTED_VIOLATION": ErrorCode.ERR_NAME_CONSTRAINT_VIOLATION,
    "EXCLUDED_VIOLATION": ErrorCode.ERR_NAME_CONSTRAINT_VIOLATION,
    "INVALID_CA": ErrorCode.ERR_INVALID_CA,
}

OPENSSL_VERIFY_ERROR_MAP: dict[int, ErrorCode] = {
    code_num: _REASON_TO_ERROR.get(reason, ErrorCode.ERR_PATH_VALIDATION_FAILED)
    for code_num, reason in X509_VERIFY_ERROR_REASONS.items()
}


# ------------------------------------------------------------------------------
# CÁC HÀM TIỆN ÍCH NỘI BỘ CHUYỂN ĐỔI & NHÃN CHỨNG CHỈ
# ------------------------------------------------------------------------------

def _lay_nhan_chung_chi(cert: x509.Certificate) -> str:
    """Lấy chuỗi Subject dạng RFC 4514 để hiển thị trong thông báo lỗi."""
    return cert.subject.rfc4514_string() or "<empty subject>"


def _chuyen_sang_chung_chi_openssl(cert: x509.Certificate) -> crypto.X509:
    """Chuyển đổi chứng chỉ từ thư viện cryptography sang OpenSSL crypto.X509."""
    return crypto.X509.from_cryptography(cert)


def _chuyen_tu_chung_chi_openssl(cert: crypto.X509) -> x509.Certificate:
    """Chuyển đổi chứng chỉ từ OpenSSL crypto.X509 về cryptography x509.Certificate."""
    return cert.to_cryptography()


def _them_ma_loi_khong_trung(items: list[ErrorCode], code: ErrorCode) -> None:
    """Thêm mã lỗi vào danh sách nếu chưa tồn tại (tránh trùng lặp)."""
    if code not in items:
        items.append(code)


# ------------------------------------------------------------------------------
# CÁC HÀM PHỤ TRỢ CHO PHA 1 (chain_ok): ÁNH XẠ LỖI, PHÂN LOẠI & ĐỘ MẠNH MẬT MÃ
# ------------------------------------------------------------------------------

def _anh_xa_ma_loi_duong_dan_openssl(error_number: int | None, message: str) -> ErrorCode:
    """
    [HÀM PHỤ TRỢ - PHA 1] Ánh xạ mã số và thông điệp lỗi từ OpenSSL sang ErrorCode có cấu trúc.

    - Dùng để phân biệt: untrusted root, thiếu chuỗi, sai chữ ký, vượt pathLen,
      vi phạm NameConstraints, critical extension lạ, hay thuật toán yếu.
    """
    if error_number is not None and error_number in OPENSSL_VERIFY_ERROR_MAP:
        return OPENSSL_VERIFY_ERROR_MAP[error_number]

    lowered = message.lower()
    if "unhandled critical extension" in lowered or "unsupported critical" in lowered:
        return ErrorCode.ERR_UNSUPPORTED_CRITICAL_EXTENSION
    if (
        "permitted subtree violation" in lowered
        or "excluded subtree violation" in lowered
    ):
        return ErrorCode.ERR_NAME_CONSTRAINT_VIOLATION
    if "path length constraint exceeded" in lowered:
        return ErrorCode.ERR_PATH_LEN_EXCEEDED
    if "key usage does not include certificate signing" in lowered:
        return ErrorCode.ERR_CA_MISSING_KEY_CERT_SIGN
    if "invalid ca certificate" in lowered or "basic constraints" in lowered:
        return ErrorCode.ERR_INVALID_CA
    if "certificate signature failure" in lowered or "signature failure" in lowered:
        return ErrorCode.ERR_INVALID_SIGNATURE
    if (
        "key too small" in lowered
        or "md too weak" in lowered
        or "digest too weak" in lowered
    ):
        return ErrorCode.ERR_WEAK_ALGORITHM
    if "self-signed certificate" in lowered:
        return ErrorCode.ERR_UNTRUSTED_ROOT
    if (
        "unable to get local issuer certificate" in lowered
        or "unable to get issuer certificate" in lowered
    ):
        return ErrorCode.ERR_CHAIN_INCOMPLETE
    return ErrorCode.ERR_PATH_VALIDATION_FAILED


def _phan_loai_loi_ca_khong_hop_le(failed_cert: crypto.X509) -> ErrorCode:
    """
    [HÀM PHỤ TRỢ - PHA 1] Phân loại chi tiết nguyên nhân chứng chỉ CA trung gian bị OpenSSL từ chối.

    - Cần check gì: BasicConstraints tồn tại hay không, cờ ca=True hay False,
      extension KeyUsage có tồn tại và bật cờ key_cert_sign hay không.
    """
    try:
        cert = _chuyen_tu_chung_chi_openssl(failed_cert)
    except (crypto.Error, ValueError, TypeError):
        return ErrorCode.ERR_INVALID_CA

    try:
        bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
    except x509.ExtensionNotFound:
        return ErrorCode.ERR_MISSING_BASIC_CONSTRAINTS_CA

    if not bc.ca:
        return ErrorCode.ERR_INVALID_CA

    try:
        ku = cert.extensions.get_extension_for_class(x509.KeyUsage).value
    except x509.ExtensionNotFound:
        return ErrorCode.ERR_CA_MISSING_KEY_CERT_SIGN

    if not ku.key_cert_sign:
        return ErrorCode.ERR_CA_MISSING_KEY_CERT_SIGN

    return ErrorCode.ERR_INVALID_CA


def _phan_loai_chuoi_thieu_issuer(
    failed_cert: crypto.X509,
    chain: Sequence[x509.Certificate],
    trust_store: Sequence[x509.Certificate],
) -> ErrorCode:
    """
    [HÀM PHỤ TRỢ - PHA 1] Phân biệt thiếu chứng chỉ cấp phát (ERR_CHAIN_INCOMPLETE)
    với trường hợp có chứng chỉ cùng Subject nhưng sai chữ ký (ERR_INVALID_SIGNATURE).
    """
    try:
        cert = _chuyen_tu_chung_chi_openssl(failed_cert)
    except (crypto.Error, ValueError, TypeError):
        return ErrorCode.ERR_CHAIN_INCOMPLETE

    cert_fp = cert.fingerprint(hashes.SHA256())
    candidates = [
        cand
        for cand in (*chain, *trust_store)
        if cand.subject == cert.issuer
        and cand.fingerprint(hashes.SHA256()) != cert_fp
    ]
    if not candidates:
        return ErrorCode.ERR_CHAIN_INCOMPLETE

    saw_invalid_sig = False
    for cand in candidates:
        try:
            cert.verify_directly_issued_by(cand)
            return ErrorCode.ERR_CHAIN_INCOMPLETE
        except InvalidSignature:
            saw_invalid_sig = True
        except (ValueError, TypeError, UnsupportedAlgorithm):
            continue

    return ErrorCode.ERR_INVALID_SIGNATURE if saw_invalid_sig else ErrorCode.ERR_CHAIN_INCOMPLETE


# [HÀM QUAN TRỌNG - PHA 1: KIỂM TRA ĐỘ MẠNH THUẬT TOÁN MẬT MÃ]
def kiem_tra_do_manh_thuat_toan(
    cert: x509.Certificate,
    config: ValidatorConfig,
    *,
    check_signature_hash: bool = True,
) -> str | None:
    """
    [HÀM QUAN TRỌNG - PHA 1] Kiểm tra độ mạnh khóa công khai và hàm băm chữ ký.

    - Cần check gì của X.509:
        1. Kích thước khóa công khai:
           + RSA: tối thiểu config.min_rsa_bits (mặc định 2048 bit).
           + Elliptic Curve (EC): tối thiểu config.min_ec_bits (mặc định 256 bit).
           + Ed25519 / Ed448: hợp lệ.
        2. Thuật toán băm dùng để ký chứng chỉ (nếu check_signature_hash=True):
           + Chỉ chấp nhận SHA-256, SHA-384, SHA-512 (từ chối MD5, SHA-1, SHA-224).
    - Trả về: Chuỗi thông báo lỗi nếu vi phạm chính sách, hoặc None nếu đạt chuẩn.
    """
    label = _lay_nhan_chung_chi(cert)
    pub = cert.public_key()

    if isinstance(pub, rsa.RSAPublicKey):
        if pub.key_size < config.min_rsa_bits:
            return (
                f"{label}: độ dài khóa RSA {pub.key_size} bit "
                f"nhỏ hơn mức tối thiểu {config.min_rsa_bits} bit."
            )
    elif isinstance(pub, ec.EllipticCurvePublicKey):
        if pub.curve.key_size < config.min_ec_bits:
            return (
                f"{label}: độ dài khóa EC {pub.curve.key_size} bit "
                f"nhỏ hơn mức tối thiểu {config.min_ec_bits} bit."
            )
    elif isinstance(pub, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
        pass
    else:
        return f"{label}: loại khóa công khai không được hỗ trợ ({type(pub).__name__})."

    if check_signature_hash:
        try:
            sig_hash = cert.signature_hash_algorithm
        except UnsupportedAlgorithm as exc:
            return f"{label}: thuật toán băm chữ ký không được hỗ trợ ({exc})."

        if sig_hash is None:
            if not isinstance(pub, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
                return f"{label}: thiếu thuật toán băm chữ ký hợp lệ."
        else:
            hash_name = sig_hash.name.lower()
            if hash_name not in ALLOWED_HASH_NAMES:
                allowed = ", ".join(sorted(ALLOWED_HASH_NAMES))
                return (
                    f"{label}: hàm băm chữ ký yếu '{sig_hash.name}' "
                    f"(chỉ cho phép: {allowed})."
                )

    return None


# ==============================================================================
# [HÀM QUAN TRỌNG - PHA 1 (chain_ok)]: XÁC MINH CHUỖI CHỨNG CHỈ PKIX
# ==============================================================================
def kiem_tra_chuoi_chung_chi(
    chain: Sequence[x509.Certificate],
    config: ValidatorConfig,
) -> tuple[CheckDetail, list[x509.Certificate]]:
    """
    [HÀM QUAN TRỌNG - PHA 1 (chain_ok)] Xác minh đường dẫn PKIX tới Trust Store & thuật toán.

    - Cần check gì của X.509:
        1. Chuỗi đầu vào và Trust Store không được rỗng.
        2. Xây dựng và xác minh đường dẫn tin cậy từ Leaf -> Intermediate CA -> Root CA
           trong Trust Store bằng OpenSSL với cờ X509_STRICT (RFC 5280):
           + Chữ ký mật mã từng mắt xích.
           + BasicConstraints (ca=True) & KeyUsage (keyCertSign) trên các CA.
           + Giới hạn độ dài đường dẫn (pathLenConstraint).
           + Ràng buộc tên miền (NameConstraints: permitted/excluded subtrees).
           + Từ chối mọi Critical Extension không được hỗ trợ.
        3. Kiểm tra độ mạnh khóa và hàm băm qua kiem_tra_do_manh_thuat_toan():
           + Leaf được pin trực tiếp (len == 1) vẫn kiểm tra cả khóa & hàm băm.
           + Chuỗi nhiều tầng: kiểm tra cả khóa & hàm băm cho leaf/intermediate;
             Trust Anchor được miễn kiểm tra hàm băm tự ký nhưng vẫn check kích thước khóa.
    - Trả về: (CheckDetail, danh sách đường dẫn chứng chỉ đã xác minh verified_path).
    """
    if not chain:
        return (
            CheckDetail(False, [ErrorCode.ERR_EMPTY_CHAIN], ["Chuỗi chứng chỉ rỗng."]),
            [],
        )
    if not config.trust_store:
        return (
            CheckDetail(False, [ErrorCode.ERR_TRUST_STORE_EMPTY], ["Trust store rỗng."]),
            [],
        )

    store = crypto.X509Store()
    store.set_flags(lay_co_nghiem_ngat_bo_qua_thoi_gian())
    for anchor in config.trust_store:
        store.add_cert(_chuyen_sang_chung_chi_openssl(anchor))

    leaf_ossl = _chuyen_sang_chung_chi_openssl(chain[0])
    untrusted_ossl = [_chuyen_sang_chung_chi_openssl(c) for c in chain[1:]]
    ctx = crypto.X509StoreContext(store, leaf_ossl, untrusted_ossl)

    try:
        ctx.verify_certificate()
    except crypto.X509StoreContextError as exc:
        err_info = exc.errors if isinstance(exc.errors, (list, tuple)) else []
        error_number = err_info[0] if len(err_info) >= 1 and isinstance(err_info[0], int) else None
        error_message = str(err_info[2]) if len(err_info) >= 3 else str(exc)

        err_code = _anh_xa_ma_loi_duong_dan_openssl(error_number, error_message)
        if err_code == ErrorCode.ERR_INVALID_CA and exc.certificate is not None:
            err_code = _phan_loai_loi_ca_khong_hop_le(exc.certificate)
        elif err_code == ErrorCode.ERR_CHAIN_INCOMPLETE and exc.certificate is not None:
            err_code = _phan_loai_chuoi_thieu_issuer(
                exc.certificate, chain, config.trust_store
            )

        cert_info = ""
        if exc.certificate is not None:
            try:
                cert_info = f" tại '{_lay_nhan_chung_chi(_chuyen_tu_chung_chi_openssl(exc.certificate))}'"
            except (crypto.Error, ValueError, TypeError):
                cert_info = ""

        msg = (
            f"Xác minh chuỗi chứng chỉ thất bại{cert_info}: "
            f"{error_message} (OpenSSL code={error_number})."
        )
        return CheckDetail(False, [err_code], [msg]), []
    except crypto.Error as exc:
        return (
            CheckDetail(
                False,
                [ErrorCode.ERR_PKI_ENGINE_ERROR],
                [f"Lỗi bộ máy PKI OpenSSL: {exc}"],
            ),
            [],
        )

    verified_path = [_chuyen_tu_chung_chi_openssl(c) for c in ctx.get_verified_chain()]

    alg_messages: list[str] = []
    if len(verified_path) == 1:
        # Leaf tự ký được pin trực tiếp vẫn phải đạt chính sách hàm băm và khóa.
        weak_msg = kiem_tra_do_manh_thuat_toan(
            verified_path[0], config, check_signature_hash=True
        )
        if weak_msg:
            alg_messages.append(weak_msg)
    else:
        for cert in verified_path[:-1]:
            weak_msg = kiem_tra_do_manh_thuat_toan(
                cert, config, check_signature_hash=True
            )
            if weak_msg:
                alg_messages.append(weak_msg)
        # Trust Anchor được miễn kiểm tra hàm băm tự ký, vẫn kiểm tra kích thước khóa.
        anchor_msg = kiem_tra_do_manh_thuat_toan(
            verified_path[-1], config, check_signature_hash=False
        )
        if anchor_msg:
            alg_messages.append(anchor_msg)

    if alg_messages:
        return (
            CheckDetail(False, [ErrorCode.ERR_WEAK_ALGORITHM], alg_messages),
            verified_path,
        )

    return (
        CheckDetail(
            True,
            [],
            [f"Chuỗi chứng chỉ hợp lệ ({len(verified_path)} chứng chỉ tới Trust Anchor)."],
        ),
        verified_path,
    )


# ==============================================================================
# [HÀM QUAN TRỌNG - PHA 2 (time_ok)]: KIỂM TRA THỜI HẠN HIỆU LỰC
# ==============================================================================
def kiem_tra_thoi_han_hieu_luc(
    certs: Sequence[x509.Certificate],
    config: ValidatorConfig,
) -> CheckDetail:
    """
    [HÀM QUAN TRỌNG - PHA 2 (time_ok)] Kiểm tra thời hạn NotBefore/NotAfter kèm clock_skew.

    - Cần check gì của X.509:
        1. Tính hợp lệ của khoảng thời gian hiệu lực: NotBefore <= NotAfter
           (từ chối ngay nếu bị đảo ngược bằng ERR_INVALID_VALIDITY_INTERVAL).
        2. Thời điểm đánh giá eval_time (UTC) phải thỏa mãn:
           NotBefore - clock_skew <= eval_time <= NotAfter + clock_skew
           + Nếu eval_time < NotBefore - clock_skew -> ERR_CERT_NOT_YET_VALID.
           + Nếu eval_time > NotAfter + clock_skew  -> ERR_CERT_EXPIRED.
        3. Áp dụng cho chứng chỉ máy chủ (leaf) và các CA trung gian (miễn Trust Anchor).
    - Trả về: CheckDetail cho pha time_ok.
    """
    if not certs:
        return CheckDetail(
            False,
            [ErrorCode.ERR_EMPTY_CHAIN],
            ["Không có chứng chỉ nào để kiểm tra thời hạn."],
        )

    eval_time = config.lay_moc_thoi_gian_danh_gia_utc()
    skew = timedelta(seconds=config.clock_skew_seconds)
    error_codes: list[ErrorCode] = []
    messages: list[str] = []

    for cert in certs:
        label = _lay_nhan_chung_chi(cert)
        not_before = cert.not_valid_before_utc
        not_after = cert.not_valid_after_utc

        if not_before > not_after:
            _them_ma_loi_khong_trung(error_codes, ErrorCode.ERR_INVALID_VALIDITY_INTERVAL)
            messages.append(
                f"{label}: khoảng hiệu lực đảo ngược "
                f"(NotBefore={not_before.isoformat()} > NotAfter={not_after.isoformat()})."
            )
            continue

        if eval_time < not_before - skew:
            _them_ma_loi_khong_trung(error_codes, ErrorCode.ERR_CERT_NOT_YET_VALID)
            messages.append(
                f"{label}: chứng chỉ chưa có hiệu lực "
                f"(NotBefore={not_before.isoformat()}, eval_time={eval_time.isoformat()}, skew={config.clock_skew_seconds}s)."
            )
        elif eval_time > not_after + skew:
            _them_ma_loi_khong_trung(error_codes, ErrorCode.ERR_CERT_EXPIRED)
            messages.append(
                f"{label}: chứng chỉ đã hết hạn "
                f"(NotAfter={not_after.isoformat()}, eval_time={eval_time.isoformat()}, skew={config.clock_skew_seconds}s)."
            )

    if error_codes:
        return CheckDetail(False, error_codes, messages)

    return CheckDetail(
        True,
        [],
        [f"Tất cả {len(certs)} chứng chỉ đều còn hiệu lực tại {eval_time.isoformat()}."],
    )


# ------------------------------------------------------------------------------
# CÁC HÀM PHỤ TRỢ CHO PHA 3 (name_ok): CHUẨN HÓA IDNA & SO KHỚP WILDCARD
# ------------------------------------------------------------------------------

def _chuan_hoa_ten_mien_dns(host: str) -> str:
    """
    [HÀM PHỤ TRỢ - PHA 3] Chuẩn hóa tên miền DNS theo IDNA/UTS-46 và kiểm tra cú pháp.

    - Dùng để chuyển tên miền Unicode (ví dụ: bücher.demo.local) sang dạng
      Punycode ASCII viết thường (xn--bcher-kva.demo.local) theo RFC 9525.
    """
    if not host or any(ch.isspace() for ch in host):
        raise ValueError("Tên miền trống hoặc chứa khoảng trắng.")
    if host.startswith(".") or host.endswith(".") or ".." in host:
        raise ValueError("Tên miền có dấu chấm không hợp lệ.")

    ascii_host = idna.encode(host, uts46=True).decode("ascii").lower()
    if len(ascii_host) > 253:
        raise ValueError("Tên miền vượt quá 253 ký tự.")

    labels = ascii_host.split(".")
    if any(not label or len(label) > 63 for label in labels):
        raise ValueError("Nhãn tên miền không hợp lệ.")
    return ascii_host


def _so_khop_mau_ten_mien_dns(
    target_ascii: str,
    pattern_raw: str,
    *,
    allow_wildcard: bool,
) -> bool:
    """
    [HÀM PHỤ TRỢ - PHA 3] So khớp tên miền đích với mẫu DNSName trong SAN.

    - Quy tắc bảo mật RFC 9525:
      + Hỗ trợ so khớp chính xác sau khi chuẩn hóa IDNA.
      + Wildcard ('*.domain.tld') chỉ khớp đúng 1 nhãn ngoài cùng bên trái,
        không khớp đa cấp, không chứa wildcard ở vị trí khác, và không khớp nhãn punycode.
    """
    if not pattern_raw or any(ch.isspace() for ch in pattern_raw):
        return False

    if pattern_raw.startswith("*."):
        if not allow_wildcard:
            return False
        suffix_raw = pattern_raw[2:]
        if "*" in suffix_raw:
            return False
        try:
            suffix_ascii = _chuan_hoa_ten_mien_dns(suffix_raw)
        except (ValueError, idna.IDNAError):
            return False

        suffix_labels = suffix_ascii.split(".")
        target_labels = target_ascii.split(".")
        if len(suffix_labels) < 2:
            return False
        return (
            len(target_labels) == len(suffix_labels) + 1
            and bool(target_labels[0])
            and not target_labels[0].startswith("xn--")
            and target_labels[1:] == suffix_labels
        )

    if "*" in pattern_raw:
        return False

    try:
        pattern_ascii = _chuan_hoa_ten_mien_dns(pattern_raw)
    except (ValueError, idna.IDNAError):
        return False

    return target_ascii == pattern_ascii


# ==============================================================================
# [HÀM QUAN TRỌNG - PHA 3 (name_ok)]: KIỂM TRA DANH TÍNH MÁY CHỦ (SAN)
# ==============================================================================
def kiem_tra_danh_tinh_may_chu(
    leaf: x509.Certificate,
    target_hostname: str,
    config: ValidatorConfig,
) -> CheckDetail:
    """
    [HÀM QUAN TRỌNG - PHA 3 (name_ok)] Đối chiếu DNS/IP đích với SubjectAlternativeName (SAN).

    - Cần check gì của X.509:
        1. Tính hợp lệ của target_hostname đầu vào (không rỗng, không khoảng trắng,
           hợp lệ dạng IP hoặc DNS theo _chuan_hoa_ten_mien_dns()).
        2. Chứng chỉ leaf bắt buộc phải có extension SubjectAlternativeName (SAN) khác rỗng;
           TUYỆT ĐỐI KHÔNG fallback sang Common Name (CN) theo chuẩn RFC 9525.
        3. Nếu target là IPv4/IPv6: phải khớp trực tiếp với SAN iPAddress (không khớp dNSName).
        4. Nếu target là tên miền DNS: phải khớp với SAN dNSName qua _so_khop_mau_ten_mien_dns().
    - Trả về: CheckDetail cho pha name_ok.
    """
    if not isinstance(target_hostname, str) or not target_hostname:
        return CheckDetail(
            False,
            [ErrorCode.ERR_INVALID_HOSTNAME],
            ["Hostname đích rỗng hoặc không phải chuỗi."],
        )

    if any(ch.isspace() for ch in target_hostname):
        return CheckDetail(
            False,
            [ErrorCode.ERR_INVALID_HOSTNAME],
            [f"Hostname đích chứa khoảng trắng không hợp lệ: {target_hostname!r}."],
        )

    target_ip: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None
    target_ascii: str | None = None

    try:
        target_ip = ipaddress.ip_address(target_hostname)
    except ValueError:
        try:
            target_ascii = _chuan_hoa_ten_mien_dns(target_hostname)
        except (ValueError, idna.IDNAError) as exc:
            return CheckDetail(
                False,
                [ErrorCode.ERR_INVALID_HOSTNAME],
                [f"Hostname đích không hợp lệ ({target_hostname!r}): {exc}"],
            )

    try:
        san = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        return CheckDetail(
            False,
            [ErrorCode.ERR_MISSING_SAN],
            ["Chứng chỉ leaf thiếu extension SubjectAlternativeName (SAN)."],
        )

    if len(san) == 0:
        return CheckDetail(
            False,
            [ErrorCode.ERR_MISSING_SAN],
            ["SubjectAlternativeName (SAN) trên chứng chỉ leaf bị rỗng."],
        )

    if target_ip is not None:
        san_ips = [
            ip
            for ip in san.get_values_for_type(x509.IPAddress)
            if isinstance(ip, (ipaddress.IPv4Address, ipaddress.IPv6Address))
        ]
        if target_ip in san_ips:
            return CheckDetail(
                True,
                [],
                [f"Địa chỉ IP đích '{target_ip}' khớp với SAN IPAddress."],
            )
        return CheckDetail(
            False,
            [ErrorCode.ERR_IP_MISMATCH],
            [f"Địa chỉ IP '{target_ip}' không khớp với bất kỳ iPAddress nào trong SAN."],
        )

    assert target_ascii is not None
    san_dns = san.get_values_for_type(x509.DNSName)
    for pattern in san_dns:
        if _so_khop_mau_ten_mien_dns(
            target_ascii,
            pattern,
            allow_wildcard=config.allow_wildcard,
        ):
            return CheckDetail(
                True,
                [],
                [f"Tên miền '{target_ascii}' khớp với SAN DNSName '{pattern}'."],
            )

    return CheckDetail(
        False,
        [ErrorCode.ERR_HOSTNAME_MISMATCH],
        [f"Tên miền '{target_ascii}' không khớp với bất kỳ dNSName nào trong SAN."],
    )


# ==============================================================================
# [HÀM QUAN TRỌNG - PHA 4 (usage_ok)]: KIỂM TRA MỤC ĐÍCH SỬ DỤNG (TLS 1.3)
# ==============================================================================
def kiem_tra_muc_dich_su_dung(
    leaf: x509.Certificate,
    config: ValidatorConfig,
    verified_path: Sequence[x509.Certificate] | None = None,
) -> CheckDetail:
    """
    [HÀM QUAN TRỌNG - PHA 4 (usage_ok)] Kiểm tra mục đích sử dụng theo profile TLS 1.3.

    - Cần check gì của X.509:
        1. BasicConstraints trên leaf: không được có cờ CA=TRUE (ERR_LEAF_IS_CA).
        2. ExtendedKeyUsage (EKU) trên leaf: bắt buộc phải có id-kp-serverAuth
           (từ chối nếu thiếu EKU hoặc chỉ có clientAuth -> ERR_MISSING_EKU_SERVER_AUTH).
        3. KeyUsage trên leaf: bắt buộc bật cờ digitalSignature cho TLS 1.3
           (từ chối RSA chỉ có keyEncipherment -> ERR_INVALID_KEY_USAGE).
        4. ExtendedKeyUsage trên các CA trung gian (nếu có trong verified_path):
           nếu CA trung gian gắn EKU thì phải chứa serverAuth hoặc anyExtendedKeyUsage
           (ERR_INTERMEDIATE_EKU_SCOPE).
    - Trả về: CheckDetail cho pha usage_ok.
    """
    error_codes: list[ErrorCode] = []
    messages: list[str] = []

    try:
        bc = leaf.extensions.get_extension_for_class(x509.BasicConstraints).value
        if bc.ca:
            _them_ma_loi_khong_trung(error_codes, ErrorCode.ERR_LEAF_IS_CA)
            messages.append("Chứng chỉ leaf có BasicConstraints CA=TRUE.")
    except x509.ExtensionNotFound:
        pass

    try:
        eku = leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        if ExtendedKeyUsageOID.SERVER_AUTH not in eku:
            _them_ma_loi_khong_trung(error_codes, ErrorCode.ERR_MISSING_EKU_SERVER_AUTH)
            messages.append("Chứng chỉ leaf không có EKU id-kp-serverAuth.")
    except x509.ExtensionNotFound:
        _them_ma_loi_khong_trung(error_codes, ErrorCode.ERR_MISSING_EKU_SERVER_AUTH)
        messages.append("Chứng chỉ leaf thiếu extension ExtendedKeyUsage (id-kp-serverAuth).")

    try:
        ku = leaf.extensions.get_extension_for_class(x509.KeyUsage).value
        if not ku.digital_signature:
            _them_ma_loi_khong_trung(error_codes, ErrorCode.ERR_INVALID_KEY_USAGE)
            messages.append(
                "Chứng chỉ leaf thiếu cờ KeyUsage.digitalSignature (bắt buộc cho TLS 1.3)."
            )
    except x509.ExtensionNotFound:
        if config.require_key_usage_on_leaf:
            _them_ma_loi_khong_trung(error_codes, ErrorCode.ERR_INVALID_KEY_USAGE)
            messages.append("Chứng chỉ leaf thiếu extension KeyUsage.")

    if verified_path and len(verified_path) > 2:
        for inter in verified_path[1:-1]:
            try:
                inter_eku = inter.extensions.get_extension_for_class(
                    x509.ExtendedKeyUsage
                ).value
            except x509.ExtensionNotFound:
                continue

            if (
                ExtendedKeyUsageOID.SERVER_AUTH not in inter_eku
                and ExtendedKeyUsageOID.ANY_EXTENDED_KEY_USAGE not in inter_eku
            ):
                _them_ma_loi_khong_trung(error_codes, ErrorCode.ERR_INTERMEDIATE_EKU_SCOPE)
                messages.append(
                    f"CA trung gian '{_lay_nhan_chung_chi(inter)}' có EKU nhưng không cho phép serverAuth."
                )

    if error_codes:
        return CheckDetail(False, error_codes, messages)

    return CheckDetail(
        True,
        [],
        ["Mục đích sử dụng chứng chỉ phù hợp với profile máy chủ TLS 1.3."],
    )
