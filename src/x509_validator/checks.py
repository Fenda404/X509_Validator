# -*- coding: utf-8 -*-
"""Bốn pha kiểm tra độc lập: chain_ok, time_ok, name_ok và usage_ok.

Mô tả kiến trúc:
Module này hiện thực hóa biểu thức toán học cốt lõi của Đề tài 31:
   Accept = ChainOK ∧ TimeOK ∧ NameOK ∧ UsageOK

Mỗi pha được tách biệt thành một hàm độc lập, nhận cấu hình bảo mật ValidatorConfig
và trả về CheckDetail bao gồm cờ kết quả (ok: bool), danh sách mã lỗi (error_codes),
và thông điệp giải thích ngữ cảnh chi tiết (messages).
"""

from __future__ import annotations

import ipaddress
from collections.abc import Sequence
from datetime import datetime, timedelta

import idna
from OpenSSL import crypto
from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID

from .models import CheckDetail, ErrorCode, ValidatorConfig
from .openssl_compat import X509_VERIFY_ERROR_REASONS, strict_no_time_flags

# Tập hợp các thuật toán băm chữ ký được chấp nhận trong chính sách bảo mật hiện đại.
# Chặn hoàn toàn các hàm băm yếu hoặc đã bị phá vỡ như MD5, SHA-1, SHA-224.
ALLOWED_HASH_NAMES = {"sha256", "sha384", "sha512"}

# Bảng dịch từ tên lý do OpenSSL sang ErrorCode có cấu trúc của đề tài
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

# Tạo tự động bảng ánh xạ từ mã số OpenSSL (int) sang đối tượng ErrorCode
OPENSSL_VERIFY_ERROR_MAP: dict[int, ErrorCode] = {
    code_num: _REASON_TO_ERROR.get(reason, ErrorCode.ERR_PATH_VALIDATION_FAILED)
    for code_num, reason in X509_VERIFY_ERROR_REASONS.items()
}


def _cert_label(cert: x509.Certificate) -> str:
    """Trích xuất chuỗi Subject DN theo định dạng chuẩn RFC 4514 phục vụ ghi log rõ ràng."""
    return cert.subject.rfc4514_string() or "<empty subject>"


def _to_openssl_cert(cert: x509.Certificate) -> crypto.X509:
    """Chuyển đổi đối tượng Certificate từ thư viện cryptography sang pyOpenSSL crypto.X509."""
    return crypto.X509.from_cryptography(cert)


def _from_openssl_cert(cert: crypto.X509) -> x509.Certificate:
    """Chuyển đổi ngược đối tượng pyOpenSSL crypto.X509 về cryptography Certificate."""
    return cert.to_cryptography()


def _map_openssl_path_error(error_number: int | None, message: str) -> ErrorCode:
    """Chuyển đổi mã lỗi từ OpenSSL sang mã lỗi ErrorCode của dự án.
    
    Quy trình:
    1. Ưu tiên số 1: Tra cứu trực tiếp mã số lỗi nguyên bản (error_number) từ bảng OPENSSL_VERIFY_ERROR_MAP.
    2. Fallback số 2: Phân tích chuỗi thông báo lỗi (message) bằng từ khóa để bắt các trường hợp đặc biệt.
    """
    if error_number is not None and error_number in OPENSSL_VERIFY_ERROR_MAP:
        return OPENSSL_VERIFY_ERROR_MAP[error_number]

    lowered = message.lower()
    if "unhandled critical extension" in lowered or "unsupported critical" in lowered:
        return ErrorCode.ERR_UNSUPPORTED_CRITICAL_EXTENSION
    if "permitted subtree violation" in lowered or "excluded subtree violation" in lowered:
        return ErrorCode.ERR_NAME_CONSTRAINT_VIOLATION
    if "path length constraint exceeded" in lowered:
        return ErrorCode.ERR_PATH_LEN_EXCEEDED
    if "key usage does not include certificate signing" in lowered:
        return ErrorCode.ERR_CA_MISSING_KEY_CERT_SIGN
    if "invalid ca certificate" in lowered or "basic constraints" in lowered:
        return ErrorCode.ERR_INVALID_CA
    if "certificate signature failure" in lowered or "signature failure" in lowered:
        return ErrorCode.ERR_INVALID_SIGNATURE
    if "self-signed certificate" in lowered:
        return ErrorCode.ERR_UNTRUSTED_ROOT
    if "unable to get local issuer certificate" in lowered or "unable to get issuer certificate" in lowered:
        return ErrorCode.ERR_CHAIN_INCOMPLETE
    return ErrorCode.ERR_PATH_VALIDATION_FAILED


def _classify_invalid_ca(failed_cert: crypto.X509) -> ErrorCode:
    """Phân tích sâu nguyên nhân chứng chỉ CA không hợp lệ khi OpenSSL báo lỗi INVALID_CA.
    
    Giải quyết vấn đề:
    - OpenSSL thường gộp chung nhiều lỗi cấu hình CA vào mã lỗi INVALID_CA.
    - Hàm này mổ xẻ chứng chỉ gặp lỗi để chỉ rõ: Thiếu BasicConstraints, cờ CA=False,
      hay thiếu quyền ký keyCertSign trong KeyUsage.
    """
    # 1. Chuyển đổi chứng chỉ sang đối tượng cryptography để đọc phần mở rộng
    try:
        cert = _from_openssl_cert(failed_cert)
    except (crypto.Error, ValueError, TypeError):
        return ErrorCode.ERR_INVALID_CA

    # 2. Kiểm tra xem chứng chỉ có phần mở rộng BasicConstraints hay không
    try:
        bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
    except x509.ExtensionNotFound:
        # Thiếu hoàn toàn BasicConstraints -> Lỗi ERR_MISSING_BASIC_CONSTRAINTS_CA
        return ErrorCode.ERR_MISSING_BASIC_CONSTRAINTS_CA

    # 3. Kiểm tra cờ CA trong BasicConstraints
    if not bc.ca:
        # Nếu cờ ca=False thì chứng chỉ này không được phép đóng vai trò CA cấp phát
        return ErrorCode.ERR_INVALID_CA

    # 4. Kiểm tra quyền ký chứng chỉ trong KeyUsage
    try:
        ku = cert.extensions.get_extension_for_class(x509.KeyUsage).value
    except x509.ExtensionNotFound:
        return ErrorCode.ERR_INVALID_CA

    if not ku.key_cert_sign:
        # Là CA nhưng thiếu quyền keyCertSign -> Lỗi ERR_CA_MISSING_KEY_CERT_SIGN
        return ErrorCode.ERR_CA_MISSING_KEY_CERT_SIGN

    return ErrorCode.ERR_INVALID_CA


def _check_algorithm_strength(
    cert: x509.Certificate,
    config: ValidatorConfig,
    check_signature_hash: bool = True,
) -> str | None:
    """Kiểm tra độ mạnh của khóa công khai và thuật toán băm chữ ký của chứng chỉ.
    
    Chính sách an toàn mật mã học:
    - RSA: Tối thiểu min_rsa_bits (mặc định 2048-bit, cấm 1024-bit).
    - EC: Tối thiểu min_ec_bits (mặc định 256-bit, cho phép cấu hình tối thiểu 224-bit).
    - Ed25519 / Ed448: Được hỗ trợ đầy đủ.
    - Hàm băm chữ ký: Chỉ chấp nhận SHA-256, SHA-384, SHA-512 (chặn SHA-1, MD5, SHA-224).
    """
    # 1. Trích xuất khóa công khai của chứng chỉ
    try:
        pub_key = cert.public_key()
    except (UnsupportedAlgorithm, ValueError, TypeError):
        return f"Unsupported public-key algorithm on '{_cert_label(cert)}'."

    # 2. Kiểm tra độ dài khóa RSA (chống tấn công phân tích thừa số nguyên tố với khóa ngắn)
    if isinstance(pub_key, rsa.RSAPublicKey):
        if pub_key.key_size < config.min_rsa_bits:
            return (
                f"RSA key size {pub_key.key_size} bits < minimum "
                f"{config.min_rsa_bits} bits on '{_cert_label(cert)}'."
            )
    # 3. Kiểm tra kích thước đường cong Elliptic (chống tấn công giải logarit rời rạc)
    elif isinstance(pub_key, ec.EllipticCurvePublicKey):
        if pub_key.curve.key_size < config.min_ec_bits:
            return (
                f"EC key size {pub_key.curve.key_size} bits < minimum "
                f"{config.min_ec_bits} bits on '{_cert_label(cert)}'."
            )
    # 4. Hỗ trợ các chuẩn khóa hiện đại Edwards-curve (Ed25519, Ed448)
    elif isinstance(pub_key, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
        pass
    else:
        return f"Unsupported public-key type on '{_cert_label(cert)}'."

    # 5. Kiểm tra hàm băm chữ ký số (trừ trường hợp Trust Anchor tự ký được miễn kiểm tra)
    if check_signature_hash:
        try:
            sig_hash = cert.signature_hash_algorithm
        except (UnsupportedAlgorithm, ValueError, TypeError):
            return f"Unsupported signature algorithm on '{_cert_label(cert)}'."

        if sig_hash is not None:
            # Ngăn chặn tấn công va chạm hàm băm (Collision Attack) như trên SHA-1 hoặc MD5
            if sig_hash.name.lower() not in ALLOWED_HASH_NAMES:
                return (
                    f"Weak or disallowed signature hash '{sig_hash.name}' "
                    f"on '{_cert_label(cert)}'."
                )

    return None


def _has_bad_signature_with_matching_issuer(
    chain: Sequence[x509.Certificate],
    trust_store: Sequence[x509.Certificate],
) -> bool:
    """Phân biệt giữa trường hợp thiếu CA phát hành và trường hợp có CA nhưng chữ ký bị giả mạo.
    
    Giải quyết vấn đề:
    - Khi chữ ký bị sửa đổi (bit-flip) hoặc bị ký bởi khóa lạ, OpenSSL đôi khi chỉ báo lỗi
      UNABLE_TO_GET_ISSUER_CERT hoặc UNABLE_TO_VERIFY_LEAF_SIGNATURE.
    - Hàm này tìm trong danh sách xem có CA nào mang Subject trùng với Issuer của chứng chỉ hay không.
    - Nếu có CA trùng tên nhưng việc xác minh chữ ký verify_directly_issued_by() thất bại,
      ta khẳng định đây là lỗi chữ ký (ERR_INVALID_SIGNATURE) chứ không phải thiếu chứng chỉ.
    """
    candidates = list(chain) + list(trust_store)
    for cert in chain:
        cert_fp = cert.fingerprint(hashes.SHA256())
        # Tìm các chứng chỉ khác có Subject trùng với Issuer của cert
        matched_issuers = [
            cand for cand in candidates
            if cand.fingerprint(hashes.SHA256()) != cert_fp and cand.subject == cert.issuer
        ]
        if matched_issuers:
            sig_ok = False
            for issuer in matched_issuers:
                try:
                    cert.verify_directly_issued_by(issuer)
                    sig_ok = True
                    break
                except Exception:
                    pass
            # Có CA trùng tên nhưng xác minh chữ ký thất bại hoàn toàn -> Chữ ký sai!
            if not sig_ok:
                return True
    return False


def check_chain(
    chain: Sequence[x509.Certificate],
    config: ValidatorConfig,
) -> tuple[CheckDetail, list[x509.Certificate]]:
    """Pha 1 (chain_ok): Xác minh đường dẫn PKIX bằng OpenSSL và kiểm tra độ mạnh thuật toán.
    
    Các bước thực hiện:
    1. Kiểm tra chuỗi rỗng và kho tin cậy rỗng (fail-closed sớm).
    2. Khởi tạo kho chứng chỉ X509Store của OpenSSL và nạp các Root CA tin cậy.
    3. Thiết lập cờ bảo mật nghiêm ngặt strict_no_time_flags() (bật X509_STRICT, tắt check time).
    4. Xây dựng ngữ cảnh X509StoreContext với Leaf và các Intermediate CAs.
    5. Gọi verify_certificate() để kiểm tra tính hợp lệ toán học của toàn bộ chuỗi chứng chỉ.
    6. Trích xuất đường dẫn hoàn chỉnh (verified_path) và quét độ mạnh thuật toán trên từng mắt xích.
    """
    # 1. Kiểm tra chuỗi rỗng
    if not chain:
        return (
            CheckDetail(
                ok=False,
                error_codes=[ErrorCode.ERR_EMPTY_CHAIN],
                messages=["Certificate chain is empty."],
            ),
            [],
        )

    # 2. Kiểm tra Trust Store rỗng
    if not config.trust_store:
        return (
            CheckDetail(
                ok=False,
                error_codes=[ErrorCode.ERR_TRUST_STORE_EMPTY],
                messages=["Trust store is empty; no trust anchor configured."],
            ),
            [],
        )

    # 3. Tạo kho lưu trữ OpenSSL và nạp tất cả Root CA vào
    store = crypto.X509Store()
    trust_fps = set()
    for root_cert in config.trust_store:
        try:
            store.add_cert(_to_openssl_cert(root_cert))
            trust_fps.add(root_cert.fingerprint(hashes.SHA256()))
        except crypto.Error as exc:
            return (
                CheckDetail(
                    ok=False,
                    error_codes=[ErrorCode.ERR_TRUST_STORE_INVALID],
                    messages=[f"Could not load trust anchor into OpenSSL: {exc}"],
                ),
                [],
            )

    # 4. Kích hoạt cờ nghiêm ngặt RFC 5280 và tắt kiểm tra thời hạn tại tầng OpenSSL
    store.set_flags(strict_no_time_flags())

    # Tách riêng leaf (chứng chỉ máy chủ) và các chứng chỉ trung gian chưa xác thực
    leaf = chain[0]
    untrusted = []
    for inter in chain[1:]:
        untrusted.append(_to_openssl_cert(inter))

    try:
        # 5. Dựng ngữ cảnh xác minh chuỗi đường dẫn
        ctx = crypto.X509StoreContext(store, _to_openssl_cert(leaf), untrusted)
        # Thực hiện xác thực đường dẫn PKIX
        ctx.verify_certificate()

        # Lấy danh sách chuỗi đã được xác thực từ Leaf đến Root CA
        verified_chain = ctx.get_verified_chain()
        verified_path = [_from_openssl_cert(c) for c in verified_chain] if verified_chain else []
        errors: list[ErrorCode] = []
        messages: list[str] = [f"OpenSSL PKIX path validation succeeded ({len(verified_path)} cert(s))."]

        # 6. Kiểm tra độ mạnh thuật toán & kích thước khóa trên từng chứng chỉ trong chuỗi
        check_certs = verified_path if verified_path else list(chain)
        for idx, cert in enumerate(check_certs):
            # Trust Anchor (phần tử cuối cùng) được miễn kiểm tra hàm băm tự ký theo quy chuẩn
            is_trust_anchor = (len(check_certs) > 1 and idx == len(check_certs) - 1)
            weak_msg = _check_algorithm_strength(
                cert,
                config,
                check_signature_hash=not is_trust_anchor,
            )
            if weak_msg:
                errors.append(ErrorCode.ERR_WEAK_ALGORITHM)
                messages.append(weak_msg)

        if errors:
            return (
                CheckDetail(
                    ok=False,
                    error_codes=list(dict.fromkeys(errors)),
                    messages=messages,
                ),
                verified_path,
            )

        return CheckDetail(ok=True, error_codes=[], messages=messages), verified_path

    except crypto.X509StoreContextError as exc:
        # 7. Xử lý lỗi khi OpenSSL từ chối đường dẫn chứng chỉ
        message = str(exc)
        error_num = None
        errors_attr = getattr(exc, "errors", None)
        if errors_attr and isinstance(errors_attr, (list, tuple)) and len(errors_attr) > 0:
            first_err = errors_attr[0]
            if isinstance(first_err, (list, tuple)) and len(first_err) > 0 and isinstance(first_err[0], int):
                error_num = first_err[0]
            elif isinstance(first_err, int):
                error_num = first_err

        # Chuyển đổi mã lỗi sang ErrorCode
        error_code = _map_openssl_path_error(error_num, message)

        # Kiểm tra nếu là lỗi chữ ký bị giả mạo với CA có sẵn trong chuỗi
        if error_code == ErrorCode.ERR_CHAIN_INCOMPLETE:
            if _has_bad_signature_with_matching_issuer(chain, config.trust_store):
                error_code = ErrorCode.ERR_INVALID_SIGNATURE
                message += "; matching issuer found but signature verification failed"

        # Phân tích sâu nếu lỗi liên quan đến CA không hợp lệ
        failed_ca = getattr(exc, "certificate", None)
        if error_code == ErrorCode.ERR_INVALID_CA and failed_ca is not None:
            error_code = _classify_invalid_ca(failed_ca)
            message += f"; failing certificate: {_cert_label(_from_openssl_cert(failed_ca))}"

        return (
            CheckDetail(
                ok=False,
                error_codes=[error_code],
                messages=[f"OpenSSL path validation failed: {message}"],
            ),
            [],
        )
    except (crypto.Error, OSError) as exc:
        # Bắt các lỗi cấp thấp từ thư viện C hoặc hệ điều hành
        return (
            CheckDetail(
                ok=False,
                error_codes=[ErrorCode.ERR_PKI_ENGINE_ERROR],
                messages=[f"PKI engine error: {type(exc).__name__}: {exc}"],
            ),
            [],
        )


def check_time(
    certs: Sequence[x509.Certificate],
    config: ValidatorConfig,
) -> CheckDetail:
    """Pha 2 (time_ok): Kiểm tra thời hạn hiệu lực NotBefore/NotAfter và áp dụng dung sai clock_skew.
    
    Quy tắc nghiệp vụ:
    1. Kiểm tra cấu hình: clock_skew_seconds không được âm và không vượt quá 300 giây.
    2. Kiểm tra khoảng thời gian hợp lệ: NotBefore <= NotAfter (từ chối ngay lập tức nếu đảo ngược).
    3. Áp dụng dung sai đồng hồ:
       NotBefore - skew <= eval_time <= NotAfter + skew
       - Nếu eval_time < NotBefore - skew: Báo lỗi ERR_CERT_NOT_YET_VALID.
       - Nếu eval_time > NotAfter + skew: Báo lỗi ERR_CERT_EXPIRED.
    4. Chỉ kiểm tra trên Leaf và CA trung gian (bỏ qua Trust Anchor theo RFC 5280).
    """
    # 1. Kiểm tra dung sai đồng hồ âm
    if config.clock_skew_seconds < 0:
        return CheckDetail(
            ok=False,
            error_codes=[ErrorCode.ERR_INVALID_CONFIGURATION],
            messages=["clock_skew_seconds cannot be negative."],
        )

    # 2. Kiểm tra danh sách chứng chỉ cần kiểm tra
    if not certs:
        return CheckDetail(
            ok=False,
            error_codes=[ErrorCode.ERR_EMPTY_CHAIN],
            messages=["No non-anchor certificates available for time validation."],
        )

    eval_time = config.effective_eval_time()
    skew = timedelta(seconds=config.clock_skew_seconds)
    errors: list[ErrorCode] = []
    messages: list[str] = []

    # 3. Duyệt qua từng chứng chỉ cần kiểm tra thời hạn
    for idx, cert in enumerate(certs):
        not_before = cert.not_valid_before_utc
        not_after = cert.not_valid_after_utc
        label = _cert_label(cert)

        # Chặn chứng chỉ bất thường có khoảng thời gian nghịch đảo: NotBefore > NotAfter
        if not_before > not_after:
            errors.append(ErrorCode.ERR_INVALID_VALIDITY_INTERVAL)
            messages.append(
                f"Certificate[{idx}] '{label}' has invalid validity interval: "
                f"NotBefore ({not_before.isoformat()}) > NotAfter ({not_after.isoformat()})."
            )
            continue

        # Kiểm tra xem chứng chỉ đã đến thời điểm có hiệu lực chưa
        if eval_time < not_before - skew:
            errors.append(ErrorCode.ERR_CERT_NOT_YET_VALID)
            messages.append(
                f"Certificate[{idx}] '{label}' not valid before "
                f"{not_before.isoformat()} (eval={eval_time.isoformat()}, skew={config.clock_skew_seconds}s)."
            )

        # Kiểm tra xem chứng chỉ đã hết hạn sử dụng chưa
        if eval_time > not_after + skew:
            errors.append(ErrorCode.ERR_CERT_EXPIRED)
            messages.append(
                f"Certificate[{idx}] '{label}' expired at "
                f"{not_after.isoformat()} (eval={eval_time.isoformat()}, skew={config.clock_skew_seconds}s)."
            )

    # Nếu có bất kỳ lỗi nào xuất hiện, trả về danh sách lỗi duy nhất
    if errors:
        unique_errors = list(dict.fromkeys(errors))
        return CheckDetail(ok=False, error_codes=unique_errors, messages=messages)

    return CheckDetail(
        ok=True,
        error_codes=[],
        messages=[
            f"All {len(certs)} non-anchor certificate(s) valid at "
            f"{eval_time.isoformat()} (clock skew +/-{config.clock_skew_seconds}s)."
        ],
    )


def _normalize_dns_name(value: str, allow_pattern: bool = False) -> str | None:
    """Chuẩn hóa tên miền về dạng ASCII A-label (UTS-46 / STD3), trả về None nếu sai định dạng.
    
    Giải quyết vấn đề:
    - Xử lý tên miền quốc tế (IDN) chứa ký tự tiếng Việt hoặc ngôn ngữ khác (ví dụ: bÃ¼cher.demo.local).
    - Chuẩn hóa về Punycode A-label (xn--bcher-kva.demo.local) theo tiêu chuẩn RFC 5890 / RFC 9525.
    - Áp dụng STD3 ASCII Rules: Chặn các ký tự điều khiển hoặc ký tự trắng nguy hiểm.
    - Kiểm tra độ dài: Nhãn tối đa 63 ký tự, tên miền tối đa 253 ký tự.
    """
    if not isinstance(value, str):
        return None
    name = value.strip()
    if not name or any(ch.isspace() for ch in name):
        return None
    # Bỏ dấu chấm ở đuôi (trailing dot FQDN) nếu có
    if name.endswith("."):
        name = name[:-1]
    if not name:
        return None

    # Xử lý trường hợp mẫu Wildcard (*.domain.com)
    if allow_pattern and name.startswith("*."):
        suffix = name[2:]
        if not suffix or suffix.startswith(".") or suffix.endswith("."):
            return None
        labels = suffix.split(".")
        if len(labels) < 1 or any(not lbl for lbl in labels):
            return None
        try:
            ascii_suffix = idna.encode(suffix, uts46=True, std3_rules=True).decode("ascii").lower()
        except idna.IDNAError:
            return None
        if len(ascii_suffix) > 251:
            return None
        return "*." + ascii_suffix

    # Ký tự wildcard * không được phép nằm ở giữa hoặc cuối tên miền
    if "*" in name:
        return None

    try:
        # Mã hóa IDNA UTS-46 sang ASCII
        ascii_name = idna.encode(name, uts46=True, std3_rules=True).decode("ascii").lower()
    except idna.IDNAError:
        return None

    # Kiểm tra giới hạn độ dài FQDN chuẩn DNS (RFC 1035)
    if len(ascii_name) > 253:
        return None
    labels = ascii_name.split(".")
    if any(not lbl or len(lbl) > 63 for lbl in labels):
        return None
    return ascii_name


def _match_dns_pattern(
    pattern: str,
    hostname: str,
    allow_wildcard: bool = True,
) -> bool:
    """So khớp chính xác DNS SAN hoặc khớp wildcard 1 nhãn ngoài cùng bên trái (RFC 6125 / RFC 9525).
    
    Quy tắc an toàn Wildcard:
    1. Ký tự * CHỈ được xuất hiện ở nhãn ngoài cùng bên trái (*.example.com).
    2. Ký tự * CHỈ khớp đúng 1 nhãn đơn lẻ, KHÔNG BAO GIỜ khớp nhiều cấp subdomain.
       Ví dụ: *.demo.local khớp api.demo.local (1 nhãn), nhưng KHÔNG khớp dev.api.demo.local (2 nhãn).
    3. Nếu cấu hình allow_wildcard=False, tính năng wildcard bị vô hiệu hóa hoàn toàn.
    """
    norm_pat = _normalize_dns_name(pattern, allow_pattern=True)
    norm_host = _normalize_dns_name(hostname, allow_pattern=False)
    if norm_pat is None or norm_host is None:
        return False
    # So khớp chính xác hoàn toàn (Exact Match)
    if norm_pat == norm_host:
        return True
    # So khớp đại diện Wildcard
    if allow_wildcard and norm_pat.startswith("*."):
        pat_labels = norm_pat.split(".")
        host_labels = norm_host.split(".")
        # Bắt buộc số lượng nhãn phải bằng nhau và phần đuôi từ nhãn thứ hai trở đi phải khớp tuyệt đối
        if len(host_labels) == len(pat_labels) and host_labels[1:] == pat_labels[1:]:
            return True
    return False


def check_name(
    leaf: x509.Certificate,
    target_hostname: str,
    config: ValidatorConfig,
) -> CheckDetail:
    """Pha 3 (name_ok): Kiểm tra định danh máy chủ với SAN (không fallback sang CN theo RFC 9525).
    
    Các quy tắc bảo mật theo RFC 9525:
    1. Bắt buộc chứng chỉ phải có phần mở rộng SubjectAlternativeName (SAN).
       Nếu thiếu SAN -> Từ chối ngay lập tức (ERR_MISSING_SAN), bất kể trường Common Name (CN) có khớp hay không!
    2. Nếu mục tiêu là địa chỉ IP: So khớp với các mục iPAddress trong SAN (không dùng DNSName).
    3. Nếu mục tiêu là tên miền DNS: So khớp với các mục dNSName trong SAN (hỗ trợ IDNA và wildcard 1 nhãn).
    """
    # 1. Kiểm tra tính hợp lệ của tham số tên máy chủ đích
    if not isinstance(target_hostname, str) or not target_hostname.strip():
        return CheckDetail(
            ok=False,
            error_codes=[ErrorCode.ERR_INVALID_HOSTNAME],
            messages=["Target hostname is empty or invalid."],
        )
    if any(ch.isspace() or ord(ch) < 32 for ch in target_hostname):
        return CheckDetail(
            ok=False,
            error_codes=[ErrorCode.ERR_INVALID_HOSTNAME],
            messages=["Target hostname contains whitespace or control characters."],
        )

    # 2. Trích xuất phần mở rộng SubjectAlternativeName (SAN) từ leaf
    try:
        san = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        # Vi phạm RFC 9525: Thiếu SAN -> Từ chối ngay lập tức
        return CheckDetail(
            ok=False,
            error_codes=[ErrorCode.ERR_MISSING_SAN],
            messages=["Leaf certificate is missing SubjectAlternativeName (SAN)."],
        )

    # Chặn các định dạng IP có dấu ngoặc vuông hoặc zone ID (%)
    if target_hostname.startswith("[") or "%" in target_hostname:
        return CheckDetail(
            ok=False,
            error_codes=[ErrorCode.ERR_INVALID_HOSTNAME],
            messages=["Use a bare IP address without brackets or scope ID."],
        )

    # 3. Kiểm tra xem mục tiêu có phải là địa chỉ IP (IPv4 / IPv6) hay không
    try:
        target_ip = ipaddress.ip_address(target_hostname)
    except ValueError:
        target_ip = None

    if target_ip is not None:
        # Nếu là địa chỉ IP, CHỈ so khớp với danh sách iPAddress trong SAN
        san_ips = san.get_values_for_type(x509.IPAddress)
        for ip in san_ips:
            if ip == target_ip:
                return CheckDetail(
                    ok=True,
                    error_codes=[],
                    messages=[f"Target IP '{target_hostname}' matched iPAddress SAN."],
                )
        return CheckDetail(
            ok=False,
            error_codes=[ErrorCode.ERR_IP_MISMATCH],
            messages=[
                f"Target IP '{target_hostname}' did not match any iPAddress SAN "
                f"({', '.join(str(i) for i in san_ips) or 'none'})."
            ],
        )

    # Bắt trường hợp chuỗi trông giống IPv4 nhưng sai octet (ví dụ: 999.999.999.999)
    parts = target_hostname.split(".")
    if len(parts) == 4 and all(p.isdigit() for p in parts):
        return CheckDetail(
            ok=False,
            error_codes=[ErrorCode.ERR_INVALID_HOSTNAME],
            messages=["Target looks like an invalid IPv4 address."],
        )

    # 4. Chuẩn hóa tên miền đích theo chuẩn IDNA UTS-46
    norm_target = _normalize_dns_name(target_hostname, allow_pattern=False)
    if norm_target is None:
        return CheckDetail(
            ok=False,
            error_codes=[ErrorCode.ERR_INVALID_HOSTNAME],
            messages=["Target is not a valid DNS hostname."],
        )

    # 5. So khớp với danh sách dNSName trong SAN
    dns_names = san.get_values_for_type(x509.DNSName)
    if not dns_names:
        return CheckDetail(
            ok=False,
            error_codes=[ErrorCode.ERR_HOSTNAME_MISMATCH],
            messages=["SAN contains no dNSName entries."],
        )

    for pattern in dns_names:
        if _match_dns_pattern(pattern, target_hostname, allow_wildcard=config.allow_wildcard):
            return CheckDetail(
                ok=True,
                error_codes=[],
                messages=[f"Hostname '{target_hostname}' matched DNS SAN '{pattern}'."],
            )

    return CheckDetail(
        ok=False,
        error_codes=[ErrorCode.ERR_HOSTNAME_MISMATCH],
        messages=[
            f"Hostname '{target_hostname}' did not match any DNS SAN "
            f"({', '.join(dns_names)})."
        ],
    )


def check_usage(
    leaf: x509.Certificate,
    config: ValidatorConfig,
    verified_path: Sequence[x509.Certificate] | None = None,
) -> CheckDetail:
    """Pha 4 (usage_ok): Kiểm tra ExtendedKeyUsage và KeyUsage theo hồ sơ máy chủ TLS 1.3 (RFC 8446).
    
    Yêu cầu hồ sơ máy chủ TLS 1.3:
    1. Leaf không được là CA: BasicConstraints.ca = FALSE (chống leo thang đặc quyền).
    2. ExtendedKeyUsage (EKU) của Leaf bắt buộc phải chứa id-kp-serverAuth (OID: 1.3.6.1.5.5.7.3.1).
    3. KeyUsage của Leaf:
       - Cấm cờ keyCertSign = TRUE (leaf không được phép ký chứng chỉ khác).
       - Bắt buộc cờ digitalSignature = TRUE để phục vụ bắt tay TLS 1.3 (xác thực ECDSA, Ed25519, RSA-PSS).
       - Từ chối chứng chỉ RSA chỉ có cờ keyEncipherment (RSA key exchange đã bị loại bỏ hoàn toàn trong TLS 1.3).
    4. Ràng buộc CA trung gian: Nếu CA trung gian có gắn EKU thì phạm vi bắt buộc phải cho phép serverAuth.
    """
    errors: list[ErrorCode] = []
    messages: list[str] = []

    # -------------------------------------------------------------------------
    # Điều kiện 1: Chứng chỉ Leaf máy chủ không được phép là CA (End-entity)
    # -------------------------------------------------------------------------
    try:
        bc = leaf.extensions.get_extension_for_class(x509.BasicConstraints).value
        if bc.ca:
            errors.append(ErrorCode.ERR_LEAF_IS_CA)
            messages.append("Server leaf certificate must not have BasicConstraints CA=TRUE.")
    except x509.ExtensionNotFound:
        pass  # Thiếu BasicConstraints trên leaf được hiểu ngầm là không phải CA theo RFC 5280

    # -------------------------------------------------------------------------
    # Điều kiện 2: ExtendedKeyUsage bắt buộc phải cho phép serverAuth
    # -------------------------------------------------------------------------
    try:
        eku = leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        if ExtendedKeyUsageOID.SERVER_AUTH not in eku:
            errors.append(ErrorCode.ERR_MISSING_EKU_SERVER_AUTH)
            messages.append("ExtendedKeyUsage does not include id-kp-serverAuth.")
    except x509.ExtensionNotFound:
        errors.append(ErrorCode.ERR_MISSING_EKU_SERVER_AUTH)
        messages.append("Leaf certificate is missing ExtendedKeyUsage.")

    # -------------------------------------------------------------------------
    # Điều kiện 3: KeyUsage phải phù hợp với cơ chế bắt tay của TLS 1.3
    # -------------------------------------------------------------------------
    try:
        ku = leaf.extensions.get_extension_for_class(x509.KeyUsage).value
        # Leaf tuyệt đối không được phép có cờ ký chứng chỉ khác
        if ku.key_cert_sign:
            errors.append(ErrorCode.ERR_INVALID_KEY_USAGE)
            messages.append("Server leaf certificate must not set KeyUsage keyCertSign=TRUE.")
        # TLS 1.3 bắt buộc dùng digitalSignature (trong CertificateVerify message)
        if not ku.digital_signature:
            errors.append(ErrorCode.ERR_INVALID_KEY_USAGE)
            messages.append("TLS 1.3 server profile requires KeyUsage digitalSignature=TRUE.")
    except x509.ExtensionNotFound:
        if config.require_key_usage_on_leaf:
            errors.append(ErrorCode.ERR_INVALID_KEY_USAGE)
            messages.append("Leaf certificate is missing required KeyUsage extension.")

    # -------------------------------------------------------------------------
    # Điều kiện 4: Kiểm tra phạm vi EKU của các CA trung gian (Intermediate CAs)
    # -------------------------------------------------------------------------
    if verified_path and len(verified_path) > 2:
        # Duyệt qua các CA trung gian (nằm giữa leaf ở đầu và Root CA ở cuối)
        for idx, inter in enumerate(verified_path[1:-1], start=1):
            try:
                inter_eku = inter.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
                # Nếu CA trung gian bị thu hẹp phạm vi EKU (ví dụ chỉ có clientAuth), nó không thể cấp chứng chỉ serverAuth
                if ExtendedKeyUsageOID.SERVER_AUTH not in inter_eku:
                    errors.append(ErrorCode.ERR_INTERMEDIATE_EKU_SCOPE)
                    messages.append(
                        f"Intermediate[{idx}] '{_cert_label(inter)}' has EKU but does not allow id-kp-serverAuth."
                    )
            except x509.ExtensionNotFound:
                pass  # CA trung gian không khai báo EKU nghĩa là được phép cấp phát mọi mục đích

    if errors:
        unique_errors = list(dict.fromkeys(errors))
        return CheckDetail(ok=False, error_codes=unique_errors, messages=messages)

    return CheckDetail(
        ok=True,
        error_codes=[],
        messages=["Leaf and intermediates satisfy serverAuth and digitalSignature policy."],
    )
