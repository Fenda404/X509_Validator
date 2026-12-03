"""Các hằng số và bảng mã lỗi OpenSSL dùng cho pha kiểm tra chuỗi (chain_ok).

PyOpenSSL không export sẵn cờ X509_V_FLAG_NO_CHECK_TIME và một số mã lỗi
X509_V_ERR_* ra enum công khai, nên nhóm tách riêng vào file này để dễ quản lý.

[BẢN ĐỒ CHỨC NĂNG]
- lay_co_nghiem_ngat_bo_qua_thoi_gian(): Cấu hình cờ X509_STRICT (RFC 5280) cho OpenSSL
  và tắt kiểm tra thời gian nội bộ để pha kiem_tra_thoi_han_hieu_luc() tự xử lý clock_skew.
"""

from OpenSSL import crypto

# Cờ tắt kiểm tra thời gian của OpenSSL (định nghĩa trong x509_vfy.h)
# để pha time_ok tự xử lý clock_skew độc lập và nhất quán.
X509_V_FLAG_NO_CHECK_TIME = 0x200000

# Bảng ánh xạ mã số lỗi OpenSSL (X509StoreContextError.errors) sang tên lý do
X509_VERIFY_ERROR_REASONS = {
    2: "UNABLE_TO_GET_ISSUER_CERT",
    7: "CERT_SIGNATURE_FAILURE",
    18: "DEPTH_ZERO_SELF_SIGNED_CERT",
    19: "SELF_SIGNED_CERT_IN_CHAIN",
    20: "UNABLE_TO_GET_ISSUER_CERT_LOCALLY",
    21: "UNABLE_TO_VERIFY_LEAF_SIGNATURE",
    25: "PATH_LENGTH_EXCEEDED",
    27: "CERT_UNTRUSTED",
    32: "KEYUSAGE_NO_CERTSIGN",
    34: "UNHANDLED_CRITICAL_EXTENSION",
    47: "PERMITTED_VIOLATION",
    48: "EXCLUDED_VIOLATION",
    79: "INVALID_CA",
}


# [HÀM PHỤ TRỢ QUAN TRỌNG - CẤU HÌNH OPENSSL]
def lay_co_nghiem_ngat_bo_qua_thoi_gian() -> int:
    """
    [HÀM PHỤ TRỢ QUAN TRỌNG] Tạo tổ hợp cờ xác minh OpenSSL cho Pha 1 (chain_ok).

    - Cần check gì của X.509:
        + Bật chế độ kiểm tra RFC 5280 nghiêm ngặt (X509_STRICT): kiểm tra
          BasicConstraints, KeyUsage, critical extensions, pathlen, NameConstraints.
        + Tắt kiểm tra thời gian hệ thống mặc định của OpenSSL (X509_V_FLAG_NO_CHECK_TIME)
          để pha kiem_tra_thoi_han_hieu_luc() kiểm soát thống nhất theo eval_time và clock_skew.
    - Trả về: Giá trị nguyên (bitmask flags) truyền vào X509Store.set_flags().
    """
    return int(crypto.X509StoreFlags.X509_STRICT) | X509_V_FLAG_NO_CHECK_TIME
