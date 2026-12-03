"""Các hằng số và bảng ánh xạ mã lỗi OpenSSL phục vụ pha xác minh chuỗi PKIX.

Tại sao module này cần thiết?
1. PyOpenSSL không công khai trực tiếp cờ nội bộ X509_V_FLAG_NO_CHECK_TIME trong enum.
2. Cờ này là mấu chốt kỹ thuật: Cho phép tắt kiểm tra thời gian mặc định của OpenSSL
   (vốn chỉ dùng giờ hệ thống máy trạm), để pha 2 (time_ok) của Validator tự kiểm soát
   thời gian linh hoạt theo eval_time giả lập và dung sai clock_skew (0..300s).
3. Cung cấp bảng tra cứu mã lỗi gốc X509_V_ERR_* của thư viện C sang tên lỗi để
   chuyển dịch chính xác sang ErrorCode của dự án.
"""

from OpenSSL import crypto

# =============================================================================
# Cờ tắt kiểm tra thời gian của OpenSSL (được định nghĩa trong file x509_vfy.h)
# Giá trị hex: 0x200000 (tương ứng bit 21 trong trường vflags)
# Giải quyết vấn đề: Tách rời kiểm tra chữ ký/đường dẫn khỏi kiểm tra đồng hồ cục bộ.
# =============================================================================
X509_V_FLAG_NO_CHECK_TIME = 0x200000

# =============================================================================
# Bảng ánh xạ mã số lỗi OpenSSL (X509StoreContextError.errors) sang tên lý do:
# Giúp giải mã chính xác nguyên nhân thất bại từ tầng thư viện C của OpenSSL.
# =============================================================================
X509_VERIFY_ERROR_REASONS = {
    # 2: Không tìm thấy chứng chỉ của đơn vị phát hành (CA cấp trên bị thiếu trong chuỗi)
    2: "UNABLE_TO_GET_ISSUER_CERT",
    # 7: Chữ ký số trên chứng chỉ không khớp với khóa công khai của CA phát hành
    7: "CERT_SIGNATURE_FAILURE",
    # 18: Chứng chỉ tự ký nằm ở độ sâu 0 (leaf tự ký không nằm trong trust store)
    18: "DEPTH_ZERO_SELF_SIGNED_CERT",
    # 19: Xuất hiện chứng chỉ tự ký bất hợp pháp ở giữa chuỗi chứng chỉ
    19: "SELF_SIGNED_CERT_IN_CHAIN",
    # 20: Không tìm thấy CA phát hành trong Trust Store cục bộ
    20: "UNABLE_TO_GET_ISSUER_CERT_LOCALLY",
    # 21: Không thể xác minh chữ ký của chứng chỉ leaf
    21: "UNABLE_TO_VERIFY_LEAF_SIGNATURE",
    # 25: Chiều dài chuỗi vượt quá giới hạn pathLengthConstraint quy định trong BasicConstraints
    25: "PATH_LENGTH_EXCEEDED",
    # 27: Chứng chỉ bị đánh dấu là không tin cậy
    27: "CERT_UNTRUSTED",
    # 32: Phần mở rộng KeyUsage của CA thiếu quyền ký chứng chỉ khác (keyCertSign=False)
    32: "KEYUSAGE_NO_CERTSIGN",
    # 34: Phát hiện phần mở rộng quan trọng (critical extension) mà bộ xác minh chưa hỗ trợ
    34: "UNHANDLED_CRITICAL_EXTENSION",
    # 47: Vi phạm danh sách tên miền được phép trong NameConstraints của CA cấp trên
    47: "PERMITTED_VIOLATION",
    # 48: Vi phạm danh sách tên miền bị loại trừ trong NameConstraints của CA cấp trên
    48: "EXCLUDED_VIOLATION",
    # 79: Chứng chỉ CA không hợp lệ theo chuẩn RFC 5280
    79: "INVALID_CA",
}


def strict_no_time_flags() -> int:
    """Kết hợp các cờ bảo mật nghiêm ngặt cho OpenSSL Store.
    
    Bao gồm:
    1. X509_STRICT: Bật chế độ kiểm tra nghiêm ngặt toàn diện theo RFC 5280
       (kiểm tra cấu trúc phần mở rộng, cấm các định dạng vi phạm tiêu chuẩn).
    2. X509_V_FLAG_NO_CHECK_TIME: Tắt kiểm tra thời hạn tại tầng OpenSSL để
       chuyển giao toàn quyền kiểm soát thời hạn cho Pha 2 (time_ok).
    """
    return int(crypto.X509StoreFlags.X509_STRICT) | X509_V_FLAG_NO_CHECK_TIME
