# TÓM TẮT CẤU TRÚC HÀM TIẾNG VIỆT & BẢNG ĐỐI CHIẾU KIỂM TRA X.509

Tài liệu này tổng hợp đầy đủ toàn bộ các hàm trong dự án **X509_Server_Validator**, đánh dấu các **hàm quan trọng** và chỉ rõ **chứng chỉ X.509 cần kiểm tra gì $\leftrightarrow$ hàm nào phụ trách kiểm tra mục đó**.

---

## 1. BẢNG ĐỐI CHIẾU: X.509 CẦN CHECK GÌ $\leftrightarrow$ HÀM NÀO DÙNG ĐỂ CHECK CÁI ĐÓ

| Hạng mục X.509 cần kiểm tra | Pha | Hàm thực hiện chính | Tập tin nguồn | Kết quả / Mã lỗi khi vi phạm |
| :--- | :---: | :--- | :--- | :--- |
| **Điều phối tổng hợp 4 pha** theo biểu thức `Accept = chain_ok ∧ time_ok ∧ name_ok ∧ usage_ok` & chế độ **fail-closed** | Tổng hợp | **`X509ServerValidator.xac_minh_danh_tinh()`** ★ | `src/x509_validator/validator.py` | `ACCEPT` / `REJECT`, `ERR_INTERNAL_FAIL_CLOSED`, `ERR_EMPTY_CHAIN`, `ERR_INVALID_CERT_FORMAT` |
| **Đọc và phân tích định dạng PEM / DER** (tách chuỗi chứng chỉ leaf -> intermediate) | Tiền xử lý | **`X509ServerValidator.nap_chuoi_chung_chi()`** ★ | `src/x509_validator/validator.py` | Danh sách `x509.Certificate` hoặc `ERR_INVALID_CERT_FORMAT` |
| **Xây dựng chuỗi tin cậy tới Trust Anchor**, check chữ ký các tầng, `pathLen`, `NameConstraints`, Critical Extensions | Pha 1 (`chain_ok`) | **`kiem_tra_chuoi_chung_chi()`** ★ | `src/x509_validator/checks.py` | `ERR_UNTRUSTED_ROOT`, `ERR_CHAIN_INCOMPLETE`, `ERR_INVALID_SIGNATURE`, `ERR_PATH_LEN_EXCEEDED`, `ERR_NAME_CONSTRAINT_VIOLATION`, `ERR_UNSUPPORTED_CRITICAL_EXTENSION` |
| **Cấu hình cờ OpenSSL chuẩn RFC 5280 (`X509_STRICT`)** và tắt check thời gian nội bộ của OpenSSL | Pha 1 (`chain_ok`) | `lay_co_nghiem_ngat_bo_qua_thoi_gian()` | `src/x509_validator/openssl_compat.py` | Giá trị flags truyền cho `crypto.X509Store` |
| **Phân loại lỗi CA trung gian** (thiếu `BasicConstraints`, `CA=False`, thiếu `KeyUsage.keyCertSign`) | Pha 1 (`chain_ok`) | `_phan_loai_loi_ca_khong_hop_le()` | `src/x509_validator/checks.py` | `ERR_MISSING_BASIC_CONSTRAINTS_CA`, `ERR_INVALID_CA`, `ERR_CA_MISSING_KEY_CERT_SIGN` |
| **Phân biệt thiếu Intermediate CA vs sai chữ ký** khi có chứng chỉ trùng Subject Issuer | Pha 1 (`chain_ok`) | `_phan_loai_chuoi_thieu_issuer()` | `src/x509_validator/checks.py` | `ERR_CHAIN_INCOMPLETE` hoặc `ERR_INVALID_SIGNATURE` |
| **Độ mạnh mật mã**: kích thước khóa (`RSA >= 2048`, `EC >= 256`, `Ed25519/Ed448`) & hàm băm (`SHA-256/384/512`) | Pha 1 (`chain_ok`) | **`kiem_tra_do_manh_thuat_toan()`** ★ | `src/x509_validator/checks.py` | `ERR_WEAK_ALGORITHM` |
| **Thời hạn hiệu lực (`NotBefore` / `NotAfter`)**, khoảng đảo ngược & dung sai `clock_skew` (`0..300s`) trên leaf và CA trung gian | Pha 2 (`time_ok`) | **`kiem_tra_thoi_han_hieu_luc()`** ★ | `src/x509_validator/checks.py` | `ERR_CERT_EXPIRED`, `ERR_CERT_NOT_YET_VALID`, `ERR_INVALID_VALIDITY_INTERVAL` |
| **Chuẩn hóa mốc thời gian đánh giá** về UTC (`eval_time` hoặc hiện tại UTC) | Pha 2 (`time_ok`) | `ValidatorConfig.lay_moc_thoi_gian_danh_gia_utc()` | `src/x509_validator/models.py` | Đối tượng `datetime` (UTC) |
| **Danh tính máy chủ (`SAN`)**: bắt buộc có extension SAN (không fallback `CN`), đối chiếu IPv4/IPv6 hoặc DNSName | Pha 3 (`name_ok`) | **`kiem_tra_danh_tinh_may_chu()`** ★ | `src/x509_validator/checks.py` | `ERR_INVALID_HOSTNAME`, `ERR_MISSING_SAN`, `ERR_IP_MISMATCH`, `ERR_HOSTNAME_MISMATCH` |
| **Chuẩn hóa tên miền quốc tế IDNA/UTS-46** và kiểm tra cú pháp DNS (độ dài tối đa 253, nhãn <= 63) | Pha 3 (`name_ok`) | `_chuan_hoa_ten_mien_dns()` | `src/x509_validator/checks.py` | Chuỗi ASCII punycode chữ thường hoặc `ValueError` |
| **So khớp Wildcard (`*.domain.tld`)** đúng 1 nhãn ngoài cùng bên trái, chặn wildcard đa cấp & nhãn `xn--` | Pha 3 (`name_ok`) | `_so_khop_mau_ten_mien_dns()` | `src/x509_validator/checks.py` | `True` / `False` |
| **Mục đích sử dụng TLS 1.3**: Leaf `CA=False`, `EKU=serverAuth`, `KeyUsage.digitalSignature=True`, EKU của CA trung gian | Pha 4 (`usage_ok`) | **`kiem_tra_muc_dich_su_dung()`** ★ | `src/x509_validator/checks.py` | `ERR_LEAF_IS_CA`, `ERR_MISSING_EKU_SERVER_AUTH`, `ERR_INVALID_KEY_USAGE`, `ERR_INTERMEDIATE_EKU_SCOPE` |

*(Ký hiệu ★ đánh dấu các hàm cốt lõi / hàm quan trọng nhất của hệ thống).*

---

## 2. DANH SÁCH ĐẦY ĐỦ & ĐÁNH DẤU CÁC HÀM THEO TỪNG MODULE

### A. Module lõi `src/x509_validator/`

1. **`src/x509_validator/validator.py`**
   - ★ **`X509ServerValidator.xac_minh_danh_tinh(self, chain_input, target_hostname)`** *(HÀM QUAN TRỌNG NHẤT)*: Điều phối 4 pha độc lập, loại trừ Trust Anchor khỏi kiểm tra thời hạn, tổng hợp `ErrorCode`, đo `latency_ms`, đảm bảo fail-closed khi có ngoại lệ.
   - ★ **`X509ServerValidator.nap_chuoi_chung_chi(pem_bytes)`** *(HÀM QUAN TRỌNG)*: Nạp chuỗi PEM hoặc chứng chỉ DER đơn lẻ.
   - `X509ServerValidator._tao_ket_qua_tu_choi(...)`: Hàm nội bộ tạo `ValidationResult` từ chối nhanh khi lỗi định dạng / rỗng / ngoại lệ hệ thống.

2. **`src/x509_validator/checks.py`**
   - ★ **`kiem_tra_chuoi_chung_chi(chain, config)`** *(HÀM QUAN TRỌNG - PHA 1)*: Kiểm tra chuỗi chứng chỉ & gọi kiểm tra độ mạnh thuật toán.
   - ★ **`kiem_tra_do_manh_thuat_toan(cert, config, *, check_signature_hash=True)`** *(HÀM QUAN TRỌNG - PHA 1)*: Kiểm tra kích thước khóa và hàm băm chữ ký.
   - ★ **`kiem_tra_thoi_han_hieu_luc(certs, config)`** *(HÀM QUAN TRỌNG - PHA 2)*: Kiểm tra `NotBefore`/`NotAfter` và `clock_skew`.
   - ★ **`kiem_tra_danh_tinh_may_chu(leaf, target_hostname, config)`** *(HÀM QUAN TRỌNG - PHA 3)*: Đối chiếu IP/DNS đích với SAN.
   - ★ **`kiem_tra_muc_dich_su_dung(leaf, config, verified_path=None)`** *(HÀM QUAN TRỌNG - PHA 4)*: Kiểm tra profile TLS 1.3 (`CA=False`, `EKU`, `KeyUsage`, intermediate EKU).
   - Các hàm phụ trợ nội bộ:
     - `_lay_nhan_chung_chi(cert)`: Lấy Subject RFC 4514 để log.
     - `_chuyen_sang_chung_chi_openssl(cert)` / `_chuyen_tu_chung_chi_openssl(cert)`: Chuyển đổi qua lại giữa `cryptography` và `pyOpenSSL`.
     - `_them_ma_loi_khong_trung(items, code)`: Thêm mã lỗi không lặp lại.
     - `_anh_xa_ma_loi_duong_dan_openssl(error_number, message)`: Ánh xạ lỗi OpenSSL sang `ErrorCode`.
     - `_phan_loai_loi_ca_khong_hop_le(failed_cert)`: Phân loại lỗi CA chi tiết.
     - `_phan_loai_chuoi_thieu_issuer(failed_cert, chain, trust_store)`: Phân biệt thiếu intermediate với sai chữ ký.
     - `_chuan_hoa_ten_mien_dns(host)`: Chuẩn hóa IDNA/UTS-46.
     - `_so_khop_mau_ten_mien_dns(target_ascii, pattern_raw, *, allow_wildcard)`: So khớp exact DNS và wildcard 1 nhãn.

3. **`src/x509_validator/models.py`**
   - ★ **`ValidatorConfig.lay_moc_thoi_gian_danh_gia_utc(self)`** *(HÀM HỖ TRỢ QUAN TRỌNG)*: Lấy mốc thời gian UTC thống nhất.
   - `ValidatorConfig.__post_init__(self)`: Kiểm tra ràng buộc cấu hình (`trust_store`, `clock_skew_seconds` trong `0..300`, `eval_time` có múi giờ, `min_rsa_bits >= 2048`, `min_ec_bits >= 224`).
   - `CheckDetail.chuyen_thanh_dict(self)`: Chuyển chi tiết từng pha sang dictionary.
   - `ValidationResult.quyet_dinh` (`@property`): Trả về `"ACCEPT"` hoặc `"REJECT"`.
   - `ValidationResult.chuyen_thanh_dict(self)`: Chuyển toàn bộ kết quả sang dictionary chuẩn schema.
   - **`ValidationResult.xuat_chuoi_json(self, indent=2)`**: Xuất chuỗi JSON kết quả.

4. **`src/x509_validator/openssl_compat.py`**
   - **`lay_co_nghiem_ngat_bo_qua_thoi_gian()`** *(HÀM PHỤ TRỢ QUAN TRỌNG)*: Trả về bitmask `X509_STRICT | X509_V_FLAG_NO_CHECK_TIME`.

5. **`src/x509_validator/cli.py` & `main.py`**
   - ★ **`chay_cli(argv=None)`** *(HÀM QUAN TRỌNG - CLI)*: Điểm vào CLI chính, phân tích tham số, kiểm tra tệp tin và in JSON (`exit code` 0/1/2).
   - `phan_tich_thoi_gian_iso_utc(value)`: Phân tích chuỗi thời gian ISO-8601 có múi giờ sang UTC.
   - `_in_loi_cli_theo_json(...)`: Xuất lỗi CLI theo JSON schema thống nhất.

---

### B. Module mô phỏng & demo (`simulation/pki_factory.py` & `demo_scenarios.py`)

1. **`simulation/pki_factory.py`**
   - ★ **`tao_cap_khoa(algo="ecdsa-p256")`** *(HÀM QUAN TRỌNG - MÔ PHỎNG)*: Sinh khóa RSA-2048, ECDSA P-256 hoặc Ed25519.
   - ★ **`tao_chung_chi_ca(...)`** *(HÀM QUAN TRỌNG - MÔ PHỎNG)*: Sinh chứng chỉ Root CA / Intermediate CA giả lập.
   - ★ **`tao_chung_chi_may_chu(...)`** *(HÀM QUAN TRỌNG - MÔ PHỎNG)*: Sinh chứng chỉ leaf giả lập với tùy chọn SAN, EKU, KeyUsage, thời hạn, hàm băm.
   - `doc_danh_sach_chung_chi_pem(path)`: Đọc danh sách chứng chỉ từ tệp PEM.
   - `_chon_ham_bam_cho_khoa(key, override_hash=None)`: Chọn hàm băm ký số tương thích với loại khóa.
   - `xuat_chuoi_chung_chi_pem(certs)`: Nối chuỗi chứng chỉ thành byte PEM.

2. **`demo_scenarios.py`**
   - ★ **`chay_mo_phong_16_kich_ban()`** *(HÀM QUAN TRỌNG - DEMO)*: Thực thi 16 kịch bản kiểm chứng toàn diện cả 4 pha X.509 và in bảng đối chiếu kèm JSON mẫu.
   - `_tao_ca_extension_critical_la(...)`: Tạo CA có `UnrecognizedExtension(..., critical=True)`.
   - `_tao_chung_chi_leaf_tu_ky(...)`: Tạo leaf tự ký dùng cho kiểm thử pin trực tiếp với hàm băm yếu (SHA-224).

---

### C. Bộ kiểm thử tự động (`tests/` — 70 ca kiểm thử)

- **`tests/conftest.py`**:
  - `he_thong_pki()` (fixture), `TestPKI.tao_leaf()`, `TestPKI.tao_bo_xac_minh()`, `tao_ca_extension_critical_la()`, `tao_ca_rang_buoc_ten_mien()`.
- **`tests/test_chain.py` (21 test)**, **`tests/test_time.py` (12 test)**, **`tests/test_hostname.py` (9 test)**, **`tests/test_usage.py` (7 test)**, **`tests/test_integration.py` (8 test)**, **`tests/test_config_and_loader.py` (4 test)**, **`tests/test_cli.py` (9 test)**:
  - Toàn bộ 70 hàm kiểm thử giữ tiền tố `test_` (để `pytest` tự động nhận diện) kết hợp tên tiếng Việt mô tả rõ hành vi kiểm thử.
