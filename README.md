# Bộ Xác Minh Danh Tính Máy Chủ X.509 (Đề tài 31)

Đồ án học phần **Mật mã học hiện đại** — xây dựng bộ xác minh danh tính máy chủ X.509 phía client bằng Python theo nguyên tắc **fail-closed**. Chương trình nhận chuỗi chứng chỉ máy chủ, trust store, hostname đích và mốc thời gian đánh giá, sau đó trả về quyết định `ACCEPT` hoặc `REJECT` kèm mã lỗi có cấu trúc dưới dạng JSON.

> **Phạm vi:** Bộ Validator dùng cho mục đích học tập và mô phỏng trong phạm vi Đề tài 31; không thay thế TLS stack thật, không thực hiện TLS handshake và chưa tích hợp kiểm tra thu hồi chứng chỉ (CRL/OCSP).

---

## 1. Biểu thức xác minh trọng tâm & Ánh xạ Hàm Kiểm Tra X.509

Bộ xác minh tách biệt 4 pha kiểm tra độc lập trong `src/x509_validator/checks.py`, được điều phối bởi hàm **`X509ServerValidator.xac_minh_danh_tinh()`** và chỉ trả về `ACCEPT` khi cả 4 điều kiện cùng đúng:

$$Accept = ChainOK \land TimeOK \land NameOK \land UsageOK$$

| Pha kiểm tra | Cờ kết quả | Hàm chính thực hiện (**[HÀM QUAN TRỌNG]**) | X.509 cần check gì? |
| :--- | :---: | :--- | :--- |
| **1. Path Validation** | `chain_ok` | `kiem_tra_chuoi_chung_chi()`<br>`kiem_tra_do_manh_thuat_toan()` | Đường dẫn tới Trust Anchor (`X509_STRICT`), chữ ký số, `BasicConstraints`, `pathLen`, `KeyUsage.keyCertSign`, `NameConstraints`, Critical Extensions, độ dài khóa RSA/EC & hàm băm SHA-256/384/512. |
| **2. Validity Period** | `time_ok` | `kiem_tra_thoi_han_hieu_luc()` | Khoảng hiệu lực hợp lệ (`NotBefore <= NotAfter`), đối chiếu `NotBefore - skew <= eval_time <= NotAfter + skew` trên leaf & CA trung gian (miễn Trust Anchor). |
| **3. Service Identity** | `name_ok` | `kiem_tra_danh_tinh_may_chu()` | Bắt buộc có `SubjectAlternativeName (SAN)` (không fallback `CN`), chuẩn hóa IDNA/UTS-46, khớp `iPAddress` hoặc `dNSName` (wildcard đúng 1 nhãn). |
| **4. Server Usage** | `usage_ok` | `kiem_tra_muc_dich_su_dung()` | Profile TLS 1.3: Leaf không là CA (`CA=False`), có `EKU = id-kp-serverAuth`, có `KeyUsage.digitalSignature = True`, và EKU trên CA trung gian cho phép `serverAuth`. |

> Xem bảng ánh xạ chi tiết từng hạng mục X.509 và đánh dấu toàn bộ các hàm trong file **[TOM_TAT_HAM_VA_BANG_CHECK_X509.md](./TOM_TAT_HAM_VA_BANG_CHECK_X509.md)**.

---

## 2. Ranh giới Đề tài 31 và Cấu trúc thư mục

Để bám sát Đề tài 31 (xác minh phía client) và không lẫn sang Đề 29/30 (phát hành CA), mã nguồn lõi trong `src/x509_validator/` chỉ chứa chức năng xác minh. Thư mục `simulation/pki_factory.py` tách riêng bên ngoài, chỉ dùng để tạo chứng chỉ giả lập cho `demo_scenarios.py` và `tests/` (không được đóng gói vào wheel).

```text
X509_Server_Validator/
├── X509_Server_Validator.sln
└── X509_validator_source_code/
    ├── X509_validator_source_code.pyproj
    ├── pyproject.toml                       # Cấu hình đóng gói & lệnh CLI `x509-validate` -> cli:chay_cli
    ├── pytest.ini
    ├── requirements.txt                     # cryptography, pyOpenSSL, idna
    ├── requirements-dev.txt                 # + pytest
    ├── main.py                              # File chạy CLI trực tiếp từ thư mục nguồn (gọi chay_cli)
    ├── demo_scenarios.py                    # Mô phỏng 16 kịch bản (chay_mo_phong_16_kich_ban)
    ├── README.md
    ├── TOM_TAT_HAM_VA_BANG_CHECK_X509.md    # Tài liệu tóm tắt toàn bộ cấu trúc hàm tiếng Việt & bảng check X.509
    ├── src/
    │   └── x509_validator/                  # Package lõi của Đề tài 31
    │       ├── __init__.py
    │       ├── checks.py                    # 4 pha kiểm tra: kiem_tra_chuoi_chung_chi, kiem_tra_thoi_han_hieu_luc,
    │       │                                # kiem_tra_danh_tinh_may_chu, kiem_tra_muc_dich_su_dung
    │       ├── cli.py                       # Xử lý tham số dòng lệnh & xuất JSON (chay_cli)
    │       ├── models.py                    # ErrorCode (32 mã), ValidatorConfig, CheckDetail, ValidationResult
    │       ├── openssl_compat.py            # Hằng số & bảng mã lỗi OpenSSL (lay_co_nghiem_ngat_bo_qua_thoi_gian)
    │       └── validator.py                 # Lớp điều phối X509ServerValidator (nap_chuoi_chung_chi, xac_minh_danh_tinh)
    ├── simulation/
    │   ├── __init__.py
    │   └── pki_factory.py                   # Tạo khóa/chứng chỉ mẫu (tao_cap_khoa, tao_chung_chi_ca, tao_chung_chi_may_chu)
    └── tests/                               # 70 ca kiểm thử tự động (pytest)
        ├── conftest.py                      # Fixture he_thong_pki & helper tạo CA lỗi
        ├── test_chain.py                    # 21 test Pha 1 (chain_ok)
        ├── test_time.py                     # 12 test Pha 2 (time_ok)
        ├── test_hostname.py                 # 9 test Pha 3 (name_ok)
        ├── test_usage.py                    # 7 test Pha 4 (usage_ok)
        ├── test_integration.py              # 8 test tích hợp & fail-closed
        ├── test_config_and_loader.py        # 4 test cấu hình & nạp DER/PEM
        └── test_cli.py                      # 9 test giao diện dòng lệnh CLI
```

---

## 3. Môi trường & Hướng dẫn cài đặt

### Yêu cầu phiên bản
- **Python:** `3.10` đến `3.13` (khuyến nghị **Python 3.12** hoặc **3.13**; không dùng Python 3.15 bản thử nghiệm vì có thể thiếu wheel cho `cryptography`/`pyOpenSSL`).
- **Thư viện:** `cryptography>=42.0.0,<47.0.0`, `pyOpenSSL>=24.0.0,<26.0.0`, `idna>=3.6,<4.0`, `pytest>=8.0.0,<10.0.0`.

### Bước 1: Tạo môi trường ảo và cài thư viện (PowerShell)
Mở PowerShell tại thư mục `X509_validator_source_code`:

```powershell
# Kiểm tra các bản Python đang cài trên máy
py -0

# Tạo môi trường ảo bằng Python 3.13 (hoặc đổi thành -3.12 nếu máy dùng 3.12)
py -3.13 -m venv .venv

# Kích hoạt .venv
.\.venv\Scripts\Activate.ps1

# Nếu PowerShell chặn chạy script, chạy 1 lần lệnh sau rồi kích hoạt lại:
# Set-ExecutionPolicy -Scope CurrentUser RemoteSigned

# Cài package ở chế độ editable kèm bộ test
python -m pip install --upgrade pip
python -m pip install -e ".[test]"
```

### Bước 2: Chạy trong Visual Studio (tùy chọn)
1. Mở file `X509_Server_Validator.sln` bằng Visual Studio 2022.
2. Trong **Solution Explorer**, mở **Python Environments** dưới `X509_validator_source_code` → chuột phải **Add Environment... → Existing environment** → chọn thư mục `.venv` vừa tạo → bấm **Add** rồi **Activate Environment**.
3. File `demo_scenarios.py` đã được đặt sẵn làm **Startup File** — chỉ cần bấm **F5** (hoặc `Ctrl + F5`) để chạy 16 kịch bản demo.

---

## 4. Hướng dẫn chạy chương trình

### 4.1. Chạy bộ 70 ca kiểm thử tự động (`pytest`)
```powershell
pytest -v
```
Chạy riêng từng nhóm:
```powershell
pytest tests/test_chain.py -v
pytest tests/test_time.py -v
pytest tests/test_hostname.py -v
pytest tests/test_usage.py -v
pytest tests/test_integration.py -v
pytest tests/test_cli.py -v
```

### 4.2. Chạy 16 kịch bản mô phỏng (`demo_scenarios.py`)
```powershell
python demo_scenarios.py
```
Chương trình gọi `chay_mo_phong_16_kich_ban()`, tự sinh các chứng chỉ mẫu trong bộ nhớ (không dùng khóa thật, không cần mạng) và in bảng đối chiếu `KỲ VỌNG` vs `THỰC TẾ`, 4 cờ `C/T/N/U` và mã lỗi chính cho 16 tình huống: hợp lệ (SAN exact, wildcard 1 cấp, IDN), wildcard đa cấp, sai hostname, thiếu SAN (chỉ có CN), Root CA không tin cậy, sai EKU leaf, CA trung gian giới hạn EKU, hết hạn, chưa đến hiệu lực (`skew=0s` vs `120s`), vi phạm `NameConstraints`, critical extension lạ, RSA chỉ có `keyEncipherment`, và leaf pin trực tiếp dùng SHA-224.

### 4.3. Chạy dòng lệnh CLI (`x509-validate` hoặc `main.py`)
```powershell
x509-validate `
  --chain .\server_chain.pem `
  --trust-store .\root_ca.pem `
  --hostname api.demo.local `
  --eval-time 2030-01-15T12:00:00Z `
  --clock-skew 0
```
Hoặc chạy trực tiếp không cần cài lệnh:
```powershell
python main.py --help
```

**Mã thoát (Exit code):**
- `0`: Xác minh hợp lệ (`ACCEPT`).
- `1`: Chứng thư bị từ chối ở ít nhất 1 trong 4 pha (`REJECT`).
- `2`: Lỗi đầu vào CLI (thiếu file, trust store rỗng/sai PEM, `--eval-time` thiếu múi giờ, `--clock-skew` ngoài `0..300`).

---

## 5. Tóm tắt chính sách bảo mật áp dụng

- **Trust Store & Chain (`kiem_tra_chuoi_chung_chi`):** OpenSSL xác minh đường dẫn với cờ `X509_STRICT` và tắt kiểm tra thời gian (`X509_V_FLAG_NO_CHECK_TIME`) thông qua `lay_co_nghiem_ngat_bo_qua_thoi_gian()` để pha `time_ok` kiểm soát thống nhất `clock_skew`.
- **Thời hạn & Clock Skew (`kiem_tra_thoi_han_hieu_luc`):** Kiểm tra `NotBefore - skew <= eval_time <= NotAfter + skew` trên leaf và CA trung gian (bỏ qua thời hạn của Trust Anchor theo RFC 5280). Từ chối ngay khoảng hiệu lực đảo ngược (`NotBefore > NotAfter`) bất kể `clock_skew`. Giới hạn `clock_skew` là `0..300` giây.
- **Hostname & SAN (`kiem_tra_danh_tinh_may_chu`):** Chỉ đối chiếu `SAN` (`dNSName`, `iPAddress`), không fallback về `CN` (RFC 9525); chuẩn hóa tên miền quốc tế bằng IDNA/UTS-46 (`_chuan_hoa_ten_mien_dns`); wildcard chỉ khớp đúng 1 nhãn ngoài cùng bên trái (`_so_khop_mau_ten_mien_dns`).
- **EKU & Key Usage (`kiem_tra_muc_dich_su_dung`):** Leaf phải có `EKU = id-kp-serverAuth`, `KeyUsage.digitalSignature = TRUE` (không chấp nhận `keyEncipherment` đơn lẻ), `CA = FALSE`. Nếu CA trung gian có gắn EKU thì phải cho phép `serverAuth`.
- **Thuật toán (`kiem_tra_do_manh_thuat_toan`):**
  - RSA: tối thiểu **2048 bit** (mặc định).
  - EC: tối thiểu **256 bit** (mặc định; cho phép cấu hình tối thiểu xuống 224 bit).
  - Ed25519 / Ed448: được hỗ trợ.
  - Hàm băm chữ ký cho phép: **SHA-256, SHA-384, SHA-512**. Trust Anchor được miễn kiểm tra hàm băm tự ký, nhưng leaf tự ký được pin trực tiếp vẫn phải đạt chính sách hàm băm.

---

## 6. Bảng 32 mã lỗi có cấu trúc (`ErrorCode`)

| Nhóm | Mã lỗi |
| :--- | :--- |
| **Đầu vào / CLI / Cấu hình** | `ERR_EMPTY_CHAIN`, `ERR_INVALID_CERT_FORMAT`, `ERR_INVALID_HOSTNAME`, `ERR_INVALID_CONFIGURATION`, `ERR_TRUST_STORE_EMPTY`, `ERR_TRUST_STORE_NOT_FOUND`, `ERR_TRUST_STORE_INVALID`, `ERR_CERT_FILE_NOT_FOUND`, `ERR_FILE_NOT_FOUND`, `ERR_PKI_ENGINE_ERROR` |
| **Pha 1 (`chain_ok`)** | `ERR_UNTRUSTED_ROOT`, `ERR_CHAIN_INCOMPLETE`, `ERR_INVALID_SIGNATURE`, `ERR_INVALID_CA`, `ERR_MISSING_BASIC_CONSTRAINTS_CA`, `ERR_PATH_LEN_EXCEEDED`, `ERR_CA_MISSING_KEY_CERT_SIGN`, `ERR_UNSUPPORTED_CRITICAL_EXTENSION`, `ERR_NAME_CONSTRAINT_VIOLATION`, `ERR_PATH_VALIDATION_FAILED`, `ERR_WEAK_ALGORITHM` |
| **Pha 2 (`time_ok`)** | `ERR_CERT_EXPIRED`, `ERR_CERT_NOT_YET_VALID`, `ERR_INVALID_VALIDITY_INTERVAL` |
| **Pha 3 (`name_ok`)** | `ERR_MISSING_SAN`, `ERR_HOSTNAME_MISMATCH`, `ERR_IP_MISMATCH` |
| **Pha 4 (`usage_ok`)** | `ERR_LEAF_IS_CA`, `ERR_MISSING_EKU_SERVER_AUTH`, `ERR_INTERMEDIATE_EKU_SCOPE`, `ERR_INVALID_KEY_USAGE` |
| **Hệ thống (fail-closed)** | `ERR_INTERNAL_FAIL_CLOSED` |

---

## 7. Gợi ý đo thời gian cho phần Thực nghiệm (Benchmark)

Trường `ValidationResult.latency_ms` đo thời gian xử lý bên trong hàm `xac_minh_danh_tinh()` (không tính thời gian tạo chứng chỉ hay đọc file từ đĩa). Khi làm phần thực nghiệm của đồ án:
1. Sinh sẵn bộ chứng chỉ và Trust Store trước khi đo.
2. Chạy vài vòng warm-up rồi lặp tối thiểu **30 lần** cho mỗi cấu hình (ví dụ: RSA-2048 / ECDSA P-256 / Ed25519; độ dài chuỗi 2/3/4 tầng; `clock_skew` 0s vs 300s).
3. Xuất toàn bộ số đo ra file CSV, tính trung bình và độ lệch chuẩn, ghi rõ cấu hình máy và phiên bản Python/OpenSSL.

---

## 8. Tài liệu tham khảo

- RFC 5280 — Internet X.509 PKI Certificate and CRL Profile.
- RFC 9525 — Service Identity in TLS.
- RFC 8446 — The Transport Layer Security (TLS) Protocol Version 1.3.
- Tài liệu thư viện `cryptography` và `pyOpenSSL`.
