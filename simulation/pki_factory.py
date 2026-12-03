"""Các hàm hỗ trợ tạo khóa và chứng chỉ X.509 giả lập cho demo và kiểm thử.

Module này đặt ngoài thư mục src/x509_validator/ để tách biệt hoàn toàn với bộ Validator.

[TÓM TẮT CẤU TRÚC HÀM]
- doc_danh_sach_chung_chi_pem()          : Đọc danh sách chứng chỉ từ file PEM.
- tao_cap_khoa() [HÀM QUAN TRỌNG]        : Tạo cặp khóa RSA-2048, ECDSA P-256 hoặc Ed25519.
- _chon_ham_bam_cho_khoa()               : Chọn hàm băm chữ ký phù hợp theo loại khóa.
- tao_chung_chi_ca() [HÀM QUAN TRỌNG]    : Tạo chứng chỉ Root CA hoặc Intermediate CA giả lập.
- tao_chung_chi_may_chu() [HÀM QUAN TRỌNG]: Tạo chứng chỉ máy chủ (leaf) phục vụ kiểm thử.
- xuat_chuoi_chung_chi_pem()             : Nối chuỗi chứng chỉ thành byte PEM.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


def doc_danh_sach_chung_chi_pem(path: str | Path) -> list[x509.Certificate]:
    """Đọc danh sách chứng chỉ X.509 từ tệp tin định dạng PEM."""
    data = Path(path).read_bytes()
    return x509.load_pem_x509_certificates(data)


# [HÀM QUAN TRỌNG - MÔ PHỎNG TẠO KHÓA]
def tao_cap_khoa(algo: str = "ecdsa-p256"):
    """
    [HÀM QUAN TRỌNG] Tạo cặp khóa thử nghiệm bằng thư viện cryptography.

    - Hỗ trợ: 'rsa-2048', 'ecdsa-p256', 'ed25519'.
    """
    algo_l = algo.lower()
    if algo_l == "rsa-2048":
        return rsa.generate_private_key(public_exponent=65537, key_size=2048)
    if algo_l == "ecdsa-p256":
        return ec.generate_private_key(ec.SECP256R1())
    if algo_l == "ed25519":
        return ed25519.Ed25519PrivateKey.generate()
    raise ValueError(f"Thuật toán khóa không được hỗ trợ: {algo}")


def _chon_ham_bam_cho_khoa(key, override_hash=None):
    """Chọn hàm băm ký số phù hợp (Ed25519 dùng None, còn lại mặc định SHA-256)."""
    if isinstance(key, ed25519.Ed25519PrivateKey):
        return None
    return override_hash if override_hash is not None else hashes.SHA256()


# [HÀM QUAN TRỌNG - MÔ PHỎNG TẠO CHỨNG CHỈ CA]
def tao_chung_chi_ca(
    common_name: str,
    private_key,
    issuer_cert: x509.Certificate | None = None,
    issuer_key=None,
    not_before: datetime | None = None,
    not_after: datetime | None = None,
    path_length: int | None = 1,
    is_ca: bool = True,
    key_cert_sign: bool = True,
    name_constraints: x509.NameConstraints | None = None,
    eku_oids: Iterable[x509.ObjectIdentifier] | None = None,
) -> x509.Certificate:
    """
    [HÀM QUAN TRỌNG] Tạo chứng chỉ Root CA hoặc Intermediate CA giả lập.

    - Dùng để tạo các tình huống hợp lệ và lỗi Pha 1 (pathLen, keyCertSign, NameConstraints,
      BasicConstraints, EKU trên CA trung gian).
    """
    now = datetime.now(timezone.utc)
    nb = not_before or (now - timedelta(days=30))
    na = not_after or (now + timedelta(days=3650))

    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    issuer = issuer_cert.subject if issuer_cert is not None else subject
    signing_key = issuer_key if issuer_key is not None else private_key

    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(nb)
        .not_valid_after(na)
        .add_extension(
            x509.BasicConstraints(ca=is_ca, path_length=path_length), critical=True
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=key_cert_sign,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(private_key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(
                signing_key.public_key()
            ),
            critical=False,
        )
    )
    if name_constraints is not None:
        builder = builder.add_extension(name_constraints, critical=True)
    if eku_oids is not None:
        builder = builder.add_extension(
            x509.ExtendedKeyUsage(list(eku_oids)), critical=False
        )
    return builder.sign(
        private_key=signing_key, algorithm=_chon_ham_bam_cho_khoa(signing_key)
    )


# [HÀM QUAN TRỌNG - MÔ PHỎNG TẠO CHỨNG CHỈ MÁY CHỦ]
def tao_chung_chi_may_chu(
    common_name: str,
    private_key,
    issuer_cert: x509.Certificate,
    issuer_key,
    dns_names: Iterable[str] | None = None,
    ip_addresses: Iterable[str] | None = None,
    not_before: datetime | None = None,
    not_after: datetime | None = None,
    eku_oids: Iterable[x509.ObjectIdentifier] | None = (
        ExtendedKeyUsageOID.SERVER_AUTH,
    ),
    include_san: bool = True,
    digital_signature: bool = True,
    is_ca: bool = False,
    hash_algorithm=None,
) -> x509.Certificate:
    """
    [HÀM QUAN TRỌNG] Tạo chứng chỉ máy chủ (end-entity / leaf) giả lập phục vụ kiểm thử.

    - Cho phép tùy chỉnh SAN (DNS/IP), thời hạn, EKU, KeyUsage, cờ CA và hàm băm chữ ký
      để mô phỏng cả trường hợp hợp lệ lẫn tấn công/sai cấu hình.
    """
    now = datetime.now(timezone.utc)
    nb = not_before or (now - timedelta(days=1))
    na = not_after or (now + timedelta(days=90))

    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer_cert.subject)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(nb)
        .not_valid_after(na)
        .add_extension(
            x509.BasicConstraints(ca=is_ca, path_length=None), critical=True
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=digital_signature,
                content_commitment=False,
                key_encipherment=isinstance(private_key, rsa.RSAPrivateKey),
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(private_key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(
                issuer_key.public_key()
            ),
            critical=False,
        )
    )

    if include_san:
        san_entries: list[x509.GeneralName] = []
        for dns in (dns_names or []):
            san_entries.append(x509.DNSName(dns))
        for ip_str in (ip_addresses or []):
            san_entries.append(x509.IPAddress(ipaddress.ip_address(ip_str)))
        if san_entries:
            builder = builder.add_extension(
                x509.SubjectAlternativeName(san_entries), critical=False
            )

    if eku_oids is not None:
        builder = builder.add_extension(
            x509.ExtendedKeyUsage(list(eku_oids)), critical=False
        )

    return builder.sign(
        private_key=issuer_key,
        algorithm=_chon_ham_bam_cho_khoa(issuer_key, override_hash=hash_algorithm),
    )


def xuat_chuoi_chung_chi_pem(certs: Iterable[x509.Certificate]) -> bytes:
    """Nối danh sách chứng chỉ thành một chuỗi byte PEM liên tiếp."""
    return b"".join(c.public_bytes(serialization.Encoding.PEM) for c in certs)
