"""Mô phỏng 16 tình huống kết nối client-server để kiểm chứng bộ Validator X.509.

[TÓM TẮT CẤU TRÚC HÀM]
- _tao_ca_extension_critical_la() : Tạo CA trung gian gắn critical extension lạ.
- _tao_chung_chi_leaf_tu_ky()     : Tạo leaf tự ký (dùng cho kịch bản pin trực tiếp leaf).
- chay_mo_phong_16_kich_ban() [HÀM QUAN TRỌNG]:
    Khởi tạo dữ liệu giả lập và đối chiếu 16 kịch bản với kết quả từ X509ServerValidator.
"""

from __future__ import annotations

import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "src"))

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID, ObjectIdentifier

from simulation.pki_factory import (
    tao_cap_khoa,
    tao_chung_chi_ca,
    tao_chung_chi_may_chu,
)
from x509_validator import ValidatorConfig, X509ServerValidator


def _tao_ca_extension_critical_la(
    root_cert: x509.Certificate, root_key, now: datetime
) -> tuple[object, x509.Certificate]:
    """Tạo CA trung gian có critical extension lạ để kiểm tra OpenSSL từ chối."""
    ca_key = tao_cap_khoa("ecdsa-p256")
    subject = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, "Unknown Critical CA")]
    )
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(root_cert.subject)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=10))
        .not_valid_after(now + timedelta(days=100))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(True, False, False, False, False, True, True, False, False),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(root_key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.UnrecognizedExtension(ObjectIdentifier("1.2.3.4.999"), b"\x05\x00"),
            critical=True,
        )
        .sign(root_key, hashes.SHA256())
    )
    return ca_key, cert


def _tao_chung_chi_leaf_tu_ky(
    hostname: str, private_key, now: datetime, sig_hash
) -> x509.Certificate:
    """Tạo chứng chỉ leaf tự ký (dùng cho trường hợp pin trực tiếp leaf)."""
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hostname)])
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(True, False, False, False, False, False, False, False, False),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False
        )
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(hostname)]), critical=False
        )
        .sign(private_key, sig_hash)
    )


# [HÀM QUAN TRỌNG - DEMO MÔ PHỎNG 16 KỊCH BẢN]
def chay_mo_phong_16_kich_ban() -> None:
    """
    [HÀM QUAN TRỌNG] Chạy mô phỏng 16 tình huống X.509 đối chiếu Oracle.

    - Bao gồm các tình huống cho cả 4 pha:
      chain_ok (CA lạ, NameConstraints, critical extension, SHA-224),
      time_ok (hết hạn, chưa hiệu lực, clock skew 0s vs 120s),
      name_ok (SAN exact, wildcard 1 cấp vs đa cấp, lệch hostname, IDN, thiếu SAN),
      usage_ok (sai EKU leaf, EKU CA trung gian, thiếu KeyUsage.digitalSignature).
    """
    now = datetime(2030, 1, 15, 12, 0, 0, tzinfo=timezone.utc)

    # 1. Tạo chuỗi PKI 3 tầng cơ bản: Root CA -> Intermediate CA -> Server leaf
    root_key = tao_cap_khoa("ecdsa-p256")
    root_cert = tao_chung_chi_ca(
        "HUIT Demo Root CA",
        root_key,
        not_before=now - timedelta(days=365),
        not_after=now + timedelta(days=3650),
        path_length=1,
    )

    inter_key = tao_cap_khoa("ecdsa-p256")
    inter_cert = tao_chung_chi_ca(
        "HUIT Demo Intermediate CA",
        inter_key,
        issuer_cert=root_cert,
        issuer_key=root_key,
        not_before=now - timedelta(days=180),
        not_after=now + timedelta(days=1825),
        path_length=0,
    )

    valid_leaf = tao_chung_chi_may_chu(
        "api.huit-demo.local",
        tao_cap_khoa("ecdsa-p256"),
        issuer_cert=inter_cert,
        issuer_key=inter_key,
        dns_names=["api.huit-demo.local", "*.svc.huit-demo.local"],
        ip_addresses=["127.0.0.1"],
        not_before=now - timedelta(days=10),
        not_after=now + timedelta(days=80),
    )

    base_validator = X509ServerValidator(
        ValidatorConfig(trust_store=(root_cert,), eval_time=now, clock_skew_seconds=0)
    )

    # 2. Các tình huống lỗi và tấn công giả lập
    rogue_key = tao_cap_khoa("ecdsa-p256")
    rogue_root = tao_chung_chi_ca(
        "Rogue Untrusted CA",
        rogue_key,
        not_before=now - timedelta(days=10),
        not_after=now + timedelta(days=365),
    )
    rogue_leaf = tao_chung_chi_may_chu(
        "api.huit-demo.local",
        tao_cap_khoa("ecdsa-p256"),
        issuer_cert=rogue_root,
        issuer_key=rogue_key,
        dns_names=["api.huit-demo.local"],
        not_before=now - timedelta(days=10),
        not_after=now + timedelta(days=80),
    )

    wrong_eku_leaf = tao_chung_chi_may_chu(
        "api.huit-demo.local",
        tao_cap_khoa("ecdsa-p256"),
        issuer_cert=inter_cert,
        issuer_key=inter_key,
        dns_names=["api.huit-demo.local"],
        not_before=now - timedelta(days=10),
        not_after=now + timedelta(days=80),
        eku_oids=[ExtendedKeyUsageOID.CLIENT_AUTH],
    )

    restricted_inter_key = tao_cap_khoa("ecdsa-p256")
    restricted_inter = tao_chung_chi_ca(
        "ClientAuth-Only Intermediate",
        restricted_inter_key,
        issuer_cert=root_cert,
        issuer_key=root_key,
        not_before=now - timedelta(days=10),
        not_after=now + timedelta(days=100),
        path_length=0,
        eku_oids=[ExtendedKeyUsageOID.CLIENT_AUTH],
    )
    inter_eku_leaf = tao_chung_chi_may_chu(
        "api.huit-demo.local",
        tao_cap_khoa("ecdsa-p256"),
        issuer_cert=restricted_inter,
        issuer_key=restricted_inter_key,
        dns_names=["api.huit-demo.local"],
        not_before=now - timedelta(days=1),
        not_after=now + timedelta(days=20),
    )

    near_future_leaf = tao_chung_chi_may_chu(
        "api.huit-demo.local",
        tao_cap_khoa("ecdsa-p256"),
        issuer_cert=inter_cert,
        issuer_key=inter_key,
        dns_names=["api.huit-demo.local"],
        not_before=now + timedelta(seconds=60),
        not_after=now + timedelta(days=80),
    )
    skew_0_validator = X509ServerValidator(
        ValidatorConfig((root_cert,), eval_time=now, clock_skew_seconds=0)
    )
    skew_120_validator = X509ServerValidator(
        ValidatorConfig((root_cert,), eval_time=now, clock_skew_seconds=120)
    )

    nc_key = tao_cap_khoa("ecdsa-p256")
    nc_inter = tao_chung_chi_ca(
        "Name Constrained Intermediate",
        nc_key,
        issuer_cert=root_cert,
        issuer_key=root_key,
        not_before=now - timedelta(days=10),
        not_after=now + timedelta(days=100),
        path_length=0,
        name_constraints=x509.NameConstraints(
            permitted_subtrees=[x509.DNSName("allowed.svc.huit-demo.local")],
            excluded_subtrees=None,
        ),
    )
    nc_leaf = tao_chung_chi_may_chu(
        "blocked.svc.huit-demo.local",
        tao_cap_khoa("ecdsa-p256"),
        issuer_cert=nc_inter,
        issuer_key=nc_key,
        dns_names=["blocked.svc.huit-demo.local"],
        not_before=now - timedelta(days=1),
        not_after=now + timedelta(days=20),
    )

    unk_key, unk_inter = _tao_ca_extension_critical_la(root_cert, root_key, now)
    unk_leaf = tao_chung_chi_may_chu(
        "api.huit-demo.local",
        tao_cap_khoa("ecdsa-p256"),
        issuer_cert=unk_inter,
        issuer_key=unk_key,
        dns_names=["api.huit-demo.local"],
        not_before=now - timedelta(days=1),
        not_after=now + timedelta(days=20),
    )

    idn_leaf = tao_chung_chi_may_chu(
        "xn--bcher-kva.demo.local",
        tao_cap_khoa("ecdsa-p256"),
        issuer_cert=inter_cert,
        issuer_key=inter_key,
        dns_names=["xn--bcher-kva.demo.local"],
        not_before=now - timedelta(days=1),
        not_after=now + timedelta(days=20),
    )

    no_san_leaf = tao_chung_chi_may_chu(
        "api.huit-demo.local",
        tao_cap_khoa("ecdsa-p256"),
        issuer_cert=inter_cert,
        issuer_key=inter_key,
        dns_names=[],
        include_san=False,
        not_before=now - timedelta(days=1),
        not_after=now + timedelta(days=20),
    )

    rsa_no_digsig_leaf = tao_chung_chi_may_chu(
        "api.huit-demo.local",
        rsa.generate_private_key(public_exponent=65537, key_size=2048),
        issuer_cert=inter_cert,
        issuer_key=inter_key,
        dns_names=["api.huit-demo.local"],
        digital_signature=False,
        not_before=now - timedelta(days=1),
        not_after=now + timedelta(days=20),
    )

    pinned_sha224_leaf = _tao_chung_chi_leaf_tu_ky(
        "pinned.huit-demo.local",
        tao_cap_khoa("ecdsa-p256"),
        now,
        hashes.SHA224(),
    )
    pinned_validator = X509ServerValidator(
        ValidatorConfig((pinned_sha224_leaf,), eval_time=now)
    )

    scenarios = [
        (
            "Valid chain + exact SAN",
            [valid_leaf, inter_cert],
            "api.huit-demo.local",
            base_validator,
            "ACCEPT",
        ),
        (
            "One-label wildcard SAN",
            [valid_leaf, inter_cert],
            "auth.svc.huit-demo.local",
            base_validator,
            "ACCEPT",
        ),
        (
            "Multi-level wildcard rejected",
            [valid_leaf, inter_cert],
            "a.b.svc.huit-demo.local",
            base_validator,
            "REJECT",
        ),
        (
            "Hostname mismatch",
            [valid_leaf, inter_cert],
            "evil.huit-demo.local",
            base_validator,
            "REJECT",
        ),
        (
            "Untrusted Root CA",
            [rogue_leaf, rogue_root],
            "api.huit-demo.local",
            base_validator,
            "REJECT",
        ),
        (
            "Wrong EKU: clientAuth only",
            [wrong_eku_leaf, inter_cert],
            "api.huit-demo.local",
            base_validator,
            "REJECT",
        ),
        (
            "Intermediate EKU excludes serverAuth",
            [inter_eku_leaf, restricted_inter],
            "api.huit-demo.local",
            base_validator,
            "REJECT",
        ),
        (
            "Expired server certificate",
            [valid_leaf, inter_cert],
            "api.huit-demo.local",
            X509ServerValidator(
                ValidatorConfig((root_cert,), eval_time=now + timedelta(days=100))
            ),
            "REJECT",
        ),
        (
            "Not-yet-valid; skew 0s",
            [near_future_leaf, inter_cert],
            "api.huit-demo.local",
            skew_0_validator,
            "REJECT",
        ),
        (
            "Not-yet-valid; skew 120s",
            [near_future_leaf, inter_cert],
            "api.huit-demo.local",
            skew_120_validator,
            "ACCEPT",
        ),
        (
            "Name Constraints violation",
            [nc_leaf, nc_inter],
            "blocked.svc.huit-demo.local",
            base_validator,
            "REJECT",
        ),
        (
            "Unsupported critical extension",
            [unk_leaf, unk_inter],
            "api.huit-demo.local",
            base_validator,
            "REJECT",
        ),
        (
            "IDN hostname normalization",
            [idn_leaf, inter_cert],
            "bücher.demo.local",
            base_validator,
            "ACCEPT",
        ),
        (
            "CN-only; SAN missing",
            [no_san_leaf, inter_cert],
            "api.huit-demo.local",
            base_validator,
            "REJECT",
        ),
        (
            "RSA keyEncipherment-only",
            [rsa_no_digsig_leaf, inter_cert],
            "api.huit-demo.local",
            base_validator,
            "REJECT",
        ),
        (
            "Pinned leaf with SHA-224",
            [pinned_sha224_leaf],
            "pinned.huit-demo.local",
            pinned_validator,
            "REJECT",
        ),
    ]

    print("=" * 118)
    print(
        f"{'KỊCH BẢN':<38} | {'KỲ VỌNG':<8} | {'THỰC TẾ':<8} | {'C/T/N/U':<7} | {'TRẠNG THÁI':<10} | MÃ LỖI CHÍNH"
    )
    print("=" * 118)

    passed = 0
    for name, chain, hostname, val, expected in scenarios:
        res = val.xac_minh_danh_tinh(chain, hostname)
        flags = "/".join(
            "1" if v else "0"
            for v in (res.chain_ok, res.time_ok, res.name_ok, res.usage_ok)
        )
        status = "PASS" if res.quyet_dinh == expected else "FAIL"
        if status == "PASS":
            passed += 1
        print(
            f"{name:<38} | {expected:<8} | {res.quyet_dinh:<8} | "
            f"{flags:<7} | {status:<10} | {res.primary_error.value}"
        )

    print("=" * 118)
    print(f"Kết quả demo: {passed}/{len(scenarios)} kịch bản khớp mong đợi.")
    print("\nMẫu JSON đầu ra (kịch bản sai EKU):")
    print(
        base_validator.xac_minh_danh_tinh(
            [wrong_eku_leaf, inter_cert], "api.huit-demo.local"
        ).xuat_chuoi_json()
    )

    if passed != len(scenarios):
        raise SystemExit(1)


if __name__ == "__main__":
    chay_mo_phong_16_kich_ban()
