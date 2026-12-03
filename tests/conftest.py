"""Fixture dùng chung tạo chuỗi PKI 3 tầng cho bộ kiểm thử.

[TÓM TẮT CẤU TRÚC HÀM]
- TestPKI.tao_leaf()             : Sinh chứng chỉ leaf mặc định phục vụ test.
- TestPKI.tao_bo_xac_minh()      : Khởi tạo X509ServerValidator theo cấu hình tùy biến.
- he_thong_pki() [FIXTURE]       : Fixture pytest tạo Root CA -> Intermediate CA -> Config.
- tao_ca_extension_critical_la() : Tạo CA gắn critical extension không được hỗ trợ.
- tao_ca_rang_buoc_ten_mien()    : Tạo CA có NameConstraints (permitted_subtrees).
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.x509.oid import NameOID, ObjectIdentifier

from simulation.pki_factory import (
    tao_cap_khoa,
    tao_chung_chi_ca,
    tao_chung_chi_may_chu,
)
from x509_validator.models import ValidatorConfig
from x509_validator.validator import X509ServerValidator


@dataclass
class TestPKI:
    now: datetime
    root_key: object
    root: x509.Certificate
    intermediate_key: object
    intermediate: x509.Certificate
    config: ValidatorConfig

    def tao_leaf(self, **kwargs) -> x509.Certificate:
        """Tạo chứng chỉ máy chủ (leaf) mặc định được ký bởi Intermediate CA."""
        defaults = {
            "common_name": "api.demo.local",
            "private_key": tao_cap_khoa("ecdsa-p256"),
            "issuer_cert": self.intermediate,
            "issuer_key": self.intermediate_key,
            "dns_names": ["api.demo.local"],
            "ip_addresses": ["192.0.2.10"],
            "not_before": self.now - timedelta(days=1),
            "not_after": self.now + timedelta(days=30),
        }
        defaults.update(kwargs)
        return tao_chung_chi_may_chu(**defaults)

    def tao_bo_xac_minh(self, **config_changes) -> X509ServerValidator:
        """Tạo thực thể X509ServerValidator với cấu hình mặc định hoặc ghi đè."""
        values = {
            "trust_store": (self.root,),
            "eval_time": self.now,
            "clock_skew_seconds": 0,
        }
        values.update(config_changes)
        return X509ServerValidator(ValidatorConfig(**values))


@pytest.fixture
def he_thong_pki() -> TestPKI:
    """Fixture pytest tạo hạ tầng PKI 3 tầng mẫu cố định tại mốc 2030-01-15T12:00:00Z."""
    now = datetime(2030, 1, 15, 12, 0, 0, tzinfo=timezone.utc)
    root_key = tao_cap_khoa("ecdsa-p256")
    root = tao_chung_chi_ca(
        "Test Root CA",
        root_key,
        not_before=now - timedelta(days=30),
        not_after=now + timedelta(days=365),
        path_length=1,
    )
    inter_key = tao_cap_khoa("ecdsa-p256")
    inter = tao_chung_chi_ca(
        "Test Intermediate CA",
        inter_key,
        issuer_cert=root,
        issuer_key=root_key,
        not_before=now - timedelta(days=20),
        not_after=now + timedelta(days=200),
        path_length=0,
    )
    config = ValidatorConfig((root,), eval_time=now)
    return TestPKI(now, root_key, root, inter_key, inter, config)


def tao_ca_extension_critical_la(he_thong_pki: TestPKI):
    """Tạo CA trung gian có gắn một UnrecognizedExtension với cờ critical=True."""
    ca_key = tao_cap_khoa("ecdsa-p256")
    subject = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, "Critical Extension CA")]
    )
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(he_thong_pki.root.subject)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(he_thong_pki.now - timedelta(days=10))
        .not_valid_after(he_thong_pki.now + timedelta(days=100))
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
            x509.AuthorityKeyIdentifier.from_issuer_public_key(
                he_thong_pki.root_key.public_key()
            ),
            critical=False,
        )
        .add_extension(
            x509.UnrecognizedExtension(ObjectIdentifier("1.2.3.4.999"), b"\x05\x00"),
            critical=True,
        )
        .sign(he_thong_pki.root_key, hashes.SHA256())
    )
    return ca_key, ca_cert


def tao_ca_rang_buoc_ten_mien(he_thong_pki: TestPKI):
    """Tạo CA trung gian có giới hạn NameConstraints chỉ cho phép *.allowed.demo.local."""
    ca_key = tao_cap_khoa("ecdsa-p256")
    constraints = x509.NameConstraints(
        permitted_subtrees=[x509.DNSName("allowed.demo.local")],
        excluded_subtrees=None,
    )
    ca_cert = tao_chung_chi_ca(
        "Name Constrained Intermediate",
        ca_key,
        issuer_cert=he_thong_pki.root,
        issuer_key=he_thong_pki.root_key,
        not_before=he_thong_pki.now - timedelta(days=10),
        not_after=he_thong_pki.now + timedelta(days=100),
        path_length=0,
        name_constraints=constraints,
    )
    return ca_key, ca_cert
