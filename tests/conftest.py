"""Fixture dung chung tao chuoi PKI 3 tang cho bo kiem thu."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.x509.oid import NameOID, ObjectIdentifier

from simulation.pki_factory import create_ca_cert, create_server_cert, generate_key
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

    def leaf(self, **kwargs) -> x509.Certificate:
        defaults = {
            "common_name": "api.demo.local",
            "private_key": generate_key("ecdsa-p256"),
            "issuer_cert": self.intermediate,
            "issuer_key": self.intermediate_key,
            "dns_names": ["api.demo.local"],
            "ip_addresses": ["192.0.2.10"],
            "not_before": self.now - timedelta(days=1),
            "not_after": self.now + timedelta(days=30),
        }
        defaults.update(kwargs)
        return create_server_cert(**defaults)

    def validator(self, **config_changes) -> X509ServerValidator:
        values = {
            "trust_store": (self.root,),
            "eval_time": self.now,
            "clock_skew_seconds": 0,
        }
        values.update(config_changes)
        return X509ServerValidator(ValidatorConfig(**values))


@pytest.fixture
def pki() -> TestPKI:
    now = datetime(2030, 1, 15, 12, 0, 0, tzinfo=timezone.utc)
    root_key = generate_key("ecdsa-p256")
    root = create_ca_cert(
        "Test Root CA",
        root_key,
        not_before=now - timedelta(days=30),
        not_after=now + timedelta(days=365),
        path_length=1,
    )
    inter_key = generate_key("ecdsa-p256")
    inter = create_ca_cert(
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


def make_unknown_critical_ca(pki: TestPKI):
    ca_key = generate_key("ecdsa-p256")
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Critical Extension CA")])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(pki.root.subject)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(pki.now - timedelta(days=10))
        .not_valid_after(pki.now + timedelta(days=100))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(True, False, False, False, False, True, True, False, False),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(pki.root_key.public_key()), critical=False)
        .add_extension(x509.UnrecognizedExtension(ObjectIdentifier("1.2.3.4.999"), b"\x05\x00"), critical=True)
        .sign(pki.root_key, hashes.SHA256())
    )
    return ca_key, ca_cert


def make_name_constrained_ca(pki: TestPKI):
    ca_key = generate_key("ecdsa-p256")
    constraints = x509.NameConstraints(
        permitted_subtrees=[x509.DNSName("allowed.demo.local")],
        excluded_subtrees=None,
    )
    ca_cert = create_ca_cert(
        "Name Constrained Intermediate",
        ca_key,
        issuer_cert=pki.root,
        issuer_key=pki.root_key,
        not_before=pki.now - timedelta(days=10),
        not_after=pki.now + timedelta(days=100),
        path_length=0,
        name_constraints=constraints,
    )
    return ca_key, ca_cert
