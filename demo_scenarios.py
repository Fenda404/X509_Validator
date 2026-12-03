"""Mo phong 16 tinh huong ket noi client-server de kiem chung bo Validator."""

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

from simulation.pki_factory import create_ca_cert, create_server_cert, generate_key
from x509_validator import ValidatorConfig, X509ServerValidator


def _make_unknown_critical_ca(
    root_cert: x509.Certificate, root_key, now: datetime
) -> tuple[object, x509.Certificate]:
    """Tao CA trung gian co critical extension la de kiem tra OpenSSL tu choi."""
    ca_key = generate_key("ecdsa-p256")
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Unknown Critical CA")])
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
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(root_key.public_key()), critical=False)
        .add_extension(x509.UnrecognizedExtension(ObjectIdentifier("1.2.3.4.999"), b"\x05\x00"), critical=True)
        .sign(root_key, hashes.SHA256())
    )
    return ca_key, cert


def _make_self_signed_leaf(
    hostname: str, private_key, now: datetime, sig_hash
) -> x509.Certificate:
    """Tao chung chi leaf tu ky (dung cho truong hop pin truc tiep leaf)."""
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
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(hostname)]), critical=False)
        .sign(private_key, sig_hash)
    )


def run_demo() -> None:
    now = datetime(2030, 1, 15, 12, 0, 0, tzinfo=timezone.utc)

    # 1. Tao chuoi PKI 3 tang co ban: Root CA -> Intermediate CA -> Server leaf
    root_key = generate_key("ecdsa-p256")
    root_cert = create_ca_cert(
        "HUIT Demo Root CA",
        root_key,
        not_before=now - timedelta(days=365),
        not_after=now + timedelta(days=3650),
        path_length=1,
    )

    inter_key = generate_key("ecdsa-p256")
    inter_cert = create_ca_cert(
        "HUIT Demo Intermediate CA",
        inter_key,
        issuer_cert=root_cert,
        issuer_key=root_key,
        not_before=now - timedelta(days=180),
        not_after=now + timedelta(days=1825),
        path_length=0,
    )

    valid_leaf = create_server_cert(
        "api.huit-demo.local",
        generate_key("ecdsa-p256"),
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

    # 2. Cac tinh huong loi va tan cong gia lap
    rogue_key = generate_key("ecdsa-p256")
    rogue_root = create_ca_cert(
        "Rogue Untrusted CA",
        rogue_key,
        not_before=now - timedelta(days=10),
        not_after=now + timedelta(days=365),
    )
    rogue_leaf = create_server_cert(
        "api.huit-demo.local",
        generate_key("ecdsa-p256"),
        issuer_cert=rogue_root,
        issuer_key=rogue_key,
        dns_names=["api.huit-demo.local"],
        not_before=now - timedelta(days=10),
        not_after=now + timedelta(days=80),
    )

    wrong_eku_leaf = create_server_cert(
        "api.huit-demo.local",
        generate_key("ecdsa-p256"),
        issuer_cert=inter_cert,
        issuer_key=inter_key,
        dns_names=["api.huit-demo.local"],
        not_before=now - timedelta(days=10),
        not_after=now + timedelta(days=80),
        eku_oids=[ExtendedKeyUsageOID.CLIENT_AUTH],
    )

    restricted_inter_key = generate_key("ecdsa-p256")
    restricted_inter = create_ca_cert(
        "ClientAuth-Only Intermediate",
        restricted_inter_key,
        issuer_cert=root_cert,
        issuer_key=root_key,
        not_before=now - timedelta(days=10),
        not_after=now + timedelta(days=100),
        path_length=0,
        eku_oids=[ExtendedKeyUsageOID.CLIENT_AUTH],
    )
    inter_eku_leaf = create_server_cert(
        "api.huit-demo.local",
        generate_key("ecdsa-p256"),
        issuer_cert=restricted_inter,
        issuer_key=restricted_inter_key,
        dns_names=["api.huit-demo.local"],
        not_before=now - timedelta(days=1),
        not_after=now + timedelta(days=20),
    )

    near_future_leaf = create_server_cert(
        "api.huit-demo.local",
        generate_key("ecdsa-p256"),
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

    nc_key = generate_key("ecdsa-p256")
    nc_inter = create_ca_cert(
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
    nc_leaf = create_server_cert(
        "blocked.svc.huit-demo.local",
        generate_key("ecdsa-p256"),
        issuer_cert=nc_inter,
        issuer_key=nc_key,
        dns_names=["blocked.svc.huit-demo.local"],
        not_before=now - timedelta(days=1),
        not_after=now + timedelta(days=20),
    )

    unk_key, unk_inter = _make_unknown_critical_ca(root_cert, root_key, now)
    unk_leaf = create_server_cert(
        "api.huit-demo.local",
        generate_key("ecdsa-p256"),
        issuer_cert=unk_inter,
        issuer_key=unk_key,
        dns_names=["api.huit-demo.local"],
        not_before=now - timedelta(days=1),
        not_after=now + timedelta(days=20),
    )

    idn_leaf = create_server_cert(
        "xn--bcher-kva.demo.local",
        generate_key("ecdsa-p256"),
        issuer_cert=inter_cert,
        issuer_key=inter_key,
        dns_names=["xn--bcher-kva.demo.local"],
        not_before=now - timedelta(days=1),
        not_after=now + timedelta(days=20),
    )

    no_san_leaf = create_server_cert(
        "api.huit-demo.local",
        generate_key("ecdsa-p256"),
        issuer_cert=inter_cert,
        issuer_key=inter_key,
        dns_names=[],
        include_san=False,
        not_before=now - timedelta(days=1),
        not_after=now + timedelta(days=20),
    )

    rsa_no_digsig_leaf = create_server_cert(
        "api.huit-demo.local",
        rsa.generate_private_key(public_exponent=65537, key_size=2048),
        issuer_cert=inter_cert,
        issuer_key=inter_key,
        dns_names=["api.huit-demo.local"],
        digital_signature=False,
        not_before=now - timedelta(days=1),
        not_after=now + timedelta(days=20),
    )

    pinned_sha224_leaf = _make_self_signed_leaf(
        "pinned.huit-demo.local",
        generate_key("ecdsa-p256"),
        now,
        hashes.SHA224(),
    )
    pinned_validator = X509ServerValidator(
        ValidatorConfig((pinned_sha224_leaf,), eval_time=now)
    )

    scenarios = [
        ("Valid chain + exact SAN", [valid_leaf, inter_cert], "api.huit-demo.local", base_validator, "ACCEPT"),
        ("One-label wildcard SAN", [valid_leaf, inter_cert], "auth.svc.huit-demo.local", base_validator, "ACCEPT"),
        ("Multi-level wildcard rejected", [valid_leaf, inter_cert], "a.b.svc.huit-demo.local", base_validator, "REJECT"),
        ("Hostname mismatch", [valid_leaf, inter_cert], "evil.huit-demo.local", base_validator, "REJECT"),
        ("Untrusted Root CA", [rogue_leaf, rogue_root], "api.huit-demo.local", base_validator, "REJECT"),
        ("Wrong EKU: clientAuth only", [wrong_eku_leaf, inter_cert], "api.huit-demo.local", base_validator, "REJECT"),
        ("Intermediate EKU excludes serverAuth", [inter_eku_leaf, restricted_inter], "api.huit-demo.local", base_validator, "REJECT"),
        (
            "Expired server certificate",
            [valid_leaf, inter_cert],
            "api.huit-demo.local",
            X509ServerValidator(ValidatorConfig((root_cert,), eval_time=now + timedelta(days=100))),
            "REJECT",
        ),
        ("Not-yet-valid; skew 0s", [near_future_leaf, inter_cert], "api.huit-demo.local", skew_0_validator, "REJECT"),
        ("Not-yet-valid; skew 120s", [near_future_leaf, inter_cert], "api.huit-demo.local", skew_120_validator, "ACCEPT"),
        ("Name Constraints violation", [nc_leaf, nc_inter], "blocked.svc.huit-demo.local", base_validator, "REJECT"),
        ("Unsupported critical extension", [unk_leaf, unk_inter], "api.huit-demo.local", base_validator, "REJECT"),
        ("IDN hostname normalization", [idn_leaf, inter_cert], "bücher.demo.local", base_validator, "ACCEPT"),
        ("CN-only; SAN missing", [no_san_leaf, inter_cert], "api.huit-demo.local", base_validator, "REJECT"),
        ("RSA keyEncipherment-only", [rsa_no_digsig_leaf, inter_cert], "api.huit-demo.local", base_validator, "REJECT"),
        ("Pinned leaf with SHA-224", [pinned_sha224_leaf], "pinned.huit-demo.local", pinned_validator, "REJECT"),
    ]

    print("=" * 118)
    print(f"{'SCENARIO':<38} | {'EXPECTED':<8} | {'ACTUAL':<8} | {'C/T/N/U':<7} | {'STATUS':<6} | PRIMARY ERROR")
    print("=" * 118)

    passed = 0
    for name, chain, hostname, val, expected in scenarios:
        res = val.validate(chain, hostname)
        flags = "/".join(
            "1" if v else "0"
            for v in (res.chain_ok, res.time_ok, res.name_ok, res.usage_ok)
        )
        status = "PASS" if res.decision == expected else "FAIL"
        if status == "PASS":
            passed += 1
        print(
            f"{name:<38} | {expected:<8} | {res.decision:<8} | "
            f"{flags:<7} | {status:<6} | {res.primary_error.value}"
        )

    print("=" * 118)
    print(f"Ket qua demo: {passed}/{len(scenarios)} kich ban khop mong doi.")
    print("\nMau JSON dau ra (kich ban sai EKU):")
    print(base_validator.validate([wrong_eku_leaf, inter_cert], "api.huit-demo.local").to_json())

    if passed != len(scenarios):
        raise SystemExit(1)


if __name__ == "__main__":
    run_demo()
