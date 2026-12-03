"""Kiem thu pha 1 (chain_ok): duong dan PKIX, rang buoc CA va thuat toan."""

from datetime import timedelta
from types import SimpleNamespace

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from conftest import make_name_constrained_ca, make_unknown_critical_ca
from simulation.pki_factory import create_ca_cert, create_server_cert, generate_key
from x509_validator.checks import _check_algorithm_strength, check_chain
from x509_validator.models import ErrorCode, ValidatorConfig
from x509_validator.validator import X509ServerValidator


def test_valid_3tier_chain(pki):
    leaf = pki.leaf()
    detail, path = check_chain([leaf, pki.intermediate], pki.config)
    assert detail.ok
    assert len(path) == 3
    assert path[0].fingerprint(hashes.SHA256()) == leaf.fingerprint(hashes.SHA256())
    assert path[-1].fingerprint(hashes.SHA256()) == pki.root.fingerprint(hashes.SHA256())


def test_untrusted_root_rejected(pki):
    rogue_key = generate_key("ecdsa-p256")
    rogue_root = create_ca_cert(
        "Rogue Root", rogue_key,
        not_before=pki.now - timedelta(days=1), not_after=pki.now + timedelta(days=100),
    )
    rogue_inter_key = generate_key("ecdsa-p256")
    rogue_inter = create_ca_cert(
        "Rogue Intermediate", rogue_inter_key, rogue_root, rogue_key,
        not_before=pki.now - timedelta(days=1), not_after=pki.now + timedelta(days=100),
        path_length=0,
    )
    leaf = create_server_cert(
        "api.demo.local", generate_key(), rogue_inter, rogue_inter_key,
        dns_names=["api.demo.local"],
        not_before=pki.now - timedelta(days=1), not_after=pki.now + timedelta(days=10),
    )
    detail, _ = check_chain([leaf, rogue_inter, rogue_root], pki.config)
    assert not detail.ok
    assert detail.error_codes[0] == ErrorCode.ERR_UNTRUSTED_ROOT


def test_missing_intermediate_rejected(pki):
    leaf = pki.leaf()
    detail, _ = check_chain([leaf], pki.config)
    assert not detail.ok
    assert detail.error_codes[0] == ErrorCode.ERR_CHAIN_INCOMPLETE


def test_wrong_leaf_signature_rejected(pki):
    rogue_signer = generate_key("ecdsa-p256")
    leaf = create_server_cert(
        "api.demo.local", generate_key(), pki.intermediate, rogue_signer,
        dns_names=["api.demo.local"],
        not_before=pki.now - timedelta(days=1), not_after=pki.now + timedelta(days=10),
    )
    detail, _ = check_chain([leaf, pki.intermediate], pki.config)
    assert not detail.ok
    assert detail.error_codes[0] == ErrorCode.ERR_INVALID_SIGNATURE


def test_unknown_critical_extension_rejected(pki):
    ca_key, ca_cert = make_unknown_critical_ca(pki)
    leaf = create_server_cert(
        "api.demo.local", generate_key(), ca_cert, ca_key,
        dns_names=["api.demo.local"],
        not_before=pki.now - timedelta(days=1), not_after=pki.now + timedelta(days=10),
    )
    detail, _ = check_chain([leaf, ca_cert], pki.config)
    assert not detail.ok
    assert ErrorCode.ERR_UNSUPPORTED_CRITICAL_EXTENSION in detail.error_codes


def test_name_constraints_blocked(pki):
    ca_key, ca_cert = make_name_constrained_ca(pki)
    leaf = create_server_cert(
        "blocked.demo.local", generate_key(), ca_cert, ca_key,
        dns_names=["blocked.demo.local"],
        not_before=pki.now - timedelta(days=1), not_after=pki.now + timedelta(days=10),
    )
    detail, _ = check_chain([leaf, ca_cert], pki.config)
    assert not detail.ok
    assert ErrorCode.ERR_NAME_CONSTRAINT_VIOLATION in detail.error_codes


def test_name_constraints_allowed(pki):
    ca_key, ca_cert = make_name_constrained_ca(pki)
    leaf = create_server_cert(
        "api.allowed.demo.local", generate_key(), ca_cert, ca_key,
        dns_names=["api.allowed.demo.local"],
        not_before=pki.now - timedelta(days=1), not_after=pki.now + timedelta(days=10),
    )
    detail, _ = check_chain([leaf, ca_cert], pki.config)
    assert detail.ok


def test_path_length_exceeded(pki):
    root_key = generate_key("ecdsa-p256")
    root_zero = create_ca_cert(
        "Root pathLen 0", root_key,
        not_before=pki.now - timedelta(days=30), not_after=pki.now + timedelta(days=365),
        path_length=0,
    )
    inter_key = generate_key("ecdsa-p256")
    inter = create_ca_cert(
        "Sub CA under pathLen 0", inter_key, root_zero, root_key,
        not_before=pki.now - timedelta(days=10), not_after=pki.now + timedelta(days=100),
        path_length=0,
    )
    leaf = create_server_cert(
        "api.demo.local", generate_key(), inter, inter_key,
        dns_names=["api.demo.local"],
        not_before=pki.now - timedelta(days=1), not_after=pki.now + timedelta(days=10),
    )
    detail, _ = check_chain([leaf, inter], ValidatorConfig((root_zero,), eval_time=pki.now))
    assert not detail.ok
    assert ErrorCode.ERR_PATH_LEN_EXCEEDED in detail.error_codes


def test_ca_missing_key_cert_sign(pki):
    ca_key = generate_key("ecdsa-p256")
    bad_inter = create_ca_cert(
        "CA without keyCertSign", ca_key, pki.root, pki.root_key,
        not_before=pki.now - timedelta(days=10), not_after=pki.now + timedelta(days=100),
        path_length=0, key_cert_sign=False,
    )
    leaf = create_server_cert(
        "api.demo.local", generate_key(), bad_inter, ca_key,
        dns_names=["api.demo.local"],
        not_before=pki.now - timedelta(days=1), not_after=pki.now + timedelta(days=10),
    )
    detail, _ = check_chain([leaf, bad_inter], pki.config)
    assert not detail.ok
    assert ErrorCode.ERR_CA_MISSING_KEY_CERT_SIGN in detail.error_codes


def test_weak_sha1_hash_policy(pki):
    class MockSha1Cert:
        subject = type("Subject", (), {"rfc4514_string": lambda self: "CN=SHA1 Test"})()
        signature_hash_algorithm = SimpleNamespace(name="sha1")

        def public_key(self):
            return generate_key("ecdsa-p256").public_key()

    msg = _check_algorithm_strength(MockSha1Cert(), pki.config)
    assert msg is not None
    assert "sha1" in msg.lower()


def test_rsa_1024_rejected(pki):
    weak_key = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    leaf = pki.leaf(private_key=weak_key)
    detail, _ = check_chain([leaf, pki.intermediate], pki.config)
    assert not detail.ok
    assert ErrorCode.ERR_WEAK_ALGORITHM in detail.error_codes


def test_pinned_leaf_still_checked_for_weak_hash(pki):
    leaf_key = generate_key("ecdsa-p256")
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "api.demo.local")])
    leaf = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(pki.now - timedelta(days=1))
        .not_valid_after(pki.now + timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(True, False, False, False, False, False, False, False, False),
            critical=True,
        )
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("api.demo.local")]), critical=False)
        .sign(leaf_key, hashes.SHA224())
    )
    pinned_cfg = ValidatorConfig((leaf,), eval_time=pki.now)
    detail, verified_path = check_chain([leaf], pinned_cfg)
    assert len(verified_path) == 1
    assert not detail.ok
    assert ErrorCode.ERR_WEAK_ALGORITHM in detail.error_codes


def test_unrelated_root_does_not_misclassify_ca_error(pki):
    bad_inter_key = generate_key("ecdsa-p256")
    bad_inter = create_ca_cert(
        "Intermediate CA=false", bad_inter_key, pki.root, pki.root_key,
        not_before=pki.now - timedelta(days=5), not_after=pki.now + timedelta(days=50),
        path_length=None, is_ca=False, key_cert_sign=True,
    )
    leaf = create_server_cert(
        "api.demo.local", generate_key(), bad_inter, bad_inter_key,
        dns_names=["api.demo.local"],
        not_before=pki.now - timedelta(days=1), not_after=pki.now + timedelta(days=10),
    )

    other_root_key = generate_key("ecdsa-p256")
    other_root = create_ca_cert(
        "Unrelated Root no keyCertSign", other_root_key,
        not_before=pki.now - timedelta(days=30), not_after=pki.now + timedelta(days=365),
        path_length=1, key_cert_sign=False,
    )
    cfg = ValidatorConfig((pki.root, other_root), eval_time=pki.now)

    detail, _ = check_chain([leaf, bad_inter], cfg)
    assert not detail.ok
    assert ErrorCode.ERR_INVALID_CA in detail.error_codes
    assert ErrorCode.ERR_CA_MISSING_KEY_CERT_SIGN not in detail.error_codes
    assert any("Intermediate CA=false" in m for m in detail.messages)


def test_intermediate_missing_basic_constraints(pki):
    inter_key = generate_key("ecdsa-p256")
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "No BasicConstraints CA")])
    inter = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(pki.root.subject)
        .public_key(inter_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(pki.now - timedelta(days=5))
        .not_valid_after(pki.now + timedelta(days=50))
        .add_extension(
            x509.KeyUsage(True, False, False, False, False, True, True, False, False),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(inter_key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(pki.root_key.public_key()), critical=False)
        .sign(pki.root_key, hashes.SHA256())
    )
    leaf = create_server_cert(
        "api.demo.local", generate_key(), inter, inter_key,
        dns_names=["api.demo.local"],
        not_before=pki.now - timedelta(days=1), not_after=pki.now + timedelta(days=10),
    )

    detail, _ = check_chain([leaf, inter], pki.config)
    assert not detail.ok
    assert ErrorCode.ERR_MISSING_BASIC_CONSTRAINTS_CA in detail.error_codes


def test_rsa_2048_leaf_accepted(pki):
    leaf = pki.leaf(private_key=generate_key("rsa-2048"))
    detail, path = check_chain([leaf, pki.intermediate], pki.config)
    assert detail.ok
    assert len(path) == 3


def test_ed25519_leaf_accepted(pki):
    leaf = pki.leaf(private_key=generate_key("ed25519"))
    detail, path = check_chain([leaf, pki.intermediate], pki.config)
    assert detail.ok
    assert len(path) == 3


def test_sha224_leaf_rejected(pki):
    leaf = pki.leaf(hash_algorithm=hashes.SHA224())
    detail, _ = check_chain([leaf, pki.intermediate], pki.config)
    assert not detail.ok
    assert ErrorCode.ERR_WEAK_ALGORITHM in detail.error_codes


def test_bit_flip_in_signature_rejected(pki):
    leaf = pki.leaf()
    der = bytearray(leaf.public_bytes(Encoding.DER))
    offset = der.find(leaf.signature)
    assert offset >= 0

    der[offset] ^= 0x01
    tampered = x509.load_der_x509_certificate(bytes(der))

    detail, _ = check_chain([tampered, pki.intermediate], pki.config)
    assert not detail.ok
    assert ErrorCode.ERR_INVALID_SIGNATURE in detail.error_codes


def test_untrusted_self_signed_leaf_rejected(pki):
    key = generate_key("ecdsa-p256")
    self_signed = create_ca_cert(
        "Untrusted Self-Signed Leaf", key,
        not_before=pki.now - timedelta(days=1), not_after=pki.now + timedelta(days=10),
        path_length=None, is_ca=False, key_cert_sign=False,
    )
    detail, path = check_chain([self_signed], pki.config)
    assert not detail.ok
    assert not path
    assert ErrorCode.ERR_UNTRUSTED_ROOT in detail.error_codes


def test_rsa_2048_full_chain(pki):
    root_k = generate_key("rsa-2048")
    root = create_ca_cert(
        "RSA Root", root_k,
        not_before=pki.now - timedelta(days=30), not_after=pki.now + timedelta(days=365),
        path_length=1,
    )
    inter_k = generate_key("rsa-2048")
    inter = create_ca_cert(
        "RSA Intermediate", inter_k, root, root_k,
        not_before=pki.now - timedelta(days=20), not_after=pki.now + timedelta(days=200),
        path_length=0,
    )
    leaf = create_server_cert(
        "api.demo.local", generate_key("rsa-2048"), inter, inter_k,
        dns_names=["api.demo.local"],
        not_before=pki.now - timedelta(days=1), not_after=pki.now + timedelta(days=30),
    )
    cfg = ValidatorConfig((root,), eval_time=pki.now)
    res = X509ServerValidator(cfg).validate([leaf, inter], "api.demo.local")
    assert res.accept
    assert len(check_chain([leaf, inter], cfg)[1]) == 3


def test_ed25519_full_chain(pki):
    root_k = generate_key("ed25519")
    root = create_ca_cert(
        "Ed25519 Root", root_k,
        not_before=pki.now - timedelta(days=30), not_after=pki.now + timedelta(days=365),
        path_length=1,
    )
    inter_k = generate_key("ed25519")
    inter = create_ca_cert(
        "Ed25519 Intermediate", inter_k, root, root_k,
        not_before=pki.now - timedelta(days=20), not_after=pki.now + timedelta(days=200),
        path_length=0,
    )
    leaf = create_server_cert(
        "api.demo.local", generate_key("ed25519"), inter, inter_k,
        dns_names=["api.demo.local"],
        not_before=pki.now - timedelta(days=1), not_after=pki.now + timedelta(days=30),
    )
    cfg = ValidatorConfig((root,), eval_time=pki.now)
    res = X509ServerValidator(cfg).validate([leaf, inter], "api.demo.local")
    assert res.accept
    assert len(check_chain([leaf, inter], cfg)[1]) == 3
