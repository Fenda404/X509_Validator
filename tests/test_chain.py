"""Kiểm thử Pha 1 (chain_ok): đường dẫn PKIX, ràng buộc CA và thuật toán mật mã."""

from datetime import timedelta
from types import SimpleNamespace

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from conftest import tao_ca_extension_critical_la, tao_ca_rang_buoc_ten_mien
from simulation.pki_factory import (
    tao_cap_khoa,
    tao_chung_chi_ca,
    tao_chung_chi_may_chu,
)
from x509_validator.checks import kiem_tra_chuoi_chung_chi, kiem_tra_do_manh_thuat_toan
from x509_validator.models import ErrorCode, ValidatorConfig
from x509_validator.validator import X509ServerValidator


def test_chuoi_3_tang_hop_le(he_thong_pki):
    leaf = he_thong_pki.tao_leaf()
    detail, path = kiem_tra_chuoi_chung_chi(
        [leaf, he_thong_pki.intermediate], he_thong_pki.config
    )
    assert detail.ok
    assert len(path) == 3
    assert path[0].fingerprint(hashes.SHA256()) == leaf.fingerprint(hashes.SHA256())
    assert path[-1].fingerprint(hashes.SHA256()) == he_thong_pki.root.fingerprint(
        hashes.SHA256()
    )


def test_tu_choi_root_ca_khong_tin_cay(he_thong_pki):
    rogue_key = tao_cap_khoa("ecdsa-p256")
    rogue_root = tao_chung_chi_ca(
        "Rogue Root",
        rogue_key,
        not_before=he_thong_pki.now - timedelta(days=1),
        not_after=he_thong_pki.now + timedelta(days=100),
    )
    rogue_inter_key = tao_cap_khoa("ecdsa-p256")
    rogue_inter = tao_chung_chi_ca(
        "Rogue Intermediate",
        rogue_inter_key,
        rogue_root,
        rogue_key,
        not_before=he_thong_pki.now - timedelta(days=1),
        not_after=he_thong_pki.now + timedelta(days=100),
        path_length=0,
    )
    leaf = tao_chung_chi_may_chu(
        "api.demo.local",
        tao_cap_khoa(),
        rogue_inter,
        rogue_inter_key,
        dns_names=["api.demo.local"],
        not_before=he_thong_pki.now - timedelta(days=1),
        not_after=he_thong_pki.now + timedelta(days=10),
    )
    detail, _ = kiem_tra_chuoi_chung_chi(
        [leaf, rogue_inter, rogue_root], he_thong_pki.config
    )
    assert not detail.ok
    assert detail.error_codes[0] == ErrorCode.ERR_UNTRUSTED_ROOT


def test_tu_choi_thieu_ca_trung_gian(he_thong_pki):
    leaf = he_thong_pki.tao_leaf()
    detail, _ = kiem_tra_chuoi_chung_chi([leaf], he_thong_pki.config)
    assert not detail.ok
    assert detail.error_codes[0] == ErrorCode.ERR_CHAIN_INCOMPLETE


def test_tu_choi_sai_chu_ky_leaf(he_thong_pki):
    rogue_signer = tao_cap_khoa("ecdsa-p256")
    leaf = tao_chung_chi_may_chu(
        "api.demo.local",
        tao_cap_khoa(),
        he_thong_pki.intermediate,
        rogue_signer,
        dns_names=["api.demo.local"],
        not_before=he_thong_pki.now - timedelta(days=1),
        not_after=he_thong_pki.now + timedelta(days=10),
    )
    detail, _ = kiem_tra_chuoi_chung_chi(
        [leaf, he_thong_pki.intermediate], he_thong_pki.config
    )
    assert not detail.ok
    assert detail.error_codes[0] == ErrorCode.ERR_INVALID_SIGNATURE


def test_tu_choi_critical_extension_la(he_thong_pki):
    ca_key, ca_cert = tao_ca_extension_critical_la(he_thong_pki)
    leaf = tao_chung_chi_may_chu(
        "api.demo.local",
        tao_cap_khoa(),
        ca_cert,
        ca_key,
        dns_names=["api.demo.local"],
        not_before=he_thong_pki.now - timedelta(days=1),
        not_after=he_thong_pki.now + timedelta(days=10),
    )
    detail, _ = kiem_tra_chuoi_chung_chi([leaf, ca_cert], he_thong_pki.config)
    assert not detail.ok
    assert ErrorCode.ERR_UNSUPPORTED_CRITICAL_EXTENSION in detail.error_codes


def test_chan_vi_pham_name_constraints(he_thong_pki):
    ca_key, ca_cert = tao_ca_rang_buoc_ten_mien(he_thong_pki)
    leaf = tao_chung_chi_may_chu(
        "blocked.demo.local",
        tao_cap_khoa(),
        ca_cert,
        ca_key,
        dns_names=["blocked.demo.local"],
        not_before=he_thong_pki.now - timedelta(days=1),
        not_after=he_thong_pki.now + timedelta(days=10),
    )
    detail, _ = kiem_tra_chuoi_chung_chi([leaf, ca_cert], he_thong_pki.config)
    assert not detail.ok
    assert ErrorCode.ERR_NAME_CONSTRAINT_VIOLATION in detail.error_codes


def test_chap_nhan_thoa_man_name_constraints(he_thong_pki):
    ca_key, ca_cert = tao_ca_rang_buoc_ten_mien(he_thong_pki)
    leaf = tao_chung_chi_may_chu(
        "api.allowed.demo.local",
        tao_cap_khoa(),
        ca_cert,
        ca_key,
        dns_names=["api.allowed.demo.local"],
        not_before=he_thong_pki.now - timedelta(days=1),
        not_after=he_thong_pki.now + timedelta(days=10),
    )
    detail, _ = kiem_tra_chuoi_chung_chi([leaf, ca_cert], he_thong_pki.config)
    assert detail.ok


def test_tu_choi_vuot_qua_gioi_han_path_length(he_thong_pki):
    root_key = tao_cap_khoa("ecdsa-p256")
    root_zero = tao_chung_chi_ca(
        "Root pathLen 0",
        root_key,
        not_before=he_thong_pki.now - timedelta(days=30),
        not_after=he_thong_pki.now + timedelta(days=365),
        path_length=0,
    )
    inter_key = tao_cap_khoa("ecdsa-p256")
    inter = tao_chung_chi_ca(
        "Sub CA under pathLen 0",
        inter_key,
        root_zero,
        root_key,
        not_before=he_thong_pki.now - timedelta(days=10),
        not_after=he_thong_pki.now + timedelta(days=100),
        path_length=0,
    )
    leaf = tao_chung_chi_may_chu(
        "api.demo.local",
        tao_cap_khoa(),
        inter,
        inter_key,
        dns_names=["api.demo.local"],
        not_before=he_thong_pki.now - timedelta(days=1),
        not_after=he_thong_pki.now + timedelta(days=10),
    )
    detail, _ = kiem_tra_chuoi_chung_chi(
        [leaf, inter], ValidatorConfig((root_zero,), eval_time=he_thong_pki.now)
    )
    assert not detail.ok
    assert ErrorCode.ERR_PATH_LEN_EXCEEDED in detail.error_codes


def test_tu_choi_ca_thieu_key_cert_sign(he_thong_pki):
    ca_key = tao_cap_khoa("ecdsa-p256")
    bad_inter = tao_chung_chi_ca(
        "CA without keyCertSign",
        ca_key,
        he_thong_pki.root,
        he_thong_pki.root_key,
        not_before=he_thong_pki.now - timedelta(days=10),
        not_after=he_thong_pki.now + timedelta(days=100),
        path_length=0,
        key_cert_sign=False,
    )
    leaf = tao_chung_chi_may_chu(
        "api.demo.local",
        tao_cap_khoa(),
        bad_inter,
        ca_key,
        dns_names=["api.demo.local"],
        not_before=he_thong_pki.now - timedelta(days=1),
        not_after=he_thong_pki.now + timedelta(days=10),
    )
    detail, _ = kiem_tra_chuoi_chung_chi([leaf, bad_inter], he_thong_pki.config)
    assert not detail.ok
    assert ErrorCode.ERR_CA_MISSING_KEY_CERT_SIGN in detail.error_codes


def test_tu_choi_ham_bam_sha1_yeu(he_thong_pki):
    class MockSha1Cert:
        subject = type("Subject", (), {"rfc4514_string": lambda self: "CN=SHA1 Test"})()
        signature_hash_algorithm = SimpleNamespace(name="sha1")

        def public_key(self):
            return tao_cap_khoa("ecdsa-p256").public_key()

    msg = kiem_tra_do_manh_thuat_toan(MockSha1Cert(), he_thong_pki.config)
    assert msg is not None
    assert "sha1" in msg.lower()


def test_tu_choi_khoa_rsa_1024_bit(he_thong_pki):
    weak_key = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    leaf = he_thong_pki.tao_leaf(private_key=weak_key)
    detail, _ = kiem_tra_chuoi_chung_chi(
        [leaf, he_thong_pki.intermediate], he_thong_pki.config
    )
    assert not detail.ok
    assert ErrorCode.ERR_WEAK_ALGORITHM in detail.error_codes


def test_leaf_pin_truc_tiep_van_kiem_tra_ham_bam_yeu(he_thong_pki):
    leaf_key = tao_cap_khoa("ecdsa-p256")
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "api.demo.local")])
    leaf = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(he_thong_pki.now - timedelta(days=1))
        .not_valid_after(he_thong_pki.now + timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(True, False, False, False, False, False, False, False, False),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False
        )
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName("api.demo.local")]), critical=False
        )
        .sign(leaf_key, hashes.SHA224())
    )
    pinned_cfg = ValidatorConfig((leaf,), eval_time=he_thong_pki.now)
    detail, verified_path = kiem_tra_chuoi_chung_chi([leaf], pinned_cfg)
    assert len(verified_path) == 1
    assert not detail.ok
    assert ErrorCode.ERR_WEAK_ALGORITHM in detail.error_codes


def test_root_khong_lien_quan_khong_lam_phan_loai_nham_loi_ca(he_thong_pki):
    bad_inter_key = tao_cap_khoa("ecdsa-p256")
    bad_inter = tao_chung_chi_ca(
        "Intermediate CA=false",
        bad_inter_key,
        he_thong_pki.root,
        he_thong_pki.root_key,
        not_before=he_thong_pki.now - timedelta(days=5),
        not_after=he_thong_pki.now + timedelta(days=50),
        path_length=None,
        is_ca=False,
        key_cert_sign=True,
    )
    leaf = tao_chung_chi_may_chu(
        "api.demo.local",
        tao_cap_khoa(),
        bad_inter,
        bad_inter_key,
        dns_names=["api.demo.local"],
        not_before=he_thong_pki.now - timedelta(days=1),
        not_after=he_thong_pki.now + timedelta(days=10),
    )

    other_root_key = tao_cap_khoa("ecdsa-p256")
    other_root = tao_chung_chi_ca(
        "Unrelated Root no keyCertSign",
        other_root_key,
        not_before=he_thong_pki.now - timedelta(days=30),
        not_after=he_thong_pki.now + timedelta(days=365),
        path_length=1,
        key_cert_sign=False,
    )
    cfg = ValidatorConfig((he_thong_pki.root, other_root), eval_time=he_thong_pki.now)

    detail, _ = kiem_tra_chuoi_chung_chi([leaf, bad_inter], cfg)
    assert not detail.ok
    assert ErrorCode.ERR_INVALID_CA in detail.error_codes
    assert ErrorCode.ERR_CA_MISSING_KEY_CERT_SIGN not in detail.error_codes
    assert any("Intermediate CA=false" in m for m in detail.messages)


def test_ca_trung_gian_thieu_basic_constraints(he_thong_pki):
    inter_key = tao_cap_khoa("ecdsa-p256")
    subject = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, "No BasicConstraints CA")]
    )
    inter = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(he_thong_pki.root.subject)
        .public_key(inter_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(he_thong_pki.now - timedelta(days=5))
        .not_valid_after(he_thong_pki.now + timedelta(days=50))
        .add_extension(
            x509.KeyUsage(True, False, False, False, False, True, True, False, False),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(inter_key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(
                he_thong_pki.root_key.public_key()
            ),
            critical=False,
        )
        .sign(he_thong_pki.root_key, hashes.SHA256())
    )
    leaf = tao_chung_chi_may_chu(
        "api.demo.local",
        tao_cap_khoa(),
        inter,
        inter_key,
        dns_names=["api.demo.local"],
        not_before=he_thong_pki.now - timedelta(days=1),
        not_after=he_thong_pki.now + timedelta(days=10),
    )

    detail, _ = kiem_tra_chuoi_chung_chi([leaf, inter], he_thong_pki.config)
    assert not detail.ok
    assert ErrorCode.ERR_MISSING_BASIC_CONSTRAINTS_CA in detail.error_codes


def test_chap_nhan_leaf_rsa_2048(he_thong_pki):
    leaf = he_thong_pki.tao_leaf(private_key=tao_cap_khoa("rsa-2048"))
    detail, path = kiem_tra_chuoi_chung_chi(
        [leaf, he_thong_pki.intermediate], he_thong_pki.config
    )
    assert detail.ok
    assert len(path) == 3


def test_chap_nhan_leaf_ed25519(he_thong_pki):
    leaf = he_thong_pki.tao_leaf(private_key=tao_cap_khoa("ed25519"))
    detail, path = kiem_tra_chuoi_chung_chi(
        [leaf, he_thong_pki.intermediate], he_thong_pki.config
    )
    assert detail.ok
    assert len(path) == 3


def test_tu_choi_leaf_sha224(he_thong_pki):
    leaf = he_thong_pki.tao_leaf(hash_algorithm=hashes.SHA224())
    detail, _ = kiem_tra_chuoi_chung_chi(
        [leaf, he_thong_pki.intermediate], he_thong_pki.config
    )
    assert not detail.ok
    assert ErrorCode.ERR_WEAK_ALGORITHM in detail.error_codes


def test_tu_choi_chu_ky_bi_dao_bit(he_thong_pki):
    leaf = he_thong_pki.tao_leaf()
    der = bytearray(leaf.public_bytes(Encoding.DER))
    offset = der.find(leaf.signature)
    assert offset >= 0

    der[offset] ^= 0x01
    tampered = x509.load_der_x509_certificate(bytes(der))

    detail, _ = kiem_tra_chuoi_chung_chi(
        [tampered, he_thong_pki.intermediate], he_thong_pki.config
    )
    assert not detail.ok
    assert ErrorCode.ERR_INVALID_SIGNATURE in detail.error_codes


def test_tu_choi_leaf_tu_ky_khong_tin_cay(he_thong_pki):
    key = tao_cap_khoa("ecdsa-p256")
    self_signed = tao_chung_chi_ca(
        "Untrusted Self-Signed Leaf",
        key,
        not_before=he_thong_pki.now - timedelta(days=1),
        not_after=he_thong_pki.now + timedelta(days=10),
        path_length=None,
        is_ca=False,
        key_cert_sign=False,
    )
    detail, path = kiem_tra_chuoi_chung_chi([self_signed], he_thong_pki.config)
    assert not detail.ok
    assert not path
    assert ErrorCode.ERR_UNTRUSTED_ROOT in detail.error_codes


def test_chuoi_day_du_rsa_2048(he_thong_pki):
    root_k = tao_cap_khoa("rsa-2048")
    root = tao_chung_chi_ca(
        "RSA Root",
        root_k,
        not_before=he_thong_pki.now - timedelta(days=30),
        not_after=he_thong_pki.now + timedelta(days=365),
        path_length=1,
    )
    inter_k = tao_cap_khoa("rsa-2048")
    inter = tao_chung_chi_ca(
        "RSA Intermediate",
        inter_k,
        root,
        root_k,
        not_before=he_thong_pki.now - timedelta(days=20),
        not_after=he_thong_pki.now + timedelta(days=200),
        path_length=0,
    )
    leaf = tao_chung_chi_may_chu(
        "api.demo.local",
        tao_cap_khoa("rsa-2048"),
        inter,
        inter_k,
        dns_names=["api.demo.local"],
        not_before=he_thong_pki.now - timedelta(days=1),
        not_after=he_thong_pki.now + timedelta(days=30),
    )
    cfg = ValidatorConfig((root,), eval_time=he_thong_pki.now)
    res = X509ServerValidator(cfg).xac_minh_danh_tinh([leaf, inter], "api.demo.local")
    assert res.accept
    assert len(kiem_tra_chuoi_chung_chi([leaf, inter], cfg)[1]) == 3


def test_chuoi_day_du_ed25519(he_thong_pki):
    root_k = tao_cap_khoa("ed25519")
    root = tao_chung_chi_ca(
        "Ed25519 Root",
        root_k,
        not_before=he_thong_pki.now - timedelta(days=30),
        not_after=he_thong_pki.now + timedelta(days=365),
        path_length=1,
    )
    inter_k = tao_cap_khoa("ed25519")
    inter = tao_chung_chi_ca(
        "Ed25519 Intermediate",
        inter_k,
        root,
        root_k,
        not_before=he_thong_pki.now - timedelta(days=20),
        not_after=he_thong_pki.now + timedelta(days=200),
        path_length=0,
    )
    leaf = tao_chung_chi_may_chu(
        "api.demo.local",
        tao_cap_khoa("ed25519"),
        inter,
        inter_k,
        dns_names=["api.demo.local"],
        not_before=he_thong_pki.now - timedelta(days=1),
        not_after=he_thong_pki.now + timedelta(days=30),
    )
    cfg = ValidatorConfig((root,), eval_time=he_thong_pki.now)
    res = X509ServerValidator(cfg).xac_minh_danh_tinh([leaf, inter], "api.demo.local")
    assert res.accept
    assert len(kiem_tra_chuoi_chung_chi([leaf, inter], cfg)[1]) == 3
