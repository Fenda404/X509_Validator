"""Kiểm thử Pha 4 (usage_ok): EKU serverAuth, KeyUsage TLS 1.3 và EKU CA trung gian."""

from datetime import timedelta

from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID

from simulation.pki_factory import (
    tao_cap_khoa,
    tao_chung_chi_ca,
    tao_chung_chi_may_chu,
)
from x509_validator.checks import kiem_tra_muc_dich_su_dung
from x509_validator.models import ErrorCode


def test_muc_dich_su_dung_may_chu_hop_le(he_thong_pki):
    assert kiem_tra_muc_dich_su_dung(he_thong_pki.tao_leaf(), he_thong_pki.config).ok


def test_tu_choi_eku_chi_co_client_auth(he_thong_pki):
    leaf = he_thong_pki.tao_leaf(eku_oids=[ExtendedKeyUsageOID.CLIENT_AUTH])
    detail = kiem_tra_muc_dich_su_dung(leaf, he_thong_pki.config)
    assert not detail.ok
    assert ErrorCode.ERR_MISSING_EKU_SERVER_AUTH in detail.error_codes


def test_tu_choi_thieu_extension_eku(he_thong_pki):
    leaf = he_thong_pki.tao_leaf(eku_oids=None)
    detail = kiem_tra_muc_dich_su_dung(leaf, he_thong_pki.config)
    assert not detail.ok
    assert ErrorCode.ERR_MISSING_EKU_SERVER_AUTH in detail.error_codes


def test_tu_choi_rsa_chi_co_key_encipherment(he_thong_pki):
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    leaf = he_thong_pki.tao_leaf(private_key=rsa_key, digital_signature=False)
    detail = kiem_tra_muc_dich_su_dung(leaf, he_thong_pki.config)
    assert not detail.ok
    assert ErrorCode.ERR_INVALID_KEY_USAGE in detail.error_codes


def test_tu_choi_leaf_co_co_ca_true(he_thong_pki):
    leaf = he_thong_pki.tao_leaf(is_ca=True)
    detail = kiem_tra_muc_dich_su_dung(leaf, he_thong_pki.config)
    assert not detail.ok
    assert ErrorCode.ERR_LEAF_IS_CA in detail.error_codes


def test_tu_choi_ca_trung_gian_khong_cho_phep_server_auth(he_thong_pki):
    inter_key = tao_cap_khoa("ecdsa-p256")
    restricted_inter = tao_chung_chi_ca(
        "ClientAuth Intermediate",
        inter_key,
        he_thong_pki.root,
        he_thong_pki.root_key,
        not_before=he_thong_pki.now - timedelta(days=5),
        not_after=he_thong_pki.now + timedelta(days=50),
        path_length=0,
        eku_oids=[ExtendedKeyUsageOID.CLIENT_AUTH],
    )
    leaf = tao_chung_chi_may_chu(
        "api.demo.local",
        tao_cap_khoa("ecdsa-p256"),
        restricted_inter,
        inter_key,
        dns_names=["api.demo.local"],
        not_before=he_thong_pki.now - timedelta(days=1),
        not_after=he_thong_pki.now + timedelta(days=10),
        eku_oids=[ExtendedKeyUsageOID.SERVER_AUTH],
    )

    res = he_thong_pki.tao_bo_xac_minh().xac_minh_danh_tinh(
        [leaf, restricted_inter], "api.demo.local"
    )
    assert res.chain_ok and res.time_ok and res.name_ok
    assert not res.usage_ok and not res.accept
    assert ErrorCode.ERR_INTERMEDIATE_EKU_SCOPE in res.error_codes


def test_chap_nhan_ca_trung_gian_co_server_auth(he_thong_pki):
    inter_key = tao_cap_khoa("ecdsa-p256")
    server_inter = tao_chung_chi_ca(
        "ServerAuth Intermediate",
        inter_key,
        he_thong_pki.root,
        he_thong_pki.root_key,
        not_before=he_thong_pki.now - timedelta(days=5),
        not_after=he_thong_pki.now + timedelta(days=50),
        path_length=0,
        eku_oids=[ExtendedKeyUsageOID.SERVER_AUTH],
    )
    leaf = tao_chung_chi_may_chu(
        "api.demo.local",
        tao_cap_khoa("ecdsa-p256"),
        server_inter,
        inter_key,
        dns_names=["api.demo.local"],
        not_before=he_thong_pki.now - timedelta(days=1),
        not_after=he_thong_pki.now + timedelta(days=10),
    )

    res = he_thong_pki.tao_bo_xac_minh().xac_minh_danh_tinh(
        [leaf, server_inter], "api.demo.local"
    )
    assert res.accept and res.usage_ok
