"""Kiểm thử Pha 2 (time_ok): thời hạn hiệu lực, mốc biên và dung sai clock skew."""

from datetime import datetime, timedelta

import pytest
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding

from simulation.pki_factory import tao_chung_chi_ca
from x509_validator.checks import kiem_tra_thoi_han_hieu_luc
from x509_validator.models import ErrorCode, ValidatorConfig


def test_thoi_han_hop_le_leaf_va_ca_trung_gian(he_thong_pki):
    leaf = he_thong_pki.tao_leaf()
    assert kiem_tra_thoi_han_hieu_luc([leaf, he_thong_pki.intermediate], he_thong_pki.config).ok


def test_tu_choi_leaf_het_han(he_thong_pki):
    leaf = he_thong_pki.tao_leaf(
        not_before=he_thong_pki.now - timedelta(days=10),
        not_after=he_thong_pki.now - timedelta(seconds=60),
    )
    detail = kiem_tra_thoi_han_hieu_luc([leaf], he_thong_pki.config)
    assert not detail.ok
    assert ErrorCode.ERR_CERT_EXPIRED in detail.error_codes


def test_tu_choi_leaf_chua_co_hieu_luc(he_thong_pki):
    leaf = he_thong_pki.tao_leaf(
        not_before=he_thong_pki.now + timedelta(seconds=60),
        not_after=he_thong_pki.now + timedelta(days=10),
    )
    detail = kiem_tra_thoi_han_hieu_luc([leaf], he_thong_pki.config)
    assert not detail.ok
    assert ErrorCode.ERR_CERT_NOT_YET_VALID in detail.error_codes


def test_clock_skew_chap_nhan_tuong_lai_gan(he_thong_pki):
    leaf = he_thong_pki.tao_leaf(
        not_before=he_thong_pki.now + timedelta(seconds=60),
        not_after=he_thong_pki.now + timedelta(days=10),
    )
    cfg = ValidatorConfig((he_thong_pki.root,), eval_time=he_thong_pki.now, clock_skew_seconds=120)
    assert kiem_tra_thoi_han_hieu_luc([leaf], cfg).ok


def test_clock_skew_chap_nhan_vua_het_han(he_thong_pki):
    leaf = he_thong_pki.tao_leaf(
        not_before=he_thong_pki.now - timedelta(days=10),
        not_after=he_thong_pki.now - timedelta(seconds=60),
    )
    cfg = ValidatorConfig((he_thong_pki.root,), eval_time=he_thong_pki.now, clock_skew_seconds=120)
    assert kiem_tra_thoi_han_hieu_luc([leaf], cfg).ok


def test_tu_choi_ca_trung_gian_het_han_trong_pha_thoi_gian(he_thong_pki):
    expired_inter = tao_chung_chi_ca(
        "Expired Intermediate",
        he_thong_pki.intermediate_key,
        issuer_cert=he_thong_pki.root,
        issuer_key=he_thong_pki.root_key,
        not_before=he_thong_pki.now - timedelta(days=30),
        not_after=he_thong_pki.now - timedelta(seconds=1),
        path_length=0,
    )
    leaf = he_thong_pki.tao_leaf(
        issuer_cert=expired_inter, issuer_key=he_thong_pki.intermediate_key
    )
    res = he_thong_pki.tao_bo_xac_minh().xac_minh_danh_tinh(
        [leaf, expired_inter], "api.demo.local"
    )
    assert not res.accept
    assert res.chain_ok
    assert not res.time_ok
    assert ErrorCode.ERR_CERT_EXPIRED in res.error_codes


def test_cau_hinh_clock_skew_ngoai_gioi_han(he_thong_pki):
    with pytest.raises(ValueError):
        ValidatorConfig((he_thong_pki.root,), eval_time=he_thong_pki.now, clock_skew_seconds=-1)
    with pytest.raises(ValueError):
        ValidatorConfig((he_thong_pki.root,), eval_time=he_thong_pki.now, clock_skew_seconds=301)


def test_tu_choi_eval_time_thieu_mui_gio(he_thong_pki):
    with pytest.raises(ValueError):
        ValidatorConfig((he_thong_pki.root,), eval_time=datetime(2030, 1, 15, 12, 0, 0))


def test_moc_bien_not_before_chinh_xac(he_thong_pki):
    cert = he_thong_pki.tao_leaf(
        not_before=he_thong_pki.now, not_after=he_thong_pki.now + timedelta(days=10)
    )
    assert kiem_tra_thoi_han_hieu_luc([cert], he_thong_pki.config).ok


def test_moc_bien_not_after_chinh_xac(he_thong_pki):
    cert = he_thong_pki.tao_leaf(
        not_before=he_thong_pki.now - timedelta(days=10), not_after=he_thong_pki.now
    )
    assert kiem_tra_thoi_han_hieu_luc([cert], he_thong_pki.config).ok


def test_moc_bien_clock_skew_toi_da_300s(he_thong_pki):
    cert = he_thong_pki.tao_leaf(
        not_before=he_thong_pki.now + timedelta(seconds=300),
        not_after=he_thong_pki.now + timedelta(days=10),
    )
    cfg = ValidatorConfig((he_thong_pki.root,), eval_time=he_thong_pki.now, clock_skew_seconds=300)
    assert kiem_tra_thoi_han_hieu_luc([cert], cfg).ok


def test_tu_choi_khoang_thoi_gian_hieu_luc_dao_nguoc(he_thong_pki):
    # Sửa trực tiếp chuỗi UTCTime trong chứng chỉ DER để tạo NotBefore > NotAfter
    cert = he_thong_pki.tao_leaf(
        not_before=he_thong_pki.now - timedelta(days=1),
        not_after=he_thong_pki.now + timedelta(days=1),
    )
    der = cert.public_bytes(Encoding.DER)

    old_nb = cert.not_valid_before_utc.strftime("%y%m%d%H%M%SZ").encode("ascii")
    old_na = cert.not_valid_after_utc.strftime("%y%m%d%H%M%SZ").encode("ascii")
    new_nb = (he_thong_pki.now + timedelta(seconds=10)).strftime("%y%m%d%H%M%SZ").encode("ascii")
    new_na = (he_thong_pki.now - timedelta(seconds=10)).strftime("%y%m%d%H%M%SZ").encode("ascii")

    assert der.count(old_nb) == 1 and der.count(old_na) == 1
    bad_der = der.replace(old_nb, new_nb, 1).replace(old_na, new_na, 1)
    bad_cert = x509.load_der_x509_certificate(bad_der)

    cfg = ValidatorConfig((he_thong_pki.root,), eval_time=he_thong_pki.now, clock_skew_seconds=120)
    detail = kiem_tra_thoi_han_hieu_luc([bad_cert], cfg)
    assert not detail.ok
    assert ErrorCode.ERR_INVALID_VALIDITY_INTERVAL in detail.error_codes
