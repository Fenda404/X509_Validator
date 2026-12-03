"""Kiểm thử tích hợp 4 pha và nguyên tắc fail-closed."""

from datetime import timedelta

from simulation.pki_factory import (
    tao_cap_khoa,
    tao_chung_chi_ca,
    tao_chung_chi_may_chu,
)
from x509_validator import ErrorCode, ValidatorConfig, X509ServerValidator


def test_chap_nhan_may_chu_hop_le(he_thong_pki):
    res = he_thong_pki.tao_bo_xac_minh().xac_minh_danh_tinh(
        [he_thong_pki.tao_leaf(), he_thong_pki.intermediate], "api.demo.local"
    )
    assert res.accept
    assert res.chain_ok and res.time_ok and res.name_ok and res.usage_ok


def test_loi_hostname_van_giu_cac_co_khac_true(he_thong_pki):
    res = he_thong_pki.tao_bo_xac_minh().xac_minh_danh_tinh(
        [he_thong_pki.tao_leaf(), he_thong_pki.intermediate], "wrong.demo.local"
    )
    assert not res.accept
    assert res.chain_ok and res.time_ok and not res.name_ok and res.usage_ok
    assert ErrorCode.ERR_HOSTNAME_MISMATCH in res.error_codes


def test_bao_cao_dong_thoi_nhieu_loi(he_thong_pki):
    leaf = he_thong_pki.tao_leaf(
        not_before=he_thong_pki.now - timedelta(days=10),
        not_after=he_thong_pki.now - timedelta(seconds=60),
        dns_names=["other.demo.local"],
    )
    res = he_thong_pki.tao_bo_xac_minh().xac_minh_danh_tinh(
        [leaf, he_thong_pki.intermediate], "api.demo.local"
    )
    assert not res.accept
    assert res.chain_ok and not res.time_ok and not res.name_ok and res.usage_ok
    assert ErrorCode.ERR_CERT_EXPIRED in res.error_codes
    assert ErrorCode.ERR_HOSTNAME_MISMATCH in res.error_codes


def test_loi_chuoi_van_chay_cac_pha_con_lai(he_thong_pki):
    res = he_thong_pki.tao_bo_xac_minh().xac_minh_danh_tinh(
        [he_thong_pki.tao_leaf()], "api.demo.local"
    )
    assert not res.accept
    assert not res.chain_ok and res.time_ok and res.name_ok and res.usage_ok
    assert ErrorCode.ERR_CHAIN_INCOMPLETE in res.error_codes


def test_pem_sai_dinh_dang_fail_closed(he_thong_pki):
    res = he_thong_pki.tao_bo_xac_minh().xac_minh_danh_tinh(
        b"not a certificate", "api.demo.local"
    )
    assert not res.accept
    assert res.primary_error == ErrorCode.ERR_INVALID_CERT_FORMAT


def test_chuoi_rong_fail_closed(he_thong_pki):
    res = he_thong_pki.tao_bo_xac_minh().xac_minh_danh_tinh([], "api.demo.local")
    assert not res.accept
    assert res.primary_error == ErrorCode.ERR_EMPTY_CHAIN


def test_trust_anchor_het_han_khong_bi_check_nhu_leaf(he_thong_pki):
    root_k = tao_cap_khoa("ecdsa-p256")
    expired_root = tao_chung_chi_ca(
        "Expired Trusted Root",
        root_k,
        not_before=he_thong_pki.now - timedelta(days=100),
        not_after=he_thong_pki.now - timedelta(days=1),
        path_length=1,
    )
    inter_k = tao_cap_khoa("ecdsa-p256")
    inter = tao_chung_chi_ca(
        "Valid Intermediate",
        inter_k,
        expired_root,
        root_k,
        not_before=he_thong_pki.now - timedelta(days=10),
        not_after=he_thong_pki.now + timedelta(days=100),
        path_length=0,
    )
    leaf = tao_chung_chi_may_chu(
        "api.demo.local",
        tao_cap_khoa(),
        inter,
        inter_k,
        dns_names=["api.demo.local"],
        not_before=he_thong_pki.now - timedelta(days=1),
        not_after=he_thong_pki.now + timedelta(days=10),
    )
    cfg = ValidatorConfig((expired_root,), eval_time=he_thong_pki.now)
    res = X509ServerValidator(cfg).xac_minh_danh_tinh([leaf, inter], "api.demo.local")
    assert res.accept and res.chain_ok and res.time_ok


def test_clock_skew_sau_khi_xac_minh_chuoi(he_thong_pki):
    near_future = he_thong_pki.tao_leaf(
        not_before=he_thong_pki.now + timedelta(seconds=60),
        not_after=he_thong_pki.now + timedelta(days=10),
    )
    strict = he_thong_pki.tao_bo_xac_minh(clock_skew_seconds=0).xac_minh_danh_tinh(
        [near_future, he_thong_pki.intermediate], "api.demo.local"
    )
    tolerant = he_thong_pki.tao_bo_xac_minh(clock_skew_seconds=120).xac_minh_danh_tinh(
        [near_future, he_thong_pki.intermediate], "api.demo.local"
    )

    assert strict.chain_ok and not strict.time_ok and not strict.accept
    assert tolerant.chain_ok and tolerant.time_ok and tolerant.accept
