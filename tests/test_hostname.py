"""Kiểm thử Pha 3 (name_ok): SAN DNS, wildcard 1 nhãn, địa chỉ IP và IDNA."""

from x509_validator.checks import kiem_tra_danh_tinh_may_chu
from x509_validator.models import ErrorCode, ValidatorConfig


def test_khop_chinh_xac_ten_mien_dns(he_thong_pki):
    assert kiem_tra_danh_tinh_may_chu(
        he_thong_pki.tao_leaf(), "api.demo.local", he_thong_pki.config
    ).ok


def test_tu_choi_lech_ten_mien_dns(he_thong_pki):
    detail = kiem_tra_danh_tinh_may_chu(
        he_thong_pki.tao_leaf(), "mail.demo.local", he_thong_pki.config
    )
    assert not detail.ok
    assert ErrorCode.ERR_HOSTNAME_MISMATCH in detail.error_codes


def test_wildcard_chi_khop_mot_nhan(he_thong_pki):
    leaf = he_thong_pki.tao_leaf(dns_names=["*.demo.local"])
    assert kiem_tra_danh_tinh_may_chu(leaf, "api.demo.local", he_thong_pki.config).ok
    assert not kiem_tra_danh_tinh_may_chu(leaf, "dev.api.demo.local", he_thong_pki.config).ok


def test_tat_wildcard_theo_cau_hinh(he_thong_pki):
    leaf = he_thong_pki.tao_leaf(dns_names=["*.demo.local"])
    cfg = ValidatorConfig((he_thong_pki.root,), eval_time=he_thong_pki.now, allow_wildcard=False)
    assert not kiem_tra_danh_tinh_may_chu(leaf, "api.demo.local", cfg).ok


def test_khop_dia_chi_ip_trong_san(he_thong_pki):
    leaf = he_thong_pki.tao_leaf(ip_addresses=["192.0.2.10"])
    assert kiem_tra_danh_tinh_may_chu(leaf, "192.0.2.10", he_thong_pki.config).ok


def test_ip_khong_khop_san_dns(he_thong_pki):
    leaf = he_thong_pki.tao_leaf(dns_names=["192.0.2.10"], ip_addresses=[])
    detail = kiem_tra_danh_tinh_may_chu(leaf, "192.0.2.10", he_thong_pki.config)
    assert not detail.ok
    assert ErrorCode.ERR_IP_MISMATCH in detail.error_codes


def test_tu_choi_thieu_san_du_trung_cn(he_thong_pki):
    leaf = he_thong_pki.tao_leaf(include_san=False)
    detail = kiem_tra_danh_tinh_may_chu(leaf, "api.demo.local", he_thong_pki.config)
    assert not detail.ok
    assert ErrorCode.ERR_MISSING_SAN in detail.error_codes


def test_tu_choi_hostname_chua_khoang_trang(he_thong_pki):
    detail = kiem_tra_danh_tinh_may_chu(
        he_thong_pki.tao_leaf(), " api.demo.local ", he_thong_pki.config
    )
    assert not detail.ok
    assert ErrorCode.ERR_INVALID_HOSTNAME in detail.error_codes


def test_chuan_hoa_ten_mien_quoc_te_idn(he_thong_pki):
    leaf = he_thong_pki.tao_leaf(
        common_name="xn--bcher-kva.demo.local",
        dns_names=["xn--bcher-kva.demo.local"],
    )
    assert kiem_tra_danh_tinh_may_chu(leaf, "bücher.demo.local", he_thong_pki.config).ok
