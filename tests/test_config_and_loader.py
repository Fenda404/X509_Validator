"""Kiểm thử nạp file DER và kiểm tra đầu vào cấu hình."""

from datetime import datetime

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.serialization import Encoding

from x509_validator.models import ValidatorConfig
from x509_validator.validator import X509ServerValidator


def test_nap_chung_chi_der_don_le(he_thong_pki):
    leaf = he_thong_pki.tao_leaf()
    der = leaf.public_bytes(Encoding.DER)
    loaded = X509ServerValidator.nap_chuoi_chung_chi(der)
    assert len(loaded) == 1
    assert loaded[0].fingerprint(hashes.SHA256()) == leaf.fingerprint(hashes.SHA256())


def test_cau_hinh_tu_choi_datetime_thieu_mui_gio(he_thong_pki):
    with pytest.raises(ValueError):
        ValidatorConfig(
            (he_thong_pki.root,), eval_time=datetime(2030, 1, 15, 12, 0, 0)
        )


def test_cau_hinh_tu_choi_clock_skew_vuot_300(he_thong_pki):
    with pytest.raises(ValueError):
        ValidatorConfig(
            (he_thong_pki.root,), eval_time=he_thong_pki.now, clock_skew_seconds=301
        )


def test_hostname_khong_hop_le_fail_closed(he_thong_pki):
    res = he_thong_pki.tao_bo_xac_minh().xac_minh_danh_tinh(
        [he_thong_pki.tao_leaf(), he_thong_pki.intermediate], "bad hostname"
    )
    assert not res.accept and not res.name_ok
