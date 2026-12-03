"""Kiem thu pha 2 (time_ok): thoi han, moc bien va clock skew."""

from datetime import datetime, timedelta

import pytest
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding

from simulation.pki_factory import create_ca_cert
from x509_validator.checks import check_time
from x509_validator.models import ErrorCode, ValidatorConfig


def test_valid_time_leaf_and_intermediate(pki):
    leaf = pki.leaf()
    assert check_time([leaf, pki.intermediate], pki.config).ok


def test_expired_leaf_rejected(pki):
    leaf = pki.leaf(not_before=pki.now - timedelta(days=10), not_after=pki.now - timedelta(seconds=60))
    detail = check_time([leaf], pki.config)
    assert not detail.ok
    assert ErrorCode.ERR_CERT_EXPIRED in detail.error_codes


def test_not_yet_valid_leaf_rejected(pki):
    leaf = pki.leaf(not_before=pki.now + timedelta(seconds=60), not_after=pki.now + timedelta(days=10))
    detail = check_time([leaf], pki.config)
    assert not detail.ok
    assert ErrorCode.ERR_CERT_NOT_YET_VALID in detail.error_codes


def test_clock_skew_accepts_near_future(pki):
    leaf = pki.leaf(not_before=pki.now + timedelta(seconds=60), not_after=pki.now + timedelta(days=10))
    cfg = ValidatorConfig((pki.root,), eval_time=pki.now, clock_skew_seconds=120)
    assert check_time([leaf], cfg).ok


def test_clock_skew_accepts_recently_expired(pki):
    leaf = pki.leaf(not_before=pki.now - timedelta(days=10), not_after=pki.now - timedelta(seconds=60))
    cfg = ValidatorConfig((pki.root,), eval_time=pki.now, clock_skew_seconds=120)
    assert check_time([leaf], cfg).ok


def test_expired_intermediate_rejected_in_time_phase(pki):
    expired_inter = create_ca_cert(
        "Expired Intermediate", pki.intermediate_key,
        issuer_cert=pki.root, issuer_key=pki.root_key,
        not_before=pki.now - timedelta(days=30), not_after=pki.now - timedelta(seconds=1),
        path_length=0,
    )
    leaf = pki.leaf(issuer_cert=expired_inter, issuer_key=pki.intermediate_key)
    res = pki.validator().validate([leaf, expired_inter], "api.demo.local")
    assert not res.accept
    assert res.chain_ok
    assert not res.time_ok
    assert ErrorCode.ERR_CERT_EXPIRED in res.error_codes


def test_invalid_clock_skew_config(pki):
    with pytest.raises(ValueError):
        ValidatorConfig((pki.root,), eval_time=pki.now, clock_skew_seconds=-1)
    with pytest.raises(ValueError):
        ValidatorConfig((pki.root,), eval_time=pki.now, clock_skew_seconds=301)


def test_naive_eval_time_rejected(pki):
    with pytest.raises(ValueError):
        ValidatorConfig((pki.root,), eval_time=datetime(2030, 1, 15, 12, 0, 0))


def test_not_before_exact_boundary(pki):
    cert = pki.leaf(not_before=pki.now, not_after=pki.now + timedelta(days=10))
    assert check_time([cert], pki.config).ok


def test_not_after_exact_boundary(pki):
    cert = pki.leaf(not_before=pki.now - timedelta(days=10), not_after=pki.now)
    assert check_time([cert], pki.config).ok


def test_max_clock_skew_300s_boundary(pki):
    cert = pki.leaf(not_before=pki.now + timedelta(seconds=300), not_after=pki.now + timedelta(days=10))
    cfg = ValidatorConfig((pki.root,), eval_time=pki.now, clock_skew_seconds=300)
    assert check_time([cert], cfg).ok


def test_reversed_validity_interval_rejected(pki):
    # Sua truc tiep chuoi UTCTime trong chung chi DER de tao NotBefore > NotAfter
    cert = pki.leaf(
        not_before=pki.now - timedelta(days=1),
        not_after=pki.now + timedelta(days=1),
    )
    der = cert.public_bytes(Encoding.DER)

    old_nb = cert.not_valid_before_utc.strftime("%y%m%d%H%M%SZ").encode("ascii")
    old_na = cert.not_valid_after_utc.strftime("%y%m%d%H%M%SZ").encode("ascii")
    new_nb = (pki.now + timedelta(seconds=10)).strftime("%y%m%d%H%M%SZ").encode("ascii")
    new_na = (pki.now - timedelta(seconds=10)).strftime("%y%m%d%H%M%SZ").encode("ascii")

    assert der.count(old_nb) == 1 and der.count(old_na) == 1
    bad_der = der.replace(old_nb, new_nb, 1).replace(old_na, new_na, 1)
    bad_cert = x509.load_der_x509_certificate(bad_der)

    cfg = ValidatorConfig((pki.root,), eval_time=pki.now, clock_skew_seconds=120)
    detail = check_time([bad_cert], cfg)
    assert not detail.ok
    assert ErrorCode.ERR_INVALID_VALIDITY_INTERVAL in detail.error_codes
