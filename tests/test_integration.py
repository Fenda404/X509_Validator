"""Kiem thu tich hop 4 pha va nguyen tac fail-closed."""

from datetime import timedelta

from simulation.pki_factory import create_ca_cert, create_server_cert, generate_key
from x509_validator import ErrorCode, ValidatorConfig, X509ServerValidator


def test_valid_server_accepted(pki):
    res = pki.validator().validate([pki.leaf(), pki.intermediate], "api.demo.local")
    assert res.accept
    assert res.chain_ok and res.time_ok and res.name_ok and res.usage_ok


def test_hostname_fail_keeps_other_flags_true(pki):
    res = pki.validator().validate([pki.leaf(), pki.intermediate], "wrong.demo.local")
    assert not res.accept
    assert res.chain_ok and res.time_ok and not res.name_ok and res.usage_ok
    assert ErrorCode.ERR_HOSTNAME_MISMATCH in res.error_codes


def test_multiple_failures_reported_together(pki):
    leaf = pki.leaf(
        not_before=pki.now - timedelta(days=10),
        not_after=pki.now - timedelta(seconds=60),
        dns_names=["other.demo.local"],
    )
    res = pki.validator().validate([leaf, pki.intermediate], "api.demo.local")
    assert not res.accept
    assert res.chain_ok and not res.time_ok and not res.name_ok and res.usage_ok
    assert ErrorCode.ERR_CERT_EXPIRED in res.error_codes
    assert ErrorCode.ERR_HOSTNAME_MISMATCH in res.error_codes


def test_chain_fail_still_runs_other_phases(pki):
    res = pki.validator().validate([pki.leaf()], "api.demo.local")
    assert not res.accept
    assert not res.chain_ok and res.time_ok and res.name_ok and res.usage_ok
    assert ErrorCode.ERR_CHAIN_INCOMPLETE in res.error_codes


def test_invalid_pem_fails_closed(pki):
    res = pki.validator().validate(b"not a certificate", "api.demo.local")
    assert not res.accept
    assert res.primary_error == ErrorCode.ERR_INVALID_CERT_FORMAT


def test_empty_chain_fails_closed(pki):
    res = pki.validator().validate([], "api.demo.local")
    assert not res.accept
    assert res.primary_error == ErrorCode.ERR_EMPTY_CHAIN


def test_expired_trust_anchor_not_checked_as_leaf(pki):
    root_k = generate_key("ecdsa-p256")
    expired_root = create_ca_cert(
        "Expired Trusted Root", root_k,
        not_before=pki.now - timedelta(days=100), not_after=pki.now - timedelta(days=1),
        path_length=1,
    )
    inter_k = generate_key("ecdsa-p256")
    inter = create_ca_cert(
        "Valid Intermediate", inter_k, expired_root, root_k,
        not_before=pki.now - timedelta(days=10), not_after=pki.now + timedelta(days=100),
        path_length=0,
    )
    leaf = create_server_cert(
        "api.demo.local", generate_key(), inter, inter_k,
        dns_names=["api.demo.local"],
        not_before=pki.now - timedelta(days=1), not_after=pki.now + timedelta(days=10),
    )
    cfg = ValidatorConfig((expired_root,), eval_time=pki.now)
    res = X509ServerValidator(cfg).validate([leaf, inter], "api.demo.local")
    assert res.accept and res.chain_ok and res.time_ok


def test_clock_skew_after_chain_validation(pki):
    near_future = pki.leaf(
        not_before=pki.now + timedelta(seconds=60),
        not_after=pki.now + timedelta(days=10),
    )
    strict = pki.validator(clock_skew_seconds=0).validate([near_future, pki.intermediate], "api.demo.local")
    tolerant = pki.validator(clock_skew_seconds=120).validate([near_future, pki.intermediate], "api.demo.local")

    assert strict.chain_ok and not strict.time_ok and not strict.accept
    assert tolerant.chain_ok and tolerant.time_ok and tolerant.accept
