"""Kiem thu pha 3 (name_ok): SAN DNS, wildcard, IP va IDNA."""

from x509_validator.checks import check_name
from x509_validator.models import ErrorCode, ValidatorConfig


def test_exact_dns_match(pki):
    assert check_name(pki.leaf(), "api.demo.local", pki.config).ok


def test_dns_mismatch_rejected(pki):
    detail = check_name(pki.leaf(), "mail.demo.local", pki.config)
    assert not detail.ok
    assert ErrorCode.ERR_HOSTNAME_MISMATCH in detail.error_codes


def test_wildcard_one_label_only(pki):
    leaf = pki.leaf(dns_names=["*.demo.local"])
    assert check_name(leaf, "api.demo.local", pki.config).ok
    assert not check_name(leaf, "dev.api.demo.local", pki.config).ok


def test_wildcard_disabled_by_config(pki):
    leaf = pki.leaf(dns_names=["*.demo.local"])
    cfg = ValidatorConfig((pki.root,), eval_time=pki.now, allow_wildcard=False)
    assert not check_name(leaf, "api.demo.local", cfg).ok


def test_ip_san_match(pki):
    leaf = pki.leaf(ip_addresses=["192.0.2.10"])
    assert check_name(leaf, "192.0.2.10", pki.config).ok


def test_ip_does_not_match_dns_san(pki):
    leaf = pki.leaf(dns_names=["192.0.2.10"], ip_addresses=[])
    detail = check_name(leaf, "192.0.2.10", pki.config)
    assert not detail.ok
    assert ErrorCode.ERR_IP_MISMATCH in detail.error_codes


def test_missing_san_rejected_even_if_cn_matches(pki):
    leaf = pki.leaf(include_san=False)
    detail = check_name(leaf, "api.demo.local", pki.config)
    assert not detail.ok
    assert ErrorCode.ERR_MISSING_SAN in detail.error_codes


def test_whitespace_hostname_rejected(pki):
    detail = check_name(pki.leaf(), " api.demo.local ", pki.config)
    assert not detail.ok
    assert ErrorCode.ERR_INVALID_HOSTNAME in detail.error_codes


def test_idn_hostname_normalized(pki):
    leaf = pki.leaf(
        common_name="xn--bcher-kva.demo.local",
        dns_names=["xn--bcher-kva.demo.local"],
    )
    assert check_name(leaf, "bücher.demo.local", pki.config).ok
