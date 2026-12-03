"""Kiem thu nap file DER va kiem tra dau vao cau hinh."""

from datetime import datetime

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.serialization import Encoding

from x509_validator.models import ValidatorConfig
from x509_validator.validator import X509ServerValidator


def test_load_single_der_cert(pki):
    leaf = pki.leaf()
    der = leaf.public_bytes(Encoding.DER)
    loaded = X509ServerValidator.load_pem_chain(der)
    assert len(loaded) == 1
    assert loaded[0].fingerprint(hashes.SHA256()) == leaf.fingerprint(hashes.SHA256())


def test_config_rejects_naive_datetime(pki):
    with pytest.raises(ValueError):
        ValidatorConfig((pki.root,), eval_time=datetime(2030, 1, 15, 12, 0, 0))


def test_config_rejects_clock_skew_over_300(pki):
    with pytest.raises(ValueError):
        ValidatorConfig((pki.root,), eval_time=pki.now, clock_skew_seconds=301)


def test_bad_hostname_fails_closed(pki):
    res = pki.validator().validate([pki.leaf(), pki.intermediate], "bad hostname")
    assert not res.accept and not res.name_ok
