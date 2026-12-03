"""Kiem thu pha 4 (usage_ok): EKU serverAuth, KeyUsage TLS 1.3 va EKU CA trung gian."""

from datetime import timedelta

from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID

from simulation.pki_factory import create_ca_cert, create_server_cert, generate_key
from x509_validator.checks import check_usage
from x509_validator.models import ErrorCode


def test_valid_server_usage(pki):
    assert check_usage(pki.leaf(), pki.config).ok


def test_client_auth_eku_rejected(pki):
    leaf = pki.leaf(eku_oids=[ExtendedKeyUsageOID.CLIENT_AUTH])
    detail = check_usage(leaf, pki.config)
    assert not detail.ok
    assert ErrorCode.ERR_MISSING_EKU_SERVER_AUTH in detail.error_codes


def test_missing_eku_rejected(pki):
    leaf = pki.leaf(eku_oids=None)
    detail = check_usage(leaf, pki.config)
    assert not detail.ok
    assert ErrorCode.ERR_MISSING_EKU_SERVER_AUTH in detail.error_codes


def test_rsa_key_encipherment_only_rejected(pki):
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    leaf = pki.leaf(private_key=rsa_key, digital_signature=False)
    detail = check_usage(leaf, pki.config)
    assert not detail.ok
    assert ErrorCode.ERR_INVALID_KEY_USAGE in detail.error_codes


def test_ca_leaf_rejected(pki):
    leaf = pki.leaf(is_ca=True)
    detail = check_usage(leaf, pki.config)
    assert not detail.ok
    assert ErrorCode.ERR_LEAF_IS_CA in detail.error_codes


def test_intermediate_eku_without_server_auth_rejected(pki):
    inter_key = generate_key("ecdsa-p256")
    restricted_inter = create_ca_cert(
        "ClientAuth Intermediate", inter_key, pki.root, pki.root_key,
        not_before=pki.now - timedelta(days=5), not_after=pki.now + timedelta(days=50),
        path_length=0, eku_oids=[ExtendedKeyUsageOID.CLIENT_AUTH],
    )
    leaf = create_server_cert(
        "api.demo.local", generate_key("ecdsa-p256"), restricted_inter, inter_key,
        dns_names=["api.demo.local"],
        not_before=pki.now - timedelta(days=1), not_after=pki.now + timedelta(days=10),
        eku_oids=[ExtendedKeyUsageOID.SERVER_AUTH],
    )

    res = pki.validator().validate([leaf, restricted_inter], "api.demo.local")
    assert res.chain_ok and res.time_ok and res.name_ok
    assert not res.usage_ok and not res.accept
    assert ErrorCode.ERR_INTERMEDIATE_EKU_SCOPE in res.error_codes


def test_intermediate_eku_with_server_auth_accepted(pki):
    inter_key = generate_key("ecdsa-p256")
    server_inter = create_ca_cert(
        "ServerAuth Intermediate", inter_key, pki.root, pki.root_key,
        not_before=pki.now - timedelta(days=5), not_after=pki.now + timedelta(days=50),
        path_length=0, eku_oids=[ExtendedKeyUsageOID.SERVER_AUTH],
    )
    leaf = create_server_cert(
        "api.demo.local", generate_key("ecdsa-p256"), server_inter, inter_key,
        dns_names=["api.demo.local"],
        not_before=pki.now - timedelta(days=1), not_after=pki.now + timedelta(days=10),
    )

    res = pki.validator().validate([leaf, server_inter], "api.demo.local")
    assert res.accept and res.usage_ok
