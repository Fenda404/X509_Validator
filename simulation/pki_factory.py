"""Ham ho tro tao khoa va chung chi X.509 gia lap cho demo va kiem thu.

Module nay dat ngoai thu muc src/x509_validator/ de tach biet voi bo Validator.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


def load_certs_from_pem_file(path: str | Path) -> list[x509.Certificate]:
    """Doc danh sach chung chi tu file PEM."""
    data = Path(path).read_bytes()
    return x509.load_pem_x509_certificates(data)


def generate_key(algo: str = "ecdsa-p256"):
    """Tao cap khoa thu nghiem bang thu vien cryptography."""
    algo_l = algo.lower()
    if algo_l == "rsa-2048":
        return rsa.generate_private_key(public_exponent=65537, key_size=2048)
    if algo_l == "ecdsa-p256":
        return ec.generate_private_key(ec.SECP256R1())
    if algo_l == "ed25519":
        return ed25519.Ed25519PrivateKey.generate()
    raise ValueError(f"Unsupported algorithm: {algo}")


def _sig_hash_for_key(key, override_hash=None):
    if isinstance(key, ed25519.Ed25519PrivateKey):
        return None
    return override_hash if override_hash is not None else hashes.SHA256()


def create_ca_cert(
    common_name: str,
    private_key,
    issuer_cert: x509.Certificate | None = None,
    issuer_key=None,
    not_before: datetime | None = None,
    not_after: datetime | None = None,
    path_length: int | None = 1,
    is_ca: bool = True,
    key_cert_sign: bool = True,
    name_constraints: x509.NameConstraints | None = None,
    eku_oids: Iterable[x509.ObjectIdentifier] | None = None,
) -> x509.Certificate:
    """Tao chung chi Root CA hoac Intermediate CA gia lap."""
    now = datetime.now(timezone.utc)
    nb = not_before or (now - timedelta(days=30))
    na = not_after or (now + timedelta(days=3650))

    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    issuer = issuer_cert.subject if issuer_cert is not None else subject
    signing_key = issuer_key if issuer_key is not None else private_key

    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(nb)
        .not_valid_after(na)
        .add_extension(x509.BasicConstraints(ca=is_ca, path_length=path_length), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=key_cert_sign,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(private_key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(signing_key.public_key()),
            critical=False,
        )
    )
    if name_constraints is not None:
        builder = builder.add_extension(name_constraints, critical=True)
    if eku_oids is not None:
        builder = builder.add_extension(x509.ExtendedKeyUsage(list(eku_oids)), critical=False)
    return builder.sign(private_key=signing_key, algorithm=_sig_hash_for_key(signing_key))


def create_server_cert(
    common_name: str,
    private_key,
    issuer_cert: x509.Certificate,
    issuer_key,
    dns_names: Iterable[str] | None = None,
    ip_addresses: Iterable[str] | None = None,
    not_before: datetime | None = None,
    not_after: datetime | None = None,
    eku_oids: Iterable[x509.ObjectIdentifier] | None = (ExtendedKeyUsageOID.SERVER_AUTH,),
    include_san: bool = True,
    digital_signature: bool = True,
    is_ca: bool = False,
    hash_algorithm=None,
) -> x509.Certificate:
    """Tao chung chi may chu (end-entity) gia lap cho kiem thu."""
    now = datetime.now(timezone.utc)
    nb = not_before or (now - timedelta(days=1))
    na = not_after or (now + timedelta(days=90))

    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer_cert.subject)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(nb)
        .not_valid_after(na)
        .add_extension(x509.BasicConstraints(ca=is_ca, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=digital_signature,
                content_commitment=False,
                key_encipherment=isinstance(private_key, rsa.RSAPrivateKey),
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(private_key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()),
            critical=False,
        )
    )

    if include_san:
        san_entries: list[x509.GeneralName] = []
        for dns in (dns_names or []):
            san_entries.append(x509.DNSName(dns))
        for ip_str in (ip_addresses or []):
            san_entries.append(x509.IPAddress(ipaddress.ip_address(ip_str)))
        if san_entries:
            builder = builder.add_extension(
                x509.SubjectAlternativeName(san_entries), critical=False
            )

    if eku_oids is not None:
        builder = builder.add_extension(
            x509.ExtendedKeyUsage(list(eku_oids)), critical=False
        )

    return builder.sign(
        private_key=issuer_key,
        algorithm=_sig_hash_for_key(issuer_key, override_hash=hash_algorithm),
    )


def export_chain_pem(certs: Iterable[x509.Certificate]) -> bytes:
    """Noi danh sach chung chi thanh byte PEM."""
    return b"".join(c.public_bytes(serialization.Encoding.PEM) for c in certs)
