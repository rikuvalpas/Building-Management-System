"""Certificate policy shared by the standalone relay and BMS.

The caller owns authorization, storage and audit. This module never accepts a
gateway private key and never derives an authorized name from a request.
"""
import re
from datetime import timedelta

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


PROFILE = "rvd125-local-pki-v1"
MAX_CSR_BYTES = 4096
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


def _dns_name(name):
    labels = name.split(".")
    if (len(name) > 253 or len(labels) < 2 or labels[-1].isdigit()
            or any(not LABEL.fullmatch(label) for label in labels)):
        raise ValueError("Assign a fully qualified lowercase gateway DNS name.")
    return name


def create_site_ca(common_name, now):
    """Return a certificate and key. Store the key in the issuer's key store."""
    if not common_name.strip() or len(common_name) > 64:
        raise ValueError("The CA name must contain 1–64 characters.")
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    certificate = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False),
                       critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA256())
    )
    return certificate, key


def _validated_csr(csr_pem, hostname):
    if not 0 < len(csr_pem) <= MAX_CSR_BYTES:
        raise ValueError("The gateway CSR exceeds the allowed size.")
    csr = x509.load_pem_x509_csr(csr_pem)
    public_key = csr.public_key()
    if (not isinstance(public_key, ec.EllipticCurvePublicKey)
            or not isinstance(public_key.curve, ec.SECP256R1) or not csr.is_signature_valid):
        raise ValueError("The CSR must be signed with its P-256 key.")
    try:
        names = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound as exc:
        raise ValueError("The CSR must include the assigned gateway DNS name.") from exc
    if list(names) != [x509.DNSName(hostname)]:
        raise ValueError("The CSR name must match the assigned gateway DNS name exactly.")
    return public_key


def issue_gateway_certificate(ca, ca_key, csr_pem, assigned_hostname, now):
    """Issue a 90-day TLS server leaf for the hostname assigned by the portal."""
    hostname = _dns_name(assigned_hostname)
    public_key = _validated_csr(csr_pem, hostname)
    if (not ca.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
            or not ca.extensions.get_extension_for_class(x509.KeyUsage).value.key_cert_sign
            or ca.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
            != ca_key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)):
        raise ValueError("The site CA certificate and signing key are invalid or do not match.")
    not_before = max(now - timedelta(minutes=5), ca.not_valid_before_utc)
    not_after = now + timedelta(days=90)
    if ca.not_valid_before_utc > now or not_after > ca.not_valid_after_utc:
        raise ValueError("The site CA cannot issue a 90-day certificate. Check its dates or rotate it.")
    return (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hostname[:64])]))
        .issuer_name(ca.subject).public_key(public_key).serial_number(x509.random_serial_number())
        .not_valid_before(not_before).not_valid_after(not_after)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(hostname)]), critical=False)
        .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False),
                       critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )


def sha256_fingerprint(certificate):
    return certificate.fingerprint(hashes.SHA256()).hex()


class PkiError(ValueError):
    def __init__(self, status, code, message):
        super().__init__(message)
        self.status = status
        self.code = code
