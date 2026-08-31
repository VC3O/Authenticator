from __future__ import annotations

import base64
import json
import os
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


@dataclass(frozen=True)
class IssuedDeviceCertificate:
    certificate_chain_pem: str
    serial: str
    fingerprint_sha256: str
    expires_at: datetime


class AssignmentSigner:
    """Ed25519 signer for gateway-issued profile assignments.

    The private key is supplied only through protected deployment configuration
    in production.  Harness mode gets an ephemeral key so tests can exercise
    the same verification path without putting signing material in the repo.
    """

    def __init__(self, private_key: ed25519.Ed25519PrivateKey):
        self.private_key = private_key

    @classmethod
    def from_environment(cls, *, test_mode: bool) -> "AssignmentSigner | None":
        encoded = os.environ.get("AUTHENTICATOR_ASSIGNMENT_SIGNING_PRIVATE_KEY")
        if not encoded:
            return cls(ed25519.Ed25519PrivateKey.generate()) if test_mode else None
        try:
            private_key = serialization.load_pem_private_key(
                encoded.encode("utf-8"),
                password=None,
            )
        except (ValueError, TypeError, UnicodeError) as exc:
            raise ValueError("AUTHENTICATOR_ASSIGNMENT_SIGNING_PRIVATE_KEY is invalid") from exc
        if not isinstance(private_key, ed25519.Ed25519PrivateKey):
            raise ValueError("assignment signing key must be Ed25519")
        return cls(private_key)

    @classmethod
    def generate(cls) -> "AssignmentSigner":
        return cls(ed25519.Ed25519PrivateKey.generate())

    @property
    def public_key_base64(self) -> str:
        return base64.b64encode(
            self.private_key.public_key().public_bytes(
                serialization.Encoding.DER,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        ).decode("ascii")

    def sign(self, payload: bytes) -> str:
        return base64.b64encode(self.private_key.sign(payload)).decode("ascii")


def verify_profile_registration_signature(
    profile: dict[str, object],
    signature_base64: str,
    public_key_base64: str,
) -> bool:
    """Verify the control plane's authorization of a source profile.

    The gateway still issues the device assignment signature itself. This
    separate proof authorizes the requested profile before it is inserted
    into gateway state, so a worker credential cannot manufacture a profile.
    """
    try:
        public_key_der = base64.b64decode(public_key_base64.encode("ascii"), validate=True)
        public_key = serialization.load_der_public_key(public_key_der)
        if not isinstance(public_key, ed25519.Ed25519PublicKey):
            return False
        signature = base64.b64decode(signature_base64.encode("ascii"), validate=True)
        payload = json.dumps(
            profile,
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")
        public_key.verify(signature, payload)
        return True
    except (ValueError, TypeError, UnicodeError, UnsupportedAlgorithm):
        return False


def certificate_fingerprint(certificate: x509.Certificate) -> str:
    return certificate.fingerprint(hashes.SHA256()).hex()


def public_key_base64_from_csr(csr_pem: str, device_id: str) -> str:
    """Validate an enrollment CSR and return its canonical public key.

    The CSR is the proof of possession of the device's private key.  The
    subject CN is required to match the separately authenticated device ID so
    a valid CSR cannot be replayed to enroll a different device identity.
    """
    try:
        csr = x509.load_pem_x509_csr(csr_pem.encode("ascii"))
        if not csr.is_signature_valid:
            raise ValueError("device CSR signature is invalid")
        common_names = csr.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        if len(common_names) != 1 or common_names[0].value != device_id:
            raise ValueError("device CSR subject does not match device ID")
        public_key = csr.public_key()
        if not isinstance(public_key, ec.EllipticCurvePublicKey) or public_key.curve.name != "secp256r1":
            raise ValueError("device CSR must use a P-256 EC key")
        public_key_der = public_key.public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        return base64.b64encode(public_key_der).decode("ascii")
    except (UnicodeEncodeError, ValueError, TypeError, UnsupportedAlgorithm) as exc:
        if isinstance(exc, ValueError) and str(exc).startswith("device CSR"):
            raise
        raise ValueError("invalid device CSR") from exc


def assignment_signing_payload(
    *,
    assignment_id: str,
    device_id: str,
    issued_at: datetime,
    expires_at: datetime,
    source_profile: dict[str, object],
) -> bytes:
    """Build the cross-platform canonical assignment signing payload."""
    def timestamp(value: datetime) -> str:
        return value.astimezone(UTC).isoformat().replace("+00:00", "Z")

    return json.dumps(
        {
            "assignment_id": assignment_id,
            "device_id": device_id,
            "expires_at": timestamp(expires_at),
            "issued_at": timestamp(issued_at),
            "source_profile": source_profile,
        },
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")


class CertificateAuthority:
    """Small CA used by the harness and by explicitly configured gateways.

    The harness can generate an ephemeral CA for deterministic local tests. A
    non-test deployment must provide the CA certificate and private key through
    protected environment configuration; no repository default is accepted.
    """

    def __init__(self, certificate: x509.Certificate, private_key: object):
        self.certificate = certificate
        self.private_key = private_key

    @classmethod
    def from_environment(cls, *, test_mode: bool) -> CertificateAuthority | None:
        certificate_pem = os.environ.get("AUTHENTICATOR_DEVICE_CA_CERT")
        private_key_pem = os.environ.get("AUTHENTICATOR_DEVICE_CA_KEY")
        if bool(certificate_pem) != bool(private_key_pem):
            raise ValueError(
                "AUTHENTICATOR_DEVICE_CA_CERT and AUTHENTICATOR_DEVICE_CA_KEY must be configured together"
            )
        if certificate_pem and private_key_pem:
            password = os.environ.get("AUTHENTICATOR_DEVICE_CA_KEY_PASSWORD")
            private_key = serialization.load_pem_private_key(
                private_key_pem.encode("utf-8"),
                password=password.encode("utf-8") if password else None,
            )
            certificate = x509.load_pem_x509_certificate(certificate_pem.encode("utf-8"))
            if not certificate.subject == certificate.issuer:
                raise ValueError("device CA certificate must be self-signed")
            return cls(certificate, private_key)
        if not test_mode:
            return None
        return cls._generate_test_authority()

    @classmethod
    def _generate_test_authority(cls) -> CertificateAuthority:
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        now = datetime.now(UTC)
        subject = x509.Name(
            [
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Riftweld Test"),
                x509.NameAttribute(NameOID.COMMON_NAME, "Riftweld Device Test CA"),
            ]
        )
        certificate = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(subject)
            .public_key(private_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=1))
            .not_valid_after(now + timedelta(days=2))
            .add_extension(x509.BasicConstraints(ca=True, path_length=1), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=True,
                    crl_sign=True,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .sign(private_key, hashes.SHA256())
        )
        return cls(certificate, private_key)

    @property
    def certificate_pem(self) -> str:
        return self.certificate.public_bytes(serialization.Encoding.PEM).decode("ascii")

    def issue(self, *, device_id: str, public_key_base64: str) -> IssuedDeviceCertificate:
        try:
            public_key_der = base64.b64decode(public_key_base64.encode("ascii"), validate=True)
            public_key = serialization.load_der_public_key(public_key_der)
        except (ValueError, TypeError, UnicodeError) as exc:
            raise ValueError("invalid device public key") from exc

        now = datetime.now(UTC)
        expires_at = now + timedelta(days=7)
        certificate = (
            x509.CertificateBuilder()
            .subject_name(
                x509.Name(
                    [
                        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Riftweld"),
                        x509.NameAttribute(NameOID.COMMON_NAME, device_id),
                    ]
                )
            )
            .issuer_name(self.certificate.subject)
            .public_key(public_key)
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=1))
            .not_valid_after(expires_at)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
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
                x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]),
                critical=False,
            )
            .add_extension(
                x509.SubjectAlternativeName(
                    [x509.UniformResourceIdentifier(f"urn:riftweld:device:{device_id}")]
                ),
                critical=False,
            )
            .sign(self.private_key, hashes.SHA256())
        )
        chain = (
            certificate.public_bytes(serialization.Encoding.PEM)
            + self.certificate.public_bytes(serialization.Encoding.PEM)
        ).decode("ascii")
        return IssuedDeviceCertificate(
            certificate_chain_pem=chain,
            serial=str(certificate.serial_number),
            fingerprint_sha256=certificate_fingerprint(certificate),
            expires_at=expires_at,
        )
