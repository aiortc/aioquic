import datetime
import ipaddress
import logging
import os
import re
import ssl
import struct
from collections.abc import Callable, Generator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from enum import Enum, IntEnum
from functools import partial
from typing import Any, TypeVar, cast

import certifi
from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes, hmac, serialization
from cryptography.hazmat.primitives.asymmetric import (
    dsa,
    ec,
    ed448,
    ed25519,
    mlkem,
    padding,
    rsa,
    x448,
    x25519,
)
from cryptography.hazmat.primitives.asymmetric.types import (
    CertificateIssuerPublicKeyTypes,
    PrivateKeyTypes,
)
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.x509.verification import PolicyBuilder, Store, VerificationError

from .buffer import Buffer, BufferReadError, BufferWriter

TLS_VERSION_1_2 = 0x0303
TLS_VERSION_1_3 = 0x0304

# A HelloRetryRequest is a ServerHello with this random (RFC 9846 section 4.2.3).
HELLO_RETRY_REQUEST_RANDOM = bytes.fromhex(
    "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c"
)

CLIENT_CONTEXT_STRING = b"TLS 1.3, client CertificateVerify"
SERVER_CONTEXT_STRING = b"TLS 1.3, server CertificateVerify"

# TLS allows handshake messages of up to 16 MiB, but handshakes need far less, so
# we refuse to buffer larger ones.
MAX_HANDSHAKE_MESSAGE_SIZE = 65536

T = TypeVar("T")


# facilitate mocking for the test suite
def utcnow() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc)


class AlertDescription(IntEnum):
    close_notify = 0
    unexpected_message = 10
    bad_record_mac = 20
    record_overflow = 22
    handshake_failure = 40
    bad_certificate = 42
    unsupported_certificate = 43
    certificate_revoked = 44
    certificate_expired = 45
    certificate_unknown = 46
    illegal_parameter = 47
    unknown_ca = 48
    access_denied = 49
    decode_error = 50
    decrypt_error = 51
    protocol_version = 70
    insufficient_security = 71
    internal_error = 80
    inappropriate_fallback = 86
    user_canceled = 90
    missing_extension = 109
    unsupported_extension = 110
    unrecognized_name = 112
    bad_certificate_status_response = 113
    unknown_psk_identity = 115
    certificate_required = 116
    no_application_protocol = 120


class Alert(Exception):
    description: AlertDescription


class AlertBadCertificate(Alert):
    description = AlertDescription.bad_certificate


class AlertCertificateExpired(Alert):
    description = AlertDescription.certificate_expired


class AlertDecodeError(Alert):
    description = AlertDescription.decode_error


class AlertDecryptError(Alert):
    description = AlertDescription.decrypt_error


class AlertHandshakeFailure(Alert):
    description = AlertDescription.handshake_failure


class AlertIllegalParameter(Alert):
    description = AlertDescription.illegal_parameter


class AlertInternalError(Alert):
    description = AlertDescription.internal_error


class AlertMissingExtension(Alert):
    description = AlertDescription.missing_extension


class AlertNoApplicationProtocol(Alert):
    description = AlertDescription.no_application_protocol


class AlertProtocolVersion(Alert):
    description = AlertDescription.protocol_version


class AlertUnexpectedMessage(Alert):
    description = AlertDescription.unexpected_message


class AlertUnsupportedCertificate(Alert):
    description = AlertDescription.unsupported_certificate


class AlertUnsupportedExtension(Alert):
    description = AlertDescription.unsupported_extension


class Direction(Enum):
    DECRYPT = 0
    ENCRYPT = 1


class Epoch(Enum):
    INITIAL = 0
    ZERO_RTT = 1
    HANDSHAKE = 2
    ONE_RTT = 3


class State(Enum):
    CLIENT_HANDSHAKE_START = 0
    CLIENT_EXPECT_SERVER_HELLO = 1
    CLIENT_EXPECT_ENCRYPTED_EXTENSIONS = 2
    CLIENT_EXPECT_CERTIFICATE_REQUEST_OR_CERTIFICATE = 3
    CLIENT_EXPECT_CERTIFICATE = 4
    CLIENT_EXPECT_CERTIFICATE_VERIFY = 5
    CLIENT_EXPECT_FINISHED = 6
    CLIENT_POST_HANDSHAKE = 7

    SERVER_EXPECT_CLIENT_HELLO = 8
    SERVER_EXPECT_CERTIFICATE = 9
    SERVER_EXPECT_CERTIFICATE_VERIFY = 10
    SERVER_EXPECT_FINISHED = 11
    SERVER_POST_HANDSHAKE = 12


def hkdf_label(label: bytes, hash_value: bytes, length: int) -> bytes:
    full_label = b"tls13 " + label
    return (
        struct.pack("!HB", length, len(full_label))
        + full_label
        + struct.pack("!B", len(hash_value))
        + hash_value
    )


def hkdf_expand_label(
    algorithm: hashes.HashAlgorithm,
    secret: bytes,
    label: bytes,
    hash_value: bytes,
    length: int,
) -> bytes:
    return HKDFExpand(
        algorithm=algorithm,
        length=length,
        info=hkdf_label(label, hash_value, length),
    ).derive(secret)


def hkdf_extract(
    algorithm: hashes.HashAlgorithm, salt: bytes, key_material: bytes
) -> bytes:
    h = hmac.HMAC(salt, algorithm)
    h.update(key_material)
    return h.finalize()


def _certificate_names(
    certificate: x509.Certificate,
) -> list[x509.DNSName | x509.IPAddress]:
    """
    Return the DNS names and IP addresses `certificate` is valid for.
    """
    try:
        alternative_names = certificate.extensions.get_extension_for_class(
            x509.SubjectAlternativeName
        ).value
    except x509.ExtensionNotFound:
        return []
    names: list[x509.DNSName | x509.IPAddress] = []
    for dns_name in alternative_names.get_values_for_type(x509.DNSName):
        # A wildcard is a pattern, so use a name it covers.
        if dns_name.startswith("*."):
            dns_name = "wildcard" + dns_name[1:]
        names.append(x509.DNSName(dns_name))
    for ip_address in alternative_names.get_values_for_type(x509.IPAddress):
        names.append(x509.IPAddress(ip_address))
    return names


def _load_cert_chain(
    certfile: str | os.PathLike,
    keyfile: str | os.PathLike | None = None,
    password: bytes | str | None = None,
) -> tuple[x509.Certificate, list[x509.Certificate], PrivateKeyTypes]:
    """
    Load a certificate, its intermediate certificates and its private key.
    """
    if isinstance(password, str):
        password = password.encode("utf8")

    with open(certfile, "rb") as fp:
        data = fp.read()
    certificates = x509.load_pem_x509_certificates(data)

    if keyfile is not None:
        with open(keyfile, "rb") as fp:
            private_key = serialization.load_pem_private_key(
                fp.read(), password=password
            )
    else:
        # Find a PEM-encoded private key, either in PKCS#8 format ("PRIVATE KEY"
        # or "ENCRYPTED PRIVATE KEY") or in a traditional format such as
        # "RSA PRIVATE KEY".
        match = re.search(
            rb"-----BEGIN ([A-Z ]*)PRIVATE KEY-----.*?-----END \1PRIVATE KEY-----",
            data,
            re.DOTALL,
        )
        if match is None:
            raise ValueError("Certificate file does not contain a private key")
        private_key = serialization.load_pem_private_key(
            match.group(0), password=password
        )

    if private_key.public_key() != certificates[0].public_key():
        raise ValueError("Private key does not match the certificate")

    return certificates[0], certificates[1:], private_key


def verify_certificate(
    certificate: x509.Certificate,
    chain: list[x509.Certificate] = [],
    server_name: str | None = None,
    cadata: bytes | None = None,
    cafile: str | None = None,
    capath: str | None = None,
) -> None:
    # Verify the validity period.
    now = utcnow()
    if now < certificate.not_valid_before_utc:
        raise AlertCertificateExpired("Certificate is not valid yet")
    if now > certificate.not_valid_after_utc:
        raise AlertCertificateExpired("Certificate is no longer valid")

    # Load the trusted CAs.
    anchors: list[x509.Certificate] = []

    if cadata is None and cafile is None and capath is None:
        # Load defaults from certifi.
        cafile = certifi.where()

    if cadata is not None:
        anchors.extend(x509.load_pem_x509_certificates(cadata))

    if cafile is not None:
        with open(cafile, "rb") as fp:
            anchors.extend(x509.load_pem_x509_certificates(fp.read()))

    if capath is not None:
        # Read the directory as OpenSSL does: only the files named after the
        # hash of a certificate's subject, such as those c_rehash creates.
        for name in sorted(os.listdir(capath)):
            if re.fullmatch(r"[0-9a-f]{8}\.[0-9]+", name):
                with open(os.path.join(capath, name), "rb") as fp:
                    anchors.extend(x509.load_pem_x509_certificates(fp.read()))

    # Names are only parsed when accessed, and the verifier accepts a malformed
    # one, so parse them first.
    try:
        for cert in [certificate, *chain]:
            _ = (cert.subject, cert.issuer)
    except ValueError as exc:
        raise AlertBadCertificate("Certificate could not be parsed") from exc

    # Verify the certificate chain and the subject. The verifier always checks a
    # name, so without a server name, it checks one of the certificate's own.
    if not anchors:
        raise AlertBadCertificate("No trusted CA certificates were found")
    subjects: list[x509.DNSName | x509.IPAddress]
    if server_name is None:
        try:
            subjects = _certificate_names(certificate)
        except Exception as exc:
            raise AlertBadCertificate(
                "Certificate extensions could not be parsed"
            ) from exc
    else:
        try:
            subjects = [x509.IPAddress(ipaddress.ip_address(server_name))]
        except ValueError:
            subjects = [x509.DNSName(server_name)]
    policy = PolicyBuilder().store(Store(anchors)).time(now)
    for subject in subjects:
        try:
            verifier = policy.build_server_verifier(subject)
        except ValueError as exc:
            # cryptography refuses names which are not valid hostnames, such as
            # those with underscores (RFC 5280 section 4.2.1.6).
            if server_name is not None:
                raise AlertBadCertificate(
                    "Server name is not a valid DNS name"
                ) from exc
            continue
        try:
            verifier.verify(certificate, chain)
        except VerificationError as exc:
            raise AlertBadCertificate(str(exc)) from exc
        return
    raise AlertBadCertificate("Certificate has no name to verify it against")


class CipherSuite(IntEnum):
    """
    A TLS cipher suite.
    """

    TLS_AES_128_GCM_SHA256 = 0x1301
    TLS_AES_256_GCM_SHA384 = 0x1302
    TLS_CHACHA20_POLY1305_SHA256 = 0x1303
    TLS_EMPTY_RENEGOTIATION_INFO_SCSV = 0x00FF

    # Names used before the TLS_ prefix was added, kept for compatibility.
    # Defined after the new names, they are aliases and never a member's name.
    AES_128_GCM_SHA256 = TLS_AES_128_GCM_SHA256
    AES_256_GCM_SHA384 = TLS_AES_256_GCM_SHA384
    CHACHA20_POLY1305_SHA256 = TLS_CHACHA20_POLY1305_SHA256
    EMPTY_RENEGOTIATION_INFO_SCSV = TLS_EMPTY_RENEGOTIATION_INFO_SCSV


class CompressionMethod(IntEnum):
    NULL = 0


# Members are the extensions we recognize, which a ServerHello or
# EncryptedExtensions must not carry unless allowed there (RFC 9846 section 4.3).
class ExtensionType(IntEnum):
    SERVER_NAME = 0
    STATUS_REQUEST = 5
    SUPPORTED_GROUPS = 10
    SIGNATURE_ALGORITHMS = 13
    ALPN = 16
    COMPRESS_CERTIFICATE = 27
    PRE_SHARED_KEY = 41
    EARLY_DATA = 42
    SUPPORTED_VERSIONS = 43
    COOKIE = 44
    PSK_KEY_EXCHANGE_MODES = 45
    KEY_SHARE = 51
    QUIC_TRANSPORT_PARAMETERS = 0x0039


class Group(IntEnum):
    SECP256R1 = 0x0017
    SECP384R1 = 0x0018
    SECP521R1 = 0x0019
    X25519 = 0x001D
    X448 = 0x001E
    X25519MLKEM768 = 0x11EC
    GREASE = 0xAAAA


class HandshakeType(IntEnum):
    CLIENT_HELLO = 1
    SERVER_HELLO = 2
    NEW_SESSION_TICKET = 4
    END_OF_EARLY_DATA = 5
    ENCRYPTED_EXTENSIONS = 8
    CERTIFICATE = 11
    CERTIFICATE_REQUEST = 13
    CERTIFICATE_VERIFY = 15
    FINISHED = 20
    KEY_UPDATE = 24
    COMPRESSED_CERTIFICATE = 25
    MESSAGE_HASH = 254


class NameType(IntEnum):
    HOST_NAME = 0


class PskKeyExchangeMode(IntEnum):
    PSK_KE = 0
    PSK_DHE_KE = 1


class SignatureAlgorithm(IntEnum):
    ECDSA_SECP256R1_SHA256 = 0x0403
    ECDSA_SECP384R1_SHA384 = 0x0503
    ECDSA_SECP521R1_SHA512 = 0x0603
    ED25519 = 0x0807
    ED448 = 0x0808
    RSA_PKCS1_SHA256 = 0x0401
    RSA_PKCS1_SHA384 = 0x0501
    RSA_PKCS1_SHA512 = 0x0601
    RSA_PSS_PSS_SHA256 = 0x0809
    RSA_PSS_PSS_SHA384 = 0x080A
    RSA_PSS_PSS_SHA512 = 0x080B
    RSA_PSS_RSAE_SHA256 = 0x0804
    RSA_PSS_RSAE_SHA384 = 0x0805
    RSA_PSS_RSAE_SHA512 = 0x0806

    # legacy
    RSA_PKCS1_SHA1 = 0x0201
    SHA1_DSA = 0x0202
    ECDSA_SHA1 = 0x0203


# BLOCKS


@contextmanager
def pull_block(buf: Buffer, capacity: int) -> Generator:
    length = int.from_bytes(buf.pull_bytes(capacity), byteorder="big")
    end = buf.tell() + length
    yield length
    if buf.tell() != end:
        # There was trailing garbage or our parsing was bad.
        raise AlertDecodeError("extra bytes at the end of a block")


@contextmanager
def push_block(buf: BufferWriter, capacity: int) -> Generator:
    """
    Context manager to push a variable-length block, with `capacity` bytes
    to write the length.
    """
    start = len(buf)
    buf.push_bytes(bytes(capacity))
    yield
    length = len(buf) - start - capacity
    buf[start : start + capacity] = length.to_bytes(capacity, byteorder="big")


# LISTS


class SkipItem(Exception):
    "There is nothing to append for this invocation of a pull_list() func"


def pull_list(buf: Buffer, capacity: int, func: Callable[[], T]) -> list[T]:
    """
    Pull a list of items.

    If the callable raises SkipItem, then iteration continues but nothing
    is added to the list.
    """
    items = []
    with pull_block(buf, capacity) as length:
        end = buf.tell() + length
        while buf.tell() < end:
            try:
                items.append(func())
            except SkipItem:
                pass
    return items


def push_list(
    buf: BufferWriter, capacity: int, func: Callable[[T], None], values: Sequence[T]
) -> None:
    """
    Push a list of items.
    """
    with push_block(buf, capacity):
        for value in values:
            func(value)


def pull_opaque(buf: Buffer, capacity: int) -> bytes:
    """
    Pull an opaque value prefixed by a length.
    """
    with pull_block(buf, capacity) as length:
        return buf.pull_bytes(length)


def push_opaque(buf: BufferWriter, capacity: int, value: bytes) -> None:
    """
    Push an opaque value prefix by a length.
    """
    with push_block(buf, capacity):
        buf.push_bytes(value)


def pull_extensions(buf: Buffer, func: Callable[[int, int], None]) -> None:
    """
    Pull a list of extensions, calling `func` with the type and length of each.
    """
    extension_types: set[int] = set()

    def pull_extension() -> None:
        extension_type = buf.pull_uint16()
        # An extension type must not appear twice (RFC 9846 section 4.3).
        if extension_type in extension_types:
            raise AlertIllegalParameter(f"Extension {extension_type:#06x} is repeated")
        extension_types.add(extension_type)

        # Data left over after the extension's structure requires a
        # decode_error (RFC 9846 section 4.3).
        with pull_block(buf, 2) as extension_length:
            func(extension_type, extension_length)

    pull_list(buf, 2, pull_extension)


@contextmanager
def push_extension(buf: BufferWriter, extension_type: int) -> Generator:
    buf.push_uint16(extension_type)
    with push_block(buf, 2):
        yield


# ServerName


def pull_server_name(buf: Buffer) -> str:
    with pull_block(buf, 2):
        name_type = buf.pull_uint8()
        if name_type != NameType.HOST_NAME:
            # We don't know this name_type.
            raise AlertIllegalParameter(
                f"ServerName has an unknown name type {name_type}"
            )
        try:
            return pull_opaque(buf, 2).decode("ascii")
        except UnicodeDecodeError:
            # The host name must be ASCII (RFC 6066 section 3).
            raise AlertDecodeError("ServerName is not ASCII")


def push_server_name(buf: BufferWriter, server_name: str) -> None:
    with push_block(buf, 2):
        buf.push_uint8(NameType.HOST_NAME)
        push_opaque(buf, 2, server_name.encode("ascii"))


# KeyShareEntry


KeyShareEntry = tuple[int, bytes]


def pull_key_share(buf: Buffer) -> KeyShareEntry:
    group = buf.pull_uint16()
    data = pull_opaque(buf, 2)
    return (group, data)


def push_key_share(buf: BufferWriter, value: KeyShareEntry) -> None:
    buf.push_uint16(value[0])
    push_opaque(buf, 2, value[1])


# ALPN


def pull_alpn_protocol(buf: Buffer) -> str:
    try:
        return pull_opaque(buf, 1).decode("ascii")
    except UnicodeDecodeError:
        # We can get arbitrary bytes values for alpns from greasing,
        # but we expect them to be strings in the rest of the API, so
        # we ignore them if they don't decode as ASCII.
        raise SkipItem


def push_alpn_protocol(buf: BufferWriter, protocol: str) -> None:
    push_opaque(buf, 1, protocol.encode("ascii"))


# PRE SHARED KEY

PskIdentity = tuple[bytes, int]


@dataclass
class OfferedPsks:
    identities: list[PskIdentity]
    binders: list[bytes]


def pull_psk_identity(buf: Buffer) -> PskIdentity:
    identity = pull_opaque(buf, 2)
    obfuscated_ticket_age = buf.pull_uint32()
    return (identity, obfuscated_ticket_age)


def push_psk_identity(buf: BufferWriter, entry: PskIdentity) -> None:
    push_opaque(buf, 2, entry[0])
    buf.push_uint32(entry[1])


def pull_psk_binder(buf: Buffer) -> bytes:
    return pull_opaque(buf, 1)


def push_psk_binder(buf: BufferWriter, binder: bytes) -> None:
    push_opaque(buf, 1, binder)


def pull_offered_psks(buf: Buffer) -> OfferedPsks:
    return OfferedPsks(
        identities=pull_list(buf, 2, partial(pull_psk_identity, buf)),
        binders=pull_list(buf, 2, partial(pull_psk_binder, buf)),
    )


def push_offered_psks(buf: BufferWriter, pre_shared_key: OfferedPsks) -> None:
    push_list(
        buf,
        2,
        partial(push_psk_identity, buf),
        pre_shared_key.identities,
    )
    push_list(
        buf,
        2,
        partial(push_psk_binder, buf),
        pre_shared_key.binders,
    )


# MESSAGES

Extension = tuple[int, bytes]


@dataclass
class ClientHello:
    random: bytes
    legacy_session_id: bytes
    cipher_suites: list[int]
    legacy_compression_methods: list[int]

    # extensions
    alpn_protocols: list[str] | None = None
    cookie: bytes | None = None
    early_data: bool = False
    key_share: list[KeyShareEntry] | None = None
    pre_shared_key: OfferedPsks | None = None
    psk_key_exchange_modes: list[int] | None = None
    server_name: str | None = None
    signature_algorithms: list[int] | None = None
    supported_groups: list[int] | None = None
    supported_versions: list[int] | None = None

    other_extensions: list[Extension] = field(default_factory=list)


def pull_cookie(buf: Buffer) -> bytes:
    cookie = pull_opaque(buf, 2)
    # An out-of-range length requires a decode_error (RFC 9846 section 6).
    if not cookie:
        raise AlertDecodeError("cookie is empty")
    return cookie


def pull_handshake_type(buf: Buffer, expected_type: HandshakeType) -> None:
    """
    Pull the message type and assert it is the expected one.

    If it is not, we have a programming error.
    """
    message_type = buf.pull_uint8()
    assert message_type == expected_type


def pull_legacy_session_id(buf: Buffer) -> bytes:
    legacy_session_id = pull_opaque(buf, 1)
    # An out-of-range length requires a decode_error (RFC 9846 section 6).
    if len(legacy_session_id) > 32:
        raise AlertDecodeError("legacy_session_id is too long")
    return legacy_session_id


def pull_client_hello(buf: Buffer) -> ClientHello:
    pull_handshake_type(buf, HandshakeType.CLIENT_HELLO)
    with pull_block(buf, 3):
        # A legacy_version other than 1.2 requires a protocol_version alert
        # (RFC 9846 section 4.2.2).
        if buf.pull_uint16() != TLS_VERSION_1_2:
            raise AlertProtocolVersion("ClientHello version is not 1.2")

        hello = ClientHello(
            random=buf.pull_bytes(32),
            legacy_session_id=pull_legacy_session_id(buf),
            cipher_suites=pull_list(buf, 2, buf.pull_uint16),
            legacy_compression_methods=pull_list(buf, 1, buf.pull_uint8),
        )

        # extensions
        after_psk = False

        def pull_extension(extension_type: int, extension_length: int) -> None:
            # pre_shared_key MUST be last
            nonlocal after_psk
            if after_psk:
                # the alert is Illegal Parameter per RFC 9846 section 4.3.11.
                raise AlertIllegalParameter(
                    "ClientHello has a pre_shared_key which is not the last extension"
                )

            if extension_type == ExtensionType.KEY_SHARE:
                hello.key_share = pull_list(buf, 2, partial(pull_key_share, buf))
            elif extension_type == ExtensionType.SUPPORTED_VERSIONS:
                hello.supported_versions = pull_list(buf, 1, buf.pull_uint16)
            elif extension_type == ExtensionType.SIGNATURE_ALGORITHMS:
                hello.signature_algorithms = pull_list(buf, 2, buf.pull_uint16)
            elif extension_type == ExtensionType.SUPPORTED_GROUPS:
                hello.supported_groups = pull_list(buf, 2, buf.pull_uint16)
            elif extension_type == ExtensionType.PSK_KEY_EXCHANGE_MODES:
                hello.psk_key_exchange_modes = pull_list(buf, 1, buf.pull_uint8)
            elif extension_type == ExtensionType.SERVER_NAME:
                hello.server_name = pull_server_name(buf)
            elif extension_type == ExtensionType.ALPN:
                hello.alpn_protocols = pull_list(
                    buf, 2, partial(pull_alpn_protocol, buf)
                )
            elif extension_type == ExtensionType.COOKIE:
                hello.cookie = pull_cookie(buf)
            elif extension_type == ExtensionType.EARLY_DATA:
                hello.early_data = True
            elif extension_type == ExtensionType.PRE_SHARED_KEY:
                hello.pre_shared_key = pull_offered_psks(buf)
                after_psk = True
            else:
                hello.other_extensions.append(
                    (extension_type, buf.pull_bytes(extension_length))
                )

        pull_extensions(buf, pull_extension)

    return hello


def push_client_hello(buf: BufferWriter, hello: ClientHello) -> None:
    buf.push_uint8(HandshakeType.CLIENT_HELLO)
    with push_block(buf, 3):
        buf.push_uint16(TLS_VERSION_1_2)
        buf.push_bytes(hello.random)
        push_opaque(buf, 1, hello.legacy_session_id)
        push_list(buf, 2, buf.push_uint16, hello.cipher_suites)
        push_list(buf, 1, buf.push_uint8, hello.legacy_compression_methods)

        # extensions
        with push_block(buf, 2):
            with push_extension(buf, ExtensionType.KEY_SHARE):
                push_list(buf, 2, partial(push_key_share, buf), hello.key_share)

            with push_extension(buf, ExtensionType.SUPPORTED_VERSIONS):
                push_list(buf, 1, buf.push_uint16, hello.supported_versions)

            with push_extension(buf, ExtensionType.SIGNATURE_ALGORITHMS):
                push_list(buf, 2, buf.push_uint16, hello.signature_algorithms)

            with push_extension(buf, ExtensionType.SUPPORTED_GROUPS):
                push_list(buf, 2, buf.push_uint16, hello.supported_groups)

            if hello.psk_key_exchange_modes is not None:
                with push_extension(buf, ExtensionType.PSK_KEY_EXCHANGE_MODES):
                    push_list(buf, 1, buf.push_uint8, hello.psk_key_exchange_modes)

            if hello.server_name is not None:
                with push_extension(buf, ExtensionType.SERVER_NAME):
                    push_server_name(buf, hello.server_name)

            if hello.alpn_protocols is not None:
                with push_extension(buf, ExtensionType.ALPN):
                    push_list(
                        buf, 2, partial(push_alpn_protocol, buf), hello.alpn_protocols
                    )

            if hello.cookie is not None:
                with push_extension(buf, ExtensionType.COOKIE):
                    push_opaque(buf, 2, hello.cookie)

            for extension_type, extension_value in hello.other_extensions:
                with push_extension(buf, extension_type):
                    buf.push_bytes(extension_value)

            if hello.early_data:
                with push_extension(buf, ExtensionType.EARLY_DATA):
                    pass

            # pre_shared_key MUST be last
            if hello.pre_shared_key is not None:
                with push_extension(buf, ExtensionType.PRE_SHARED_KEY):
                    push_offered_psks(buf, hello.pre_shared_key)


@dataclass
class ServerHello:
    random: bytes
    legacy_session_id: bytes
    cipher_suite: int
    compression_method: int

    # extensions
    cookie: bytes | None = None
    key_share: KeyShareEntry | None = None
    pre_shared_key: int | None = None
    selected_group: int | None = None
    supported_version: int | None = None
    other_extensions: list[tuple[int, bytes]] = field(default_factory=list)


def pull_server_hello(buf: Buffer) -> ServerHello:
    pull_handshake_type(buf, HandshakeType.SERVER_HELLO)
    with pull_block(buf, 3):
        # A legacy_version other than 1.2 requires a protocol_version alert
        # (RFC 9846 section 4.2.3).
        if buf.pull_uint16() != TLS_VERSION_1_2:
            raise AlertProtocolVersion("ServerHello version is not 1.2")

        hello = ServerHello(
            random=buf.pull_bytes(32),
            legacy_session_id=pull_legacy_session_id(buf),
            cipher_suite=buf.pull_uint16(),
            compression_method=buf.pull_uint8(),
        )

        # A HelloRetryRequest has different extensions (RFC 9846 section 4.2.4):
        # key_share only has the selected group, and a cookie may be sent.
        is_hello_retry_request = hello.random == HELLO_RETRY_REQUEST_RANDOM

        # extensions
        def pull_extension(extension_type: int, extension_length: int) -> None:
            if extension_type == ExtensionType.SUPPORTED_VERSIONS:
                hello.supported_version = buf.pull_uint16()
            elif extension_type == ExtensionType.KEY_SHARE:
                if is_hello_retry_request:
                    hello.selected_group = buf.pull_uint16()
                else:
                    hello.key_share = pull_key_share(buf)
            elif extension_type == ExtensionType.COOKIE and is_hello_retry_request:
                hello.cookie = pull_cookie(buf)
            elif (
                extension_type == ExtensionType.PRE_SHARED_KEY
                and not is_hello_retry_request
            ):
                hello.pre_shared_key = buf.pull_uint16()
            else:
                hello.other_extensions.append(
                    (extension_type, buf.pull_bytes(extension_length))
                )

        pull_extensions(buf, pull_extension)

    return hello


def push_server_hello(buf: BufferWriter, hello: ServerHello) -> None:
    buf.push_uint8(HandshakeType.SERVER_HELLO)
    with push_block(buf, 3):
        buf.push_uint16(TLS_VERSION_1_2)
        buf.push_bytes(hello.random)

        push_opaque(buf, 1, hello.legacy_session_id)
        buf.push_uint16(hello.cipher_suite)
        buf.push_uint8(hello.compression_method)

        # extensions
        with push_block(buf, 2):
            if hello.supported_version is not None:
                with push_extension(buf, ExtensionType.SUPPORTED_VERSIONS):
                    buf.push_uint16(hello.supported_version)

            if hello.key_share is not None:
                with push_extension(buf, ExtensionType.KEY_SHARE):
                    push_key_share(buf, hello.key_share)

            if hello.selected_group is not None:
                with push_extension(buf, ExtensionType.KEY_SHARE):
                    buf.push_uint16(hello.selected_group)

            if hello.cookie is not None:
                with push_extension(buf, ExtensionType.COOKIE):
                    push_opaque(buf, 2, hello.cookie)

            if hello.pre_shared_key is not None:
                with push_extension(buf, ExtensionType.PRE_SHARED_KEY):
                    buf.push_uint16(hello.pre_shared_key)

            for extension_type, extension_value in hello.other_extensions:
                with push_extension(buf, extension_type):
                    buf.push_bytes(extension_value)


@dataclass
class NewSessionTicket:
    ticket_lifetime: int = 0
    ticket_age_add: int = 0
    ticket_nonce: bytes = b""
    ticket: bytes = b""

    # extensions
    max_early_data_size: int | None = None
    other_extensions: list[tuple[int, bytes]] = field(default_factory=list)


def pull_new_session_ticket(buf: Buffer) -> NewSessionTicket:
    new_session_ticket = NewSessionTicket()

    pull_handshake_type(buf, HandshakeType.NEW_SESSION_TICKET)
    with pull_block(buf, 3):
        new_session_ticket.ticket_lifetime = buf.pull_uint32()
        new_session_ticket.ticket_age_add = buf.pull_uint32()
        new_session_ticket.ticket_nonce = pull_opaque(buf, 1)
        new_session_ticket.ticket = pull_opaque(buf, 2)

        def pull_extension(extension_type: int, extension_length: int) -> None:
            if extension_type == ExtensionType.EARLY_DATA:
                new_session_ticket.max_early_data_size = buf.pull_uint32()
            else:
                new_session_ticket.other_extensions.append(
                    (extension_type, buf.pull_bytes(extension_length))
                )

        pull_extensions(buf, pull_extension)

    return new_session_ticket


def push_new_session_ticket(
    buf: BufferWriter, new_session_ticket: NewSessionTicket
) -> None:
    buf.push_uint8(HandshakeType.NEW_SESSION_TICKET)
    with push_block(buf, 3):
        buf.push_uint32(new_session_ticket.ticket_lifetime)
        buf.push_uint32(new_session_ticket.ticket_age_add)
        push_opaque(buf, 1, new_session_ticket.ticket_nonce)
        push_opaque(buf, 2, new_session_ticket.ticket)

        with push_block(buf, 2):
            if new_session_ticket.max_early_data_size is not None:
                with push_extension(buf, ExtensionType.EARLY_DATA):
                    buf.push_uint32(new_session_ticket.max_early_data_size)

            for extension_type, extension_value in new_session_ticket.other_extensions:
                with push_extension(buf, extension_type):
                    buf.push_bytes(extension_value)


@dataclass
class EncryptedExtensions:
    alpn_protocol: str | None = None
    early_data: bool = False

    other_extensions: list[tuple[int, bytes]] = field(default_factory=list)


def pull_encrypted_extensions(buf: Buffer) -> EncryptedExtensions:
    extensions = EncryptedExtensions()

    pull_handshake_type(buf, HandshakeType.ENCRYPTED_EXTENSIONS)
    with pull_block(buf, 3):

        def pull_extension(extension_type: int, extension_length: int) -> None:
            if extension_type == ExtensionType.ALPN:
                protocols = pull_list(buf, 2, partial(pull_alpn_protocol, buf))

                # The server must select exactly one protocol (RFC 7301 section 3.1).
                if len(protocols) != 1:
                    raise AlertDecodeError(
                        "ALPN extension must contain exactly one protocol"
                    )
                extensions.alpn_protocol = protocols[0]
            elif extension_type == ExtensionType.EARLY_DATA:
                extensions.early_data = True
            else:
                extensions.other_extensions.append(
                    (extension_type, buf.pull_bytes(extension_length))
                )

        pull_extensions(buf, pull_extension)

    return extensions


def push_encrypted_extensions(
    buf: BufferWriter, extensions: EncryptedExtensions
) -> None:
    buf.push_uint8(HandshakeType.ENCRYPTED_EXTENSIONS)
    with push_block(buf, 3):
        with push_block(buf, 2):
            if extensions.alpn_protocol is not None:
                with push_extension(buf, ExtensionType.ALPN):
                    push_list(
                        buf,
                        2,
                        partial(push_alpn_protocol, buf),
                        [extensions.alpn_protocol],
                    )

            if extensions.early_data:
                with push_extension(buf, ExtensionType.EARLY_DATA):
                    pass

            for extension_type, extension_value in extensions.other_extensions:
                with push_extension(buf, extension_type):
                    buf.push_bytes(extension_value)


CertificateEntry = tuple[bytes, bytes]


@dataclass
class Certificate:
    request_context: bytes = b""
    certificates: list[CertificateEntry] = field(default_factory=list)


def pull_certificate(buf: Buffer) -> Certificate:
    certificate = Certificate()

    pull_handshake_type(buf, HandshakeType.CERTIFICATE)
    with pull_block(buf, 3):
        certificate.request_context = pull_opaque(buf, 1)

        def pull_certificate_entry(buf: Buffer) -> CertificateEntry:
            data = pull_opaque(buf, 3)
            extensions = pull_opaque(buf, 2)
            return (data, extensions)

        certificate.certificates = pull_list(
            buf, 3, partial(pull_certificate_entry, buf)
        )

    return certificate


def push_certificate(buf: BufferWriter, certificate: Certificate) -> None:
    buf.push_uint8(HandshakeType.CERTIFICATE)
    with push_block(buf, 3):
        push_opaque(buf, 1, certificate.request_context)

        def push_certificate_entry(buf: BufferWriter, entry: CertificateEntry) -> None:
            push_opaque(buf, 3, entry[0])
            push_opaque(buf, 2, entry[1])

        push_list(
            buf, 3, partial(push_certificate_entry, buf), certificate.certificates
        )


@dataclass
class CertificateRequest:
    request_context: bytes = b""
    signature_algorithms: list[int] | None = None
    other_extensions: list[tuple[int, bytes]] = field(default_factory=list)


def pull_certificate_request(buf: Buffer) -> CertificateRequest:
    certificate_request = CertificateRequest()

    pull_handshake_type(buf, HandshakeType.CERTIFICATE_REQUEST)
    with pull_block(buf, 3):
        certificate_request.request_context = pull_opaque(buf, 1)

        def pull_extension(extension_type: int, extension_length: int) -> None:
            if extension_type == ExtensionType.SIGNATURE_ALGORITHMS:
                certificate_request.signature_algorithms = pull_list(
                    buf, 2, buf.pull_uint16
                )
            else:
                certificate_request.other_extensions.append(
                    (extension_type, buf.pull_bytes(extension_length))
                )

        pull_extensions(buf, pull_extension)

    return certificate_request


def push_certificate_request(
    buf: BufferWriter, certificate_request: CertificateRequest
) -> None:
    buf.push_uint8(HandshakeType.CERTIFICATE_REQUEST)
    with push_block(buf, 3):
        push_opaque(buf, 1, certificate_request.request_context)

        with push_block(buf, 2):
            with push_extension(buf, ExtensionType.SIGNATURE_ALGORITHMS):
                push_list(
                    buf, 2, buf.push_uint16, certificate_request.signature_algorithms
                )

            for extension_type, extension_value in certificate_request.other_extensions:
                with push_extension(buf, extension_type):
                    buf.push_bytes(extension_value)


@dataclass
class CertificateVerify:
    algorithm: int
    signature: bytes


def pull_certificate_verify(buf: Buffer) -> CertificateVerify:
    pull_handshake_type(buf, HandshakeType.CERTIFICATE_VERIFY)
    with pull_block(buf, 3):
        algorithm = buf.pull_uint16()
        signature = pull_opaque(buf, 2)

    return CertificateVerify(algorithm=algorithm, signature=signature)


def push_certificate_verify(buf: BufferWriter, verify: CertificateVerify) -> None:
    buf.push_uint8(HandshakeType.CERTIFICATE_VERIFY)
    with push_block(buf, 3):
        buf.push_uint16(verify.algorithm)
        push_opaque(buf, 2, verify.signature)


@dataclass
class Finished:
    verify_data: bytes = b""


def pull_finished(buf: Buffer) -> Finished:
    finished = Finished()

    pull_handshake_type(buf, HandshakeType.FINISHED)
    finished.verify_data = pull_opaque(buf, 3)

    return finished


def push_finished(buf: BufferWriter, finished: Finished) -> None:
    buf.push_uint8(HandshakeType.FINISHED)
    push_opaque(buf, 3, finished.verify_data)


# CONTEXT


class KeyExchange:
    """
    An ephemeral key exchange in a group.

    `key_share` is sent to the peer, and :meth:`complete` derives the shared
    secret from the peer's key share.
    """

    def __init__(self, group: int) -> None:
        self._mlkem_private_key: mlkem.MLKEM768PrivateKey | None = None
        self._private_key: (
            ec.EllipticCurvePrivateKey | x25519.X25519PrivateKey | x448.X448PrivateKey
        )
        if group == Group.X25519MLKEM768:
            self._mlkem_private_key = mlkem.MLKEM768PrivateKey.generate()
            self._private_key = x25519.X25519PrivateKey.generate()
        elif group == Group.X25519:
            self._private_key = x25519.X25519PrivateKey.generate()
        elif group == Group.X448:
            self._private_key = x448.X448PrivateKey.generate()
        else:
            self._private_key = ec.generate_private_key(GROUP_TO_CURVE[group]())

        public_key = self._private_key.public_key()
        if isinstance(public_key, ec.EllipticCurvePublicKey):
            public_bytes = public_key.public_bytes(
                Encoding.X962, PublicFormat.UncompressedPoint
            )
        else:
            public_bytes = public_key.public_bytes(Encoding.Raw, PublicFormat.Raw)
        if self._mlkem_private_key is not None:
            # The ML-KEM encapsulation key comes first (RFC 10024 section 4.1).
            public_bytes = (
                self._mlkem_private_key.public_key().public_bytes_raw() + public_bytes
            )
        self.key_share: KeyShareEntry = (group, public_bytes)

    def complete(self, peer_key_share: bytes) -> bytes:
        """
        Return the shared secret.

        :param peer_key_share: The peer's key share.
        :raises ValueError:
            If the peer's key share is invalid.
        """
        mlkem_shared_secret = b""
        if self._mlkem_private_key is not None:
            # The 1088-byte ML-KEM ciphertext comes first, and its shared secret
            # too (RFC 10024 sections 4.2 and 4.3).
            mlkem_shared_secret = self._mlkem_private_key.decapsulate(
                peer_key_share[:1088]
            )
            peer_key_share = peer_key_share[1088:]

        private_key = self._private_key
        if isinstance(private_key, x25519.X25519PrivateKey):
            shared_secret = private_key.exchange(
                x25519.X25519PublicKey.from_public_bytes(peer_key_share)
            )
        elif isinstance(private_key, x448.X448PrivateKey):
            shared_secret = private_key.exchange(
                x448.X448PublicKey.from_public_bytes(peer_key_share)
            )
        else:
            shared_secret = private_key.exchange(
                ec.ECDH(),
                ec.EllipticCurvePublicKey.from_encoded_point(
                    private_key.curve, peer_key_share
                ),
            )
        return mlkem_shared_secret + shared_secret

    @classmethod
    def respond(cls, group: int, peer_key_share: bytes) -> tuple[bytes, KeyShareEntry]:
        """
        Return the shared secret and the key share to send back, as the server.

        :param group: The group of the client's key share.
        :param peer_key_share: The client's key share.
        :raises ValueError:
            If the client's key share is invalid.
        """
        if group == Group.X25519MLKEM768:
            # Encapsulate to the client's 1184-byte ML-KEM encapsulation key, and
            # send the ciphertext before our X25519 share (RFC 10024 section 4).
            mlkem_shared_secret, ciphertext = mlkem.MLKEM768PublicKey.from_public_bytes(
                peer_key_share[:1184]
            ).encapsulate()
            shared_secret, (_, key_share) = cls.respond(
                Group.X25519, peer_key_share[1184:]
            )
            return mlkem_shared_secret + shared_secret, (group, ciphertext + key_share)

        key_exchange = cls(group)
        return key_exchange.complete(peer_key_share), key_exchange.key_share


class KeySchedule:
    def __init__(self, cipher_suite: CipherSuite):
        self.algorithm = cipher_suite_hash(cipher_suite)
        self.cipher_suite = cipher_suite
        self.generation = 0
        self.hash = hashes.Hash(self.algorithm)
        self.hash_empty_value = self.hash.copy().finalize()
        self.secret = bytes(self.algorithm.digest_size)

    def certificate_verify_data(self, context_string: bytes) -> bytes:
        return b" " * 64 + context_string + b"\x00" + self.hash.copy().finalize()

    def finished_verify_data(self, secret: bytes) -> bytes:
        hmac_key = hkdf_expand_label(
            algorithm=self.algorithm,
            secret=secret,
            label=b"finished",
            hash_value=b"",
            length=self.algorithm.digest_size,
        )

        h = hmac.HMAC(hmac_key, algorithm=self.algorithm)
        h.update(self.hash.copy().finalize())
        return h.finalize()

    def derive_secret(self, label: bytes) -> bytes:
        return hkdf_expand_label(
            algorithm=self.algorithm,
            secret=self.secret,
            label=label,
            hash_value=self.hash.copy().finalize(),
            length=self.algorithm.digest_size,
        )

    def extract(self, key_material: bytes | None = None) -> None:
        if key_material is None:
            key_material = bytes(self.algorithm.digest_size)

        if self.generation:
            self.secret = hkdf_expand_label(
                algorithm=self.algorithm,
                secret=self.secret,
                label=b"derived",
                hash_value=self.hash_empty_value,
                length=self.algorithm.digest_size,
            )

        self.generation += 1
        self.secret = hkdf_extract(
            algorithm=self.algorithm, salt=self.secret, key_material=key_material
        )

    def update_hash(self, data: bytes) -> None:
        self.hash.update(data)


class KeyScheduleProxy:
    def __init__(self, cipher_suites: list[CipherSuite]):
        self.__schedules = dict(map(lambda c: (c, KeySchedule(c)), cipher_suites))

    def extract(self, key_material: bytes | None = None) -> None:
        for k in self.__schedules.values():
            k.extract(key_material)

    def select(self, cipher_suite: CipherSuite) -> KeySchedule:
        return self.__schedules[cipher_suite]

    def update_hash(self, data: bytes) -> None:
        for k in self.__schedules.values():
            k.update_hash(data)


CIPHER_SUITES: dict = {
    CipherSuite.TLS_AES_128_GCM_SHA256: hashes.SHA256,
    CipherSuite.TLS_AES_256_GCM_SHA384: hashes.SHA384,
    CipherSuite.TLS_CHACHA20_POLY1305_SHA256: hashes.SHA256,
}

SIGNATURE_ALGORITHMS: dict = {
    SignatureAlgorithm.ECDSA_SECP256R1_SHA256: (None, hashes.SHA256),
    SignatureAlgorithm.ECDSA_SECP384R1_SHA384: (None, hashes.SHA384),
    SignatureAlgorithm.ECDSA_SECP521R1_SHA512: (None, hashes.SHA512),
    SignatureAlgorithm.RSA_PSS_RSAE_SHA256: (padding.PSS, hashes.SHA256),
    SignatureAlgorithm.RSA_PSS_RSAE_SHA384: (padding.PSS, hashes.SHA384),
    SignatureAlgorithm.RSA_PSS_RSAE_SHA512: (padding.PSS, hashes.SHA512),
}

RSA_PKCS1_SIGNATURE_ALGORITHMS = frozenset(
    [
        SignatureAlgorithm.RSA_PKCS1_SHA1,
        SignatureAlgorithm.RSA_PKCS1_SHA256,
        SignatureAlgorithm.RSA_PKCS1_SHA384,
        SignatureAlgorithm.RSA_PKCS1_SHA512,
    ]
)

GROUP_TO_CURVE: dict = {
    Group.SECP256R1: ec.SECP256R1,
    Group.SECP384R1: ec.SECP384R1,
    Group.SECP521R1: ec.SECP521R1,
}


def cipher_suite_hash(cipher_suite: CipherSuite) -> hashes.HashAlgorithm:
    return CIPHER_SUITES[cipher_suite]()


def hello_retry_transcript(
    client_hello_hash: bytes, hello_retry_request: bytes
) -> bytes:
    """
    Return the messages which start the transcript after a HelloRetryRequest:
    a message_hash of the first ClientHello, then the HelloRetryRequest
    (RFC 9846 section 4.1).
    """
    return (
        bytes([HandshakeType.MESSAGE_HASH, 0, 0, len(client_hello_hash)])
        + client_hello_hash
        + hello_retry_request
    )


def negotiate(
    supported: list[T], offered: list[Any] | None, exc: Alert | None = None
) -> T:
    if offered is not None:
        for c in supported:
            if c in offered:
                return c

    if exc is not None:
        raise exc
    return None


def signature_algorithm_key_type(signature_algorithm: int) -> type:
    if signature_algorithm == SignatureAlgorithm.ED25519:
        return ed25519.Ed25519PublicKey
    elif signature_algorithm == SignatureAlgorithm.ED448:
        return ed448.Ed448PublicKey

    padding_cls, _ = SIGNATURE_ALGORITHMS[signature_algorithm]
    if padding_cls is None:
        return ec.EllipticCurvePublicKey
    else:
        return rsa.RSAPublicKey


def signature_algorithm_params(signature_algorithm: int) -> tuple:
    if signature_algorithm in (SignatureAlgorithm.ED25519, SignatureAlgorithm.ED448):
        return tuple()

    padding_cls, algorithm_cls = SIGNATURE_ALGORITHMS[signature_algorithm]
    algorithm = algorithm_cls()
    if padding_cls is None:
        return (ec.ECDSA(algorithm),)
    else:
        padding_obj = padding_cls(
            mgf=padding.MGF1(algorithm), salt_length=algorithm.digest_size
        )
        return padding_obj, algorithm


@contextmanager
def push_message(
    key_schedule: KeySchedule | KeyScheduleProxy, buf: BufferWriter
) -> Generator:
    hash_start = len(buf)
    yield
    key_schedule.update_hash(bytes(buf[hash_start:]))


# callback types


@dataclass(kw_only=True)
class SessionTicket:
    """
    A TLS session ticket for session resumption.
    """

    age_add: int
    cipher_suite: CipherSuite
    not_valid_after: datetime.datetime
    not_valid_before: datetime.datetime
    resumption_secret: bytes
    server_name: str
    ticket: bytes

    alpn_protocol: str | None = None
    max_early_data_size: int | None = None
    other_extensions: list[tuple[int, bytes]] = field(default_factory=list)

    @property
    def is_valid(self) -> bool:
        now = utcnow()
        return now >= self.not_valid_before and now <= self.not_valid_after

    @property
    def obfuscated_age(self) -> int:
        age = int((utcnow() - self.not_valid_before).total_seconds() * 1000)
        return (age + self.age_add) % (1 << 32)


AlpnHandler = Callable[[str], None]
ExtensionsHandler = Callable[[list[Extension]], None]
SessionTicketFetcher = Callable[[bytes], SessionTicket | None]
SessionTicketHandler = Callable[[SessionTicket], None]


class Context:
    def __init__(
        self,
        is_client: bool,
        alpn_protocols: list[str] | None = None,
        cadata: bytes | None = None,
        cafile: str | None = None,
        capath: str | None = None,
        cipher_suites: list[CipherSuite] | None = None,
        logger: logging.Logger | logging.LoggerAdapter | None = None,
        max_early_data: int | None = None,
        server_name: str | None = None,
        verify_mode: int | None = None,
    ):
        # configuration
        self._alpn_protocols = alpn_protocols
        self._cadata = cadata
        self._cafile = cafile
        self._capath = capath
        self.certificate: x509.Certificate | None = None
        self.certificate_chain: list[x509.Certificate] = []
        self.certificate_private_key: (
            dsa.DSAPrivateKey
            | ec.EllipticCurvePrivateKey
            | ed25519.Ed25519PrivateKey
            | ed448.Ed448PrivateKey
            | rsa.RSAPrivateKey
            | None
        ) = None
        self.handshake_extensions: list[Extension] = []
        self._is_client = is_client
        self._max_early_data = max_early_data
        self.session_ticket: SessionTicket | None = None
        self._request_client_certificate = False  # For test purposes only
        self._server_name = server_name
        if verify_mode is not None:
            self._verify_mode = verify_mode
        else:
            self._verify_mode = ssl.CERT_REQUIRED if is_client else ssl.CERT_NONE

        # callbacks
        self.alpn_cb: AlpnHandler | None = None
        self.get_session_ticket_cb: SessionTicketFetcher | None = None
        self.new_session_ticket_cb: SessionTicketHandler | None = None
        self.received_extensions_cb: ExtensionsHandler | None = None
        self.update_traffic_key_cb: Callable[
            [Direction, Epoch, CipherSuite, bytes], None
        ] = lambda d, e, c, s: None

        # supported parameters
        if cipher_suites is not None:
            self._cipher_suites = cipher_suites
        else:
            self._cipher_suites = [
                CipherSuite.TLS_AES_256_GCM_SHA384,
                CipherSuite.TLS_AES_128_GCM_SHA256,
                CipherSuite.TLS_CHACHA20_POLY1305_SHA256,
            ]
        self._legacy_compression_methods: list[int] = [CompressionMethod.NULL]
        self._psk_key_exchange_modes: list[int] = [PskKeyExchangeMode.PSK_DHE_KE]
        self._signature_algorithms: list[int] = [
            SignatureAlgorithm.ECDSA_SECP256R1_SHA256,
            SignatureAlgorithm.RSA_PSS_RSAE_SHA256,
            SignatureAlgorithm.RSA_PKCS1_SHA256,
            SignatureAlgorithm.ECDSA_SECP384R1_SHA384,
            SignatureAlgorithm.RSA_PSS_RSAE_SHA384,
            SignatureAlgorithm.RSA_PKCS1_SHA384,
            SignatureAlgorithm.RSA_PKCS1_SHA1,
        ]
        if default_backend().ed25519_supported():
            self._signature_algorithms.append(SignatureAlgorithm.ED25519)
        if default_backend().ed448_supported():
            self._signature_algorithms.append(SignatureAlgorithm.ED448)
        # In order of preference: X25519MLKEM768 also resists quantum computers,
        # X25519 is the most common choice, and the hardest to implement wrongly.
        # X448 comes last as few peers support it.
        self._supported_groups: list[int] = []
        if default_backend().x25519_supported():
            if default_backend().mlkem_supported():
                self._supported_groups.append(Group.X25519MLKEM768)
            self._supported_groups.append(Group.X25519)
        self._supported_groups += [Group.SECP256R1, Group.SECP384R1]
        if default_backend().x448_supported():
            self._supported_groups.append(Group.X448)
        self._supported_versions = [TLS_VERSION_1_3]

        # state
        self.alpn_negotiated: str | None = None
        self.early_data_accepted = False
        self.key_schedule: KeySchedule | None = None
        self.received_extensions: list[Extension] | None = None
        self._certificate_request: CertificateRequest | None = None
        self._early_data_offered = False
        self._key_schedule_psk: KeySchedule | None = None
        self._key_schedule_proxy: KeyScheduleProxy | None = None
        self._new_session_ticket: NewSessionTicket | None = None
        self._peer_certificate: x509.Certificate | None = None
        self._peer_certificate_chain: list[x509.Certificate] = []
        self._psk_key_exchange_mode: int | None = None
        self._receive_buffer = bytearray()
        self._server_name_sent = False
        self._session_resumed = False
        self._enc_key: bytes | None = None
        self._dec_key: bytes | None = None
        self.__logger = logger

        self._client_hello: ClientHello | None = None
        self._key_exchanges: dict[int, KeyExchange] = {}

        # The HelloRetryRequest sent or received, and the messages which start
        # the transcript in place of the first ClientHello (RFC 9846 section 4.1).
        self._hello_retry_request: ServerHello | None = None
        self._hello_retry_transcript = b""

        if is_client:
            self.client_random = os.urandom(32)
            self.legacy_session_id = b""
            self.state = State.CLIENT_HANDSHAKE_START
        else:
            self.client_random = None
            self.legacy_session_id = None
            self.state = State.SERVER_EXPECT_CLIENT_HELLO

    @property
    def has_unprocessed_data(self) -> bool:
        """
        Returns True if data was received beyond the message being processed, or
        the last one which was.
        """
        return bool(self._receive_buffer)

    @property
    def hello_retry_requested(self) -> bool:
        """
        Returns True if the server asked for another ClientHello with a
        HelloRetryRequest.
        """
        return self._hello_retry_request is not None

    @property
    def peer_certificates(self) -> list[x509.Certificate]:
        """
        Returns the certificates presented by the peer, leaf first.
        """
        if self._peer_certificate is None:
            return []
        return [self._peer_certificate] + self._peer_certificate_chain

    @property
    def session_resumed(self) -> bool:
        """
        Returns True if session resumption was successfully used.
        """
        return self._session_resumed

    def handle_message(
        self, input_data: bytes, output_buf: dict[Epoch, BufferWriter]
    ) -> None:
        if self.state == State.CLIENT_HANDSHAKE_START:
            self._client_send_hello(output_buf[Epoch.INITIAL])
            return

        # A bytearray appends and drops data in place, which keeps reassembly
        # linear in the amount of data received.
        self._receive_buffer += input_data
        while len(self._receive_buffer) >= 4:
            # determine message length
            message_type = self._receive_buffer[0]
            message_length = 4 + int.from_bytes(
                self._receive_buffer[1:4], byteorder="big"
            )

            if message_length > 4 + MAX_HANDSHAKE_MESSAGE_SIZE:
                raise AlertIllegalParameter("TLS message is too large")

            # check message is complete
            if len(self._receive_buffer) < message_length:
                break
            message = bytes(self._receive_buffer[:message_length])
            del self._receive_buffer[:message_length]

            # process the message
            try:
                self._handle_reassembled_message(
                    message_type=message_type,
                    input_buf=Buffer(data=message),
                    output_buf=output_buf,
                )
            except BufferReadError:
                raise AlertDecodeError("Could not parse TLS message")

    def _handle_reassembled_message(
        self,
        message_type: int,
        input_buf: Buffer,
        output_buf: dict[Epoch, BufferWriter],
    ) -> None:
        # client states

        if self.state == State.CLIENT_EXPECT_SERVER_HELLO:
            if message_type == HandshakeType.SERVER_HELLO:
                self._client_handle_hello(input_buf, output_buf[Epoch.INITIAL])
            else:
                raise AlertUnexpectedMessage
        elif self.state == State.CLIENT_EXPECT_ENCRYPTED_EXTENSIONS:
            if message_type == HandshakeType.ENCRYPTED_EXTENSIONS:
                self._client_handle_encrypted_extensions(input_buf)
            else:
                raise AlertUnexpectedMessage
        elif self.state == State.CLIENT_EXPECT_CERTIFICATE_REQUEST_OR_CERTIFICATE:
            if message_type == HandshakeType.CERTIFICATE:
                self._client_handle_certificate(input_buf)
            elif message_type == HandshakeType.CERTIFICATE_REQUEST:
                self._client_handle_certificate_request(input_buf)
            else:
                raise AlertUnexpectedMessage
        elif self.state == State.CLIENT_EXPECT_CERTIFICATE:
            if message_type == HandshakeType.CERTIFICATE:
                self._client_handle_certificate(input_buf)
            else:
                raise AlertUnexpectedMessage
        elif self.state == State.CLIENT_EXPECT_CERTIFICATE_VERIFY:
            if message_type == HandshakeType.CERTIFICATE_VERIFY:
                self._client_handle_certificate_verify(input_buf)
            else:
                raise AlertUnexpectedMessage
        elif self.state == State.CLIENT_EXPECT_FINISHED:
            if message_type == HandshakeType.FINISHED:
                self._client_handle_finished(input_buf, output_buf[Epoch.HANDSHAKE])
            else:
                raise AlertUnexpectedMessage
        elif self.state == State.CLIENT_POST_HANDSHAKE:
            if message_type == HandshakeType.NEW_SESSION_TICKET:
                self._client_handle_new_session_ticket(input_buf)
            else:
                raise AlertUnexpectedMessage

        # server states

        elif self.state == State.SERVER_EXPECT_CLIENT_HELLO:
            if message_type == HandshakeType.CLIENT_HELLO:
                self._server_handle_hello(
                    input_buf,
                    output_buf[Epoch.INITIAL],
                    output_buf[Epoch.HANDSHAKE],
                )
            else:
                raise AlertUnexpectedMessage
        elif self.state == State.SERVER_EXPECT_CERTIFICATE:
            if message_type == HandshakeType.CERTIFICATE:
                self._server_handle_certificate(input_buf)
            else:
                raise AlertUnexpectedMessage
        elif self.state == State.SERVER_EXPECT_CERTIFICATE_VERIFY:
            if message_type == HandshakeType.CERTIFICATE_VERIFY:
                self._server_handle_certificate_verify(input_buf)
            else:
                raise AlertUnexpectedMessage
        elif self.state == State.SERVER_EXPECT_FINISHED:
            if message_type == HandshakeType.FINISHED:
                self._server_handle_finished(input_buf, output_buf[Epoch.ONE_RTT])
            else:
                raise AlertUnexpectedMessage
        elif self.state == State.SERVER_POST_HANDSHAKE:
            raise AlertUnexpectedMessage

        # This condition should never be reached, because if the message
        # contains any extra bytes, the `pull_block` inside the message
        # parser will raise `AlertDecodeError`.
        assert input_buf.eof()

    def _build_session_ticket(
        self, new_session_ticket: NewSessionTicket, other_extensions: list[Extension]
    ) -> SessionTicket:
        resumption_master_secret = self.key_schedule.derive_secret(b"res master")
        resumption_secret = hkdf_expand_label(
            algorithm=self.key_schedule.algorithm,
            secret=resumption_master_secret,
            label=b"resumption",
            hash_value=new_session_ticket.ticket_nonce,
            length=self.key_schedule.algorithm.digest_size,
        )

        # Tickets must not be used for longer than 7 days, regardless of the
        # ticket_lifetime (RFC 9846 section 4.7.1).
        lifetime = min(new_session_ticket.ticket_lifetime, 604800)
        timestamp = utcnow()
        return SessionTicket(
            age_add=new_session_ticket.ticket_age_add,
            alpn_protocol=self.alpn_negotiated,
            cipher_suite=self.key_schedule.cipher_suite,
            max_early_data_size=new_session_ticket.max_early_data_size,
            not_valid_after=timestamp + datetime.timedelta(seconds=lifetime),
            not_valid_before=timestamp,
            other_extensions=other_extensions,
            resumption_secret=resumption_secret,
            server_name=self._server_name,
            ticket=new_session_ticket.ticket,
        )

    def _check_certificate_verify_signature(self, verify: CertificateVerify) -> None:
        if verify.algorithm not in self._signature_algorithms:
            raise AlertDecryptError(
                "CertificateVerify has a signature algorithm we did not advertise"
            )

        # We advertise RSASSA-PKCS1-v1_5 for signatures in certificates, but these
        # algorithms are not defined for CertificateVerify (RFC 9846 section 4.3.3).
        if verify.algorithm in RSA_PKCS1_SIGNATURE_ALGORITHMS:
            raise AlertIllegalParameter(
                "CertificateVerify has an RSASSA-PKCS1-v1_5 signature algorithm"
            )

        # The signature algorithm must be compatible with the key in the peer's
        # certificate (RFC 9846 section 4.5.2).
        try:
            public_key = self._peer_certificate.public_key()
        except UnsupportedAlgorithm as exc:
            raise AlertUnsupportedCertificate(
                "Certificate has an unsupported key type"
            ) from exc
        except ValueError as exc:
            raise AlertBadCertificate("Certificate has an invalid key") from exc
        if not isinstance(public_key, signature_algorithm_key_type(verify.algorithm)):
            raise AlertDecryptError(
                "CertificateVerify has a signature algorithm which does not match "
                "the certificate's key"
            )

        try:
            # The type of public_key() is CertificatePublicKeyTypes, which includes
            # x25519 and x448 keys which cannot sign. We checked above that the key
            # matches a signature algorithm, so we can cast it to
            # CertificateIssuerPublicKeyTypes safely and make mypy happy.
            cast(CertificateIssuerPublicKeyTypes, public_key).verify(
                verify.signature,
                self.key_schedule.certificate_verify_data(
                    SERVER_CONTEXT_STRING if self._is_client else CLIENT_CONTEXT_STRING
                ),
                *signature_algorithm_params(verify.algorithm),
            )
        except InvalidSignature:
            raise AlertDecryptError

    def _client_send_hello(self, output_buf: BufferWriter) -> None:
        # Only send key shares for our two preferred groups (RFC 9846 section
        # 4.3.8), as each one costs a key generation and bytes on the wire. A
        # server which only supports another of our groups asks for it with a
        # HelloRetryRequest.
        key_share: list[KeyShareEntry] = []
        for group in self._supported_groups[:2]:
            if group == Group.GREASE:
                key_share.append((Group.GREASE, b"\x00"))
            else:
                key_exchange = KeyExchange(group)
                self._key_exchanges[group] = key_exchange
                key_share.append(key_exchange.key_share)

        assert len(key_share), "no key share entries"

        # Literal IPv4 and IPv6 addresses are not permitted in
        # Server Name Indication (SNI) hostname.
        try:
            ipaddress.ip_address(self._server_name)
        except ValueError:
            server_name = self._server_name
        else:
            server_name = None
        self._server_name_sent = server_name is not None

        hello = ClientHello(
            random=self.client_random,
            legacy_session_id=self.legacy_session_id,
            cipher_suites=[int(x) for x in self._cipher_suites],
            legacy_compression_methods=self._legacy_compression_methods,
            alpn_protocols=self._alpn_protocols,
            key_share=key_share,
            psk_key_exchange_modes=(
                self._psk_key_exchange_modes
                if (self.session_ticket or self.new_session_ticket_cb is not None)
                else None
            ),
            server_name=server_name,
            signature_algorithms=self._signature_algorithms,
            supported_groups=self._supported_groups,
            supported_versions=self._supported_versions,
            other_extensions=self.handshake_extensions,
        )
        if (
            self.session_ticket
            and self.session_ticket.is_valid
            and self.session_ticket.max_early_data_size is not None
        ):
            hello.early_data = True
            self._early_data_offered = True

        self._client_push_hello(output_buf, hello)
        self._set_state(State.CLIENT_EXPECT_SERVER_HELLO)

    def _client_push_hello(self, output_buf: BufferWriter, hello: ClientHello) -> None:
        """
        Send a ClientHello, with our PSK unless a HelloRetryRequest selected a
        cipher suite with another hash (RFC 9846 section 4.2.4).
        """
        if self._hello_retry_request is None:
            cipher_suites = self._cipher_suites
        else:
            cipher_suites = [CipherSuite(self._hello_retry_request.cipher_suite)]

        # PSK
        hello.pre_shared_key = None
        self._key_schedule_psk = None
        if (
            self.session_ticket
            and self.session_ticket.is_valid
            and (
                self._hello_retry_request is None
                or cipher_suite_hash(self.session_ticket.cipher_suite).name
                == cipher_suite_hash(cipher_suites[0]).name
            )
        ):
            self._key_schedule_psk = KeySchedule(self.session_ticket.cipher_suite)
            self._key_schedule_psk.extract(self.session_ticket.resumption_secret)
            binder_key = self._key_schedule_psk.derive_secret(b"res binder")
            binder_length = self._key_schedule_psk.algorithm.digest_size
            hello.pre_shared_key = OfferedPsks(
                identities=[
                    (self.session_ticket.ticket, self.session_ticket.obfuscated_age)
                ],
                binders=[bytes(binder_length)],
            )

        self._key_schedule_proxy = KeyScheduleProxy(cipher_suites)
        self._key_schedule_proxy.extract(None)
        self._key_schedule_proxy.update_hash(self._hello_retry_transcript)

        with push_message(self._key_schedule_proxy, output_buf):
            hello_start = len(output_buf)
            push_client_hello(output_buf, hello)

            # The pre_shared_key is only set by the PSK setup above, which also
            # defines binder_key and binder_length.
            if hello.pre_shared_key is not None:
                # The binder is computed over the ClientHello truncated before
                # the binders list, then written over its zero-filled
                # placeholder (RFC 9846 section 4.3.11.2).
                binder_start = len(output_buf) - binder_length
                binders_start = binder_start - 3
                self._key_schedule_psk.update_hash(self._hello_retry_transcript)
                self._key_schedule_psk.update_hash(
                    bytes(output_buf[hello_start:binders_start])
                )
                binder = self._key_schedule_psk.finished_verify_data(binder_key)
                output_buf[binder_start:] = binder
                self._key_schedule_psk.update_hash(bytes(output_buf[binders_start:]))

                # calculate early data key
                if hello.early_data:
                    early_key = self._key_schedule_psk.derive_secret(b"c e traffic")
                    self.update_traffic_key_cb(
                        Direction.ENCRYPT,
                        Epoch.ZERO_RTT,
                        self._key_schedule_psk.cipher_suite,
                        early_key,
                    )

        self._client_hello = hello

    def _client_handle_hello(self, input_buf: Buffer, output_buf: BufferWriter) -> None:
        peer_hello = pull_server_hello(input_buf)

        # A HelloRetryRequest is a ServerHello with a special random, and both
        # are checked the same way (RFC 9846 section 4.2.4).
        is_hello_retry_request = peer_hello.random == HELLO_RETRY_REQUEST_RANDOM
        if is_hello_retry_request:
            hello_name = "HelloRetryRequest"
        else:
            hello_name = "ServerHello"

        # A cipher suite we did not offer requires an illegal_parameter alert
        # (RFC 9846 section 4.2.3).
        cipher_suite = negotiate(
            self._cipher_suites,
            [peer_hello.cipher_suite],
            AlertIllegalParameter(
                f"{hello_name} has a cipher suite we did not advertise"
            ),
        )
        if peer_hello.compression_method not in self._legacy_compression_methods:
            raise AlertIllegalParameter(
                f"{hello_name} has a compression method we did not advertise"
            )
        # The server must echo our legacy_session_id (RFC 9846 section 4.2.3).
        if peer_hello.legacy_session_id != self.legacy_session_id:
            raise AlertIllegalParameter(
                f"{hello_name} has a legacy_session_id we did not send"
            )
        if peer_hello.supported_version not in self._supported_versions:
            raise AlertIllegalParameter(
                f"{hello_name} has a version we did not advertise"
            )

        # Every extension the message may carry has been parsed, so any other one
        # is either in the wrong message or unsolicited (RFC 9846 section 4.3).
        for extension_type, _ in peer_hello.other_extensions:
            if extension_type in list(ExtensionType):
                raise AlertIllegalParameter(
                    f"{hello_name} has a prohibited extension {extension_type:#06x}"
                )
            raise AlertUnsupportedExtension(
                f"{hello_name} has an unsolicited extension {extension_type:#06x}"
            )

        if is_hello_retry_request:
            self._client_handle_hello_retry_request(
                peer_hello, cipher_suite, input_buf, output_buf
            )
            return

        # After a HelloRetryRequest, the cipher suite must not change (RFC 9846
        # section 4.2.4).
        if (
            self._hello_retry_request is not None
            and cipher_suite != self._hello_retry_request.cipher_suite
        ):
            raise AlertIllegalParameter(
                "ServerHello has a cipher suite other than the HelloRetryRequest's"
            )

        # We only offer (EC)DHE key exchange, so the server must send a key share
        # (RFC 9846 section 9.2).
        if peer_hello.key_share is None:
            raise AlertMissingExtension("ServerHello has no key share")

        # If the server accepted our PSK, keep its key schedule. The server may
        # select any cipher suite with the PSK's hash (RFC 9846 section 4.3.11):
        # the key schedule only depends on the hash, but traffic keys are for the
        # selected cipher suite.
        if peer_hello.pre_shared_key is not None:
            if (
                self._key_schedule_psk is None
                or peer_hello.pre_shared_key != 0
                or cipher_suite_hash(cipher_suite).name
                != self._key_schedule_psk.algorithm.name
            ):
                raise AlertIllegalParameter
            self.key_schedule = self._key_schedule_psk
            self.key_schedule.cipher_suite = cipher_suite
            self._session_resumed = True
        else:
            self.key_schedule = self._key_schedule_proxy.select(cipher_suite)
        self._key_schedule_psk = None
        self._key_schedule_proxy = None

        # Perform key exchange.
        peer_group, peer_key_share = peer_hello.key_share
        if peer_group not in self._key_exchanges:
            raise AlertIllegalParameter(
                "ServerHello has a key share we did not advertise"
            )
        try:
            shared_key = self._key_exchanges[peer_group].complete(peer_key_share)
        except ValueError:
            raise AlertIllegalParameter("ServerHello has an invalid key share")

        self.key_schedule.update_hash(input_buf.data)
        self.key_schedule.extract(shared_key)

        # Both handshake secrets are available once the ServerHello is processed
        # (RFC 9846 section 7.1). Provide the write key to QUIC straight away, as
        # it may need to acknowledge Handshake packets before EncryptedExtensions
        # arrives (RFC 9001 section 4.1.4).
        self._setup_traffic_protection(
            Direction.DECRYPT, Epoch.HANDSHAKE, b"s hs traffic"
        )
        self._setup_traffic_protection(
            Direction.ENCRYPT, Epoch.HANDSHAKE, b"c hs traffic"
        )

        self._set_state(State.CLIENT_EXPECT_ENCRYPTED_EXTENSIONS)

    def _client_handle_hello_retry_request(
        self,
        peer_hello: ServerHello,
        cipher_suite: CipherSuite,
        input_buf: Buffer,
        output_buf: BufferWriter,
    ) -> None:
        # Only one HelloRetryRequest is allowed (RFC 9846 section 4.2.4).
        if self._hello_retry_request is not None:
            raise AlertUnexpectedMessage("Received a second HelloRetryRequest")

        # The server may ask for a key share in a group we offered without one
        # (RFC 9846 section 4.3.8), and it must ask for some change.
        hello = self._client_hello
        group = peer_hello.selected_group
        if group is not None:
            if group not in self._supported_groups or group == Group.GREASE:
                raise AlertIllegalParameter(
                    "HelloRetryRequest has a group we did not advertise"
                )
            if group in [g for g, _ in hello.key_share]:
                raise AlertIllegalParameter(
                    "HelloRetryRequest has a group we sent a key share for"
                )
        elif peer_hello.cookie is None:
            raise AlertIllegalParameter(
                "HelloRetryRequest does not change the ClientHello"
            )

        if self.__logger:
            self.__logger.debug(
                "TLS received HelloRetryRequest for group %s",
                Group(group).name if group is not None else None,
            )

        # The transcript starts again with a hash of the first ClientHello, then
        # the HelloRetryRequest.
        self._hello_retry_request = peer_hello
        self._hello_retry_transcript = hello_retry_transcript(
            self._key_schedule_proxy.select(cipher_suite).hash.copy().finalize(),
            input_buf.data,
        )

        # Send the same ClientHello, with a key share in the selected group, the
        # cookie, and without early data (RFC 9846 section 4.2.2).
        if group is not None:
            key_exchange = KeyExchange(group)
            self._key_exchanges = {group: key_exchange}
            hello.key_share = [key_exchange.key_share]
        hello.cookie = peer_hello.cookie
        hello.early_data = False
        self._early_data_offered = False
        self._client_push_hello(output_buf, hello)

    def _client_handle_encrypted_extensions(self, input_buf: Buffer) -> None:
        encrypted_extensions = pull_encrypted_extensions(input_buf)

        # If we offered ALPN, the server must select one of our protocols
        # (RFC 9001 section 8.1). RFC 9846 only defines no_application_protocol
        # for servers, but RFC 9001 requires QUIC clients to use it too.
        if (
            self._alpn_protocols is not None
            and encrypted_extensions.alpn_protocol not in self._alpn_protocols
        ):
            raise AlertNoApplicationProtocol("No common ALPN protocols")

        # The server may only answer what we offered, with extensions specified for
        # EncryptedExtensions (RFC 9846 section 4.3), and only accept early data
        # along with our PSK (RFC 9846 section 4.3.11).
        if (
            self._alpn_protocols is None
            and encrypted_extensions.alpn_protocol is not None
        ):
            raise AlertUnsupportedExtension(
                "EncryptedExtensions has an unsolicited ALPN"
            )
        if encrypted_extensions.early_data:
            if not self._early_data_offered:
                raise AlertUnsupportedExtension(
                    "EncryptedExtensions has an unsolicited early_data"
                )
            if not self._session_resumed:
                raise AlertIllegalParameter(
                    "EncryptedExtensions accepts early data without our PSK"
                )
        expected = [extension_type for extension_type, _ in self.handshake_extensions]
        expected.append(ExtensionType.SUPPORTED_GROUPS)
        if self._server_name_sent:
            expected.append(ExtensionType.SERVER_NAME)
        for extension_type, extension_data in encrypted_extensions.other_extensions:
            if extension_type in list(ExtensionType) and extension_type not in (
                ExtensionType.QUIC_TRANSPORT_PARAMETERS,
                ExtensionType.SERVER_NAME,
                ExtensionType.SUPPORTED_GROUPS,
            ):
                raise AlertIllegalParameter(
                    "EncryptedExtensions has a prohibited extension "
                    f"{extension_type:#06x}"
                )
            if extension_type not in expected:
                raise AlertUnsupportedExtension(
                    "EncryptedExtensions has an unsolicited extension "
                    f"{extension_type:#06x}"
                )
            # The server_name acknowledgement is empty (RFC 6066 section 3), so any
            # data in it is left over (RFC 9846 section 4.3).
            if extension_type == ExtensionType.SERVER_NAME and extension_data:
                raise AlertDecodeError(
                    "EncryptedExtensions has a non-empty server_name"
                )

        self.alpn_negotiated = encrypted_extensions.alpn_protocol
        self.early_data_accepted = encrypted_extensions.early_data
        self.received_extensions = encrypted_extensions.other_extensions

        # Pass on the extensions we do not handle ourselves.
        if self.received_extensions_cb:
            self.received_extensions_cb(self.received_extensions)

        # notify application
        if self.alpn_cb:
            self.alpn_cb(self.alpn_negotiated)

        self.key_schedule.update_hash(input_buf.data)

        # if the server accepted our PSK we are done, other we want its certificate
        if self._session_resumed:
            self._set_state(State.CLIENT_EXPECT_FINISHED)
        else:
            self._set_state(State.CLIENT_EXPECT_CERTIFICATE_REQUEST_OR_CERTIFICATE)

    def _client_handle_certificate_request(self, input_buf: Buffer) -> None:
        self._certificate_request = pull_certificate_request(input_buf)
        self.key_schedule.update_hash(input_buf.data)
        self._set_state(State.CLIENT_EXPECT_CERTIFICATE)

    def _client_handle_certificate(self, input_buf: Buffer) -> None:
        certificate = pull_certificate(input_buf)

        # The server must send at least one certificate, otherwise the client
        # must abort with a decode_error alert (RFC 9846 section 4.5.1.3).
        if not certificate.certificates:
            raise AlertDecodeError("Certificate message is empty")
        self.key_schedule.update_hash(input_buf.data)

        self._set_peer_certificate(certificate)
        self._set_state(State.CLIENT_EXPECT_CERTIFICATE_VERIFY)

    def _client_handle_certificate_verify(self, input_buf: Buffer) -> None:
        verify = pull_certificate_verify(input_buf)

        # check signature
        self._check_certificate_verify_signature(verify)

        # check certificate
        if self._verify_mode != ssl.CERT_NONE:
            verify_certificate(
                cadata=self._cadata,
                cafile=self._cafile,
                capath=self._capath,
                certificate=self._peer_certificate,
                chain=self._peer_certificate_chain,
                server_name=self._server_name,
            )

        self.key_schedule.update_hash(input_buf.data)
        self._set_state(State.CLIENT_EXPECT_FINISHED)

    def _client_handle_finished(
        self, input_buf: Buffer, output_buf: BufferWriter
    ) -> None:
        finished = pull_finished(input_buf)

        # check verify data
        expected_verify_data = self.key_schedule.finished_verify_data(self._dec_key)
        if finished.verify_data != expected_verify_data:
            raise AlertDecryptError
        self.key_schedule.update_hash(input_buf.data)

        # prepare traffic keys
        assert self.key_schedule.generation == 2
        self.key_schedule.extract(None)
        self._setup_traffic_protection(
            Direction.DECRYPT, Epoch.ONE_RTT, b"s ap traffic"
        )
        next_enc_key = self.key_schedule.derive_secret(b"c ap traffic")

        if self._certificate_request is not None:
            # check whether we have a suitable signature algorithm
            if (
                self.certificate is not None
                and self.certificate_private_key is not None
            ):
                signature_algorithm = negotiate(
                    self._signature_algorithms_for_private_key(),
                    self._certificate_request.signature_algorithms,
                )
            else:
                signature_algorithm = None

            # send certificate
            with push_message(self.key_schedule, output_buf):
                push_certificate(
                    output_buf,
                    Certificate(
                        request_context=self._certificate_request.request_context,
                        certificates=(
                            [
                                (x.public_bytes(Encoding.DER), b"")
                                for x in [self.certificate] + self.certificate_chain
                            ]
                            if signature_algorithm
                            else []
                        ),
                    ),
                )

            # send certificate verify
            if signature_algorithm:
                signature = self.certificate_private_key.sign(
                    self.key_schedule.certificate_verify_data(CLIENT_CONTEXT_STRING),
                    *signature_algorithm_params(signature_algorithm),
                )
                with push_message(self.key_schedule, output_buf):
                    push_certificate_verify(
                        output_buf,
                        CertificateVerify(
                            algorithm=signature_algorithm, signature=signature
                        ),
                    )

        # send finished
        with push_message(self.key_schedule, output_buf):
            push_finished(
                output_buf,
                Finished(
                    verify_data=self.key_schedule.finished_verify_data(self._enc_key)
                ),
            )

        # commit traffic key
        self._enc_key = next_enc_key
        self.update_traffic_key_cb(
            Direction.ENCRYPT,
            Epoch.ONE_RTT,
            self.key_schedule.cipher_suite,
            self._enc_key,
        )

        self._set_state(State.CLIENT_POST_HANDSHAKE)

    def _client_handle_new_session_ticket(self, input_buf: Buffer) -> None:
        new_session_ticket = pull_new_session_ticket(input_buf)

        # notify application
        if self.new_session_ticket_cb is not None:
            ticket = self._build_session_ticket(
                new_session_ticket, self.received_extensions
            )
            self.new_session_ticket_cb(ticket)

    def _server_expect_finished(self) -> None:
        # anticipate client's FINISHED
        self._expected_verify_data = self.key_schedule.finished_verify_data(
            self._dec_key
        )
        buf = BufferWriter()
        push_finished(buf, Finished(verify_data=self._expected_verify_data))
        self.key_schedule.update_hash(bytes(buf))

        self._set_state(State.SERVER_EXPECT_FINISHED)

    def _server_handle_hello(
        self,
        input_buf: Buffer,
        initial_buf: BufferWriter,
        handshake_buf: BufferWriter,
    ) -> None:
        peer_hello = pull_client_hello(input_buf)

        # negotiate parameters
        cipher_suite = negotiate(
            self._cipher_suites,
            peer_hello.cipher_suites,
            AlertHandshakeFailure("ClientHello has no supported cipher suite"),
        )
        psk_key_exchange_mode = negotiate(
            self._psk_key_exchange_modes, peer_hello.psk_key_exchange_modes
        )
        supported_version = negotiate(
            self._supported_versions,
            peer_hello.supported_versions,
            AlertProtocolVersion("ClientHello has no supported protocol version"),
        )

        # The only compression method in TLS 1.3 is null (RFC 9846 section 4.2.2).
        if peer_hello.legacy_compression_methods != [CompressionMethod.NULL]:
            raise AlertIllegalParameter(
                "ClientHello has a compression method other than null"
            )

        # We only support (EC)DHE key exchange, so the client must send a key share
        # with its supported groups. Without a PSK, it must also send signature
        # algorithms (RFC 9846 section 9.2).
        if peer_hello.key_share is None:
            raise AlertMissingExtension("ClientHello has no key share")
        if peer_hello.supported_groups is None:
            raise AlertMissingExtension("ClientHello has no supported groups")
        if (
            peer_hello.pre_shared_key is None
            and peer_hello.signature_algorithms is None
        ):
            raise AlertMissingExtension("ClientHello has no signature algorithms")

        # A client offering a PSK must send its key exchange modes (RFC 9846
        # section 4.3.9).
        if (
            peer_hello.pre_shared_key is not None
            and peer_hello.psk_key_exchange_modes is None
        ):
            raise AlertMissingExtension("ClientHello has no PSK key exchange modes")

        self.client_random = peer_hello.random
        self.server_random = os.urandom(32)
        self.legacy_session_id = peer_hello.legacy_session_id
        self.received_extensions = peer_hello.other_extensions

        # Pass on the extensions we do not handle ourselves, before we answer.
        if self.received_extensions_cb:
            self.received_extensions_cb(self.received_extensions)

        signature_algorithm = negotiate(
            self._signature_algorithms_for_private_key(),
            peer_hello.signature_algorithms,
            AlertHandshakeFailure("ClientHello has no supported signature algorithm"),
        )

        # negotiate ALPN
        if self._alpn_protocols is not None:
            self.alpn_negotiated = negotiate(
                self._alpn_protocols,
                peer_hello.alpn_protocols,
                AlertNoApplicationProtocol("ClientHello has no common ALPN protocol"),
            )

        # Select the key share to use.
        if self._hello_retry_request is None:
            # If we both support X25519MLKEM768, which also resists quantum
            # computers, use it even if it takes a HelloRetryRequest.
            groups: list[int] = self._supported_groups
            if (
                Group.X25519MLKEM768 in self._supported_groups
                and Group.X25519MLKEM768 in peer_hello.supported_groups
            ):
                groups = [Group.X25519MLKEM768]

            # Use the client's first key share in one of these groups.
            for peer_group, peer_key_share in peer_hello.key_share:
                if peer_group in groups:
                    break
            else:
                # Failing that, ask for a key share in the client's first group
                # among them (RFC 9846 section 4.2.1).
                for group in peer_hello.supported_groups:
                    if group in groups:
                        self._server_send_hello_retry_request(
                            initial_buf,
                            cipher_suite=cipher_suite,
                            client_hello=input_buf.data,
                            group=group,
                            legacy_session_id=peer_hello.legacy_session_id,
                            supported_version=supported_version,
                        )
                        return
                raise AlertHandshakeFailure("ClientHello has no supported key share")
        else:
            # After a HelloRetryRequest, the client must send a single key share,
            # in the requested group, and no early data (RFC 9846 section 4.2.2).
            if [group for group, _ in peer_hello.key_share] != [
                self._hello_retry_request.selected_group
            ]:
                raise AlertIllegalParameter(
                    "ClientHello does not have a single key share in the requested "
                    "group"
                )
            if peer_hello.early_data:
                raise AlertIllegalParameter(
                    "ClientHello has early data after a HelloRetryRequest"
                )
            peer_group, peer_key_share = peer_hello.key_share[0]

        # notify application
        if self.alpn_cb:
            self.alpn_cb(self.alpn_negotiated)

        # select key schedule
        pre_shared_key = None
        if (
            self.get_session_ticket_cb is not None
            and psk_key_exchange_mode is not None
            and peer_hello.pre_shared_key is not None
            and len(peer_hello.pre_shared_key.identities) == 1
            and len(peer_hello.pre_shared_key.binders) == 1
        ):
            # ask application to find session ticket
            identity = peer_hello.pre_shared_key.identities[0]
            session_ticket = self.get_session_ticket_cb(identity[0])

            # validate session ticket
            if (
                session_ticket is not None
                and session_ticket.is_valid
                and session_ticket.cipher_suite == cipher_suite
            ):
                self.key_schedule = KeySchedule(cipher_suite)
                self.key_schedule.extract(session_ticket.resumption_secret)

                binder_key = self.key_schedule.derive_secret(b"res binder")
                binder_length = self.key_schedule.algorithm.digest_size

                hash_offset = input_buf.tell() - binder_length - 3
                binder = input_buf.data_slice(
                    hash_offset + 3, hash_offset + 3 + binder_length
                )

                self.key_schedule.update_hash(self._hello_retry_transcript)
                self.key_schedule.update_hash(input_buf.data_slice(0, hash_offset))
                expected_binder = self.key_schedule.finished_verify_data(binder_key)

                if binder != expected_binder:
                    raise AlertHandshakeFailure("ClientHello has an invalid PSK binder")

                self.key_schedule.update_hash(
                    input_buf.data_slice(hash_offset, hash_offset + 3 + binder_length)
                )
                self._session_resumed = True

                # Accept early data only if the ticket allows it
                # (RFC 9846 section 4.7.1), and calculate its key.
                if (
                    peer_hello.early_data
                    and session_ticket.max_early_data_size is not None
                ):
                    early_key = self.key_schedule.derive_secret(b"c e traffic")
                    self.early_data_accepted = True
                    self.update_traffic_key_cb(
                        Direction.DECRYPT,
                        Epoch.ZERO_RTT,
                        self.key_schedule.cipher_suite,
                        early_key,
                    )

                pre_shared_key = 0

        # if PSK is not used, initialize key schedule
        if pre_shared_key is None:
            self.key_schedule = KeySchedule(cipher_suite)
            self.key_schedule.extract(None)
            self.key_schedule.update_hash(self._hello_retry_transcript)
            self.key_schedule.update_hash(input_buf.data)

        # Perform key exchange.
        try:
            shared_key, key_share = KeyExchange.respond(peer_group, peer_key_share)
        except ValueError:
            raise AlertIllegalParameter("ClientHello has an invalid key share")

        # send hello
        hello = ServerHello(
            random=self.server_random,
            legacy_session_id=self.legacy_session_id,
            cipher_suite=cipher_suite,
            compression_method=CompressionMethod.NULL,
            key_share=key_share,
            pre_shared_key=pre_shared_key,
            supported_version=supported_version,
        )
        with push_message(self.key_schedule, initial_buf):
            push_server_hello(initial_buf, hello)
        self.key_schedule.extract(shared_key)

        self._setup_traffic_protection(
            Direction.ENCRYPT, Epoch.HANDSHAKE, b"s hs traffic"
        )
        self._setup_traffic_protection(
            Direction.DECRYPT, Epoch.HANDSHAKE, b"c hs traffic"
        )

        # send encrypted extensions
        with push_message(self.key_schedule, handshake_buf):
            push_encrypted_extensions(
                handshake_buf,
                EncryptedExtensions(
                    alpn_protocol=self.alpn_negotiated,
                    early_data=self.early_data_accepted,
                    other_extensions=self.handshake_extensions,
                ),
            )

        if pre_shared_key is None:
            # send certificate request
            if self._request_client_certificate:
                with push_message(self.key_schedule, handshake_buf):
                    push_certificate_request(
                        handshake_buf,
                        CertificateRequest(
                            request_context=b"",
                            signature_algorithms=self._signature_algorithms,
                        ),
                    )

            # send certificate
            with push_message(self.key_schedule, handshake_buf):
                push_certificate(
                    handshake_buf,
                    Certificate(
                        request_context=b"",
                        certificates=[
                            (x.public_bytes(Encoding.DER), b"")
                            for x in [self.certificate] + self.certificate_chain
                        ],
                    ),
                )

            # send certificate verify
            signature = self.certificate_private_key.sign(
                self.key_schedule.certificate_verify_data(SERVER_CONTEXT_STRING),
                *signature_algorithm_params(signature_algorithm),
            )
            with push_message(self.key_schedule, handshake_buf):
                push_certificate_verify(
                    handshake_buf,
                    CertificateVerify(
                        algorithm=signature_algorithm, signature=signature
                    ),
                )

        # send finished
        with push_message(self.key_schedule, handshake_buf):
            push_finished(
                handshake_buf,
                Finished(
                    verify_data=self.key_schedule.finished_verify_data(self._enc_key)
                ),
            )

        # prepare traffic keys
        assert self.key_schedule.generation == 2
        self.key_schedule.extract(None)
        self._setup_traffic_protection(
            Direction.ENCRYPT, Epoch.ONE_RTT, b"s ap traffic"
        )
        self._next_dec_key = self.key_schedule.derive_secret(b"c ap traffic")

        self._psk_key_exchange_mode = psk_key_exchange_mode
        if self._request_client_certificate:
            self._set_state(State.SERVER_EXPECT_CERTIFICATE)
        else:
            self._server_expect_finished()

    def _server_send_hello_retry_request(
        self,
        output_buf: BufferWriter,
        *,
        cipher_suite: CipherSuite,
        client_hello: bytes,
        group: int,
        legacy_session_id: bytes,
        supported_version: int,
    ) -> None:
        if self.__logger:
            self.__logger.debug(
                "TLS sending HelloRetryRequest for group %s", Group(group).name
            )

        self._hello_retry_request = ServerHello(
            random=HELLO_RETRY_REQUEST_RANDOM,
            legacy_session_id=legacy_session_id,
            cipher_suite=cipher_suite,
            compression_method=CompressionMethod.NULL,
            selected_group=group,
            supported_version=supported_version,
        )
        start = len(output_buf)
        push_server_hello(output_buf, self._hello_retry_request)

        digest = hashes.Hash(cipher_suite_hash(cipher_suite))
        digest.update(client_hello)
        self._hello_retry_transcript = hello_retry_transcript(
            digest.finalize(), bytes(output_buf[start:])
        )

    def _server_handle_certificate(self, input_buf: Buffer) -> None:
        certificate = pull_certificate(input_buf)
        self.key_schedule.update_hash(input_buf.data)

        # If the client sends an empty Certificate message, the server may
        # continue the handshake without client authentication
        # (RFC 9846 section 4.5.1.3).
        if certificate.certificates:
            self._set_peer_certificate(certificate)
            self._set_state(State.SERVER_EXPECT_CERTIFICATE_VERIFY)
        else:
            self._server_expect_finished()

    def _server_handle_certificate_verify(self, input_buf: Buffer) -> None:
        verify = pull_certificate_verify(input_buf)

        # check signature
        self._check_certificate_verify_signature(verify)

        self.key_schedule.update_hash(input_buf.data)
        self._server_expect_finished()

    def _server_handle_finished(
        self, input_buf: Buffer, output_buf: BufferWriter
    ) -> None:
        finished = pull_finished(input_buf)

        # check verify data
        if finished.verify_data != self._expected_verify_data:
            raise AlertDecryptError

        # commit traffic key
        self._dec_key = self._next_dec_key
        self._next_dec_key = None
        self.update_traffic_key_cb(
            Direction.DECRYPT,
            Epoch.ONE_RTT,
            self.key_schedule.cipher_suite,
            self._dec_key,
        )

        # Only send a session ticket once the client's FINISHED is received, as
        # 1-RTT packets cannot be acknowledged before then (RFC 9001 section 4.5).
        if (
            self.new_session_ticket_cb is not None
            and self._psk_key_exchange_mode is not None
        ):
            self._new_session_ticket = NewSessionTicket(
                ticket_lifetime=86400,
                ticket_age_add=struct.unpack("I", os.urandom(4))[0],
                ticket_nonce=b"",
                ticket=os.urandom(64),
                max_early_data_size=self._max_early_data,
            )

            # send message
            push_new_session_ticket(output_buf, self._new_session_ticket)

            # notify application
            ticket = self._build_session_ticket(
                self._new_session_ticket, self.handshake_extensions
            )
            self.new_session_ticket_cb(ticket)

        self._set_state(State.SERVER_POST_HANDSHAKE)

    def _setup_traffic_protection(
        self, direction: Direction, epoch: Epoch, label: bytes
    ) -> None:
        key = self.key_schedule.derive_secret(label)

        if direction == Direction.ENCRYPT:
            self._enc_key = key
        else:
            self._dec_key = key

        self.update_traffic_key_cb(
            direction, epoch, self.key_schedule.cipher_suite, key
        )

    def _set_peer_certificate(self, certificate: Certificate) -> None:
        # A certificate which cannot be parsed is corrupt, which calls for
        # a bad_certificate alert (RFC 9846 section 6.2). cryptography has no
        # common class for its parsing errors.
        try:
            self._peer_certificate = x509.load_der_x509_certificate(
                certificate.certificates[0][0]
            )
            self._peer_certificate_chain = [
                x509.load_der_x509_certificate(certificate.certificates[i][0])
                for i in range(1, len(certificate.certificates))
            ]
        except Exception as exc:
            raise AlertBadCertificate("Certificate could not be parsed") from exc

    def _set_state(self, state: State) -> None:
        if self.__logger:
            self.__logger.debug("TLS %s -> %s", self.state, state)
        self.state = state

    def _signature_algorithms_for_private_key(self) -> list[SignatureAlgorithm]:
        signature_algorithms: list[SignatureAlgorithm] = []
        if isinstance(self.certificate_private_key, rsa.RSAPrivateKey):
            # RSASSA-PKCS1-v1_5 is not defined for CertificateVerify, so RSA
            # signatures use RSASSA-PSS (RFC 9846 section 4.3.3).
            signature_algorithms = [
                SignatureAlgorithm.RSA_PSS_RSAE_SHA256,
                SignatureAlgorithm.RSA_PSS_RSAE_SHA384,
            ]
        elif isinstance(
            self.certificate_private_key, ec.EllipticCurvePrivateKey
        ) and isinstance(self.certificate_private_key.curve, ec.SECP256R1):
            signature_algorithms = [SignatureAlgorithm.ECDSA_SECP256R1_SHA256]
        elif isinstance(
            self.certificate_private_key, ec.EllipticCurvePrivateKey
        ) and isinstance(self.certificate_private_key.curve, ec.SECP384R1):
            signature_algorithms = [SignatureAlgorithm.ECDSA_SECP384R1_SHA384]
        elif isinstance(self.certificate_private_key, ed25519.Ed25519PrivateKey):
            signature_algorithms = [SignatureAlgorithm.ED25519]
        elif isinstance(self.certificate_private_key, ed448.Ed448PrivateKey):
            signature_algorithms = [SignatureAlgorithm.ED448]
        return signature_algorithms
