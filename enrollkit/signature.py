"""PKIMessage protection with a signature (RFC 9810 sec. 5.1.3.3, algorithms of RFC 9481 sec. 3).

``sign_protection`` signs the DER ``ProtectedPart`` (sec. 5.1.3) with a private key from the
``cryptography`` package and writes the matching ``protectionAlg``; ``verify_signature_protection``
checks the signature against a SubjectPublicKeyInfo through ``sigwire.verify``, the strict signature
seam of this portfolio, and ``verify_with_extra_certs`` takes that key from the protection
certificate in ``extraCerts`` once the caller's own trust decision has accepted it.

What this module does not decide is trust. RFC 9810 sec. 5.1.3.3 only says the sender signs, and
RFC 9483 sec. 4.1.5 (the profile) asks the receiver to validate the protection certificate with
path validation from a trust anchor and to authorise it. A bare signature check proves only that
whoever holds the key signed these bytes, so ``verify_with_extra_certs`` takes a ``trust`` callable
that does the path validation and the authorisation, and refuses if it raises. The chain, the
trust anchors and the revocation checks are never guessed here.

Algorithms (RFC 9481 sec. 3), with the conventions of the documents it points to:

* RSASSA-PKCS1-v1_5 with SHA-256, SHA-384 or SHA-512: ``sha*WithRSAEncryption``, parameters NULL
  (RFC 5754 sec. 3.2); the verifier accepts them absent too, as that section requires.
* RSASSA-PSS (RFC 4056 sec. 3): ``id-RSASSA-PSS`` with RSASSA-PSS-params naming the hash, MGF1 over
  the same hash and a salt as long as the hash output (the length RFC 4055 sec. 3.1 recommends);
  the hash identifiers carry absent parameters (RFC 5754 sec. 2).
* ECDSA with SHA-256, SHA-384 or SHA-512 on P-256, P-384 or P-521: ``ecdsa-with-SHA*``, parameters
  absent (RFC 5754 sec. 3.3), the signature a DER ``ECDSA-Sig-Value``.
* Ed25519 and Ed448: parameters absent (RFC 8419 sec. 3). The message is signed directly, no
  prehash, so the hash argument does not apply.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING

import asn1core
import asn1core.keys
from asn1core import Asn1Error, Node, TagClass, check_integer, decode, decode_oid
from asn1core.extensions import parse_key_usage, parse_subject_key_identifier
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, padding, rsa
from cryptography.hazmat.primitives.asymmetric.types import PrivateKeyTypes

from . import _der
from .messages import PkiMessage, build_header, parse
from .protection import ProtectionError, protected_part

if TYPE_CHECKING:
    from sigwire.verify import Policy

__all__ = [
    "SigningAlgorithm",
    "protection_certificate",
    "read_signature_algorithm",
    "sign_protection",
    "signature_algorithm_identifier",
    "verify_signature_protection",
    "verify_with_extra_certs",
]

_SHA2 = {
    "sha256": "2.16.840.1.101.3.4.2.1",
    "sha384": "2.16.840.1.101.3.4.2.2",
    "sha512": "2.16.840.1.101.3.4.2.3",
}
_HASH: dict[str, Callable[[], hashes.HashAlgorithm]] = {
    "sha256": hashes.SHA256,
    "sha384": hashes.SHA384,
    "sha512": hashes.SHA512,
}
_SHA2_BY_OID = {oid: name for name, oid in _SHA2.items()}

_RSA_PKCS1 = {
    "sha256": "1.2.840.113549.1.1.11",
    "sha384": "1.2.840.113549.1.1.12",
    "sha512": "1.2.840.113549.1.1.13",
}
_RSA_PKCS1_BY_OID = {oid: name for name, oid in _RSA_PKCS1.items()}
_ECDSA = {
    "sha256": "1.2.840.10045.4.3.2",
    "sha384": "1.2.840.10045.4.3.3",
    "sha512": "1.2.840.10045.4.3.4",
}
_ECDSA_BY_OID = {oid: name for name, oid in _ECDSA.items()}
_ID_RSASSA_PSS = "1.2.840.113549.1.1.10"
_ID_MGF1 = "1.2.840.113549.1.1.8"
_ID_ED25519 = "1.3.101.112"
_ID_ED448 = "1.3.101.113"
_CURVES = {
    "1.2.840.10045.3.1.7": "P-256",
    "1.3.132.0.34": "P-384",
    "1.3.132.0.35": "P-521",
}
_KEY_USAGE = "2.5.29.15"
_SUBJECT_KEY_IDENTIFIER = "2.5.29.14"
_SEQUENCE = 16
_DIRECTORY_NAME = 4
_CONTEXT = TagClass.context


@dataclass(frozen=True, slots=True)
class SigningAlgorithm:
    """What a protectionAlg of a signature names: the scheme, its hash and the PSS salt length."""

    scheme: str  # "rsa", "rsa-pss", "ecdsa", "ed25519" or "ed448"
    hash_name: str | None
    salt_length: int | None = None


def _hash_identifier(name: str) -> bytes:
    return _der.sequence(_der.oid(_SHA2[name]))  # parameters absent, RFC 5754 sec. 2


def _pss_parameters(hash_name: str, salt_length: int) -> bytes:
    """RSASSA-PSS-params with every field written (SHA-1 is the DEFAULT, so SHA-2 is explicit)."""
    mgf = _der.sequence(_der.oid(_ID_MGF1), _hash_identifier(hash_name))
    return _der.sequence(
        _der.context(0, _hash_identifier(hash_name)),
        _der.context(1, mgf),
        _der.context(2, _der.integer(salt_length)),
    )  # trailerField is the DEFAULT 1 and stays out of the DER (RFC 4055 sec. 3.1)


def _hash_of(hash_name: str) -> hashes.HashAlgorithm:
    try:
        return _HASH[hash_name]()
    except KeyError:
        raise ValueError(f"hash_name is one of {sorted(_HASH)} (RFC 9481 sec. 3)") from None


def signature_algorithm_identifier(
    key: PrivateKeyTypes, *, hash_name: str = "sha256", pss: bool = False
) -> bytes:
    """The protectionAlg AlgorithmIdentifier a signature by ``key`` carries (RFC 9481 sec. 3).

    ``pss`` picks RSASSA-PSS over RSASSA-PKCS1-v1_5 for an RSA key and is refused for any other.
    Ed25519 and Ed448 take no hash. Raises ``ValueError`` for a key type or curve outside the
    list above, so nothing is signed with an algorithm this module cannot also verify.
    """
    if isinstance(key, rsa.RSAPrivateKey):
        _hash_of(hash_name)
        if pss:
            digest = _HASH[hash_name]().digest_size
            return _der.sequence(_der.oid(_ID_RSASSA_PSS), _pss_parameters(hash_name, digest))
        return _der.sequence(_der.oid(_RSA_PKCS1[hash_name]), _der.null())
    if pss:
        raise ValueError("RSASSA-PSS needs an RSA key")
    if isinstance(key, ec.EllipticCurvePrivateKey):
        _hash_of(hash_name)
        if key.curve.name not in {"secp256r1", "secp384r1", "secp521r1"}:
            raise ValueError(
                f"curve {key.curve.name} is not P-256, P-384 or P-521 (RFC 9481 sec. 3.2)"
            )
        return _der.sequence(_der.oid(_ECDSA[hash_name]))
    if isinstance(key, ed25519.Ed25519PrivateKey):
        return _der.sequence(_der.oid(_ID_ED25519))
    if isinstance(key, ed448.Ed448PrivateKey):
        return _der.sequence(_der.oid(_ID_ED448))
    raise ValueError(f"a {type(key).__name__} does not sign CMP messages here (RFC 9481 sec. 3)")


def _sign(key: PrivateKeyTypes, data: bytes, hash_name: str, *, pss: bool) -> bytes:
    if isinstance(key, rsa.RSAPrivateKey):
        digest = _hash_of(hash_name)
        if pss:
            return key.sign(data, padding.PSS(padding.MGF1(digest), digest.digest_size), digest)
        return key.sign(data, padding.PKCS1v15(), digest)
    if isinstance(key, ec.EllipticCurvePrivateKey):
        return key.sign(data, ec.ECDSA(_hash_of(hash_name)))
    if isinstance(key, ed25519.Ed25519PrivateKey | ed448.Ed448PrivateKey):
        return key.sign(data)
    raise ValueError("unsupported private key")  # signature_algorithm_identifier refused it first


def sign_protection(
    msg: PkiMessage,
    key: PrivateKeyTypes,
    *,
    hash_name: str = "sha256",
    pss: bool = False,
    extra_certs: Sequence[bytes] | None = None,
) -> PkiMessage:
    """Protect a message with a signature and return it protected, RFC 9810 sec. 5.1.3.3.

    The header is written again with ``protectionAlg`` set (sec. 5.1.1: if protection bits are
    supplied, the field MUST be supplied) and every other field kept; the signature covers the DER
    ``ProtectedPart`` of that header and the body as it travels (sec. 5.1.3).

    ``extra_certs`` replaces the message's ``extraCerts``: RFC 9483 sec. 3.3 wants the CMP
    protection certificate first, followed by its chain, each certifying the one before it, and
    that field is outside the protection. Passing none keeps what the message carries. The
    ``sender`` and ``senderKID`` the caller already set are not checked against the certificate.
    """
    algorithm = signature_algorithm_identifier(key, hash_name=hash_name, pss=pss)
    header = msg.header
    header_der = build_header(
        pvno=header.pvno,
        sender=header.sender,
        recipient=header.recipient,
        message_time=header.message_time,
        protection_alg=algorithm,
        sender_kid=header.sender_kid,
        recip_kid=header.recip_kid,
        transaction_id=header.transaction_id,
        sender_nonce=header.sender_nonce,
        recip_nonce=header.recip_nonce,
        free_text=header.free_text,
        general_info=header.general_info,
    )
    value = _sign(key, protected_part(header_der, msg.body_raw), hash_name, pss=pss)
    chain = msg.extra_certs if extra_certs is None else tuple(extra_certs)
    parts = [header_der, msg.body_raw, _der.context(0, _der.bit_string(value))]
    if chain:
        parts.append(_der.context(1, _der.sequence(*chain)))
    return parse(_der.sequence(*parts))


def _oid(node: Node) -> str:
    return ".".join(str(arc) for arc in decode_oid(node.payload or b""))


def _hash_from_identifier(node: Node) -> str:
    oid = _oid(node.children[0])
    if oid not in _SHA2_BY_OID:
        raise ProtectionError(f"hash algorithm {oid} is not SHA-256, SHA-384 or SHA-512")
    if len(node.children) == 2 and node.children[1].tag.number != 5:  # NULL is accepted
        raise ProtectionError("a hash AlgorithmIdentifier has NULL or absent parameters")
    return _SHA2_BY_OID[oid]


def _read_pss(parameters: Node | None) -> SigningAlgorithm:
    """RSASSA-PSS-params (RFC 4055 sec. 3.1) with defaults filled in, as RFC 4056 sec. 3 reads them."""
    if parameters is None or parameters.tag.number != _SEQUENCE:
        raise ProtectionError("id-RSASSA-PSS needs RSASSA-PSS-params (RFC 4056 sec. 2.2)")
    hash_name, mgf_hash, salt, trailer = "sha1", "sha1", 20, 1
    last = -1
    for child in parameters.children:
        number = child.tag.number if child.tag.tag_class is _CONTEXT else -1
        if number not in (0, 1, 2, 3) or number <= last or len(child.children) != 1:
            raise ProtectionError("RSASSA-PSS-params fields are malformed or out of order")
        last = number
        inner = child.children[0]
        if number == 0:
            hash_name = _hash_from_identifier(inner)
        elif number == 1:
            if _oid(inner.children[0]) != _ID_MGF1 or len(inner.children) != 2:
                raise ProtectionError("maskGenAlgorithm must be MGF1 with a hash")
            mgf_hash = _hash_from_identifier(inner.children[1])
        elif number == 2:
            salt = check_integer(inner.payload or b"")
        else:
            trailer = check_integer(inner.payload or b"")
    if hash_name == "sha1" or mgf_hash != hash_name:
        raise ProtectionError("RSASSA-PSS needs a SHA-2 hash and MGF1 over the same hash")
    if trailer != 1 or salt < 0:
        raise ProtectionError("RSASSA-PSS trailerField must be 1 and saltLength not negative")
    return SigningAlgorithm("rsa-pss", hash_name, salt)


def read_signature_algorithm(algorithm: bytes) -> SigningAlgorithm:
    """Parse a protectionAlg TLV that names one of the signature algorithms above.

    Raises:
        ProtectionError: the identifier is malformed, or names an algorithm outside the list.
    """
    try:
        node, end = decode(algorithm, der=True)
        if end != len(algorithm) or not 1 <= len(node.children) <= 2:
            raise ProtectionError("AlgorithmIdentifier is SEQUENCE { OID, parameters OPTIONAL }")
        oid = _oid(node.children[0])
        parameters = node.children[1] if len(node.children) == 2 else None
        if oid in _RSA_PKCS1_BY_OID:
            if parameters is not None and parameters.tag.number != 5:
                raise ProtectionError(
                    "RSA PKCS #1 v1.5 parameters are NULL or absent (RFC 5754 sec. 3.2)"
                )
            return SigningAlgorithm("rsa", _RSA_PKCS1_BY_OID[oid])
        if oid == _ID_RSASSA_PSS:
            return _read_pss(parameters)
        if oid in _ECDSA_BY_OID or oid in (_ID_ED25519, _ID_ED448):
            if parameters is not None:
                raise ProtectionError(
                    "ECDSA and EdDSA parameters MUST be absent (RFC 5754, RFC 8419)"
                )
            if oid in _ECDSA_BY_OID:
                return SigningAlgorithm("ecdsa", _ECDSA_BY_OID[oid])
            return SigningAlgorithm("ed25519" if oid == _ID_ED25519 else "ed448", None)
    except (Asn1Error, ValueError, IndexError) as error:
        raise ProtectionError(f"protectionAlg is malformed: {error}") from error
    raise ProtectionError(f"protectionAlg {oid} is not a signature algorithm of RFC 9481 sec. 3")


def _ecdsa_values(signature: bytes) -> tuple[int, int]:
    """``ECDSA-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER }`` in DER."""
    try:
        node, end = decode(signature, der=True)
        if end != len(signature) or node.tag.number != _SEQUENCE or len(node.children) != 2:
            raise ProtectionError("the ECDSA signature is not SEQUENCE { r, s }")
        return (
            check_integer(node.children[0].payload or b""),
            check_integer(node.children[1].payload or b""),
        )
    except Asn1Error as error:
        raise ProtectionError(f"the ECDSA signature is not DER: {error}") from error


def verify_signature_protection(
    msg: PkiMessage, public_key_info: bytes, *, policy: Policy | None = None
) -> SigningAlgorithm:
    """Check a message's signature protection against a SubjectPublicKeyInfo, RFC 9810 sec. 5.1.3.3.

    ``public_key_info`` is the DER SubjectPublicKeyInfo of the key the signature must verify under.
    The signature is checked over the ``ProtectedPart`` made of the header and body bytes that
    arrived, by ``sigwire.verify`` under ``policy`` (its default if none: no SHA-1, RSA of at least
    2048 bits, and the curves it lists). The key must fit the algorithm named in ``protectionAlg``,
    which is returned. Nothing is learned about whether the key is trustworthy; that is the
    caller's, or ``verify_with_extra_certs``'s.

    Raises:
        ProtectionError: no protection, protection without ``protectionAlg``, an algorithm outside
            RFC 9481 sec. 3, a key that does not fit it, a policy refusal, or a bad signature.
    """
    from sigwire import verify as sw

    protection_policy: Policy = sw.DEFAULT if policy is None else policy
    algorithm_der = msg.header.protection_alg
    if msg.protection is None:
        raise ProtectionError(
            "the message carries no protection"
            if algorithm_der is None
            else "protectionAlg is present but the message carries no protection"
        )
    if algorithm_der is None:
        raise ProtectionError("protection is present but protectionAlg is missing (sec. 5.1.1)")
    algorithm = read_signature_algorithm(algorithm_der)
    try:
        info = asn1core.keys.parse_spki(public_key_info, der=False)
    except Asn1Error as error:
        raise ProtectionError(f"the public key is not a SubjectPublicKeyInfo: {error}") from error
    key = info.key
    data, signature = msg.protected_part, msg.protection
    try:
        if algorithm.scheme in ("rsa", "rsa-pss"):
            if not isinstance(key, asn1core.keys.RsaPublicKey):
                raise ProtectionError("an RSA signature needs an RSA public key")
            hash_name = algorithm.hash_name or "sha256"  # always set for the RSA schemes
            if algorithm.scheme == "rsa":
                ok = sw.rsa.verify_pkcs1v15(
                    key.modulus, key.public_exponent, data, signature, hash_name,
                    policy=protection_policy,
                )  # fmt: skip
            else:
                ok = sw.rsa.verify_pss(
                    key.modulus, key.public_exponent, data, signature, hash_name,
                    salt_length=20 if algorithm.salt_length is None else algorithm.salt_length,
                    policy=protection_policy,
                )  # fmt: skip
        elif algorithm.scheme == "ecdsa":
            if not isinstance(key, asn1core.keys.EcPublicKey):
                raise ProtectionError("an ECDSA signature needs an EC public key")
            curve = _CURVES.get(".".join(map(str, key.curve)))
            if curve is None or key.compressed:
                raise ProtectionError(
                    "the EC key is not an uncompressed P-256, P-384 or P-521 point"
                )
            hash_name = algorithm.hash_name or "sha256"  # always set for ECDSA
            width = (len(key.point) - 1) // 2
            r, s = _ecdsa_values(signature)
            digest = hashes.Hash(_hash_of(hash_name))
            digest.update(data)
            ok = sw.ecdsa.verify(
                curve,
                int.from_bytes(key.point[1 : 1 + width], "big"),
                int.from_bytes(key.point[1 + width :], "big"),
                digest.finalize(),
                r,
                s,
                hash_name=hash_name,
                policy=protection_policy,
            )
        else:
            if not isinstance(key, asn1core.keys.OkpPublicKey) or (
                info.algorithm.dotted
                != (_ID_ED25519 if algorithm.scheme == "ed25519" else _ID_ED448)
            ):
                raise ProtectionError(
                    f"an {algorithm.scheme} signature needs an {algorithm.scheme} key"
                )
            check = (
                sw.eddsa.verify_ed25519 if algorithm.scheme == "ed25519" else sw.eddsa.verify_ed448
            )
            ok = check(key.key, data, signature, policy=protection_policy)
    except sw.PolicyRefusal as error:
        raise ProtectionError(f"the signature algorithm is refused by policy: {error}") from error
    except (sw.Unsupported, sw.MalformedInput) as error:
        raise ProtectionError(f"the key or signature is unusable: {error}") from error
    except sw.VerifyError as error:
        raise ProtectionError(f"the signature cannot be checked: {error}") from error
    if not ok:
        raise ProtectionError("the signature protection does not verify under this key")
    return algorithm


def _sender_is_subject(sender: bytes, subject: asn1core.Name) -> bool:
    """Whether ``sender`` (a GeneralName TLV) is the directoryName ``subject``."""
    node, _ = decode(sender, der=False)
    if node.tag.tag_class is not _CONTEXT or node.tag.number != _DIRECTORY_NAME:
        return False
    return asn1core.parse_name(node.children[0]) == subject


def protection_certificate(msg: PkiMessage) -> bytes:
    """The CMP protection certificate: the first certificate of ``extraCerts`` (RFC 9483 sec. 3.3).

    Raises:
        ProtectionError: the message carries no extraCerts, which signature-based protection needs
            in the first request and response of an operation.
    """
    if not msg.extra_certs:
        raise ProtectionError("extraCerts is empty, so there is no protection certificate")
    return msg.extra_certs[0]


def verify_with_extra_certs(
    msg: PkiMessage,
    trust: Callable[[bytes, tuple[bytes, ...]], bool],
    *,
    policy: Policy | None = None,
    require_sender_match: bool = True,
    require_sender_kid: bool = True,
) -> SigningAlgorithm:
    """Verify signature protection with the protection certificate carried in ``extraCerts``.

    The first certificate is the CMP protection certificate and the rest its chain (RFC 9483
    sec. 3.3). ``trust(certificate, chain)`` is the caller's path validation from a trust anchor
    and its authorisation decision (RFC 9483 sec. 4.1.5 asks for both, and a self-signed
    certificate is never trusted for being included); it accepts by returning exactly ``True`` and
    refuses by raising anything or by returning anything else, ``None`` and ``False`` included (a
    lookup-shaped callable answers ``None`` for "not found", and ``tlswire``'s authenticators treat
    theirs the same way), which this function turns into ``ProtectionError`` without touching the
    signature. Then the keyUsage extension,
    when the certificate has one, must assert digitalSignature (the same section), the header's
    ``sender`` must be a directoryName equal to the certificate's subject (RFC 9483 sec. 3.5: "the
    sender field MUST match the subject of the CMP protection certificate"; a Name comparison under
    RFC 5280 sec. 7.1, so a sender that is not a directoryName never matches), the header's
    ``senderKID`` must be the certificate's SubjectKeyIdentifier when it has one (RFC 9483 sec. 3.1,
    the PKIHeader table: "For signature-based protection, MUST be used and contain the value of
    the SubjectKeyIdentifier if present in the CMP protection certificate"), and the signature is
    checked under the certificate's key. ``require_sender_match=False`` skips only the sender check
    and ``require_sender_kid=False`` only the senderKID check (RFC 9810 sec. 5.1.1 asks for a
    senderKID only with SHOULD, so a generic CMP peer may omit it); the ``trust`` callable never
    sees the message, so by itself it cannot make either. ``pkix`` is the library that does the
    path validation; this one does not depend on it.

    Raises:
        ProtectionError: no certificate, a refusal by ``trust``, a certificate that cannot sign,
            a sender or senderKID that does not match it, or anything
            ``verify_signature_protection`` raises.
    """
    certificate = protection_certificate(msg)
    chain = msg.extra_certs[1:]
    try:
        answer = trust(certificate, chain)
    except Exception as error:
        raise ProtectionError(f"the protection certificate is not trusted: {error}") from error
    if answer is not True:
        raise ProtectionError(
            f"the protection certificate is not trusted: trust returned {answer!r}, "
            "and only True accepts"
        )
    try:
        parsed = asn1core.parse_certificate(certificate, der=False)
        usage = parsed.extension(_KEY_USAGE)
        if usage is not None and not parse_key_usage(usage.value).digital_signature:
            raise ProtectionError("the protection certificate's keyUsage lacks digitalSignature")
        if require_sender_match and not _sender_is_subject(msg.header.sender, parsed.subject):
            raise ProtectionError(
                "the header's sender is not the subject of the protection certificate (RFC 9483 sec. 3.5)"
            )
        key_id = parsed.extension(_SUBJECT_KEY_IDENTIFIER)
        if (
            require_sender_kid
            and key_id is not None
            and msg.header.sender_kid != parse_subject_key_identifier(key_id.value)
        ):
            raise ProtectionError(
                "the header's senderKID is not the protection certificate's "
                "SubjectKeyIdentifier (RFC 9483 sec. 3.1)"
            )
    except (Asn1Error, ValueError) as error:
        raise ProtectionError(f"the protection certificate cannot be read: {error}") from error
    return verify_signature_protection(msg, parsed.subject_public_key_info, policy=policy)
