"""Signature-based PKIMessage protection (RFC 9810 sec. 5.1.3.3, RFC 9481 sec. 3).

Provenance: the messages are this package's own ``build_cr`` output, signed with keys generated
per run by the ``cryptography`` package. Two independent checks stand behind the round trips.
The signature is also verified with ``cryptography`` directly over ``msg.protected_part``, with no
code from this package or from sigwire, so ``sign_protection`` and ``verify_signature_protection``
cannot agree on a shared mistake. And the ``protectionAlg`` bytes are compared with the
``signatureAlgorithm`` that OpenSSL, through ``cryptography``'s certificate builder, writes for the
same scheme and hash, which pins the NULL-or-absent parameter rules and the RSASSA-PSS-params
encoding against another encoder.
"""

from __future__ import annotations

import datetime

import pytest
from asn1core import decode
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, padding, rsa
from cryptography.x509.oid import NameOID

from enrollkit import _der
from enrollkit.bodies import cert_req_messages_content
from enrollkit.crmf import cert_req_msg, cert_request
from enrollkit.messages import CMP_2000, build_cr, build_header, parse
from enrollkit.protection import ProtectionError, protect, verify_protection
from enrollkit.signature import (
    protection_certificate,
    read_signature_algorithm,
    sign_protection,
    signature_algorithm_identifier,
    verify_signature_protection,
    verify_with_extra_certs,
)

NOW = datetime.datetime(2026, 11, 13, 12, 0, tzinfo=datetime.UTC)
SUBJECT = _der.sequence(
    _der.tlv(_der.Tag(17, True), _der.sequence(_der.oid("2.5.4.3"), _der.utf8_string("device-1")))
)
REQUEST = cert_req_messages_content(
    cert_req_msg(cert_request(1, _der.sequence(_der.context(5, SUBJECT))))
)
HASHES = {"sha256": hashes.SHA256, "sha384": hashes.SHA384, "sha512": hashes.SHA512}


def request():
    return build_cr(
        REQUEST,
        "device-1",
        "Example CA",
        transaction_id=bytes(range(16)),
        sender_nonce=bytes(range(16, 32)),
        message_time=NOW,
    )


def spki(key) -> bytes:
    return key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )


@pytest.fixture(scope="module")
def rsa_key():
    return rsa.generate_private_key(65537, 2048)


@pytest.fixture(scope="module")
def keys(rsa_key):
    return {
        "rsa": rsa_key,
        "p256": ec.generate_private_key(ec.SECP256R1()),
        "p384": ec.generate_private_key(ec.SECP384R1()),
        "p521": ec.generate_private_key(ec.SECP521R1()),
        "ed25519": ed25519.Ed25519PrivateKey.generate(),
        "ed448": ed448.Ed448PrivateKey.generate(),
    }


CASES = [
    ("rsa", "sha256", False),
    ("rsa", "sha384", False),
    ("rsa", "sha512", False),
    ("rsa", "sha256", True),
    ("rsa", "sha512", True),
    ("p256", "sha256", False),
    ("p384", "sha384", False),
    ("p521", "sha512", False),
    ("ed25519", "sha256", False),
    ("ed448", "sha256", False),
]


def verify_independently(key, signed, hash_name, pss):
    """The signature checked with ``cryptography`` alone; raises InvalidSignature on a bad one."""
    public = key.public_key()
    data, value = signed.protected_part, signed.protection
    if isinstance(public, rsa.RSAPublicKey):
        digest = HASHES[hash_name]()
        scheme = (
            padding.PSS(padding.MGF1(digest), digest.digest_size) if pss else padding.PKCS1v15()
        )
        public.verify(value, data, scheme, digest)
    elif isinstance(public, ec.EllipticCurvePublicKey):
        public.verify(value, data, ec.ECDSA(HASHES[hash_name]()))
    else:
        public.verify(value, data)


@pytest.mark.parametrize(("name", "hash_name", "pss"), CASES)
def test_signature_protection_round_trip(keys, name, hash_name, pss):
    key = keys[name]
    signed = sign_protection(request(), key, hash_name=hash_name, pss=pss)
    # the protectionAlg and the protection are in the message, and the body and the other header
    # fields are the ones that went in
    assert signed.header.protection_alg == signature_algorithm_identifier(
        key, hash_name=hash_name, pss=pss
    )
    assert signed.protection is not None
    assert signed.body_raw == request().body_raw
    assert signed.header.transaction_id == bytes(range(16))
    verify_independently(key, signed, hash_name, pss)  # cryptography alone agrees
    scheme = verify_signature_protection(signed, spki(key))
    assert scheme.hash_name == (None if name.startswith("ed") else hash_name)
    # the message survives being written and parsed again, and a shared-secret check never passes it
    assert (
        parse(
            _der.sequence(
                signed.header_raw,
                signed.body_raw,
                _der.context(0, _der.bit_string(signed.protection)),
            )
        ).protection
        == signed.protection
    )
    with pytest.raises(ProtectionError, match=r"protection.signature"):
        verify_protection(signed, b"x" * 32)


def certificate_algorithm(key, hash_algorithm, **options) -> bytes:
    """The ``signatureAlgorithm`` TLV OpenSSL writes into a certificate signed this way."""
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "oracle")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(NOW)
        .not_valid_after(NOW + datetime.timedelta(days=1))
        .sign(key, hash_algorithm, **options)
    )
    root, _ = decode(cert.public_bytes(serialization.Encoding.DER), der=True)
    return root.children[1].raw


@pytest.mark.parametrize(
    ("name", "hash_name", "pss"), [c for c in CASES if not c[0].startswith("ed") and c[2] is False]
)
def test_algorithm_identifier_equals_what_openssl_writes(keys, name, hash_name, pss):
    key = keys[name]
    assert signature_algorithm_identifier(key, hash_name=hash_name) == certificate_algorithm(
        key, HASHES[hash_name]()
    )


@pytest.mark.parametrize("hash_name", ["sha256", "sha512"])
def test_rsassa_pss_parameters_equal_what_openssl_writes(keys, hash_name):
    key = keys["rsa"]
    digest = HASHES[hash_name]()
    theirs = certificate_algorithm(
        key, digest, rsa_padding=padding.PSS(padding.MGF1(digest), digest.digest_size)
    )
    ours = signature_algorithm_identifier(key, hash_name=hash_name, pss=True)
    # OpenSSL writes NULL parameters on the hash identifiers inside the RSASSA-PSS-params; RFC 5754
    # sec. 2 says to generate them absent, which is what this package does, and to accept both
    algorithm = read_signature_algorithm(theirs)
    assert (algorithm.scheme, algorithm.hash_name, algorithm.salt_length) == (
        "rsa-pss",
        hash_name,
        digest.digest_size,
    )
    assert read_signature_algorithm(ours) == algorithm
    assert ours != theirs  # the only difference is the NULLs: recorded here, not hidden
    assert len(theirs) - len(ours) == 4  # two NULL parameters (hash, MGF1's hash), two octets each


def test_eddsa_identifiers_have_no_parameters(keys):
    assert signature_algorithm_identifier(keys["ed25519"]).hex() == "300506032b6570"
    assert signature_algorithm_identifier(keys["ed448"]).hex() == "300506032b6571"


def test_a_bad_signature_a_wrong_key_and_a_changed_message_are_refused(keys):
    signed = sign_protection(request(), keys["p256"])
    verify_signature_protection(signed, spki(keys["p256"]))
    with pytest.raises(ProtectionError, match="does not verify"):
        verify_signature_protection(signed, spki(ec.generate_private_key(ec.SECP256R1())))
    # a flipped bit in the protection, and a changed body under the same protection
    value = bytearray(signed.protection or b"")
    value[-1] ^= 1
    flipped = parse(
        _der.sequence(
            signed.header_raw, signed.body_raw, _der.context(0, _der.bit_string(bytes(value)))
        )
    )
    with pytest.raises(ProtectionError):
        verify_signature_protection(flipped, spki(keys["p256"]))
    other_request = cert_req_messages_content(
        cert_req_msg(cert_request(2, _der.sequence(_der.context(5, SUBJECT))))
    )
    other_body = _der.context(2, other_request)  # a cr body with another certReqId
    moved = parse(
        _der.sequence(
            signed.header_raw,
            other_body,
            _der.context(0, _der.bit_string(signed.protection or b"")),
        )
    )
    assert moved.body_raw == other_body
    with pytest.raises(ProtectionError):
        verify_signature_protection(moved, spki(keys["p256"]))
    # the key has to fit the algorithm the header names
    with pytest.raises(ProtectionError, match="needs an EC public key"):
        verify_signature_protection(signed, spki(keys["rsa"]))
    rsa_signed = sign_protection(request(), keys["rsa"])
    with pytest.raises(ProtectionError, match="needs an RSA public key"):
        verify_signature_protection(rsa_signed, spki(keys["p256"]))
    with pytest.raises(ProtectionError, match="an ed25519 signature needs"):
        verify_signature_protection(
            sign_protection(request(), keys["ed25519"]), spki(keys["ed448"])
        )
    with pytest.raises(ProtectionError, match="not a SubjectPublicKeyInfo"):
        verify_signature_protection(signed, b"\x30\x00")


def test_unprotected_and_mismatched_messages_are_refused(keys):
    unprotected = request()
    with pytest.raises(ProtectionError, match="no protection"):
        verify_signature_protection(unprotected, spki(keys["p256"]))
    signed = sign_protection(request(), keys["p256"])
    without_alg = parse(
        _der.sequence(
            build_header(
                pvno=CMP_2000, sender=signed.header.sender, recipient=signed.header.recipient
            ),
            signed.body_raw,
            _der.context(0, _der.bit_string(signed.protection or b"")),
        )
    )
    with pytest.raises(ProtectionError, match="protectionAlg is missing"):
        verify_signature_protection(without_alg, spki(keys["p256"]))
    # a MAC algorithm is not a signature, and SHA-1 signatures are outside RFC 9481 sec. 3's list
    mac = protect(request(), b"shared-secret-with-enough-entropy")
    with pytest.raises(ProtectionError, match="not a signature algorithm"):
        verify_signature_protection(mac, spki(keys["p256"]))
    sha1_rsa = _der.sequence(_der.oid("1.2.840.113549.1.1.5"), _der.null())
    with pytest.raises(ProtectionError, match="not a signature algorithm"):
        read_signature_algorithm(sha1_rsa)


def test_malformed_algorithm_parameters_are_refused():
    ecdsa_with_null = _der.sequence(_der.oid("1.2.840.10045.4.3.2"), _der.null())
    with pytest.raises(ProtectionError, match="MUST be absent"):
        read_signature_algorithm(ecdsa_with_null)
    rsa_with_absent = read_signature_algorithm(_der.sequence(_der.oid("1.2.840.113549.1.1.11")))
    assert (rsa_with_absent.scheme, rsa_with_absent.hash_name) == ("rsa", "sha256")  # accepted
    with pytest.raises(ProtectionError, match="needs RSASSA-PSS-params"):
        read_signature_algorithm(_der.sequence(_der.oid("1.2.840.113549.1.1.10")))
    # PSS with the SHA-1 default hash, or MGF1 over another hash, is refused
    sha1_defaults = _der.sequence(_der.oid("1.2.840.113549.1.1.10"), _der.sequence())
    with pytest.raises(ProtectionError, match="SHA-2"):
        read_signature_algorithm(sha1_defaults)
    with pytest.raises(ProtectionError, match="SEQUENCE"):
        read_signature_algorithm(b"\x30\x03\x02\x01\x00\xff")


def test_the_signature_policy_refuses_a_small_rsa_key():
    small = rsa.generate_private_key(65537, 1024)  # noqa: S505 - the point is the refusal
    signed = sign_protection(request(), small)
    with pytest.raises(ProtectionError, match="refused by policy"):
        verify_signature_protection(signed, spki(small))


def test_unsupported_keys_and_options_are_refused_before_signing(keys):
    with pytest.raises(ValueError, match="needs an RSA key"):
        signature_algorithm_identifier(keys["p256"], pss=True)
    with pytest.raises(ValueError, match="hash_name"):
        signature_algorithm_identifier(keys["rsa"], hash_name="sha1")
    with pytest.raises(ValueError, match="P-256, P-384 or P-521"):
        signature_algorithm_identifier(ec.generate_private_key(ec.SECP256K1()))
    with pytest.raises(ValueError, match="does not sign"):
        signature_algorithm_identifier(object())


# ---- the protection certificate in extraCerts (RFC 9483 sec. 3.3, sec. 4.1.5) ----------------


def make_certificate(
    subject_key, issuer_key, name, issuer_name, *, digital_signature=True, ca=False, ski=False
):
    builder = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer_name)]))
        .public_key(subject_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOW - datetime.timedelta(days=1))
        .not_valid_after(NOW + datetime.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
    )
    if digital_signature is not None:
        builder = builder.add_extension(
            x509.KeyUsage(
                digital_signature=digital_signature,
                content_commitment=False,
                key_encipherment=not digital_signature,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=ca,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
    if ski:
        builder = builder.add_extension(
            x509.SubjectKeyIdentifier.from_public_key(subject_key.public_key()), critical=False
        )
    cert = builder.sign(issuer_key, hashes.SHA256())
    return cert.public_bytes(serialization.Encoding.DER)


def accept(_certificate, _chain):
    """A ``trust`` callable that accepts everything: the tests below are about what follows it."""
    return True


def test_verify_with_extra_certs_uses_the_first_certificate_after_the_callers_trust_decision(keys):
    ca_key, leaf_key = keys["p256"], keys["p384"]
    ca = make_certificate(ca_key, ca_key, "ca", "ca", ca=True)
    leaf = make_certificate(leaf_key, ca_key, "device-1", "ca")
    signed = sign_protection(request(), leaf_key, hash_name="sha384", extra_certs=[leaf, ca])
    assert protection_certificate(signed) == leaf
    assert signed.extra_certs == (leaf, ca)
    seen = []

    def trust(certificate, chain):
        seen.append((certificate, chain))
        return True

    scheme = verify_with_extra_certs(signed, trust)
    assert scheme.scheme == "ecdsa"
    assert seen == [(leaf, (ca,))]

    # the callable's refusal, whatever it raises, ends the check before any signature is looked at
    def refuse(certificate, chain):
        raise RuntimeError("no path to a trust anchor")

    with pytest.raises(ProtectionError, match="no path to a trust anchor"):
        verify_with_extra_certs(signed, refuse)
    # extraCerts is outside the protection, so a swapped certificate is caught by the signature
    other = make_certificate(keys["p521"], ca_key, "device-1", "ca")
    swapped = parse(
        _der.sequence(
            signed.header_raw,
            signed.body_raw,
            _der.context(0, _der.bit_string(signed.protection or b"")),
            _der.context(1, _der.sequence(other, ca)),
        )
    )
    with pytest.raises(ProtectionError):
        verify_with_extra_certs(swapped, trust)


def test_verify_with_extra_certs_needs_a_certificate_that_may_sign(keys):
    ca_key, leaf_key = keys["p256"], keys["p384"]
    encipherment_only = make_certificate(
        leaf_key, ca_key, "device-1", "ca", digital_signature=False
    )
    signed = sign_protection(
        request(), leaf_key, hash_name="sha384", extra_certs=[encipherment_only]
    )
    with pytest.raises(ProtectionError, match="lacks digitalSignature"):
        verify_with_extra_certs(signed, accept)
    # no keyUsage extension at all is allowed (RFC 9483 sec. 4.1.5 only constrains it when present)
    plain = make_certificate(leaf_key, ca_key, "device-1", "ca", digital_signature=None)
    ok = sign_protection(request(), leaf_key, hash_name="sha384", extra_certs=[plain])
    assert verify_with_extra_certs(ok, accept).scheme == "ecdsa"
    with pytest.raises(ProtectionError, match="no protection certificate"):
        verify_with_extra_certs(sign_protection(request(), leaf_key, hash_name="sha384"), accept)


def test_sender_must_match_the_subject_of_the_protection_certificate(keys):
    """RFC 9483 sec. 3.5: with signature protection the sender MUST match the certificate subject.

    Without the check any enrolled device could sign a message that names another sender.
    """
    ca_key, leaf_key = keys["p256"], keys["p384"]
    leaf = make_certificate(leaf_key, ca_key, "device-1", "ca")
    imposter = build_cr(REQUEST, "device-2", "Example CA", transaction_id=bytes(range(16)))
    signed = sign_protection(imposter, leaf_key, hash_name="sha384", extra_certs=[leaf])
    with pytest.raises(ProtectionError, match="sender"):
        verify_with_extra_certs(signed, accept)
    # the caller can opt out, for a deployment that names its senders some other way
    assert verify_with_extra_certs(signed, accept, require_sender_match=False).scheme == "ecdsa"
    # a sender that is not a directoryName cannot match a subject
    header = build_header(
        pvno=CMP_2000,
        sender=_der.context(2, b"device-1", constructed=False),  # dNSName
        recipient=imposter.header.recipient,
        message_time=None,
        transaction_id=bytes(range(16)),
    )
    dns = parse(_der.sequence(header, imposter.body_raw))
    signed_dns = sign_protection(dns, leaf_key, hash_name="sha384", extra_certs=[leaf])
    with pytest.raises(ProtectionError, match="sender"):
        verify_with_extra_certs(signed_dns, accept)


@pytest.mark.parametrize(
    "answer",
    [None, False, 0, "", "no", (), b"", object()],
    ids=["None", "False", "0", "empty-str", "str", "tuple", "bytes", "object"],
)
def test_trust_must_not_answer_with_a_refusal_value(keys, answer):
    """C1 finding 8 and round-14 C1 finding 2: only exactly ``True`` accepts.

    A predicate-style ``trust`` that returns False refused nothing (finding 8), and a lookup-shaped
    one (``anchors.get(issuer)``, ``next(..., None)``) answers ``None`` for "not found" (round-14
    finding 2, which reverses round 13's "None or True"). Every value but ``True`` is a refusal, as
    ``tlswire``'s authenticators treat theirs; a callable that means to accept returns ``True``, and
    one that means to refuse raises or returns anything else.
    """
    ca_key, leaf_key = keys["p256"], keys["p384"]
    leaf = make_certificate(leaf_key, ca_key, "device-1", "ca")
    signed = sign_protection(request(), leaf_key, hash_name="sha384", extra_certs=[leaf])
    with pytest.raises(ProtectionError, match="not trusted"):
        verify_with_extra_certs(signed, lambda _certificate, _chain: answer)
    assert verify_with_extra_certs(signed, lambda _certificate, _chain: True).scheme == "ecdsa"


def with_sender_kid(msg, kid):
    header = msg.header
    header_der = build_header(
        pvno=header.pvno,
        sender=header.sender,
        recipient=header.recipient,
        message_time=header.message_time,
        sender_kid=kid,
        transaction_id=header.transaction_id,
        sender_nonce=header.sender_nonce,
    )
    return parse(_der.sequence(header_der, msg.body_raw))


def test_sender_kid_must_be_the_protection_certificates_subject_key_identifier(keys):
    """C1 finding 8, RFC 9483 sec. 3.1 (PKIHeader table): "For signature-based protection, MUST be
    used and contain the value of the SubjectKeyIdentifier if present in the CMP protection
    certificate", and sec. 3.5: "If present, the senderKID MUST identify the key material needed
    for verifying the message protection".
    """
    ca_key, leaf_key = keys["p256"], keys["p384"]
    leaf = make_certificate(leaf_key, ca_key, "device-1", "ca", ski=True)
    ski = x509.SubjectKeyIdentifier.from_public_key(leaf_key.public_key()).digest

    def signed(kid):
        message = with_sender_kid(request(), kid)
        return sign_protection(message, leaf_key, hash_name="sha384", extra_certs=[leaf])

    assert verify_with_extra_certs(signed(ski), accept).scheme == "ecdsa"
    with pytest.raises(ProtectionError, match="senderKID"):
        verify_with_extra_certs(signed(b"device-1"), accept)  # names some other key
    with pytest.raises(ProtectionError, match="senderKID"):
        verify_with_extra_certs(signed(None), accept)  # MUST be used when the certificate has one
    # a deployment that does not follow the profile can opt out, as for the sender
    assert verify_with_extra_certs(signed(None), accept, require_sender_kid=False).scheme == "ecdsa"
    # a certificate with no SubjectKeyIdentifier leaves nothing to compare with
    plain = make_certificate(leaf_key, ca_key, "device-1", "ca")
    for kid in (None, b"device-1"):
        message = sign_protection(
            with_sender_kid(request(), kid), leaf_key, hash_name="sha384", extra_certs=[plain]
        )
        assert verify_with_extra_certs(message, accept).scheme == "ecdsa"
