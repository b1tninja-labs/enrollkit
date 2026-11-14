"""The ir/ip and cr/cp exchange as pure state, RFC 9810 sec. 5.3.1 to 5.3.4 and 5.3.18.

Provenance: messages are built here from the ASN.1 of RFC 9810 Appendix F with the test TLV
helper of ``test_pkiheader.py``; the CertRepMessage body is the minimal legal shape
(``response`` only, ``CertResponse`` with certReqId and a PKIStatusInfo holding the status).
No vendor capture; the roadmap row for captured traffic stays open.
"""

from __future__ import annotations

import pytest
from test_pkiheader import ALG, NAME, NONCE, NULL_DN, TXID, integer, tlv

from enrollkit import flow
from enrollkit.bodies import (
    PKI_STATUS_WAITING,
    POLL_ALL,
    PollEntry,
    error_content,
    pki_status_info,
    poll_rep_content,
    poll_req_content,
    read_poll_req,
)
from enrollkit.flow import ExchangeError, ExchangeState
from enrollkit.messages import (
    CMP_2000,
    MessageError,
    build_header,
    build_message,
    general_info_implicit_confirm,
    parse,
    parse_header,
)

SERVER_NONCE = bytes(range(64, 80))


class IrCrExchange(flow.IrCrExchange):
    """The exchange as a caller uses it after verifying every message's protection.

    The tests that use this class are about the state machine, so they stand in for the caller that
    already ran ``verify_protection`` or ``verify_with_extra_certs``. The tests about what the
    exchange does with a message whose protection nobody verified use ``flow.IrCrExchange``.
    """

    def receive(self, message, *, now=None, protection_verified=True):
        return super().receive(message, now=now, protection_verified=protection_verified)


def request_header(**over):
    args = {
        "pvno": CMP_2000,
        "sender": NULL_DN,
        "recipient": NAME,
        "protection_alg": ALG,
        "transaction_id": TXID,
        "sender_nonce": NONCE,
    } | over
    return parse_header(build_header(**args))


def cert_rep(*statuses):
    responses = b"".join(
        tlv(0x30, integer(i) + tlv(0x30, integer(s))) for i, s in enumerate(statuses)
    )
    return tlv(0x30, tlv(0x30, responses))


def reply(body, content, *, txid=TXID, recip_nonce=NONCE, info=()):
    header = build_header(
        pvno=CMP_2000,
        sender=NAME,
        recipient=NULL_DN,
        protection_alg=ALG,
        transaction_id=txid,
        sender_nonce=SERVER_NONCE,
        recip_nonce=recip_nonce,
        general_info=info,
    )
    return parse(build_message(header, body, content, protection=b"x" * 8))


def test_ir_ip_exchange():
    ex = IrCrExchange("ir", request_header())
    with pytest.raises(ExchangeError):
        ex.receive(reply("ip", cert_rep(0)))  # nothing sent yet
    ex.request_sent()
    assert ex.receive(reply("ip", cert_rep(0))) is ExchangeState.NEEDS_CONFIRM
    ex.confirm_sent(sender_nonce=b"\x07" * 16)
    assert ex.receive(reply("pkiconf", b"\x05\x00", recip_nonce=b"\x07" * 16)) is ExchangeState.DONE


def test_exchange_refuses_wrong_echo_and_wrong_body():
    for bad in (
        reply("ip", cert_rep(0), txid=NONCE),  # transactionID not echoed
        reply("ip", cert_rep(0), recip_nonce=SERVER_NONCE),  # recipNonce is not our senderNonce
        reply("cp", cert_rep(0)),  # cp answers a cr, not an ir
    ):
        ex = IrCrExchange("ir", request_header())
        ex.request_sent()
        with pytest.raises(ExchangeError):
            ex.receive(bad)
    ex = IrCrExchange("cr", request_header())
    ex.request_sent()
    assert ex.receive(reply("cp", cert_rep(1))) is ExchangeState.NEEDS_CONFIRM  # grantedWithMods


def test_exchange_waiting_rejection_and_error():
    ex = IrCrExchange("ir", request_header())
    ex.request_sent()
    assert ex.receive(reply("ip", cert_rep(3))) is ExchangeState.WAITING
    ex.poll_sent(sender_nonce=b"\x09" * 16)
    assert ex.receive(reply("ip", cert_rep(2), recip_nonce=b"\x09" * 16)) is ExchangeState.REJECTED
    ex = IrCrExchange("ir", request_header())
    ex.request_sent()
    assert ex.receive(reply("error", tlv(0x30, tlv(0x30, integer(2))))) is ExchangeState.FAILED


def test_implicit_confirm_skips_certconf_only_when_granted():
    ic = general_info_implicit_confirm()
    ex = IrCrExchange("ir", request_header(general_info=[ic]), implicit_confirm=True)
    ex.request_sent()
    assert ex.receive(reply("ip", cert_rep(0), info=[ic])) is ExchangeState.DONE
    ex = IrCrExchange("ir", request_header(general_info=[ic]), implicit_confirm=True)
    ex.request_sent()
    assert ex.receive(reply("ip", cert_rep(0))) is ExchangeState.NEEDS_CONFIRM  # not granted
    ex = IrCrExchange("ir", request_header())
    ex.request_sent()
    assert (
        ex.receive(reply("ip", cert_rep(0), info=[ic])) is ExchangeState.NEEDS_CONFIRM
    )  # not asked


def test_parse_splits_message_into_header_body_protection_and_extra_certs():
    header = build_header(
        pvno=CMP_2000, sender=NAME, recipient=NULL_DN, transaction_id=TXID, protection_alg=ALG
    )
    cert = tlv(0x30, b"\x02\x01\x01")
    raw = build_message(header, "pkiconf", b"\x05\x00", protection=b"abc", extra_certs=[cert])
    message = parse(raw)
    assert message.body_name == "pkiconf"
    assert message.body_tag == 19
    assert message.protection == b"abc"
    assert message.extra_certs == (cert,)
    assert message.header_raw == header
    # ProtectedPart is the received header and body TLVs, which is what protection covers
    assert message.protected_part == tlv(0x30, header + b"\xb3\x02\x05\x00")
    with pytest.raises(MessageError):
        parse(raw + b"\x00")
    with pytest.raises(MessageError):
        parse(tlv(0x30, header + tlv(0x80 | 0x20 | 31, b"")))  # a body tag past [26]
    with pytest.raises(MessageError):
        parse(tlv(0x30, header))  # no body


def test_poll_request_and_response_bodies():
    """RFC 9810 sec. 5.3.22: what the pollReq names, and waiting out checkAfter."""
    ex = IrCrExchange("ir", request_header())
    ex.request_sent()
    assert ex.receive(reply("ip", cert_rep(3, 3)), now=100.0) is ExchangeState.WAITING
    assert ex.poll_request_ids() == (0, 1)  # the certReqIds of the CertResponses still waiting
    body = poll_req_content(*ex.poll_request_ids())
    assert read_poll_req(reply("pollReq", body)) == (0, 1)
    ex.poll_sent(sender_nonce=b"\x05" * 16, now=100.0)
    answer = poll_rep_content([PollEntry(0, 30, ("busy",)), PollEntry(1, 10)])
    waiting = reply("pollRep", answer, recip_nonce=b"\x05" * 16)
    assert ex.receive(waiting, now=101.0) is ExchangeState.WAITING
    assert ex.check_after == 30  # the longest wait named
    with pytest.raises(ExchangeError, match="checkAfter"):
        ex.poll_sent(sender_nonce=b"\x06" * 16, now=120.0)  # 11 seconds early
    assert ex.state is ExchangeState.WAITING  # the refusal changed nothing
    ex.poll_sent(sender_nonce=b"\x06" * 16, now=131.0)
    done = reply("ip", cert_rep(0, 0), recip_nonce=b"\x06" * 16)
    assert ex.receive(done) is ExchangeState.NEEDS_CONFIRM


def test_c1_finding_5_a_huge_checkafter_is_the_librarys_error_not_an_overflow():
    """Round-14 C1 finding 5: 10**400 leaked OverflowError and 10**30 parked the exchange forever.

    RFC 9810 sec. 5.3.22 item 3 says the checkAfter "can vary greatly" and names no ceiling (offline
    transfer and RA approval are its own examples), so the bound is policy: 30 days by default, and
    the constructor's ``max_check_after`` for a caller that really waits longer.
    """
    for huge in (10**400, 10**30, flow.DEFAULT_MAX_CHECK_AFTER + 1):
        ex = IrCrExchange("ir", request_header())
        ex.request_sent()
        ex.receive(reply("ip", cert_rep(3)), now=1000.0)
        ex.poll_sent(sender_nonce=b"\x05" * 16, now=1000.0)
        huge_rep = reply(
            "pollRep", poll_rep_content([PollEntry(0, huge)]), recip_nonce=b"\x05" * 16
        )
        with pytest.raises(ExchangeError, match="checkAfter"):
            ex.receive(huge_rep, now=1000.0)
        assert ex.state is ExchangeState.AWAITING_RESPONSE  # the refusal changed nothing
        assert ex.check_after is None
    # the cap itself is accepted, and a caller can raise it
    ex = IrCrExchange("ir", request_header())
    ex.request_sent()
    ex.receive(reply("ip", cert_rep(3)), now=1000.0)
    ex.poll_sent(sender_nonce=b"\x05" * 16, now=1000.0)
    at_cap = poll_rep_content([PollEntry(0, flow.DEFAULT_MAX_CHECK_AFTER)])
    assert ex.receive(reply("pollRep", at_cap, recip_nonce=b"\x05" * 16), now=1000.0)
    assert ex.check_after == flow.DEFAULT_MAX_CHECK_AFTER
    patient = IrCrExchange("ir", request_header(), max_check_after=10**9)
    patient.request_sent()
    patient.receive(reply("ip", cert_rep(3)), now=1000.0)
    patient.poll_sent(sender_nonce=b"\x05" * 16, now=1000.0)
    long_wait = poll_rep_content([PollEntry(0, 10**9)])
    patient.receive(reply("pollRep", long_wait, recip_nonce=b"\x05" * 16), now=1000.0)
    assert patient.check_after == 10**9
    with pytest.raises(ValueError, match="max_check_after"):
        IrCrExchange("ir", request_header(), max_check_after=-1)


def test_error_with_status_waiting_starts_polling_for_the_whole_response():
    """RFC 9810 sec. 5.3.21 para 4 and sec. 5.3.22 item 1: the pollReq then names -1."""
    ex = IrCrExchange("cr", request_header())
    ex.request_sent()
    waiting = error_content(pki_status_info(PKI_STATUS_WAITING))
    assert ex.receive(reply("error", waiting)) is ExchangeState.WAITING
    assert ex.poll_request_ids() == (POLL_ALL,)
    ex.poll_sent(sender_nonce=b"\x05" * 16)
    refusal = error_content(pki_status_info(2))
    assert ex.receive(reply("error", refusal, recip_nonce=b"\x05" * 16)) is ExchangeState.FAILED
    with pytest.raises(ExchangeError):
        ex.poll_request_ids()  # not waiting any more


def test_a_pollrep_must_answer_a_pollreq_and_be_well_formed():
    ex = IrCrExchange("ir", request_header())
    with pytest.raises(ExchangeError):
        ex.receive(reply("pollRep", poll_rep_content([PollEntry(0, 5)])))  # nothing sent yet
    ex.request_sent()
    with pytest.raises(ExchangeError, match="no entry"):
        ex.receive(reply("pollRep", b"0\x00"))
    with pytest.raises(ExchangeError):
        ex.receive(reply("pollRep", b"0\x03\x02\x01\x00"))


def unprotected(body, content, *, recip_nonce=NONCE):
    header = build_header(
        pvno=CMP_2000,
        sender=NAME,
        recipient=NULL_DN,
        transaction_id=TXID,
        sender_nonce=SERVER_NONCE,
        recip_nonce=recip_nonce,
    )
    return parse(build_message(header, body, content))


def test_a_response_without_recipnonce_is_refused():
    """C1 finding 7, RFC 9483 sec. 3.5: "the recipNonce MUST be present and MUST equal the senderNonce".

    A response is never the first message of an operation, so an absent recipNonce is a refusal
    and no state change, whether the body is an ip, a pollRep, a pkiconf or an error.
    """
    ic = general_info_implicit_confirm()
    for kind, body, content in (
        ("ip", "ip", cert_rep(0)),
        ("error", "error", tlv(0x30, tlv(0x30, integer(2)))),
    ):
        ex = flow.IrCrExchange("ir", request_header(general_info=[ic]), implicit_confirm=True)
        ex.request_sent()
        with pytest.raises(ExchangeError, match="recipNonce"):
            ex.receive(reply(body, content, recip_nonce=None, info=[ic]), protection_verified=True)
        assert ex.state is ExchangeState.AWAITING_RESPONSE, kind
    ex = flow.IrCrExchange("ir", request_header())
    ex.request_sent()
    assert ex.receive(reply("ip", cert_rep(0)), protection_verified=True) is (
        ExchangeState.NEEDS_CONFIRM
    )
    ex.confirm_sent(sender_nonce=b"\x07" * 16)
    with pytest.raises(ExchangeError, match="recipNonce"):
        ex.receive(reply("pkiconf", b"\x05\x00", recip_nonce=None), protection_verified=True)


def test_a_message_whose_protection_was_not_verified_is_refused():
    """C1 finding 7, RFC 9483 sec. 3.5: "Messages without protection MUST be rejected except for
    error messages", and "messages with an invalid protection MUST be rejected".

    ``receive`` cannot verify protection, since that needs the caller's credentials, so it takes
    the caller's word and defaults to refusing: a transaction cannot reach DONE on a message
    whose protection nobody checked (the old poc fed it eight octets of filler).
    """
    ic = general_info_implicit_confirm()
    ex = flow.IrCrExchange("ir", request_header(general_info=[ic]), implicit_confirm=True)
    ex.request_sent()
    with pytest.raises(ExchangeError, match="protection"):
        ex.receive(reply("ip", cert_rep(0), info=[ic]))  # filler protection, not verified
    with pytest.raises(ExchangeError, match="protection"):
        ex.receive(reply("ip", cert_rep(0), info=[ic]), protection_verified=False)
    assert ex.state is ExchangeState.AWAITING_RESPONSE
    assert ex.receive(reply("ip", cert_rep(0), info=[ic]), protection_verified=True) is (
        ExchangeState.DONE
    )


def test_an_unprotected_error_may_end_the_transaction_but_never_start_a_poll():
    """RFC 9483 sec. 3.5 excepts error messages from the protection rule (sec. 3.6.4), so one may
    fail the exchange; a "waiting" status is a promise of a result and is believed only when
    verified.
    """
    refusal = error_content(pki_status_info(2))
    ex = flow.IrCrExchange("ir", request_header())
    ex.request_sent()
    assert ex.receive(unprotected("error", refusal)) is ExchangeState.FAILED
    waiting = error_content(pki_status_info(PKI_STATUS_WAITING))
    ex = flow.IrCrExchange("ir", request_header())
    ex.request_sent()
    assert ex.receive(unprotected("error", waiting)) is ExchangeState.FAILED
    ex = flow.IrCrExchange("ir", request_header())
    ex.request_sent()
    assert ex.receive(unprotected("error", waiting), protection_verified=True) is (
        ExchangeState.WAITING
    )
    ex = flow.IrCrExchange("ir", request_header())
    ex.request_sent()
    with pytest.raises(ExchangeError, match="protection"):
        ex.receive(unprotected("ip", cert_rep(0)))


def test_the_final_response_after_polling_may_echo_the_original_request_nonce():
    """RFC 9483 sec. 3.5 and sec. 4.4: after delayed delivery the recipNonce may equal the
    senderNonce of the request whose response was delayed, as well as that of the last pollReq.
    """
    for echoed in (NONCE, b"\x05" * 16):
        ex = IrCrExchange("ir", request_header())
        ex.request_sent()
        assert ex.receive(reply("ip", cert_rep(3))) is ExchangeState.WAITING
        ex.poll_sent(sender_nonce=b"\x05" * 16)
        done = reply("ip", cert_rep(0), recip_nonce=echoed)
        assert ex.receive(done) is ExchangeState.NEEDS_CONFIRM
    ex = IrCrExchange("ir", request_header())
    ex.request_sent()
    assert ex.receive(reply("ip", cert_rep(3))) is ExchangeState.WAITING
    ex.poll_sent(sender_nonce=b"\x05" * 16)
    with pytest.raises(ExchangeError, match="recipNonce"):
        ex.receive(reply("ip", cert_rep(0), recip_nonce=b"\x06" * 16))
    # without any delay, the original nonce is the only one there is, and a stale one is refused
    ex = IrCrExchange("ir", request_header())
    ex.request_sent()
    assert ex.receive(reply("ip", cert_rep(0))) is ExchangeState.NEEDS_CONFIRM
    ex.confirm_sent(sender_nonce=b"\x07" * 16)
    with pytest.raises(ExchangeError, match="recipNonce"):
        ex.receive(reply("pkiconf", b"\x05\x00", recip_nonce=NONCE))
