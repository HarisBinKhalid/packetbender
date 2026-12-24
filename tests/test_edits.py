"""Replaying an edit made to one packet on others."""

import copy

import pytest
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import Ether
from scapy.packet import Raw

from packetbender.core.edits import (
    MATCH_ANY,
    MATCH_SAME,
    MATCH_TEXT,
    ApplyOptions,
    apply_changes,
    changed_token,
    diff_records,
    replace_token,
)
from packetbender.core.pcap_model import PacketRecord

SDP = "v=0\r\no=- 0 0 IN IP4 10.0.0.1\r\nc=IN IP4 10.0.0.1\r\na=sendrecv\r\na=ptime:20\r\n"


def _sip(call_id="c1", tag="1", method="INVITE", body=SDP):
    return (
        f"{method} sip:bob@10.0.0.2 SIP/2.0\r\nVia: SIP/2.0/UDP 10.0.0.1:5060\r\n"
        f"Via: SIP/2.0/UDP 10.0.0.8:5060\r\nFrom: <sip:alice@10.0.0.1>;tag={tag}\r\n"
        f"Call-ID: {call_id}\r\nContent-Type: application/sdp\r\n"
        f"Content-Length: {len(body)}\r\n\r\n{body}"
    ).encode()


def _record(payload=b"\x00", src="10.0.0.1", dst="10.0.0.2", l4=None):
    pkt = Ether(src="aa:aa:aa:aa:aa:aa", dst="bb:bb:bb:bb:bb:bb") / IP(src=src, dst=dst)
    pkt = pkt / (l4 or UDP(sport=5060, dport=5070)) / Raw(load=payload)
    return PacketRecord.from_packet(0, Ether(bytes(pkt)))


def _edit(record, change):
    after = copy.deepcopy(record)
    change(after)
    after.apply_edits()
    return diff_records(record, after)


def _set(layer, field, value):
    return lambda r: setattr(r.packet[layer], field, value)


def _apply(record, changes, match=MATCH_SAME, both=False):
    return apply_changes(record, changes, ApplyOptions(match, both))


# --- L2-L4 fields -----------------------------------------------------------

def test_field_change_only_applies_where_the_value_was_the_same():
    changes = _edit(_record(), _set("IP", "src", "9.9.9.9"))
    assert [c.describe() for c in changes] == ["10.0.0.1 → 9.9.9.9"]
    assert _apply(_record(), changes).packet[IP].src == "9.9.9.9"
    assert _apply(_record(src="10.0.0.7"), changes) is None
    assert _apply(_record(src="10.0.0.7"), changes, MATCH_ANY).packet[IP].src == "9.9.9.9"


def test_both_directions_changes_the_reply_too():
    changes = _edit(_record(), _set("IP", "src", "9.9.9.9"))
    reply = _record(src="10.0.0.2", dst="10.0.0.1")
    assert _apply(reply, changes) is None
    changed = _apply(reply, changes, both=True)
    assert (changed.packet[IP].src, changed.packet[IP].dst) == ("10.0.0.2", "9.9.9.9")


def test_swapping_two_addresses_does_not_undo_itself():
    def swap(r):
        r.packet[IP].src, r.packet[IP].dst = "10.0.0.2", "10.0.0.1"
    changes = _edit(_record(), swap)
    for both in (False, True):
        changed = _apply(_record(), changes, both=both)
        assert (changed.packet[IP].src, changed.packet[IP].dst) == ("10.0.0.2", "10.0.0.1")


def test_original_is_untouched_and_lengths_and_checksums_are_right():
    record = _record(_sip())
    before = bytes(record.packet)
    changes = _edit(record, _set("IP", "src", "9.9.9.9"))
    changed = _apply(record, changes)
    assert bytes(record.packet) == before
    rebuilt = Ether(changed.encode())
    expected = rebuilt.copy()
    del expected[IP].chksum, expected[UDP].chksum, expected[IP].len, expected[UDP].len
    assert bytes(expected) == bytes(rebuilt)


def test_packets_without_the_layer_are_skipped():
    changes = _edit(_record(), _set("UDP", "dport", 9))
    assert _apply(_record(l4=TCP()), changes, MATCH_ANY) is None


def test_pinned_checksum_carries_over():
    def pin(r):
        r.packet[UDP].chksum = 0x1111
        r.manual_fields.add(("UDP", "chksum"))
    changes = _edit(_record(), pin)
    assert _apply(_record(b"other"), changes).packet[UDP].chksum == 0x1111


# --- SIP ----------------------------------------------------------------------

def _set_header(index, value):
    return lambda r: setattr(r.sip.headers[index], "value", value)


def test_header_change_by_same_value():
    changes = _edit(_record(_sip()), _set_header(3, "new"))
    assert [c.label for c in changes] == ["Call-ID"]
    assert _apply(_record(_sip(method="ACK")), changes).sip.get("Call-ID") == "new"
    assert _apply(_record(_sip("c2")), changes) is None
    assert _apply(_record(b"\x00"), changes, MATCH_ANY) is None


def test_header_change_by_text_keeps_the_rest_of_the_value():
    changes = _edit(_record(_sip()), _set_header(2, "<sip:alice@9.9.9.9>;tag=1"))
    other = _record(_sip(tag="2"))
    assert _apply(other, changes) is None
    changed = _apply(other, changes, MATCH_TEXT)
    assert changed.sip.get("From") == "<sip:alice@9.9.9.9>;tag=2"
    assert changed.sip.headers[0].value == "SIP/2.0/UDP 10.0.0.1:5060"  # another header


def test_overwriting_a_repeated_header_only_touches_the_same_one():
    changes = _edit(_record(_sip()), _set_header(1, "second"))
    via = [h.value for h in _apply(_record(_sip("c2")), changes, MATCH_ANY).sip.headers[:2]]
    assert via == ["SIP/2.0/UDP 10.0.0.1:5060", "second"]


def test_added_and_removed_headers():
    from packetbender.core.sip_message import SipHeader

    def edit(r):
        del r.sip.headers[1]
        r.sip.headers.append(SipHeader("X-Test", "1"))
    changed = _apply(_record(_sip("c2")), _edit(_record(_sip()), edit))
    assert [h.name for h in changed.sip.headers].count("Via") == 1
    assert changed.sip.get("X-Test") == "1"


def test_start_line_never_changes_other_methods():
    changes = _edit(
        _record(_sip()), lambda r: setattr(r.sip, "start_line", "INVITE sip:x@y SIP/2.0")
    )
    assert _apply(_record(_sip(method="BYE")), changes, MATCH_ANY) is None
    assert _apply(_record(_sip("c2")), changes).sip.start_line == "INVITE sip:x@y SIP/2.0"


def test_sdp_line_change_applies_to_bodies_that_otherwise_differ():
    def edit(r):
        r.sip.body = r.sip.body.replace(b"c=IN IP4 10.0.0.1", b"c=IN IP4 9.9.9.9")
    changes = _edit(_record(_sip()), edit)
    assert [c.label for c in changes] == ["SDP c="]
    other = _record(_sip(body=SDP.replace("sendrecv", "recvonly")))
    changed = _apply(other, changes)
    assert b"c=IN IP4 9.9.9.9\r\na=recvonly\r\n" in changed.sip.body
    assert b"o=- 0 0 IN IP4 10.0.0.1\r\n" in changed.sip.body
    assert changed.sip.get("Content-Length") == str(len(changed.sip.body))


# --- Other payloads -------------------------------------------------------------

def test_rtp_change_applies_to_the_same_stream():
    def rtp(seq, ssrc):
        return _record(b"\x80\x00" + seq.to_bytes(2, "big") + b"\x00" * 4
                       + ssrc.to_bytes(4, "big") + b"media")
    changes = _edit(rtp(1, 7), lambda r: setattr(r.rtp, "ssrc", 99))
    changed = _apply(rtp(2, 7), changes)
    assert (changed.rtp.ssrc, changed.rtp.sequence, changed.rtp_media) == (99, 2, b"media")
    assert _apply(rtp(2, 8), changes) is None


def test_binary_payload_change_needs_an_identical_payload():
    changes = _edit(_record(b"\x00\xff"), lambda r: setattr(r.packet[Raw], "load", b"\x01"))
    assert _apply(_record(b"\x00\xff"), changes).packet[Raw].load == b"\x01"
    assert _apply(_record(b"\x00\xfe"), changes) is None


# --- Text matching ----------------------------------------------------------------

@pytest.mark.parametrize("old, new, expected", [
    ("a@10.0.0.1:5060", "a@10.0.0.2:5060", ("10.0.0.1", "10.0.0.2")),
    ("tag=abc", "tag=abd", ("abc", "abd")),
    ("alice", "bob", ("alice", "bob")),
    ("x", "x;lr", ("x", "x;lr")),
])
def test_changed_token(old, new, expected):
    token = changed_token(old, new)
    assert old.replace(token[0], token[1]) == new
    if old != "x":
        assert token == expected


def test_replace_token_respects_boundaries():
    text = "10.0.0.1 10.0.0.12 110.0.0.1 10.0.0.1:5060 10.0.0.1."
    assert replace_token(text, "10.0.0.1", "X") == "X 10.0.0.12 110.0.0.1 X:5060 X."
