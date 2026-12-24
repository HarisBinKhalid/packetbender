"""TCP numbering after edits, and SIP messages that span packets."""

import copy

import pytest
from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether
from scapy.packet import Raw
from scapy.utils import wrpcap

from packetbender.core.pcap_model import PcapModel
from packetbender.core.tcp_stream import message_positions, settle

BODY = b"v=0\r\nc=IN IP4 10.0.0.1\r\nm=audio 4000 RTP/AVP 0\r\n"


def _sip(call="a", body=BODY):
    return (b"INVITE sip:bob@x SIP/2.0\r\nCall-ID: " + call.encode()
            + b"\r\nContent-Type: application/sdp\r\nContent-Length: %d\r\n\r\n" % len(body)
            + body)


class Talk:
    """Builds both sides of a connection with correct numbers."""

    def __init__(self, start=1000, reply=5000):
        self.next = {"A": start, "B": reply}
        self.packets = []

    def send(self, side, data=b"", **fields):
        other = "B" if side == "A" else "A"
        hosts = {"A": ("10.0.0.1", 5060), "B": ("10.0.0.2", 5061)}
        fields = {"seq": self.next[side], "ack": self.next[other], "flags": "PA", **fields}
        packet = (Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
                  / IP(src=hosts[side][0], dst=hosts[other][0])
                  / TCP(sport=hosts[side][1], dport=hosts[other][1], **fields))
        self.packets.append(packet / Raw(data) if data else packet)
        self.next[side] = (fields["seq"] + len(data)) % 2**32
        return self

    def load(self, tmp_path):
        path = str(tmp_path / "in.pcap")
        wrpcap(path, self.packets)
        model = PcapModel()
        model.load(path)
        return model.records


def _data(record):
    return bytes(record.packet[Raw].load) if record.packet.haslayer(Raw) else b""


def _edit(records, position, change):
    after = list(records)
    after[position] = copy.deepcopy(records[position])
    change(after[position])
    after[position].apply_edits()
    return settle(records, after)


def _numbers(records):
    return [(r.packet[TCP].seq, r.packet[TCP].ack) for r in records]


def _is_consistent(records):
    """Every byte sent once, in order, and acknowledged up to the end."""
    following = {}
    for r in records:
        tcp = r.packet[TCP]
        side = tcp.sport
        assert tcp.seq == following.get(side, tcp.seq)
        following[side] = (tcp.seq + len(_data(r))) % 2**32
        assert tcp.ack == following.get(tcp.dport, tcp.ack)
        assert bytes(type(r.packet)(r.encode())) == r.encode()


def _set_text(text):
    def change(record):
        record.packet[Raw].load = text
    return change


@pytest.mark.parametrize("start", [1000, 2**32 - 8])  # the second wraps to 0
def test_later_packets_and_acks_are_renumbered(tmp_path, start):
    records = (Talk(start).send("A", b"hello").send("B").send("A", b"more")
               .send("B", b"reply").send("A").load(tmp_path))
    longer, extra = _edit(records, 0, _set_text(b"hello there"))
    _is_consistent(longer)
    assert extra == 4
    shorter, _ = _edit(longer, 2, _set_text(b"m"))
    _is_consistent(shorter)
    # Undoing one edit by typing the old text back restores the numbers.
    back, _ = _edit(shorter, 0, _set_text(b"hello"))
    again, _ = _edit(back, 2, _set_text(b"more"))
    assert _numbers(again) == _numbers(records)
    assert not any(r.is_modified() for r in again)


def test_reverting_keeps_the_effect_of_other_edits(tmp_path):
    records = Talk().send("A", b"one").send("A", b"two").send("A", b"three").load(tmp_path)
    first, _ = _edit(records, 0, _set_text(b"one!"))
    second, _ = _edit(first, 1, _set_text(b"two!!"))
    after = list(second)
    after[1] = second[1].reverted()
    after, _ = settle(second, after)
    _is_consistent(after)
    assert _data(after[1]) == b"two"


def test_same_length_edits_and_other_connections_are_untouched(tmp_path):
    talk = Talk().send("A", b"hello").send("A", b"more")
    for i in range(2):
        talk.packets.append(talk.packets[i].copy())
        talk.packets[-1][TCP].sport = 7
    records = talk.load(tmp_path)
    after, extra = _edit(records, 0, _set_text(b"HELLO"))
    assert extra == 0 and after[1] is records[1]
    after, extra = _edit(records, 0, _set_text(b"longer!"))
    assert extra == 1 and after[2:] == records[2:]


def test_a_reused_port_is_a_new_connection(tmp_path):
    talk = Talk().send("A", flags="S", ack=0)
    talk.next["A"] += 1
    talk.send("A", b"hello")
    talk.next = {"A": 9000, "B": 100}
    talk.send("A", flags="S", ack=0)
    talk.next["A"] += 1
    talk.send("A", b"hello").send("A", b"more")
    records = talk.load(tmp_path)
    _after, extra = _edit(records, 1, _set_text(b"longer!"))
    assert extra == 0
    _after, extra = _edit(records, 3, _set_text(b"longer!"))
    assert extra == 1


def test_retransmissions_count_once_and_typed_numbers_stay(tmp_path):
    talk = Talk().send("A", b"hello").send("A", b"more").send("A", b"end")
    talk.packets.insert(1, talk.packets[0].copy())
    records = talk.load(tmp_path)
    after = [copy.deepcopy(r) for r in records]
    for record in after[:2]:
        record.packet[Raw].load = b"hello!!"
    after[3].packet[TCP].seq = 42
    for record in after:
        record.apply_edits()
    after, _ = settle(records, after)
    assert [seq for seq, _ack in _numbers(after)] == [1000, 1000, 1007, 42]


def test_selective_acknowledgements_move_too(tmp_path):
    talk = Talk().send("A", b"hello").send("A", b"more").send("A", b"end")
    talk.send("B", ack=1005, options=[("NOP", None), ("NOP", None), ("SAck", (1009, 1012))])
    records = talk.load(tmp_path)
    after, _ = _edit(records, 0, _set_text(b"hello!!"))
    tcp = after[3].packet[TCP]
    assert tcp.ack == 1007 and dict(tcp.options)["SAck"] == (1011, 1014)


@pytest.mark.parametrize("cuts", [(20, 60), (100, 120), (125, 130)])
def test_message_over_several_packets(tmp_path, cuts):
    message, following = _sip(), _sip("next", b"")
    a, b = cuts
    talk = Talk().send("A", message[:a]).send("B").send("A", message[a:b])
    talk.send("A", message[b:] + following).send("B").send("A", _sip("last"))
    records = talk.load(tmp_path)
    assert records[0].sip.body == BODY
    assert [r.continues is not None for r in records] == [False, False, True, True, False, False]
    assert records[3].continues.call_id == "a"
    assert records[2].summary()["info"] == "Continues INVITE sip:bob@x SIP/2.0"
    assert message_positions(records, [2]) == [0, 2, 3]
    assert not any(r.is_modified() for r in records)

    for old, new in ((b"4000", b"40000"), (b"c=IN IP4 10.0.0.1\r\n", b""), (b"v=0", b"v=0" * 50)):
        def change(record):
            record.sip.body = record.sip.body.replace(old, new)
            record.sip.set("Call-ID", "renamed")
        after, _ = _edit(records, 0, change)
        _is_consistent(after)
        sent = b"".join(_data(r) for r in after if r.packet[TCP].sport == 5060)
        body = BODY.replace(old, new)
        assert sent == _sip("renamed", body) + following + _sip("last")
        assert after[0].sip.body == body
        assert after[5].sip.get("Call-ID") == "last"


def test_message_starting_after_the_end_of_another(tmp_path):
    message = _sip()
    records = (Talk().send("A", message[:50]).send("A", message[50:] + _sip("next"))
               .send("A", _sip("last")).load(tmp_path))
    assert not records[1].is_sip_part and records[1].sip.get("Call-ID") == "next"
    after, _ = _edit(records, 1, lambda r: r.sip.set("Call-ID", "changed"))
    _is_consistent(after)
    after, _ = _edit(after, 0, lambda r: setattr(r.sip, "body", b""))
    _is_consistent(after)
    assert b"".join(map(_data, after)) == _sip("a", b"") + _sip("changed") + _sip("last")


def test_two_messages_in_one_packet(tmp_path):
    records = Talk().send("A", _sip("one") + _sip("two")).send("A", _sip("x")).load(tmp_path)
    assert records[0].sip.body == BODY
    after, _ = _edit(records, 0, lambda r: r.sip.set("Call-ID", "changed"))
    _is_consistent(after)
    assert _data(after[0]) == _sip("changed") + _sip("two")


def test_missing_end_keeps_its_content_length(tmp_path):
    message = _sip()
    records = Talk().send("A", message[:-10]).load(tmp_path)
    assert records[0].sip.missing == 10
    after, _ = _edit(records, 0, lambda r: r.sip.set("Call-ID", "b"))
    assert _data(after[0]) == message[:-10].replace(b"Call-ID: a", b"Call-ID: b")


def test_incomplete_headers_are_left_as_plain_data(tmp_path):
    records = Talk().send("A", _sip()[:40]).load(tmp_path)
    assert not records[0].has_sip and records[0].summary()["proto"] == "TCP"


def test_resent_split_message_is_not_editable_as_a_whole(tmp_path):
    message = _sip()
    talk = Talk().send("A", message[:50]).send("A", message[50:])
    talk.packets.append(talk.packets[0].copy())
    records = talk.load(tmp_path)
    assert records[0].has_sip and records[2].continues is not None
    after, _ = _edit(records, 0, lambda r: r.sip.set("Call-ID", "longer-id"))
    assert after[1].packet[TCP].seq == records[1].packet[TCP].seq + 8
