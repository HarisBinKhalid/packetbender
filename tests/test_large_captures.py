"""What makes large captures practical has to give the same results as Scapy."""

import copy

import pytest
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import Dot1Q, Ether
from scapy.packet import Padding, Raw

from packetbender.core.edits import ApplyOptions, FieldChange, apply_changes, would_change
from packetbender.core.pcap_model import PacketRecord

ETHER = Ether(src="aa:aa:aa:aa:aa:aa", dst="bb:bb:bb:bb:bb:bb")
V4, V6 = IP(src="10.0.0.1", dst="10.0.0.2", ttl=60), IPv6(src="2001:db8::1", dst="2001:db8::2")
OPTIONS = [("NOP", None), ("NOP", None), ("Timestamp", (1, 2))]
PACKETS = {
    "udp": ETHER / V4 / UDP(sport=5000, dport=5002) / Raw(b"odd"),
    "vlan": ETHER / Dot1Q(vlan=5) / V4 / UDP(sport=5000, dport=5002) / Raw(b"even"),
    "udp6": ETHER / V6 / UDP(sport=5000, dport=5002) / Raw(b"hello"),
    "tcp": ETHER / V4 / TCP(sport=5000, dport=5002, seq=7, options=OPTIONS) / Raw(b"hello"),
    "tcp6": V6 / TCP(sport=5000, dport=5002, flags="PA") / Raw(b"hello"),
    "padded": ETHER / V4 / UDP(sport=5000, dport=5002) / Raw(b"x") / Padding(b"\0" * 17),
    # Left to Scapy:
    "options": ETHER / IP(src="10.0.0.1", dst="10.0.0.2", options=[("NOP")] * 4) / UDP() / Raw(b"x"),
    "tunnel": ETHER / V4 / IP(src="1.1.1.1", dst="2.2.2.2") / UDP(sport=1, dport=2) / Raw(b"x"),
}


def _record(packet):
    return PacketRecord.from_packet(0, type(packet)(bytes(packet)))


@pytest.mark.parametrize("name", PACKETS)
def test_head_matches_scapy(name):
    record = _record(PACKETS[name])
    summary, packet = record.summary(), record.packet
    ip = packet[IP] if IP in packet else packet[IPv6]
    layer = packet[UDP] if UDP in packet else packet[TCP]
    assert (summary["src"], summary["dst"]) == (ip.src, ip.dst)
    assert (summary["src_port"], summary["dst_port"]) == (layer.sport, layer.dport)
    assert record.payload == packet[Raw].load


@pytest.mark.parametrize("payload", [None, b"", b"something longer"])
@pytest.mark.parametrize("name", [n for n in PACKETS if n not in ("options", "tunnel")])
def test_direct_edits_match_scapy(name, payload):
    direct, other = _record(PACKETS[name]), _record(PACKETS[name])
    six = "6" in name
    ip, layer = (IPv6 if six else IP), (TCP if "tcp" in name else UDP)
    address = "2001:db8::9" if six else "9.9.9.9"
    assert direct.set_header(src=address, ttl=3, dport=9999)
    if payload is not None:
        direct.replace_payload(payload)
    assert not direct.is_dissected  # Scapy wasn't needed

    other.packet[ip].src, other.packet[layer].dport = address, 9999
    setattr(other.packet[ip], "hlim" if six else "ttl", 3)
    if payload is not None:
        other.packet[Raw].load = payload
    other.apply_edits()
    assert direct.encode() == other.encode()


def test_unusual_packets_are_left_to_scapy():
    for name in ("options", "tunnel"):
        assert not _record(PACKETS[name]).set_header(src="9.9.9.9")
    record = _record(PACKETS["udp"])
    for wrong in ({"src": "nonsense"}, {"sport": 70000}, {"ttl": "x"}, {"src": "::1"}):
        assert not record.set_header(**wrong)
    record.manual_fields.add(("UDP", "chksum"))
    assert not record.set_header(src="9.9.9.9")
    assert not record.differs


def test_releasing_a_record_keeps_its_edits():
    record = _record(PACKETS["udp"])
    record.packet[UDP].chksum = 0x1234
    record.manual_fields.add(("UDP", "chksum"))
    record.packet[IP].id = 77
    record.apply_edits()
    built = record.encode()
    record.release()
    assert not record.is_dissected and record.differs and record.encode() == built
    assert record.packet[IP].id == 77
    record.packet[IP].id = 78
    record.apply_edits()
    assert record.packet[UDP].chksum == 0x1234 and record.differs


def test_applying_to_many_does_not_keep_scapy_packets():
    change = FieldChange("IP", 0, "id", "1", "5", 5)
    record = _record(PACKETS["udp"])
    before = record.encode()
    assert would_change(record, [change], ApplyOptions())
    edited = apply_changes(record, [change], ApplyOptions())
    assert not record.is_dissected and not edited.is_dissected
    assert record.encode() == before and edited.packet[IP].id == 5


def test_swapping_addresses_directly():
    record = _record(PACKETS["udp"])
    swap = [FieldChange("IP", 0, "src", "10.0.0.1", "10.0.0.2", "10.0.0.2"),
            FieldChange("IP", 0, "dst", "10.0.0.2", "10.0.0.1", "10.0.0.1")]
    edited = apply_changes(record, swap, ApplyOptions())
    assert (edited.head.src, edited.head.dst) == ("10.0.0.2", "10.0.0.1")


def test_copies_are_independent():
    record = _record(PACKETS["udp"])
    other = copy.deepcopy(record)
    other.packet[IP].ttl = 1
    other.apply_edits()
    assert record.head.ttl == 60 and other.head.ttl == 1 and not record.differs
