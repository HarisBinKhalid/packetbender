"""Fields read from bytes must show what the editor shows."""

import pytest
from scapy.layers.inet import ICMP, IP, TCP, UDP, IPOption_Router_Alert
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP, Dot1Q, Ether
from scapy.packet import Raw

from packetbender.core.header_fields import field_name
from packetbender.core.layer_fields import field_rows
from packetbender.core.packet_filter import (
    FIELDS,
    PacketView,
    find_field,
    header_field_name,
    parse,
    show_values,
)
from packetbender.core.pcap_model import PacketRecord

E = Ether(src="aa:aa:aa:aa:aa:aa", dst="bb:bb:bb:bb:bb:bb")
V4 = IP(src="10.0.0.1", dst="10.0.0.2", id=77, tos=8, flags="DF")
PACKETS = [
    E / V4 / UDP(sport=1000, dport=2000) / Raw(b"abc"),
    E / Dot1Q(vlan=9, prio=3) / V4 / TCP(sport=1000, dport=2000, seq=5, ack=6, flags="SA",
                                         window=99, options=[("MSS", 1460)]) / Raw(b"abc"),
    E / IPv6(src="2001:db8::1", dst="2001:db8::2", tc=4, fl=12345) / UDP(sport=1000, dport=2000),
    E / V4 / ICMP(type=8, id=3, seq=4),
    E / ARP(psrc="10.0.0.1", pdst="10.0.0.2", hwsrc="aa:aa:aa:aa:aa:aa"),
    E / IP(src="10.0.0.1", dst="10.0.0.2", proto=50, id=5) / Raw(b"12345678"),
    E / Dot1Q(vlan=10) / IP(src="10.0.0.1", dst="10.0.0.2", options=[IPOption_Router_Alert()])
    / UDP(sport=1000, dport=2000) / Raw(b"abc"),
    V4 / UDP(sport=1000, dport=2000) / Raw(b"abc"),
]


def _view(packet):
    record = PacketRecord.from_packet(0, type(packet)(bytes(packet)))
    return PacketView(record, 0, record.summary(), lambda: "")


@pytest.mark.parametrize("number", range(len(PACKETS)))
def test_every_field_in_the_editor_can_be_used(number):
    view = _view(PACKETS[number])
    rows = field_rows(view.record.packet)
    view = _view(PACKETS[number])  # not taken apart yet
    assert len(rows) > 8
    for row in rows:
        field = FIELDS[field_name(row.layer_name, row.field_name)]
        assert [str(v) for v in field.values(view)] == [row.value], field.name
    assert not view.record.is_dissected


def test_fields_a_packet_does_not_have():
    udp, arp = _view(PACKETS[0]), _view(PACKETS[4])
    for name in ("tcp.window", "ipv6.plen", "arp.op", "icmp.type", "vlan.vlan"):
        assert FIELDS[name].values(udp) == []
    assert FIELDS["ip.id"].values(arp) == [] and FIELDS["udp.len"].values(arp) == []


def test_ordinary_packets_are_not_taken_apart(monkeypatch):
    views = [_view(PACKETS[1]), _view(PACKETS[0])]
    for view in views:
        FIELDS["eth.type"].values(view)  # the first with each link-layer header
        FIELDS["vlan.vlan"].values(view)
    monkeypatch.setattr(PacketRecord, "peek_packet", None)
    for view in views:
        for name in ("eth.type", "vlan.vlan", "arp.op", "ip.options", "ip.id", "tcp.options"):
            FIELDS[name].values(view)


def test_filtering_by_header_fields():
    tcp = _view(PACKETS[1])
    for text in ("tcp.flags == SA", "tcp.window > 98", "ip.id == 77", "vlan.vlan == 9",
                 "ip.flags contains df", "not ip.id == 78"):
        assert parse(text).matches(tcp), text


def test_sip_headers_as_fields():
    assert header_field_name("Call-ID") == header_field_name("i") == "sip.call_id"
    assert header_field_name("X-My-Header") == "sip.x_my_header"
    assert header_field_name("x") == "" and header_field_name("a!b") == ""
    assert find_field("sip.x_my_header").description == "X-My-Header header"
    assert find_field("nonsense") is None and find_field("IP.SRC").name == "ip.src"


def test_values_as_text():
    assert show_values(FIELDS["ip.addr"], _view(PACKETS[0])) == "10.0.0.1,  10.0.0.2"
    assert show_values(FIELDS["ip.addr"], _view(PACKETS[4])) == ""
