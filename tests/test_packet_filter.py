import pytest
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Raw

from packetbender.core.packet_filter import (
    CaptureIndex,
    FilterError,
    PacketView,
    parse,
    quote,
    suggest,
    tokenize,
)
from packetbender.core.pcap_model import PacketRecord

INVITE = (b"INVITE sip:bob@example.com SIP/2.0\r\nf: <sip:alice@example.com>;tag=1\r\n"
          b"Call-ID: call one\r\nCSeq: 1 INVITE\r\nX-Trunk: north\r\n"
          b"Content-Type: application/sdp\r\n\r\nv=0\r\nc=IN IP4 10.0.0.1\r\na=sendrecv\r\n")
OK = (b"SIP/2.0 200 OK\r\nCall-ID: call one\r\nCSeq: 1 INVITE\r\n\r\n")
RTP = b"\x80\x66\x00\x05" + b"\x00" * 4 + b"\x00\x00\xab\xcd" + b"media"


def _views():
    ether = Ether(src="aa:aa:aa:aa:aa:aa", dst="bb:bb:bb:bb:bb:bb")
    a, b = "10.0.0.1", "10.0.0.12"
    packets = [
        ether / IP(src=a, dst=b) / UDP(sport=5060, dport=5070) / Raw(INVITE),
        ether / IP(src=b, dst=a) / UDP(sport=5070, dport=5060) / Raw(OK),
        ether / IP(src=a, dst=b) / UDP(sport=4000, dport=4002) / Raw(RTP),
        ether / IP(src="192.168.1.1", dst=b) / TCP(sport=80, dport=9000),
        ether / ARP(psrc="1.1.1.1", pdst="2.2.2.2", hwsrc="aa:aa:aa:aa:aa:aa"),
    ]
    views = []
    for i, packet in enumerate(packets):
        record = PacketRecord.from_packet(i, Ether(bytes(packet)))
        summary = dict(record.summary(), modified=i == 3)
        views.append(PacketView(
            record, i, summary,
            lambda r=record, s=summary: f"{s['src']} {s['dst']} {r.searchable_text()}".lower(),
        ))
    return views


VIEWS = _views()
INDEX = CaptureIndex(VIEWS)


def _match(text):
    found = parse(text, INDEX)
    return [v.position for v in VIEWS if found.matches(v)]


@pytest.mark.parametrize("text, expected", [
    ("ip.src == 10.0.0.1", [0, 2]),
    ("ip.src = 10.0.0.1", [0, 2]),
    ("IP.SRC==10.0.0.1", [0, 2]),
    ("ip.addr == 10.0.0.0/24", [0, 1, 2, 3]),
    ("ip.src != 10.0.0.1", [1, 3]),  # not the ARP packet, which has no IP
    ("ip.src contains 10.0", [0, 1, 2]),
    ("udp.port == 5060", [0, 1]),
    ("port >= 5070", [0, 1, 3]),
    ("sip", [0, 1]),
    ("not sip", [2, 3, 4]),
    ("!sip and udp", [2]),
    ("sip.method == invite", [0, 1]),
    ("sip.status == 200", [1]),
    ("sip.from contains alice", [0]),  # compact "f" header
    ('sip.call_id == "call one"', [0, 1]),
    ("sip.x_trunk == north", [0]),  # a header only this capture has
    ("sdp.connection contains 10.0.0.1", [0]),
    ("rtp.ssrc == 0xabcd", [2]),
    ("(sip or rtp) and ip.src == 10.0.0.1", [0, 2]),
    ("sip or rtp and ip.src == 10.0.0.12", [0, 1]),
    ("edited", [3]),
    ("arp || tcp", [3, 4]),
    ("frame.number <= 2", [0, 1]),
    ("eth.src == AA-AA-AA-AA-AA-AA", [0, 1, 2, 3, 4]),
    ("ip.src == 10.0.0.1 and sendrecv", [0]),  # text inside an expression
])
def test_expressions(text, expected):
    assert parse(text, INDEX).is_expression
    assert _match(text) == expected


@pytest.mark.parametrize("text, expected", [
    ("10.0.0.12", [0, 1, 2, 3]),
    ("a=sendrecv", [0]),
    ("<sip:alice@example.com>;tag=1", [0]),
    ("SIP/2.0 200 OK", [1]),
    ("INVITE sip:bob", [0]),
    ("example.com", [0]),
    ('"sip"', [0, 1]),
    ("sip bob", []),
    ("Call-ID: abc", []),
])
def test_plain_text_is_not_mistaken_for_an_expression(text, expected):
    assert not parse(text, INDEX).is_expression
    if expected:
        assert _match(text) == expected


@pytest.mark.parametrize("text, message, correction", [
    ("ip.srx == 1.1.1.1", "ip.src", "ip.src == 1.1.1.1"),
    ("ip.srx", "ip.src", "ip.src"),
    ("sip and ip.sorce == 1.1.1.1", "ip.src", "sip and ip.src == 1.1.1.1"),
    ("sip.call-id == x", "sip.call_id", "sip.call_id == x"),
    ("ip.sr", "ip.src", None),
    ("ip.src", "needs a comparison", None),
    ("ip.src ==", "Add a value", None),
    ("ip.src == 10.0.0", "isn't a complete IP address", None),
    ("ip.src == 10.0.0.1 and", "unfinished", None),
    ("ip.src == 10.0.0.1 sip", "and", None),
    ("udp.port == abc", "needs a number", None),
    ("sip.method > INVITE", "isn't a number", None),
    ("sip == 1", "on its own", None),
    ("(ip.src == 10.0.0.1", ")", "(ip.src == 10.0.0.1)"),
    ('sip.from contains "ali', "closing quote", 'sip.from contains "ali"'),
    ("foo == 1", "no field called", None),
])
def test_mistakes_are_reported(text, message, correction):
    with pytest.raises(FilterError) as error:
        parse(text, INDEX)
    assert message in str(error.value)
    if correction is not None:
        assert error.value.correction == correction


@pytest.mark.parametrize("text, unfinished", [
    ("ip.sr", True), ("ip.src", True), ("ip.src con", True), ("ip.src ==", True),
    ("ip.src == 10.0", True), ("ip.src == 10.0.0.1 and", True), ("(sip and rtp", True),
    ('sip.from == "al', True), ("eth.src == aa:b", True),
    ("ip.srx", False), ("ip.src == 10.0.0.999", False), ("ip.src == abc", False),
    ("ip.srx == 1.1.1.1", False), ("udp.port == abc", False), ("ip.src foo", False),
    ("ip.src == 10.0 and sip", False),
])
def test_tells_unfinished_from_wrong(text, unfinished):
    with pytest.raises(FilterError) as error:
        parse(text, INDEX)
    assert error.value.unfinished is unfinished


def _suggest(text):
    return [s.text for s in suggest(text, len(text), INDEX)]


def test_suggests_fields_for_typed_letters():
    assert _suggest("ip.")[:4] == ["ip.addr", "ip.dst", "ip.src", "ip.ttl"]
    assert _suggest("si")[0] == "sip"
    assert "sip.call_id" in _suggest("call")
    assert "ip.src" in _suggest("source")  # by description
    assert "ip.src" in _suggest("sip and ip.s")
    assert "sip.x_trunk" in _suggest("trunk")


def test_suggests_operators_then_values_then_joining_words():
    assert _suggest("ip.src ") == ["==", "!=", "contains"]
    assert ">" in _suggest("udp.port ")
    assert _suggest("ip.src == ")[0] == "10.0.0.1"
    assert _suggest("ip.src == 192") == ["192.168.1.1"]
    assert _suggest("sip.call_id == ") == ['"call one"']
    assert _suggest("rtp.ssrc == ") == ["0x0000abcd"]
    assert _suggest("ip.src == 10.0.0.1 ") == ["and", "or"]


def test_suggests_whole_filters_for_a_typed_value():
    assert "ip.addr == 192.168.1.1" in _suggest("192")
    assert "sip.method == INVITE" in _suggest("inv")


def test_accepting_any_complete_suggestion_gives_a_valid_filter():
    for text in ("", "s", "ip", "10", "inv", "ip.src == ", "sip and ", "sip.from == ", "not "):
        for s in suggest(text, len(text), INDEX):
            if s.is_complete:
                assert parse(text[:s.start] + s.text + text[s.end:], INDEX).is_expression


def test_quoting_round_trips():
    for value in ("plain", "two words", 'say "hi"', "back\\slash", "a=b", "and", "<sip:a@b>;tag=1"):
        (token,) = tokenize(quote(value))
        assert token.value == value
