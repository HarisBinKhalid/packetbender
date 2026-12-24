"""Saving in the format that was opened, without losing what's in it."""

import gzip
import struct

import pytest
from scapy.layers.inet import IP, UDP
from scapy.layers.l2 import Ether
from scapy.packet import Raw
from scapy.utils import PcapNgReader, PcapReader, rdpcap, wrpcap

from packetbender.core.capture_file import _block, _option
from packetbender.core.pcap_model import PcapModel

NAME, COMMENT, HASH, TSRESOL = 2, 1, 3, 9


def _packet(text):
    return bytes(Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
                 / IP(src="10.0.0.1", dst="10.0.0.2") / UDP(sport=1, dport=9) / Raw(text))


def _section(e):
    return _block(0x0A0D0D0A, struct.pack(e + "IHHq", 0x1A2B3C4D, 1, 0, 400), e)


def _interface(e, name, linktype=1):
    options = _option(NAME, name, e) + _option(TSRESOL, b"\x09", e) + bytes(4)
    return _block(1, struct.pack(e + "HxxI", linktype, 65535) + options, e)


def _enhanced(e, interface, ticks, data, comment, cut=0):
    options = _option(COMMENT, comment, e) + _option(HASH, b"\x02abcd", e) + bytes(4)
    head = struct.pack(e + "5I", interface, ticks >> 32, ticks & 0xFFFFFFFF,
                       len(data), len(data) + cut)
    return _block(6, head + data + bytes(-len(data) % 4) + options, e)


@pytest.fixture(params=["<", ">"])
def capture(request, tmp_path):
    e = request.param
    start = 1_700_000_000_123_456_789
    path = tmp_path / "in.pcapng"
    path.write_bytes(b"".join([
        _section(e), _interface(e, b"eth0"), _interface(e, b"wlan0"),
        _enhanced(e, 0, start, _packet(b"one"), b"first"),
        _block(4, bytes(4), e),  # name table
        _enhanced(e, 1, start + 7, _packet(b"two!"), b"second", cut=100),
        _block(5, bytes(12), e),  # statistics
        _section(e), _interface(e, b"lo", linktype=101),
        _enhanced(e, 0, start + 9, _packet(b"three")[14:], b"third"),
    ]))
    return path


def _load(path):
    model = PcapModel()
    model.load(str(path))
    return model


def _set_text(record, text):
    record.packet[Raw].load = text
    record.apply_edits()


def _comments(path):
    with PcapNgReader(str(path)) as reader:
        return [(p[Raw].load, p.comments[0], p.sniffed_on) for p in reader]


def test_unedited_pcapng_is_saved_byte_for_byte(capture, tmp_path):
    model = _load(capture)
    assert [r.packet[Raw].load for r in model.records] == [b"one", b"two!", b"three"]
    assert type(model.records[2].packet) is IP  # the second section's own interface
    assert str(model.records[0].packet.time) == "1700000000.123456789"
    out = tmp_path / "out.pcapng"
    assert model.save(str(out)) == ""
    assert out.read_bytes() == capture.read_bytes()


def test_editing_a_pcapng_packet_keeps_everything_else(capture, tmp_path):
    model = _load(capture)
    _set_text(model.records[1], b"longer than before")
    out = tmp_path / "out.pcapng"
    model.save(str(out))
    before, after = capture.read_bytes(), out.read_bytes()
    assert after.count(b"abcd") == before.count(b"abcd") - 1  # its hash is stale
    for text in (b"eth0", b"wlan0", b"first", b"second", b"third"):
        assert text in after

    again = _load(out)
    record = again.records[1]
    assert record.packet[Raw].load == b"longer than before"
    assert record.packet.wirelen == len(record.captured) + 100  # still marked as cut short
    assert record.packet.time == model.records[1].packet.time
    assert len(again._container.others) == len(model._container.others)


def test_deleted_and_duplicated_pcapng_packets(capture, tmp_path):
    model = _load(capture)
    out = tmp_path / "out.pcapng"
    first, _second, third = model.records
    model.save(str(out), [first, first, third])
    again = _load(out)
    assert [r.packet[Raw].load for r in again.records] == [b"one", b"one", b"three"]
    assert type(again.records[2].packet) is IP


def test_scapy_reads_what_is_written(tmp_path):
    source, out = tmp_path / "in.pcap", tmp_path / "out.pcapng"
    wrpcap(str(source), [Ether(_packet(b"one")), Ether(_packet(b"two"))], nano=True)
    model = _load(source)
    model.save(str(out))
    packets = rdpcap(str(out))
    assert [p[Raw].load for p in packets] == [b"one", b"two"]
    assert [p.time for p in packets] == [r.packet.time for r in model.records]


def test_saving_pcapng_as_pcap_reports_what_is_lost(capture, tmp_path):
    lost = _load(capture).save(str(tmp_path / "out.pcap"))
    assert lost == "packet comments, name tables and interface details"
    assert (tmp_path / "out.pcap").read_bytes()[:4] == b"\xd4\xc3\xb2\xa1"


def test_compressed_and_cut_off_pcapng(capture, tmp_path):
    packed = tmp_path / "packed.pcapng"
    packed.write_bytes(gzip.compress(capture.read_bytes()[:-20]))
    assert len(_load(packed).records) == 2


def test_damaged_pcapng_is_an_error_not_a_crash(capture, tmp_path):
    bad = tmp_path / "bad.pcapng"
    data = bytearray(capture.read_bytes())
    data[4:8] = b"\x01\x01\x01\x01"
    bad.write_bytes(data)
    with pytest.raises(ValueError):
        _load(bad)


@pytest.mark.parametrize("snaplen", [65535, 262144])
def test_unedited_pcap_is_saved_byte_for_byte(tmp_path, snaplen):
    source, out = tmp_path / "in.pcap", tmp_path / "out.pcap"
    wrpcap(str(source), [Ether(_packet(b"hello"))], snaplen=snaplen, endianness="<")
    _load(source).save(str(out))
    assert out.read_bytes() == source.read_bytes()


def test_pcap_original_length_follows_edits(tmp_path):
    path = str(tmp_path / "in.pcap")
    packets = [Ether(_packet(b"hello")) for _ in range(2)]
    packets[1].wirelen = len(packets[1]) + 40
    wrpcap(path, packets)
    model = _load(path)
    for record in model.records:
        _set_text(record, b"hello, longer")
    model.save(path)
    with PcapReader(path) as reader:
        assert [p.wirelen - len(p) for p in reader] == [0, 40]


def test_pcap_keeps_nanoseconds(tmp_path):
    from scapy.utils import EDecimal
    path = str(tmp_path / "in.pcap")
    packet = Ether(_packet(b"x"))
    packet.time = EDecimal("1700000000.123456789")
    wrpcap(path, [packet], nano=True)
    model = _load(path)
    model.save(path)
    assert str(_load(path).records[0].packet.time) == "1700000000.123456789"


def test_unknown_link_type_can_be_saved(tmp_path):
    path = tmp_path / "in.pcap"
    path.write_bytes(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 147)
                     + struct.pack("<4I", 5, 6, 3, 3) + b"abc")
    model = _load(path)
    assert model.unrecognized_linktype_warning
    model.save(str(path))
    data = path.read_bytes()
    assert struct.unpack("<I", data[20:24]) == (147,)
    assert data[-3:] == b"abc"
