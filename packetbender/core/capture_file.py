"""Reading and writing capture files.

Scapy reads classic pcap files. The rest is done here: Scapy can't write a
pcapng file back with everything it held, and its pcap writer records the
wrong original length for edited packets.

A pcapng file is a list of blocks. ``read_pcapng`` keeps every one of them,
so saving copies the file block by block and rebuilds only the packets that
were edited. Interfaces, comments, name tables and decryption keys survive.
"""

from __future__ import annotations

import gzip
import struct
from dataclasses import dataclass, field

from scapy.config import conf
from scapy.packet import Raw
from scapy.utils import EDecimal

PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"
_SECTION, _INTERFACE = 0x0A0D0D0A, 1
_OLD_PACKET, _SIMPLE_PACKET, _PACKET = 2, 3, 6
_OPT_COMMENT, _OPT_HASH = 1, 3
_OPT_TSRESOL, _OPT_TSOFFSET = 9, 14
_ETHERNET = 1


@dataclass(frozen=True)
class BlockOrigin:
    """The pcapng block a packet was read from."""
    order: int  # how many packets came before it
    block: bytes
    endian: str

    def __deepcopy__(self, _memo):
        return self


@dataclass
class PcapngFile:
    # Everything that isn't a packet: (packets read before it, block, endian).
    others: list[tuple[int, bytes, str]] = field(default_factory=list)
    packet_count: int = 0


def read_bytes(path: str) -> bytes:
    with open(path, "rb") as f:
        data = f.read()
    return gzip.decompress(data) if data[:2] == b"\x1f\x8b" else data


def is_pcapng(path: str) -> bool:
    with open(path, "rb") as f:
        head = f.read(4)
    if head[:2] == b"\x1f\x8b":
        with gzip.open(path) as f:
            head = f.read(4)
    return head == PCAPNG_MAGIC


# ----------------------------------------------------------------------
# Reading pcapng
# ----------------------------------------------------------------------
def _pad(data: bytes) -> bytes:
    return data + bytes(-len(data) % 4)


def _options(data: bytes, endian: str):
    """(code, value) pairs, up to the end marker."""
    while len(data) >= 4:
        code, length = struct.unpack(endian + "HH", data[:4])
        if code == 0:
            return
        yield code, data[4:4 + length]
        data = data[4 + length + -length % 4:]


def _blocks(data: bytes):
    """(type, whole block, endian). Stops at a block cut off by the end of
    the file, as other tools do."""
    offset, endian = 0, "<"
    while offset + 12 <= len(data):
        if data[offset:offset + 4] == PCAPNG_MAGIC:
            order = data[offset + 8:offset + 12]
            if order not in (b"\x4d\x3c\x2b\x1a", b"\x1a\x2b\x3c\x4d"):
                raise ValueError("The pcapng section header is damaged.")
            endian = "<" if order[0] == 0x4D else ">"
        kind, length = struct.unpack_from(endian + "II", data, offset)
        if length < 12 or length % 4:
            raise ValueError(f"A pcapng block has an invalid length ({length}).")
        if offset + length > len(data):
            return
        yield kind, data[offset:offset + length], endian
        offset += length


def _interface(block: bytes, endian: str) -> tuple[int, int, int, int]:
    """(link type, snap length, ticks per second, time offset)."""
    linktype, snaplen = struct.unpack(endian + "HxxI", block[8:16])
    ticks, offset = 1_000_000, 0
    for code, value in _options(block[16:-4], endian):
        if code == _OPT_TSRESOL and value:
            ticks = (2 if value[0] & 0x80 else 10) ** (value[0] & 0x7F)
        elif code == _OPT_TSOFFSET and len(value) == 8:
            offset = struct.unpack(endian + "q", value)[0]
    return linktype, snaplen, ticks, offset


def read_pcapng(path: str):
    """Returns (PcapngFile, iterator of (packet, BlockOrigin)). The file is
    only complete once the iterator has been used up."""
    info = PcapngFile()
    return info, _read_packets(read_bytes(path), info)


def _read_packets(data: bytes, info: PcapngFile):
    interfaces: list[tuple[int, int, int, int]] = []
    for kind, block, endian in _blocks(data):
        if kind not in (_OLD_PACKET, _SIMPLE_PACKET, _PACKET):
            if kind == _SECTION:
                interfaces = []  # numbered from 0 in every section
            elif kind == _INTERFACE:
                interfaces.append(_interface(block, endian))
            info.others.append((info.packet_count, block, endian))
            continue

        number, when = 0, 0
        if kind == _SIMPLE_PACKET:
            wirelen, = struct.unpack(endian + "I", block[8:12])
        elif kind == _PACKET:
            number, high, low, caplen, wirelen = struct.unpack(endian + "5I", block[8:28])
        else:
            number, high, low, caplen, wirelen = struct.unpack(endian + "Hxx4I", block[8:28])
        if number >= len(interfaces):
            raise ValueError(f"Packet {info.packet_count + 1} names an interface "
                             "the file doesn't describe.")
        linktype, snaplen, ticks, offset = interfaces[number]
        if kind == _SIMPLE_PACKET:
            content = block[12:12 + min(wirelen, snaplen or wirelen, len(block) - 16)]
        else:
            content = block[28:28 + caplen]
            when = EDecimal((high << 32) + low) / ticks + offset

        packet = dissect(content, linktype)
        packet.time = when
        packet.wirelen = wirelen
        yield packet, BlockOrigin(info.packet_count, block, endian)
        info.packet_count += 1


def dissect(content: bytes, linktype: int):
    try:
        return conf.l2types.num2layer[linktype](content)
    except Exception:  # noqa: BLE001 - unknown link type, or Scapy choked on it
        return Raw(content)


# ----------------------------------------------------------------------
# Writing
# ----------------------------------------------------------------------
def _wire_length(record, content: bytes) -> int:
    """The length before the capture cut it short, if it did."""
    captured = len(record.captured)
    missing = max((getattr(record.packet, "wirelen", None) or captured) - captured, 0)
    return len(content) + missing


def _block(kind: int, body: bytes, endian: str) -> bytes:
    length = struct.pack(endian + "I", len(body) + 12)
    return struct.pack(endian + "I", kind) + length + body + length


def _option(code: int, value: bytes, endian: str) -> bytes:
    return struct.pack(endian + "HH", code, len(value)) + _pad(value)


def _packet_block(record) -> bytes:
    origin, content = record.origin, record.encode()
    if content == record.captured:
        return origin.block
    block, endian = origin.block, origin.endian
    kind, = struct.unpack(endian + "I", block[:4])
    lengths = struct.pack(endian + "II", len(content), _wire_length(record, content))
    if kind == _SIMPLE_PACKET:
        # Its length can't exceed the interface's limit, so use a full one.
        return _block(_PACKET, bytes(12) + lengths + _pad(content), endian)
    old_length, = struct.unpack(endian + "I", block[20:24])
    # A hash of the old contents would now be wrong. The rest still holds.
    kept = b"".join(
        _option(code, value, endian)
        for code, value in _options(block[28 + old_length + -old_length % 4:-4], endian)
        if code != _OPT_HASH
    )
    options = kept + bytes(4) if kept else b""
    return _block(kind, block[8:20] + lengths + _pad(content) + options, endian)


def write_pcapng(path: str, records: list, source: PcapngFile | None) -> None:
    if source is None or any(r.origin is None for r in records):
        data = _new_pcapng(records)
    else:
        packets = [_packet_block(r) for r in records]
        untouched = len(records) == source.packet_count and all(
            r.origin.order == i and block is r.origin.block
            for i, (r, block) in enumerate(zip(records, packets))
        )
        others = list(reversed(source.others))
        parts = []

        def copy_others(upto: int | None) -> None:
            while others and (upto is None or others[-1][0] <= upto):
                _before, block, endian = others.pop()
                if block[:4] == PCAPNG_MAGIC and not untouched:
                    # The section's size in bytes may have changed: "unknown".
                    block = block[:16] + b"\xff" * 8 + block[24:]
                parts.append(block)

        for record, block in zip(records, packets):
            copy_others(record.origin.order)
            parts.append(block)
        copy_others(None)
        data = b"".join(parts)
    with open(path, "wb") as f:
        f.write(data)


def link_type(record, default: int | None) -> int:
    """Packets that Scapy couldn't recognize keep the file's own type."""
    known = conf.l2types.layer2num.get(type(record.packet))
    if known is None or type(record.packet) is Raw:
        return _ETHERNET if default is None else default
    return known


def _new_pcapng(records: list) -> bytes:
    parts = [_block(_SECTION, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1), "<")]
    interfaces: dict[int, int] = {}
    for record in records:
        linktype = link_type(record, record.linktype)
        if linktype not in interfaces:
            interfaces[linktype] = len(interfaces)
            nanoseconds = _option(_OPT_TSRESOL, b"\x09", "<") + bytes(4)
            parts.append(_block(
                _INTERFACE, struct.pack("<HxxI", linktype, 0) + nanoseconds, "<"
            ))
        content = record.encode()
        ticks = int(record.packet.time * 1_000_000_000)
        parts.append(_block(_PACKET, struct.pack(
            "<5I", interfaces[linktype], ticks >> 32, ticks & 0xFFFFFFFF,
            len(content), _wire_length(record, content),
        ) + _pad(content), "<"))
    return b"".join(parts)


def write_pcap(path: str, records: list, nanoseconds: bool = False,
               snaplen: int | None = None) -> None:
    """``snaplen`` is the longest packet the original file allowed."""
    linktype = link_type(records[0], records[0].linktype) if records else _ETHERNET
    ticks_per_second = 1_000_000_000 if nanoseconds else 1_000_000
    magic = 0xA1B23C4D if nanoseconds else 0xA1B2C3D4
    parts = []
    longest = 0
    for record in records:
        content = record.encode()
        longest = max(longest, len(content))
        seconds, ticks = divmod(int(round(record.packet.time * ticks_per_second)),
                                ticks_per_second)
        parts += (struct.pack("<4I", seconds, ticks, len(content),
                              _wire_length(record, content)), content)
    header = struct.pack("<IHHiIII", magic, 2, 4, 0, 0, max(longest, snaplen or 262144),
                         linktype)
    with open(path, "wb") as f:
        f.write(header + b"".join(parts))


def loses_when_saved_as_pcap(source: PcapngFile | None, records: list) -> str:
    """What a pcapng file holds that a pcap file has no room for."""
    if source is None:
        return ""
    lost = []
    names = {0x0A: "decryption keys", 4: "name tables"}
    interfaces = 0
    for _before, block, endian in source.others:
        kind, = struct.unpack(endian + "I", block[:4])
        interfaces += kind == _INTERFACE
        if kind in names and names[kind] not in lost:
            lost.append(names[kind])
    if interfaces > 1:
        lost.append("interface details")
    for record in records:
        origin = record.origin
        kind, = struct.unpack(origin.endian + "I", origin.block[:4])
        if kind != _PACKET:
            continue
        size, = struct.unpack(origin.endian + "I", origin.block[20:24])
        if any(code == _OPT_COMMENT for code, _v in _options(
                origin.block[28 + size + -size % 4:-4], origin.endian)):
            lost.insert(0, "packet comments")
            break
    return " and ".join([", ".join(lost[:-1]), lost[-1]] if len(lost) > 1 else lost)
