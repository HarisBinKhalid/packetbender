"""Reading and writing capture files.

Scapy could read these, but slowly, and it can't write a pcapng file back
with everything it held.

A pcapng file is a list of blocks. Every one of them is kept, so saving copies
the file block by block and rebuilds only the packets that were edited.
Interfaces, comments, name tables and decryption keys survive.
"""

from __future__ import annotations

import gzip
import struct
from contextlib import contextmanager
from dataclasses import dataclass, field

from scapy.config import conf

PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"
_PCAP_MAGICS = {  # endian, ticks per second
    b"\xd4\xc3\xb2\xa1": ("<", 1_000_000), b"\xa1\xb2\xc3\xd4": (">", 1_000_000),
    b"\x4d\x3c\xb2\xa1": ("<", 1_000_000_000), b"\xa1\xb2\x3c\x4d": (">", 1_000_000_000),
}
_SECTION, _INTERFACE = 0x0A0D0D0A, 1
_OLD_PACKET, _SIMPLE_PACKET, _PACKET = 2, 3, 6
_OPT_COMMENT, _OPT_HASH = 1, 3
_OPT_TSRESOL, _OPT_TSOFFSET = 9, 14
_ETHERNET = 1
_NANOSECONDS = 1_000_000_000
# Longer than any real packet, so it's a damaged file rather than a packet
# worth allocating memory for.
_MAX_LENGTH = 1 << 28


class BlockOrigin:
    """The pcapng block a packet was read from."""
    __slots__ = ("order", "block", "endian", "kind", "size")

    def __init__(self, order: int, block: bytes, endian: str, kind: int, size: int) -> None:
        self.order = order  # how many packets came before it
        self.block, self.endian, self.kind = block, endian, kind
        self.size = size  # of the packet

    @property
    def data(self) -> bytes:
        start = 12 if self.kind == _SIMPLE_PACKET else 28
        return self.block[start:start + self.size]

    def __deepcopy__(self, _memo):
        return self


@dataclass
class CaptureInfo:
    """What a file says besides its packets."""
    linktype: int | None = None  # None for pcapng, where interfaces have one
    is_pcapng: bool = False
    # pcap
    endian: str = "<"
    ticks: int = 1_000_000
    snaplen: int = 0
    header: bytes = b""
    # pcapng: (packets read before it, block, endian) of all other blocks
    others: list[tuple[int, bytes, str]] = field(default_factory=list)
    packet_count: int = 0


@contextmanager
def open_capture(path: str):
    """Yields (CaptureInfo, iterator). The iterator gives (bytes, link type,
    nanoseconds, original length, BlockOrigin or None) for each packet, and
    the info is only complete once it has been used up."""
    with open(path, "rb") as f:
        compressed = f.read(2) == b"\x1f\x8b"
    with (gzip.open if compressed else open)(path, "rb") as f:
        magic = f.read(4)
        info = CaptureInfo(is_pcapng=magic == PCAPNG_MAGIC)
        if info.is_pcapng:
            yield info, _read_pcapng(f, info)
        elif magic in _PCAP_MAGICS:
            info.header = magic + f.read(20)
            if len(info.header) < 24:
                raise ValueError("The file ends inside its header.")
            info.endian, info.ticks = _PCAP_MAGICS[magic]
            info.snaplen, info.linktype = struct.unpack(info.endian + "II", info.header[16:])
            yield info, _read_pcap(f, info)
        else:
            raise ValueError("This isn't a pcap or pcapng file.")


def _read_pcap(f, info: CaptureInfo):
    unpack, scale = struct.Struct(info.endian + "4I").unpack, _NANOSECONDS // info.ticks
    read, linktype = f.read, info.linktype
    while True:
        header = read(16)
        if len(header) < 16:
            return
        seconds, ticks, size, wirelen = unpack(header)
        if size > _MAX_LENGTH:
            raise ValueError(f"A packet has an impossible length ({size:,} bytes).")
        data = read(size)
        yield data, linktype, seconds * _NANOSECONDS + ticks * scale, wirelen, None
        if len(data) < size:
            return  # the file was cut off here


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


def _blocks(f):
    """(type, whole block, endian), for a file whose first 4 bytes were just
    read. Stops at a block cut off by the end of the file, as other tools do."""
    first, endian = PCAPNG_MAGIC, "<"
    while len(first) == 4:
        start = first + f.read(4)
        if len(start) < 8:
            return
        if first == PCAPNG_MAGIC:
            start += f.read(4)
            order = start[8:]
            if order not in (b"\x4d\x3c\x2b\x1a", b"\x1a\x2b\x3c\x4d"):
                raise ValueError("The pcapng section header is damaged.")
            endian = "<" if order[0] == 0x4D else ">"
        kind, length = struct.unpack_from(endian + "II", start)
        if length < 12 or length % 4 or length > _MAX_LENGTH:
            raise ValueError(f"A pcapng block has an invalid length ({length}).")
        block = start + f.read(length - len(start))
        if len(block) < length:
            return
        yield kind, block, endian
        first = f.read(4)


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


def _read_pcapng(f, info: CaptureInfo):
    interfaces: list[tuple[int, int, int, int]] = []
    for kind, block, endian in _blocks(f):
        if kind not in (_OLD_PACKET, _SIMPLE_PACKET, _PACKET):
            if kind == _SECTION:
                interfaces = []  # numbered from 0 in every section
            elif kind == _INTERFACE:
                interfaces.append(_interface(block, endian))
            info.others.append((info.packet_count, block, endian))
            continue

        number, when = 0, 0
        if kind == _SIMPLE_PACKET:
            wirelen, = struct.unpack_from(endian + "I", block, 8)
        elif kind == _PACKET:
            number, high, low, size, wirelen = struct.unpack_from(endian + "5I", block, 8)
        else:
            number, high, low, size, wirelen = struct.unpack_from(endian + "Hxx4I", block, 8)
        if number >= len(interfaces):
            raise ValueError(f"Packet {info.packet_count + 1} names an interface "
                             "the file doesn't describe.")
        linktype, snaplen, ticks, offset = interfaces[number]
        if kind == _SIMPLE_PACKET:
            size = min(wirelen, snaplen or wirelen, len(block) - 16)
        else:
            size = min(size, len(block) - 32)
            when = ((high << 32) + low) * _NANOSECONDS // ticks + offset * _NANOSECONDS
        origin = BlockOrigin(info.packet_count, block, endian, kind, size)
        yield origin.data, linktype, when, wirelen, origin
        info.packet_count += 1


def link_number(layer) -> int | None:
    return conf.l2types.layer2num.get(layer)


# ----------------------------------------------------------------------
# Writing
# ----------------------------------------------------------------------
def _wire_length(record, content: bytes) -> int:
    """The length before the capture cut it short, if it did."""
    captured = len(record.captured)
    missing = max((record.wirelen or captured) - captured, 0)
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
    block, endian, kind = origin.block, origin.endian, origin.kind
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


def write_pcapng(path: str, records: list, source: CaptureInfo | None) -> None:
    if source is None or not source.is_pcapng or any(r.origin is None for r in records):
        blocks = _new_blocks(records)
    else:
        blocks = _copied_blocks(records, source)
    first = next(blocks)  # so that a packet that can't be built fails before
    with open(path, "wb") as f:  # the file is emptied
        f.write(first)
        f.writelines(blocks)


def _copied_blocks(records: list, source: CaptureInfo):
    untouched = len(records) == source.packet_count and all(
        r.origin.order == i and not r.differs for i, r in enumerate(records)
    )
    others = list(reversed(source.others))

    def due(upto: int | None):
        while others and (upto is None or others[-1][0] <= upto):
            _before, block, _endian = others.pop()
            if block[:4] == PCAPNG_MAGIC and not untouched:
                # The section's size in bytes may have changed: "unknown".
                block = block[:16] + b"\xff" * 8 + block[24:]
            yield block

    for record in records:
        yield from due(record.origin.order)
        yield _packet_block(record)
    yield from due(None)


def link_type(record) -> int:
    """Packets found to be something else than the file said are saved as
    what they are."""
    if record._layer is not None:
        return link_number(record._layer) or _ETHERNET
    return _ETHERNET if record.linktype is None else record.linktype


def _new_blocks(records: list):
    yield _block(_SECTION, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1), "<")
    interfaces: dict[int, int] = {}
    for record in records:
        linktype = link_type(record)
        if linktype not in interfaces:
            interfaces[linktype] = len(interfaces)
            nanoseconds = _option(_OPT_TSRESOL, b"\x09", "<") + bytes(4)
            yield _block(_INTERFACE, struct.pack("<HxxI", linktype, 0) + nanoseconds, "<")
        content = record.encode()
        ticks = max(record.time_ns, 0)
        yield _block(_PACKET, struct.pack(
            "<5I", interfaces[linktype], ticks >> 32, ticks & 0xFFFFFFFF,
            len(content), _wire_length(record, content),
        ) + _pad(content), "<")


def write_pcap(path: str, records: list, source: CaptureInfo | None) -> None:
    """In the byte order and precision of ``source``, if that was a pcap."""
    if source is None or source.is_pcapng:
        header = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, _ETHERNET)
        endian, scale, snaplen = "<", 1000, 262144
    else:
        header, endian, snaplen = source.header, source.endian, source.snaplen
        scale = _NANOSECONDS // source.ticks
    linktype = link_type(records[0]) if records else _ETHERNET
    longest = max((record.length for record in records), default=0)
    pack = struct.Struct(endian + "4I").pack
    with open(path, "wb") as f:
        f.write(header[:16] + struct.pack(endian + "II", max(longest, snaplen), linktype))
        for record in records:
            content = record.encode()
            seconds, rest = divmod(max(record.time_ns, 0) + scale // 2, _NANOSECONDS)
            f.write(pack(seconds & 0xFFFFFFFF, rest // scale, len(content),
                         _wire_length(record, content)))
            f.write(content)


def loses_when_saved_as_pcap(source: CaptureInfo | None, records: list) -> str:
    """What a pcapng file holds that a pcap file has no room for."""
    if source is None or not source.is_pcapng:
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
        if origin.kind != _PACKET:
            continue
        size, = struct.unpack(origin.endian + "I", origin.block[20:24])
        if any(code == _OPT_COMMENT for code, _v in _options(
                origin.block[28 + size + -size % 4:-4], origin.endian)):
            lost.insert(0, "packet comments")
            break
    return " and ".join([", ".join(lost[:-1]), lost[-1]] if len(lost) > 1 else lost)
