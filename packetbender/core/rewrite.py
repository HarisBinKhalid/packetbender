"""Editing a packet's bytes directly.

Scapy can edit anything, but takes around a millisecond per packet, which is
minutes when an edit applies to a whole large capture. Addresses, ports, TTL,
TCP numbers and payloads of ordinary packets are changed here instead, with
the same result. ``rewrite`` returns None for anything else, which is then
left to Scapy.
"""

from __future__ import annotations

import struct
from socket import AF_INET, AF_INET6, inet_pton

from scapy.utils import checksum

from .decode import TCP_NUMBER, UDP_NUMBER, Head

_MORE_FRAGMENTS = 0x20


def rewrite(data: bytes, head: Head, payload: bytes | None = None, **fields) -> bytes | None:
    """The packet with some of ``src``, ``dst``, ``ttl``, ``sport``,
    ``dport``, ``seq`` and ``ack`` changed, and maybe another payload.
    Lengths and checksums are recomputed."""
    at, transport, start, end = head.network, head.transport, head.start, head.end
    if transport < 0:
        return None
    if payload is None:
        payload = data[start:end]
    out = bytearray(data[:start])
    out += payload
    size = len(out)
    is_udp = head.number == UDP_NUMBER
    if out[at] >> 4 == 4:
        # Options, fragments and packets cut short by the capture are rare.
        if transport - at != 20 or out[at + 6] & _MORE_FRAGMENTS:
            return None
        family, addresses, width, ttl_at, length_at = AF_INET, at + 12, 4, at + 8, at + 2
        length, captured = size - at, end - at
    else:
        family, addresses, width, ttl_at, length_at = AF_INET6, at + 8, 16, at + 7, at + 4
        length, captured = size - transport, end - transport
    if length > 0xFFFF or data[length_at:length_at + 2] != captured.to_bytes(2, "big"):
        return None
    if is_udp and data[transport + 4:transport + 6] != (end - transport).to_bytes(2, "big"):
        return None
    out[length_at:length_at + 2] = length.to_bytes(2, "big")

    try:
        for name, value in fields.items():
            if name in ("src", "dst"):
                place = addresses + width * (name == "dst")
                out[place:place + width] = inet_pton(family, value)
            elif name == "ttl":
                out[ttl_at] = value
            elif name in ("sport", "dport"):
                struct.pack_into("!H", out, transport + 2 * (name == "dport"), value)
            elif name in ("seq", "ack") and head.number == TCP_NUMBER:
                struct.pack_into("!I", out, transport + 4 + 4 * (name == "ack"), value)
            else:
                return None
    except (OSError, TypeError, ValueError, struct.error):
        return None  # not a plain valid value; Scapy may still make sense of it

    if family == AF_INET:
        out[at + 10:at + 12] = b"\0\0"
        struct.pack_into("!H", out, at + 10, checksum(bytes(out[at:at + 20])))
    if is_udp:
        struct.pack_into("!H", out, transport + 4, size - transport)
    sum_at = transport + (6 if is_udp else 16)
    out[sum_at:sum_at + 2] = b"\0\0"
    pseudo = bytes(out[addresses:addresses + 2 * width]) + struct.pack(
        "!II", size - transport, head.number)
    total = checksum(pseudo + bytes(out[transport:]))
    if is_udp and not total:
        total = 0xFFFF  # zero would mean there's no checksum
    struct.pack_into("!H", out, sum_at, total)
    out += data[end:]  # padding
    return bytes(out)
