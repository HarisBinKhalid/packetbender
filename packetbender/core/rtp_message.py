"""Minimal RTP (RFC 3550) fixed-header parsing.

Scapy does not ship an RTP layer, and RTP has no fixed byte signature to
detect it by, so this module provides:

- ``RtpHeader``, the fixed 12-byte header (version, padding/extension/marker
  flags, payload type, sequence number, timestamp, SSRC). The CSRC list and
  header extensions are treated as part of the media,
- a heuristic ``looks_like_rtp`` used to guess whether a UDP payload is
  RTP, since detection is inherently probabilistic without SDP context.

A capture can hold millions of these, so it's a small plain class rather than
a Scapy packet.
"""

from __future__ import annotations

import struct

RTP_HEADER_LEN = 12
_LAYOUT = struct.Struct("!BBHII")


class RtpHeader:
    __slots__ = ("version", "padding", "extension", "csrc_count", "marker",
                 "payload_type", "sequence", "timestamp", "ssrc")

    def __init__(self, version=2, padding=0, extension=0, csrc_count=0, marker=0,
                 payload_type=0, sequence=0, timestamp=0, ssrc=0) -> None:
        self.version, self.padding, self.extension = version, padding, extension
        self.csrc_count, self.marker, self.payload_type = csrc_count, marker, payload_type
        self.sequence, self.timestamp, self.ssrc = sequence, timestamp, ssrc

    @classmethod
    def parse(cls, data: bytes) -> "RtpHeader":
        first, second, sequence, timestamp, ssrc = _LAYOUT.unpack_from(data)
        return cls(first >> 6, first >> 5 & 1, first >> 4 & 1, first & 15,
                   second >> 7, second & 127, sequence, timestamp, ssrc)

    def __bytes__(self) -> bytes:
        return _LAYOUT.pack(
            self.version << 6 | self.padding << 5 | self.extension << 4 | self.csrc_count,
            self.marker << 7 | self.payload_type, self.sequence, self.timestamp, self.ssrc,
        )

    def __eq__(self, other) -> bool:
        return isinstance(other, RtpHeader) and bytes(self) == bytes(other)

    def __repr__(self) -> str:
        return f"RtpHeader({', '.join(f'{n}={getattr(self, n)}' for n in self.__slots__)})"


def looks_like_rtp(payload: bytes) -> bool:
    """Heuristic only: RTP has no magic number, so this checks the RTP
    version bits. It will occasionally misclassify arbitrary binary
    payloads — this is a best-effort guess, not a guarantee."""
    return len(payload) >= RTP_HEADER_LEN and payload[0] >> 6 == 2


def parse_rtp(payload: bytes) -> tuple[RtpHeader, bytes] | None:
    """Split a UDP payload into (header, media_payload). Returns None if
    the payload is too short to contain a fixed RTP header."""
    if len(payload) < RTP_HEADER_LEN:
        return None
    return RtpHeader.parse(payload), payload[RTP_HEADER_LEN:]


def serialize_rtp(header: RtpHeader, media_payload: bytes) -> bytes:
    return bytes(header) + media_payload
