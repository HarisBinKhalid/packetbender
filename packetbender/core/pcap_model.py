"""Loading, editing, and saving captures.

A ``PacketRecord`` starts out as just the captured bytes and the few facts
``decode`` reads from them. Scapy takes a packet apart only when something
asks for ``record.packet``, which is what makes captures with hundreds of
thousands of packets practical. SIP, RTP, SDP and XML payloads are likewise
parsed on first use.

Length and checksum fields are recomputed automatically unless the user
explicitly pinned a value via the generic field editor.
"""

from __future__ import annotations

import copy
import gc
from contextlib import contextmanager

from scapy.layers.inet import IP
from scapy.layers.l2 import Ether
from scapy.packet import Raw
from scapy.utils import EDecimal

from . import capture_file, tcp_stream
from .decode import UDP_NUMBER, Decoder, Head, head_from_scapy, layer_class, tcp_flags
from .layer_fields import COMPUTED_FIELDS, finalize_packet
from .rewrite import rewrite
from .rtp_message import RtpHeader, looks_like_rtp, parse_rtp, serialize_rtp
from .sdp_message import SdpMessage, looks_like_sdp
from .sip_message import SipMessage, looks_like_sip
from .xml_message import looks_like_xml

PROGRESS_STEP = 2000

_decoder: Decoder | None = None


def _payload_kind(payload: bytes, is_udp: bool) -> str:
    if looks_like_sip(payload):
        return "sip"
    if is_udp and looks_like_rtp(payload):
        return "rtp"
    if looks_like_sdp(payload):
        return "sdp"
    return "xml" if looks_like_xml(payload) else ""


class PacketRecord:
    """One packet of the capture.

    ``sip``, ``rtp``, ``sdp`` and ``xml`` are the payload as something that
    can be edited; at most one of them is set. SDP or XML carried *inside* a
    SIP body isn't, as the GUI edits that through ``sip.body``. Call
    ``apply_edits()`` after changing one of them, or ``packet``.

    ``manual_fields`` holds the (layer class name, field name) pairs the user
    pinned, which aren't recomputed.

    ``tcp``, ``origin`` and ``linktype`` say where the packet came from: its
    connection, its block in a pcapng file, and its link-layer type.

    On TCP a packet can hold more than one message, or part of one. ``sip`` is
    the first message that starts here, ``sip_before`` and ``sip_after`` the
    bytes around it, and ``sip_rest`` the end of it that later packets carry.
    ``continues`` is set on those. See ``tcp_stream``.
    """

    __slots__ = (
        "index", "time_ns", "wirelen", "linktype", "origin", "tcp",
        "sip_before", "sip_after", "sip_rest", "continues",
        "_raw", "_layer", "_packet", "_encoded", "_head", "_kind", "_parsed", "_media",
        "_manual", "facts", "__weakref__",
    )

    def __init__(self, index: int, data: bytes | None, linktype: int | None,
                 time_ns: int = 0, wirelen: int | None = None,
                 origin: capture_file.BlockOrigin | None = None) -> None:
        self.index, self.time_ns, self.wirelen = index, time_ns, wirelen
        self.linktype, self.origin = linktype, origin
        self.tcp: tcp_stream.TcpOrigin | None = None
        self.sip_before = self.sip_after = self.sip_rest = b""
        self.continues: tcp_stream.SipPart | None = None
        # A pcapng packet's bytes are in its block already.
        self._raw = data if origin is None else None
        self._layer = None  # Scapy's class, if the link type is misleading
        self._packet = None
        self._encoded: bytes | None = None  # the current bytes, if edited
        self._head: Head | None = None
        self._kind: str | None = None  # what the payload is; None until known
        self._parsed = None  # the payload, taken apart
        self._media = b""
        self._manual: set | None = None
        self.facts = None  # what calls.analyse() found, until the next edit

    @classmethod
    def from_packet(cls, index: int, pkt) -> "PacketRecord":
        """Wrap a Scapy packet."""
        data = getattr(pkt, "original", b"") or bytes(pkt)
        record = cls(index, data, capture_file.link_number(type(pkt)),
                     int(EDecimal(pkt.time) * 1_000_000_000), getattr(pkt, "wirelen", None))
        record._layer = type(pkt)
        return record

    def __copy__(self) -> "PacketRecord":
        new = PacketRecord.__new__(PacketRecord)
        for name in _COPIED:
            setattr(new, name, getattr(self, name))
        return new

    def __deepcopy__(self, memo) -> "PacketRecord":
        new = copy.copy(self)
        new._packet = copy.deepcopy(self._packet, memo)
        if self._parsed is not None and not isinstance(self._parsed, str):
            new._parsed = copy.deepcopy(self._parsed, memo)
        new._manual = None if self._manual is None else set(self._manual)
        return new

    def reverted(self) -> "PacketRecord":
        """A fresh copy of this packet as it was captured."""
        record = PacketRecord(self.index, self._raw, self.linktype, self.time_ns,
                              self.wirelen, self.origin)
        record._layer, record.tcp = self._layer, self.tcp
        if self.tcp is not None:
            # Messages on TCP are found by looking at the whole connection,
            # which tcp_stream.settle() does next.
            record._kind = ""
        return record

    # Bytes -------------------------------------------------------------
    @property
    def captured(self) -> bytes:
        return self._raw if self.origin is None else self.origin.data

    def encode(self) -> bytes:
        """The packet's current bytes. Building one with Scapy is slow, so
        the result is remembered; call this only once editing is done. Raises
        whatever Scapy raises if a field holds an invalid value."""
        if self._encoded is not None:
            return self._encoded
        captured = self.captured
        if self._packet is None:
            return captured
        built = bytes(self._packet)
        self._encoded = captured if built == captured else built
        return self._encoded

    @property
    def differs(self) -> bool:
        """Whether an edit that was applied left it different from what was
        captured. Quick, unlike ``is_modified``."""
        if self._packet is None and self._encoded is None:
            return False
        return self.encode() != self.captured

    def is_modified(self) -> bool:
        """Like ``differs``, but also notices edits not applied yet."""
        if self._parsed is not None and self._payload_is_edited():
            return True
        if self._packet is not None and self._encoded is None:
            return bytes(self._packet) != self.captured
        return self.differs

    # Scapy -------------------------------------------------------------
    def _dissect(self):
        data = self.encode()
        layer = self._layer or layer_class(self.linktype)
        try:
            packet = Raw(data) if layer is None else layer(data)
        except Exception:  # noqa: BLE001 - Scapy choked on it
            packet = Raw(data)
        packet.time = EDecimal(self.time_ns) / 1_000_000_000
        packet.wirelen = self.wirelen
        return packet

    @property
    def packet(self):
        """The packet as Scapy sees it, for looking at and editing fields."""
        if self._packet is None:
            self._packet = self._dissect()
        return self._packet

    @packet.setter
    def packet(self, value) -> None:
        self._packet = value

    @property
    def is_dissected(self) -> bool:
        """Whether ``packet`` is in use, and may hold edits of its own."""
        return self._packet is not None

    def peek_packet(self):
        """Like ``packet``, without keeping it in memory."""
        return self._dissect() if self._packet is None else self._packet

    def release(self) -> None:
        """Keep only the bytes, as the rest takes several times the memory
        and can be worked out again. Any edits must have been applied."""
        self.encode()
        self._packet = None
        if self.tcp is None or self._kind != "sip":
            # Messages on TCP depend on other packets too.
            self._parsed, self._media = None, b""

    # The main facts ----------------------------------------------------
    @property
    def head(self) -> Head:
        if self._head is None:
            global _decoder
            if _decoder is None:
                _decoder = Decoder()
            linktype = self.linktype
            if self._layer is not None:
                linktype = {Ether: 1, IP: 228}.get(self._layer, linktype)
            self._head = _decoder.decode(self.encode(), linktype) or head_from_scapy(self.peek_packet())
        return self._head

    @property
    def payload(self) -> bytes:
        """What the transport layer carries, if Scapy leaves it as data."""
        head = self.head
        if head.transport >= 0:
            return self.encode()[head.start:head.end]
        if head.proto in ("ESP", "AH", "SCTP"):
            return b""
        packet = self.peek_packet()
        return bytes(packet[Raw].load) if packet.haslayer(Raw) else b""

    @property
    def kind(self) -> str:
        """"sip", "rtp", "sdp", "xml", or "" for anything else."""
        if self._kind is None:
            self._kind = _payload_kind(self.payload, self.head.number == UDP_NUMBER)
        return self._kind

    @property
    def time(self) -> float:
        return self.time_ns / 1_000_000_000

    @property
    def length(self) -> int:
        return len(self.encode())

    def has_layer(self, name: str) -> bool:
        head = self.head
        if head.transport >= 0 or head.proto == name:
            return head.proto == name
        return bool(self.peek_packet().haslayer(name))

    def mac_addresses(self) -> list[str]:
        """Source and destination, or nothing if it isn't Ethernet."""
        if (self._layer or layer_class(self.linktype)) is not Ether or self.length < 14:
            return []
        data = self.encode()
        return [data[6:12].hex(":"), data[:6].hex(":")]

    def rtp_header(self) -> RtpHeader | None:
        """The RTP header for reading only, without keeping it in memory."""
        if self._parsed is not None:
            return self.rtp
        return RtpHeader.parse(self.payload) if self.kind == "rtp" else None

    # The payload, taken apart -------------------------------------------
    def _parse(self, payload: bytes):
        kind = self.kind
        if kind == "sip":
            return SipMessage.parse(payload)
        if kind == "rtp":
            return parse_rtp(payload)
        if kind == "sdp":
            return SdpMessage.parse(payload)
        return payload.decode("utf-8", errors="replace") if kind == "xml" else None

    def _view(self, kind: str):
        if self.kind != kind:
            return None
        if self._parsed is None:
            self._parsed = self._parse(self.payload)
            if kind == "rtp":
                self._parsed, self._media = self._parsed
        return self._parsed

    def _set_view(self, kind: str, value) -> None:
        if value is not None:
            self._kind, self._parsed = kind, value
        elif self.kind == kind:
            self._kind, self._parsed = "", None

    sip = property(lambda self: self._view("sip"), lambda self, v: self._set_view("sip", v))
    rtp = property(lambda self: self._view("rtp"), lambda self, v: self._set_view("rtp", v))
    sdp = property(lambda self: self._view("sdp"), lambda self, v: self._set_view("sdp", v))
    xml = property(lambda self: self._view("xml"), lambda self, v: self._set_view("xml", v))

    def peek_sip(self) -> SipMessage | None:
        """The SIP message for reading only, without keeping it in memory."""
        if self._parsed is not None or self.kind != "sip":
            return self.sip
        return SipMessage.parse(self.payload)

    @property
    def rtp_media(self) -> bytes:
        if self._parsed is None:  # without keeping it in memory
            return parse_rtp(self.payload)[1] if self.kind == "rtp" else b""
        return self._media if self.rtp is not None else b""

    @rtp_media.setter
    def rtp_media(self, media: bytes) -> None:
        if self.rtp is not None:
            self._media = media

    @property
    def manual_fields(self) -> set:
        if self._manual is None:
            self._manual = set()
        return self._manual

    has_sip = property(lambda self: self.kind == "sip")
    has_rtp = property(lambda self: self.kind == "rtp")
    has_sdp = property(lambda self: self.kind == "sdp")
    has_xml = property(lambda self: self.kind == "xml")

    @property
    def is_sip_part(self) -> bool:
        """Whether all this packet has is a later part of a message."""
        return self.continues is not None and not self.has_sip

    def show_sip(self, message: SipMessage | None) -> None:
        """Set the message found on a TCP connection."""
        if message is not None or self.has_sip or self.continues is not None:
            self._kind, self._parsed = "sip" if message is not None else "", message
        self.facts = None

    # For the packet list -----------------------------------------------
    @property
    def proto(self) -> str:
        kind = self.kind
        if self.is_sip_part:
            return "SIP"
        if kind == "sip":
            return "SIP/SDP" if self.peek_sip().content_type() == "application/sdp" else "SIP"
        return kind.upper() or self.head.proto

    @property
    def info(self) -> str:
        if self.is_sip_part:
            return f"Continues {self.continues.start_line}"
        kind, head = self.kind, self.head
        if kind == "sip":
            sip = self.peek_sip()
            method = sip.cseq_method() if sip.is_response() else None
            return f"{sip.start_line} ({method})" if method else sip.start_line
        if kind == "rtp":
            rtp = self.rtp_header()
            return (f"PT={rtp.payload_type} Seq={rtp.sequence} "
                    f"TS={rtp.timestamp} SSRC=0x{rtp.ssrc:08x}")
        if kind == "sdp":
            name = next((line.value for line in self.sdp.lines if line.type == "s"), "")
            return f"SDP {name}".strip()
        if kind == "xml":
            return self.payload[:400].decode("utf-8", "replace").lstrip()[:80].split("\n", 1)[0]
        if head.transport >= 0:
            route = f"{head.sport} → {head.dport}"
            if head.proto == "TCP":
                route += f" [{tcp_flags(self.encode(), head.transport)}]"
            return f"{route} {head.end - head.start} bytes"
        packet = self.peek_packet()
        if head.proto in ("TCP", "UDP"):
            layer = packet[head.proto]
            flags = f" [{layer.flags}]" if head.proto == "TCP" else ""
            return f"{head.sport} → {head.dport}{flags} {len(layer.payload)} bytes"
        if head.proto == "ESP":
            spi = packet.lastlayer().original[:4]
            return f"Encrypted, SPI 0x{spi.hex()}" if len(spi) == 4 else "Encrypted"
        return packet.lastlayer().summary() if type(packet) is not Raw else ""

    def summary(self) -> dict:
        head = self.head
        return {
            "index": self.index, "time": self.time, "src": head.src, "dst": head.dst,
            "src_port": head.sport, "dst_port": head.dport, "ttl": head.ttl,
            "proto": self.proto, "length": self.length, "info": self.info,
        }

    def searchable_text(self) -> str:
        """Every piece of text worth matching against a filter string,
        beyond what's already shown in the packet list columns."""
        text = self.info
        if self.kind == "rtp":
            rtp = self.rtp_header()
            text += f" {rtp.payload_type} {rtp.sequence} {rtp.timestamp} {rtp.ssrc:08x}"
        elif self.kind:
            content = self.payload[len(self.sip_before):] + self.sip_rest
            text += " " + content.decode("utf-8", errors="replace")
        return text.lower()

    # Applying edits ----------------------------------------------------
    def _rewrite(self, payload: bytes | None = None, **fields) -> bool:
        if self._packet is not None or self._manual:
            return False
        data = rewrite(self.encode(), self.head, payload, **fields)
        if data is None:
            return False
        self._encoded, self._head, self.facts = data, None, None
        return True

    def set_header(self, **fields) -> bool:
        """Change some of ``src``, ``dst``, ``ttl``, ``sport``, ``dport``,
        ``seq`` and ``ack`` without Scapy. False if this packet needs it."""
        return self._rewrite(**fields)

    def replace_payload(self, payload: bytes) -> None:
        self._kind, self._parsed = "", None
        if not self._rewrite(payload):
            self._set_raw_payload(payload)
            self.apply_edits()

    def current_payload(self) -> bytes:
        """The payload in ``packet``, which may have been edited itself."""
        if self._packet is None:
            return self.payload
        return bytes(self._packet[Raw].load) if self._packet.haslayer(Raw) else b""

    def _payload_is_edited(self) -> bool:
        """Whether the parsed payload says something else than the packet.
        Parsing normalizes formatting, so the packet's is parsed again rather
        than comparing bytes."""
        current = self.current_payload()
        if self._kind == "sip":
            end = len(current) - len(self.sip_after)
            message = SipMessage.parse(current[len(self.sip_before):end] + self.sip_rest)
            if message is not None:
                message.missing = self._parsed.missing
            return message != self._parsed
        if self._kind == "rtp":
            return serialize_rtp(self._parsed, self._media) != current
        return self._parse(current) != self._parsed

    def apply_edits(self) -> None:
        """Write payload-level edits (SIP/RTP/SDP/XML), if any, back into
        the packet, then recompute length/checksum fields that weren't
        manually pinned."""
        payload = None
        if self._parsed is None:
            if self._kind != "" or self.tcp is None:
                self._kind = None  # the payload itself may have been edited
        elif self._payload_is_edited():
            if self._kind == "sip":
                message = self._parsed.serialize(fix_content_length=True)
                payload = self.sip_before + self._own_part(message) + self.sip_after
            elif self._kind == "rtp":
                payload = serialize_rtp(self._parsed, self._media)
            elif self._kind == "sdp":
                payload = self._parsed.serialize()
            else:
                payload = self._parsed.encode("utf-8")
        if self._packet is None and self._encoded is not None and payload is None:
            return  # nothing changed since these bytes were made
        if self._rewrite(payload):
            return
        if payload is not None:
            self._set_raw_payload(payload)

        pkt = self.packet
        for layer_name, fields in COMPUTED_FIELDS.items():
            if not pkt.haslayer(layer_name):
                continue
            layer = pkt[layer_name]
            for f in fields:
                if self._manual and (layer_name, f) in self._manual:
                    continue
                if f in layer.fields:
                    del layer.fields[f]

        finalize_packet(pkt)
        self._encoded = self._head = self.facts = None

    def _own_part(self, message: bytes) -> bytes:
        """The part of the message that goes in this packet. The end stays in
        the later packets as it is, unless it's what was edited."""
        if not self.sip_rest:
            return message
        if message.endswith(self.sip_rest):
            return message[:-len(self.sip_rest)]
        size = len(self.current_payload()) - len(self.sip_before) - len(self.sip_after)
        self.sip_rest = message[size:]
        return message[:size]

    def _set_raw_payload(self, payload: bytes) -> None:
        pkt = self.packet
        if pkt.haslayer(Raw):
            pkt[Raw].load = payload
        else:
            self.packet = pkt / Raw(load=payload)


_COPIED = [name for name in PacketRecord.__slots__ if name != "__weakref__"]


def _find_layer(data: bytes):
    """A link type Scapy doesn't recognize (or that crashed it) may just be
    mislabelled. Most real captures are Ethernet, so try that, then a bare
    IP packet, before giving up."""
    for cls in (Ether, IP):
        try:
            candidate = cls(data)
        except Exception:  # noqa: BLE001
            continue
        if candidate.haslayer("IP") or candidate.haslayer("IPv6") or candidate.haslayer("ARP"):
            return cls
    return None


@contextmanager
def uncollected():
    """Python looks for reference cycles over and over while many objects are
    being made. A capture has none, and with millions of packets those
    searches would take most of the time."""
    was_enabled = gc.isenabled()
    gc.disable()
    try:
        yield
    finally:
        gc.freeze()  # leave what was loaded out of later searches
        if was_enabled:
            gc.enable()


class PcapModel:
    def __init__(self) -> None:
        self.records: list[PacketRecord] = []
        self.path: str | None = None
        # The records as loaded, to compare against. Edits replace records
        # rather than changing them, so these stay as they were captured.
        self.captured: list[PacketRecord] = self.records
        self.linktype: int | None = None
        self._source: capture_file.CaptureInfo | None = None
        # Set when the capture's link-layer type isn't one Scapy has a
        # dissector for, so every packet loaded as opaque bytes instead of
        # being parsed into Ethernet/IP/etc. Surfaced by the GUI so this
        # isn't a silent failure.
        self.unrecognized_linktype_warning: str | None = None

    def load(self, path: str, progress=None) -> None:
        """Read a capture, replacing the current one only if it all loads.
        ``progress(count)`` is called now and then, and may raise to
        cancel."""
        global _decoder
        records: list[PacketRecord] = []
        unrecognized_count = 0
        _decoder = Decoder()  # Scapy layers may have been added since

        with uncollected(), capture_file.open_capture(path) as (source, packets):
            for i, (data, linktype, time_ns, wirelen, origin) in enumerate(packets):
                record = PacketRecord(i, data, linktype, time_ns, wirelen, origin)
                head = _decoder.decode(data, linktype)
                if head is not None:
                    record._head = head
                elif layer_class(linktype) is None or type(record.peek_packet()) is Raw:
                    record._layer = _find_layer(data)
                    unrecognized_count += record._layer is None
                record.kind  # noqa: B018 - found now, while there's a progress bar
                records.append(record)
                if progress is not None and i % PROGRESS_STEP == PROGRESS_STEP - 1:
                    progress(i + 1)
            tcp_stream.link(records)

        self.records = self.captured = records
        self.path = path
        self.linktype = source.linktype
        self._source = source

        if unrecognized_count:
            if self.linktype is None:
                linktype_desc = "This capture's link-layer type"
            else:
                known_cls = layer_class(self.linktype)
                suffix = "" if known_cls is None else f" ({known_cls.__name__})"
                linktype_desc = f"Link-layer type {self.linktype}{suffix}"
            self.unrecognized_linktype_warning = (
                f"{linktype_desc} could not be dissected for "
                f"{unrecognized_count} of {len(records)} packets; "
                f"they are shown as raw bytes."
            )
        else:
            self.unrecognized_linktype_warning = None

    @property
    def is_pcapng(self) -> bool:
        return self._source is not None and self._source.is_pcapng

    def save(self, path: str, records: list[PacketRecord] | None = None) -> str:
        """Write the capture, or just the given ``records``, to a file: a
        pcapng one if its name says so, otherwise pcap. Returns what the
        chosen format had no room for, or an empty string."""
        if records is None:
            records = self.records
        # Packets nobody edited are written back byte-for-byte, including
        # any wrong checksums or odd formatting they were captured with.
        for record in records:
            if record.is_modified():
                record.apply_edits()

        if path.lower().endswith(".pcapng"):
            capture_file.write_pcapng(path, records, self._source)
            return ""
        capture_file.write_pcap(path, records, self._source)
        return capture_file.loses_when_saved_as_pcap(self._source, records)
