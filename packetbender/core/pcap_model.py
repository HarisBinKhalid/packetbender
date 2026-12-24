"""Loading, editing, and saving PCAP files with Scapy.

Every packet exposes its L2-L4 headers for generic editing (see
``layer_fields``), plus a protocol-specific view of its payload when one
is recognized (SIP, RTP, standalone SDP, or standalone XML today). Length
and checksum fields are recomputed automatically on save unless the user
explicitly pinned a value via the generic field editor.
"""

from __future__ import annotations

from contextlib import nullcontext
from dataclasses import dataclass, field

from scapy.config import conf
from scapy.layers.inet import IP
from scapy.layers.l2 import Ether
from scapy.packet import Raw
from scapy.utils import PcapReader

from . import capture_file, tcp_stream
from .layer_fields import COMPUTED_FIELDS, finalize_packet
from .rtp_message import RtpHeader, looks_like_rtp, parse_rtp, serialize_rtp
from .sdp_message import SdpMessage, looks_like_sdp
from .sip_message import SipMessage, looks_like_sip
from .xml_message import looks_like_xml


@dataclass
class PacketRecord:
    index: int
    packet: object  # scapy.packet.Packet
    sip: SipMessage | None = None
    rtp: RtpHeader | None = None
    rtp_media: bytes = b""
    # Standalone SDP/XML payloads (not carried inside a SIP body - that
    # case is handled by the GUI parsing/serializing `sip.body` on the
    # fly, since SDP/XML-in-SIP doesn't change how the packet is loaded).
    sdp: SdpMessage | None = None
    xml: str | None = None
    # (layer_class_name, field_name) pairs the user explicitly pinned via
    # the generic field editor - these are left alone on save instead of
    # being recomputed.
    manual_fields: set = field(default_factory=set)
    # Where it came from: its connection, its block in a pcapng file, and
    # the link-layer type its file declared.
    tcp: tcp_stream.TcpOrigin | None = None
    origin: capture_file.BlockOrigin | None = None
    linktype: int | None = None
    # On TCP a packet can hold more than one message, or part of one.
    # `sip` is the first message that starts here, `sip_before` and
    # `sip_after` the bytes around it, and `sip_rest` the end of it that
    # later packets carry. See tcp_stream.
    sip_before: bytes = b""
    sip_after: bytes = b""
    sip_rest: bytes = b""
    continues: tcp_stream.SipPart | None = None
    # The parsed payload as last read from / written to `packet`. Parsing
    # normalizes formatting, so the payload is only re-serialized when
    # this shows it was really edited.
    _synced_payload: object = field(init=False, repr=False, default=None)

    # Captured bytes, kept here because Packet.copy() drops `original`.
    _captured: bytes = field(init=False, repr=False, default=b"")

    # Result of encode(), until the next apply_edits().
    _encoded: bytes | None = field(init=False, repr=False, default=None)

    def __post_init__(self) -> None:
        self._captured = self.packet.original
        self._synced_payload = self._payload_state()

    @classmethod
    def from_packet(cls, index: int, pkt) -> "PacketRecord":
        """Wrap a packet, detecting what its payload carries."""
        record = cls(index=index, packet=pkt)
        if pkt.haslayer(Raw):
            payload = bytes(pkt[Raw].load)
            if looks_like_sip(payload):
                record.sip = SipMessage.parse(payload)
            elif pkt.haslayer("UDP") and looks_like_rtp(payload):
                parsed = parse_rtp(payload)
                if parsed is not None:
                    record.rtp, record.rtp_media = parsed
            elif looks_like_sdp(payload):
                record.sdp = SdpMessage.parse(payload)
            elif looks_like_xml(payload):
                record.xml = payload.decode("utf-8", errors="replace")
        record._synced_payload = record._payload_state()
        return record

    def reverted(self) -> "PacketRecord":
        """A fresh copy of this packet as it was captured."""
        pkt = type(self.packet)(self._captured)
        for name in ("time", "wirelen", "sniffed_on", "direction", "comments"):
            value = getattr(self.packet, name, None)
            if value is not None:
                setattr(pkt, name, value)
        record = PacketRecord.from_packet(self.index, pkt)
        record.tcp, record.origin, record.linktype = self.tcp, self.origin, self.linktype
        if self.tcp is not None:
            # Messages on TCP are found by looking at the whole connection,
            # which tcp_stream.settle() does next.
            record.sip = None
            record.mark_synced()
        return record

    @property
    def captured(self) -> bytes:
        return self._captured

    def mark_synced(self) -> None:
        """The parsed payload was just read from the packet."""
        self._synced_payload = self._payload_state()

    def replace_payload(self, payload: bytes) -> None:
        self._set_raw_payload(payload)
        self.mark_synced()
        self.apply_edits()

    def _payload_state(self):
        if self.sip is not None:
            headers = tuple((h.name, h.value) for h in self.sip.headers)
            return self.sip.start_line, headers, self.sip.body
        if self.rtp is not None:
            return serialize_rtp(self.rtp, self.rtp_media)
        if self.sdp is not None:
            return self.sdp.serialize()
        return self.xml

    def encode(self) -> bytes:
        """The packet's bytes. Building a packet is slow, so the result is
        remembered; call this only once editing is done. Raises whatever
        Scapy raises if a field holds an invalid value."""
        if self._encoded is None:
            self._encoded = bytes(self.packet)
        return self._encoded

    def is_modified(self) -> bool:
        """Whether this packet differs from what was captured."""
        return (
            self._payload_state() != self._synced_payload
            or (self._encoded or bytes(self.packet)) != self._captured
        )

    @property
    def has_sip(self) -> bool:
        return self.sip is not None

    @property
    def is_sip_part(self) -> bool:
        """Whether all this packet has is a later part of a message."""
        return self.continues is not None and self.sip is None

    @property
    def has_rtp(self) -> bool:
        return self.rtp is not None

    @property
    def has_sdp(self) -> bool:
        return self.sdp is not None

    @property
    def has_xml(self) -> bool:
        return self.xml is not None

    def summary(self) -> dict:
        pkt = self.packet
        src = dst = proto = info = ""
        src_port = dst_port = ttl = None
        length = len(pkt) if self._encoded is None else len(self._encoded)
        timestamp = float(getattr(pkt, "time", 0.0))

        if pkt.haslayer("IP"):
            ip = pkt["IP"]
            src, dst = ip.src, ip.dst
            ttl = ip.ttl
        elif pkt.haslayer("IPv6"):
            ip6 = pkt["IPv6"]
            src, dst = ip6.src, ip6.dst
            ttl = ip6.hlim

        if pkt.haslayer("UDP"):
            src_port, dst_port = pkt["UDP"].sport, pkt["UDP"].dport
        elif pkt.haslayer("TCP"):
            src_port, dst_port = pkt["TCP"].sport, pkt["TCP"].dport

        if self.is_sip_part:
            proto = "SIP"
        elif self.has_sip:
            proto = "SIP/SDP" if self.sip.content_type() == "application/sdp" else "SIP"
        elif self.has_rtp:
            proto = "RTP"
        elif self.has_sdp:
            proto = "SDP"
        elif self.has_xml:
            proto = "XML"
        elif pkt.haslayer("DNS"):
            proto = "DNS"
        elif pkt.haslayer("UDP"):
            proto = "UDP"
        elif pkt.haslayer("TCP"):
            proto = "TCP"
        elif pkt.haslayer("ICMP"):
            proto = "ICMP"
        elif pkt.haslayer("ARP"):
            proto = "ARP"
        else:
            proto = pkt.__class__.__name__

        if self.is_sip_part:
            info = f"Continues {self.continues.start_line}"
        elif self.sip is not None:
            info = self.sip.start_line
            if self.sip.is_response():
                method = self.sip.cseq_method()
                if method:
                    info = f"{info} ({method})"
        elif self.rtp is not None:
            info = (
                f"PT={self.rtp.payload_type} Seq={self.rtp.sequence} "
                f"TS={self.rtp.timestamp} SSRC=0x{self.rtp.ssrc:08x}"
            )
        elif self.sdp is not None:
            session_name = next((l.value for l in self.sdp.lines if l.type == "s"), "")
            info = f"SDP {session_name}".strip()
        elif self.xml is not None:
            stripped = self.xml.lstrip()
            info = stripped[:80].split("\n", 1)[0]
        elif proto == "TCP":
            info = f"{src_port} → {dst_port} [{pkt['TCP'].flags}] {len(pkt['TCP'].payload)} bytes"
        elif proto == "UDP":
            info = f"{src_port} → {dst_port} {len(pkt['UDP'].payload)} bytes"
        else:
            info = pkt.lastlayer().summary() if type(pkt) is not Raw else ""

        return {
            "index": self.index,
            "time": timestamp,
            "src": src,
            "dst": dst,
            "src_port": src_port,
            "dst_port": dst_port,
            "ttl": ttl,
            "proto": proto,
            "length": length,
            "info": info,
        }

    def searchable_text(self) -> str:
        """Every piece of text worth matching against a filter string,
        beyond what's already shown in the packet list columns - SIP
        headers/body, RTP fields, SDP lines, XML content."""
        parts = [self.summary()["info"]]

        if self.sip is not None:
            parts.append(self.sip.start_line)
            for header in self.sip.headers:
                parts.append(header.name)
                parts.append(header.value)
            parts.append(self.sip.body.decode("utf-8", errors="replace"))
        if self.rtp is not None:
            parts.append(f"{self.rtp.payload_type} {self.rtp.sequence} "
                          f"{self.rtp.timestamp} {self.rtp.ssrc:08x}")
        if self.sdp is not None:
            for line in self.sdp.lines:
                parts.append(f"{line.type}={line.value}")
        if self.xml is not None:
            parts.append(self.xml)

        return " ".join(parts).lower()

    def apply_edits(self) -> None:
        """Write payload-level edits (SIP/RTP/SDP/XML), if any, back into
        the packet, then recompute length/checksum fields that weren't
        manually pinned."""
        self._encoded = None
        if self._payload_state() == self._synced_payload:
            pass
        elif self.sip is not None:
            message = self.sip.serialize(fix_content_length=True)
            self._set_raw_payload(self.sip_before + self._own_part(message) + self.sip_after)
        elif self.rtp is not None:
            new_payload = serialize_rtp(self.rtp, self.rtp_media)
            self._set_raw_payload(new_payload)
        elif self.sdp is not None:
            self._set_raw_payload(self.sdp.serialize())
        elif self.xml is not None:
            self._set_raw_payload(self.xml.encode("utf-8"))
        # Read after serializing, which may itself update Content-Length.
        self._synced_payload = self._payload_state()

        pkt = self.packet
        for layer_name, fields in COMPUTED_FIELDS.items():
            if not pkt.haslayer(layer_name):
                continue
            layer = pkt[layer_name]
            for f in fields:
                if (layer_name, f) in self.manual_fields:
                    continue
                if f in layer.fields:
                    del layer.fields[f]

        finalize_packet(pkt)

    def _own_part(self, message: bytes) -> bytes:
        """The part of the message that goes in this packet. The end stays in
        the later packets as it is, unless it's what was edited."""
        if not self.sip_rest:
            return message
        if message.endswith(self.sip_rest):
            return message[:-len(self.sip_rest)]
        size = len(self.packet[Raw].load) - len(self.sip_before) - len(self.sip_after)
        self.sip_rest = message[size:]
        return message[:size]

    def _set_raw_payload(self, payload: bytes) -> None:
        pkt = self.packet
        if pkt.haslayer(Raw):
            pkt[Raw].load = payload
        else:
            self.packet = pkt / Raw(load=payload)


def _try_redissect(raw_bytes: bytes):
    """A packet that dissected as bare Raw means Scapy either didn't
    recognize the capture's link-layer type or crashed while dissecting
    it. Most real-world captures are Ethernet even when metadata says
    otherwise (e.g. tools that mislabel the linktype), so retry as
    Ethernet, then as a bare IP packet, before giving up."""
    for cls in (Ether, IP):
        try:
            candidate = cls(raw_bytes)
        except Exception:
            continue
        if candidate.haslayer("IP") or candidate.haslayer("IPv6") or candidate.haslayer("ARP"):
            return candidate
    return None


class PcapModel:
    def __init__(self) -> None:
        self.records: list[PacketRecord] = []
        self.path: str | None = None
        # The records as loaded, to compare against. Edits replace records
        # rather than changing them, so these stay as they were captured.
        self.captured: list[PacketRecord] = self.records
        self.linktype: int | None = None
        self._container: capture_file.PcapngFile | None = None
        self._nanoseconds = False
        self._snaplen: int | None = None
        # Set when the capture's link-layer type isn't one Scapy has a
        # dissector for, so every packet loaded as opaque bytes instead of
        # being parsed into Ethernet/IP/etc. Surfaced by the GUI so this
        # isn't a silent failure.
        self.unrecognized_linktype_warning: str | None = None

    def load(self, path: str, progress=None) -> None:
        """Read a capture, replacing the current one only if it all loads.
        ``progress(count)`` is called now and then, and may raise to
        cancel."""
        records: list[PacketRecord] = []
        unrecognized_count = 0

        container, nanoseconds, linktype, snaplen = None, False, None, None
        if capture_file.is_pcapng(path):
            # Link-layer types belong to interfaces here, so there's no
            # single one to report; None means "not applicable".
            container, packets = capture_file.read_pcapng(path)
            source = nullcontext()
        else:
            source = PcapReader(path)
            linktype, nanoseconds, snaplen = source.linktype, source.nano, source.snaplen
            packets = ((pkt, None) for pkt in source)
        with source:
            for i, (pkt, origin) in enumerate(packets):
                if type(pkt) is Raw:
                    resolved = _try_redissect(bytes(pkt))
                    if resolved is not None:
                        resolved.time, resolved.wirelen = pkt.time, pkt.wirelen
                        pkt = resolved
                    else:
                        unrecognized_count += 1

                record = PacketRecord.from_packet(i, pkt)
                record.origin, record.linktype = origin, linktype
                records.append(record)
                if progress is not None and i % 250 == 249:
                    progress(i + 1)
        tcp_stream.link(records)

        self.records = self.captured = records
        self.path = path
        self.linktype = linktype
        self._container, self._nanoseconds = container, nanoseconds
        self._snaplen = snaplen

        if unrecognized_count:
            if self.linktype is None:
                linktype_desc = "This capture's link-layer type"
            else:
                known_cls = conf.l2types.num2layer.get(self.linktype)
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
        return self._container is not None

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
            capture_file.write_pcapng(path, records, self._container)
            return ""
        capture_file.write_pcap(path, records, self._nanoseconds, self._snaplen)
        return capture_file.loses_when_saved_as_pcap(self._container, records)
