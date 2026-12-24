"""Generic per-layer field introspection/editing for any Scapy packet.

This lets the GUI show and edit L2-L4 fields (Ethernet, IP/IPv6, UDP/TCP,
...) for *any* packet, not just ones carrying a recognized application
payload. Length and checksum fields are flagged as "computed" — the GUI
defaults to recalculating them on save, but allows the user to pin an
explicit value instead.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass

from scapy.fields import (
    BitField,
    ConditionalField,
    FlagsField,
    IP6Field,
    IPField,
    MACField,
    MultipleTypeField,
)
from scapy.packet import NoPayload, Packet, Raw

# Fields that Scapy normally computes at build time. These are safe to
# delete (letting Scapy recompute them) after any edit; the GUI defaults
# to doing so, but a user can uncheck "auto" to keep an explicit value.
COMPUTED_FIELDS = {
    "IP": ("len", "chksum"),
    "IPv6": ("plen",),
    "UDP": ("len", "chksum"),
    "TCP": ("chksum",),
    "ICMP": ("chksum",),
}


LAYER_TITLES = {
    "Ether": "Ethernet", "IP": "IPv4", "Dot1Q": "VLAN (802.1Q)",
    "CookedLinux": "Linux cooked capture",
}
FIELD_TITLES = {
    "src": "Source", "dst": "Destination", "type": "Type", "version": "Version",
    "ihl": "Header length", "tos": "Type of service", "len": "Length", "id": "ID",
    "flags": "Flags", "frag": "Fragment offset", "ttl": "Time to live",
    "proto": "Protocol", "chksum": "Checksum", "options": "Options",
    "tc": "Traffic class", "fl": "Flow label", "plen": "Payload length",
    "nh": "Next header", "hlim": "Hop limit",
    "sport": "Source port", "dport": "Destination port",
    "seq": "Sequence number", "ack": "Acknowledgment", "dataofs": "Data offset",
    "reserved": "Reserved", "window": "Window", "urgptr": "Urgent pointer",
    "vlan": "VLAN ID", "prio": "Priority",
}


@dataclass
class FieldRow:
    layer: Packet
    layer_name: str
    field_name: str
    value: str
    is_computed: bool
    layer_index: int = 0  # position in editable_layers()
    nth: int = 0  # among layers of the same type (e.g. IP-in-IP)
    is_editable: bool = True
    hint: str = ""  # readable form of a numeric value, e.g. "udp" for 17


def editable_layers(pkt: Packet) -> list[Packet]:
    """Return every layer up to (but excluding) the first Raw/opaque
    payload — i.e. the L2-L4 headers a user would want to tweak."""
    layers: list[Packet] = []
    layer = pkt
    while layer is not None and not isinstance(layer, NoPayload):
        if isinstance(layer, Raw):
            break
        layers.append(layer)
        nxt = layer.payload
        layer = nxt if not isinstance(nxt, NoPayload) else None
    return layers


def nth_layer(pkt: Packet, layer_name: str, nth: int) -> Packet | None:
    named = [l for l in editable_layers(pkt) if l.__class__.__name__ == layer_name]
    return named[nth] if nth < len(named) else None


def display_value(value) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("latin-1")
    return str(value)


def _is_text_editable(value) -> bool:
    """Lists (IP.options), nested packets and binary strings can't make
    the trip through a text box and back, so they are shown read-only."""
    if isinstance(value, bytes):
        return value.decode("latin-1").isprintable()
    return not isinstance(value, (list, tuple, dict, Packet))


def _resolve_field(layer: Packet, name: str):
    """The concrete field behind Scapy's wrappers (Emph, ConditionalField,
    MultipleTypeField)."""
    fdesc = layer.get_field(name)
    while True:
        if isinstance(fdesc, MultipleTypeField):
            fdesc = fdesc._find_fld_pkt(layer)
        elif "fld" in getattr(fdesc, "__dict__", {}) or "fld" in getattr(
            type(fdesc), "__slots__", ()
        ):
            fdesc = fdesc.fld
        else:
            return fdesc


def _hint(layer: Packet, fdesc, value, shown: str) -> str:
    if not isinstance(value, int):
        return ""
    try:
        hint = str(fdesc.i2repr(layer, value))
    except Exception:  # noqa: BLE001 - purely decorative
        return ""
    return "" if hint == shown else hint


def parse_field_text(layer: Packet, name: str, text: str):
    """Convert edited text to a value for this field, or raise ValueError
    with a message worth showing.

    Addresses are checked here because Scapy treats an unparsable one as a
    hostname and does a (slow, blocking) DNS lookup for it."""
    text = text.strip()
    fdesc = _resolve_field(layer, name)
    label = f"{layer.__class__.__name__} {name}"

    if isinstance(fdesc, IPField):
        try:
            return str(ipaddress.IPv4Address(text))
        except ValueError:
            raise ValueError(f"{label}: “{text}” is not an IPv4 address") from None
    if isinstance(fdesc, IP6Field):
        try:
            return str(ipaddress.IPv6Address(text))
        except ValueError:
            raise ValueError(f"{label}: “{text}” is not an IPv6 address") from None
    if isinstance(fdesc, MACField):
        if not re.fullmatch(r"[0-9a-fA-F]{2}([:-][0-9a-fA-F]{2}){5}", text):
            raise ValueError(f"{label}: “{text}” is not a MAC address")
        return text.replace("-", ":").lower()
    if isinstance(layer.getfieldval(name), bytes):
        return text.encode("latin-1", errors="strict")
    if isinstance(fdesc, FlagsField) and not text:
        return 0

    value = parse_field_value(text)
    if value == "":
        raise ValueError(f"{label}: a value is required")
    if isinstance(value, int):
        bits = fdesc.size if isinstance(fdesc, BitField) else round(getattr(fdesc, "sz", 0) * 8)
        if bits and not 0 <= value < 1 << bits:
            raise ValueError(f"{label}: must be between 0 and {(1 << bits) - 1}")
    try:
        fdesc.addfield(layer, b"" if not isinstance(fdesc, BitField) else (b"", 0, 0),
                       fdesc.any2i(layer, value))
    except Exception:  # noqa: BLE001 - scapy raises many types
        raise ValueError(f"{label}: “{text}” is not valid") from None
    return value


def field_rows(pkt: Packet) -> list[FieldRow]:
    rows: list[FieldRow] = []
    seen: dict[str, int] = {}
    for layer_index, layer in enumerate(editable_layers(pkt)):
        layer_name = layer.__class__.__name__
        nth = seen.get(layer_name, 0)
        seen[layer_name] = nth + 1
        computed = COMPUTED_FIELDS.get(layer_name, ())
        for fdesc in layer.fields_desc:
            if isinstance(fdesc, ConditionalField) and not fdesc._evalcond(layer):
                continue  # not present in this packet
            value = layer.getfieldval(fdesc.name)
            rows.append(FieldRow(
                layer=layer,
                layer_name=layer_name,
                field_name=fdesc.name,
                value=display_value(value),
                # Pins are tracked per layer type, so only its first
                # occurrence can be computed/pinned.
                is_computed=fdesc.name in computed and nth == 0,
                layer_index=layer_index,
                nth=nth,
                is_editable=_is_text_editable(value),
                hint=_hint(layer, fdesc, value, display_value(value)),
            ))
    return rows


def parse_field_value(raw_text: str):
    """Best-effort text -> Python value conversion for setattr() on a
    Scapy field. Scapy's own field classes accept both native types and,
    for address/flag fields, strings - so falling back to the raw string
    is safe when it isn't a plain integer."""
    text = raw_text.strip()
    try:
        return int(text, 0)
    except ValueError:
        return text


def finalize_packet(pkt: Packet) -> None:
    """Clear Scapy's dissection cache on every layer so edited fields are
    actually re-serialized instead of the original captured bytes being
    replayed verbatim."""
    layer = pkt
    while layer is not None:
        if hasattr(layer, "raw_packet_cache"):
            layer.raw_packet_cache = None
        if hasattr(layer, "raw_packet_cache_fields"):
            layer.raw_packet_cache_fields = None
        nxt = getattr(layer, "payload", None)
        layer = nxt if not isinstance(nxt, NoPayload) else None
