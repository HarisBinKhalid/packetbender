"""Every layer field the editor shows, for filters and columns.

Scapy knows them all but takes about 0.5 ms per packet, so those of IP, UDP
and TCP are read from the bytes when a packet is an ordinary one. Link-layer
headers are nearly all alike, so what Scapy says about each is remembered.
"""

from __future__ import annotations

import struct

from scapy.fields import FlagsField, IP6Field, IPField, MACField, MultipleTypeField
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP, GRE, LLC, SNAP, CookedLinux, Dot1Q, Dot3, Ether

from .decode import tcp_flags
from .layer_fields import FIELD_TITLES, LAYER_TITLES, display_value, editable_layers

NUMBER, TEXT, IP_ADDRESS, MAC = "number", "text", "ip", "mac"

_PREFIXES = {"Ether": "eth", "Dot1Q": "vlan", "CookedLinux": "cooked"}
_NAMES = {"chksum": "checksum"}
# Those that filters have better names for.
_KNOWN = {
    ("Ether", "src"): "eth.src", ("Ether", "dst"): "eth.dst",
    ("IP", "src"): "ip.src", ("IP", "dst"): "ip.dst", ("IP", "ttl"): "ip.ttl",
    ("IPv6", "src"): "ip.src", ("IPv6", "dst"): "ip.dst", ("IPv6", "hlim"): "ip.ttl",
    ("UDP", "sport"): "udp.srcport", ("UDP", "dport"): "udp.dstport",
    ("TCP", "sport"): "tcp.srcport", ("TCP", "dport"): "tcp.dstport",
}
_LINK_LAYERS = (Ether, Dot3, LLC, SNAP, Dot1Q, CookedLinux)
_LAYERS = (*_LINK_LAYERS, ARP, GRE, IP, IPv6, ICMP, UDP, TCP)
_LINK_NAMES = {layer.__name__ for layer in _LINK_LAYERS}
_MAX_REMEMBERED = 10_000


def field_name(layer: str, field: str) -> str:
    """What filters call a field of a Scapy layer."""
    prefix = _PREFIXES.get(layer, layer.lower())
    return _KNOWN.get((layer, field)) or f"{prefix}.{_NAMES.get(field, field).lower()}"


def _short(at: int):
    return lambda data, start: struct.unpack_from("!H", data, start + at)[0]


def _long(at: int, shift: int = 0, mask: int = 0xFFFFFFFF):
    return lambda data, start: struct.unpack_from("!I", data, start + at)[0] >> shift & mask


def _byte(at: int, shift: int = 0, mask: int = 0xFF):
    return lambda data, start: data[start + at] >> shift & mask


def _ip_flags(data: bytes, start: int) -> str:
    bits = data[start + 6] >> 5
    return "+".join(name for i, name in enumerate(("MF", "DF", "evil")) if bits >> i & 1)


def _options(layer, length_at: int, shift: int):
    """Options come after the first 20 bytes of a header, if at all."""
    def read(data: bytes, start: int) -> str:
        size = (data[start + length_at] >> shift & 15) * 4
        return display_value(layer(data[start:start + size]).options if size > 20 else [])
    return read


_READERS = {
    "IP": {
        "version": _byte(0, 4), "ihl": _byte(0, 0, 15), "tos": _byte(1), "len": _short(2),
        "id": _short(4), "flags": _ip_flags, "frag": lambda d, s: _short(6)(d, s) & 0x1FFF,
        "proto": _byte(9), "chksum": _short(10), "options": _options(IP, 0, 0),
    },
    "IPv6": {
        "version": _byte(0, 4), "tc": _long(0, 20, 0xFF), "fl": _long(0, 0, 0xFFFFF),
        "plen": _short(4), "nh": _byte(6),
    },
    "UDP": {"len": _short(4), "chksum": _short(6)},
    "TCP": {
        "seq": _long(4), "ack": _long(8), "dataofs": _byte(12, 4), "flags": tcp_flags,
        "window": _short(14), "chksum": _short(16), "urgptr": _short(18),
        "options": _options(TCP, 12, 4),
    },
}


def _getter(layer: str, field: str, kind: str):
    read = _READERS.get(layer, {}).get(field)
    is_ip = layer in ("IP", "IPv6")
    is_link = layer in _LINK_NAMES
    remembered: dict[tuple, list] = {}

    def values(view) -> list:
        record = view.record
        head = record.head
        if is_link and head.network >= 0:
            header = record.linktype, record.encode()[:head.network]
            found = remembered.get(header)
            if found is None:
                if len(remembered) >= _MAX_REMEMBERED:
                    remembered.clear()
                found = remembered[header] = from_scapy(record)
            return found
        if head.network >= 0:
            if is_ip and layer != ("IPv6" if ":" in head.src else "IP"):
                return []
            if layer in ("UDP", "TCP", "ICMP") and layer != head.proto:
                return []
            if layer in ("ARP", "GRE"):
                return []
            if read is not None:
                return [read(record.encode(), head.network if is_ip else head.transport)]
        return from_scapy(record)

    def from_scapy(record) -> list:
        found = []
        for part in editable_layers(record.peek_packet()):
            if part.__class__.__name__ == layer:
                try:
                    value = part.getfieldval(field)
                except AttributeError:
                    continue
                if kind != NUMBER:
                    found.append(display_value(value))
                elif isinstance(value, int):
                    found.append(value)
        return found
    return values


def _kind(fdesc) -> str:
    while not isinstance(fdesc, MultipleTypeField) and hasattr(fdesc, "fld"):
        fdesc = fdesc.fld
    if isinstance(fdesc, (IPField, IP6Field)):
        return IP_ADDRESS
    if isinstance(fdesc, MACField):
        return MAC
    if isinstance(fdesc, (FlagsField, MultipleTypeField)) or not isinstance(fdesc.default, int):
        # Lengths and checksums have no default, but are numbers.
        if fdesc.name not in ("len", "chksum", "plen", "ihl", "dataofs"):
            return TEXT
    return NUMBER


def header_fields():
    """(name, description, kind, values) of each field."""
    seen = set(_KNOWN.values())
    for layer in _LAYERS:
        layer_name = layer.__name__
        for fdesc in layer.fields_desc:
            name = field_name(layer_name, fdesc.name)
            if name in seen:
                continue
            seen.add(name)
            title = FIELD_TITLES.get(fdesc.name, fdesc.name)
            title = title if title.isupper() else title[0].lower() + title[1:]
            kind = _kind(fdesc)
            yield (name, f"{LAYER_TITLES.get(layer_name, layer_name)} {title}", kind,
                   _getter(layer_name, fdesc.name, kind))
