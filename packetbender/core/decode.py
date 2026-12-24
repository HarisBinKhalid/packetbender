"""Reading a packet's main headers straight from its bytes.

Scapy takes around half a millisecond per packet, which is minutes for a
large capture. Listing, filtering and finding calls only need addresses,
ports and where the payload is, so those are read here, about 100 times
faster. Anything out of the ordinary (tunnels, fragments, extension headers)
returns None and is left to Scapy.
"""

from __future__ import annotations

import struct
from socket import AF_INET6, inet_ntoa, inet_ntop
from typing import NamedTuple

from scapy.config import conf
from scapy.layers.inet import IP, TCP, UDP

ICMP_NUMBER, TCP_NUMBER, UDP_NUMBER = 1, 6, 17
_ETHERNET, _RAW_IP = 1, (12, 101, 228, 229)
_COOKED, _COOKED_2 = (113, 144), 276
_IPV4, _IPV6, _VLAN = 0x0800, 0x86DD, 0x8100

# IP protocols Scapy has no layer for here, named rather than "Ether".
_NAMED = {2: "IGMP", 50: "ESP", 51: "AH", 58: "ICMPv6", 89: "OSPF", 132: "SCTP"}

_ports = struct.Struct("!HH").unpack_from
_two = struct.Struct("!H").unpack_from
# Few hosts send most packets, so sharing their names saves a lot of memory.
_names: dict[bytes, str] = {}


class Head(NamedTuple):
    proto: str  # without looking at the payload: "UDP", "TCP", ...
    src: str
    dst: str
    sport: int | None
    dport: int | None
    ttl: int | None
    number: int  # IP protocol; 0 if there's no IP
    transport: int  # where the TCP or UDP header starts, or -1
    start: int  # of the payload
    end: int  # of the payload, before any padding
    network: int = -1  # where the IP header starts, or -1 if left to Scapy


def _name(address: bytes) -> str:
    name = _names.get(address)
    if name is None:
        if len(_names) > 200_000:
            _names.clear()
        name = inet_ntoa(address) if len(address) == 4 else inet_ntop(AF_INET6, address)
        _names[address] = name
    return name


def _claimed(layer) -> set[int]:
    """Ports that Scapy has a protocol layer for, so it wouldn't leave the
    payload as plain data. Which ones depends on what has been imported."""
    return {port for fields, _cls in layer.payload_guess for name, port in fields.items()
            if name in ("sport", "dport")}


class Decoder:
    """Create one per batch of packets."""

    def __init__(self) -> None:
        self.udp_ports, self.tcp_ports = _claimed(UDP), _claimed(TCP)
        self.known = {
            fields["proto"] for fields, _cls in IP.payload_guess if "proto" in fields
        } - {TCP_NUMBER, UDP_NUMBER}

    def decode(self, data: bytes, linktype: int) -> Head | None:
        size = len(data)
        if linktype == _ETHERNET:
            if size < 34:
                return None
            kind, at = _two(data, 12)[0], 14
            while kind == _VLAN and size >= at + 24:
                kind, at = _two(data, at + 2)[0], at + 4
        elif linktype in _RAW_IP:
            if size < 20:
                return None
            kind, at = _IPV4 if data[0] >> 4 == 4 else _IPV6, 0
        elif linktype in _COOKED and size >= 36:
            kind, at = _two(data, 14)[0], 16
        elif linktype == _COOKED_2 and size >= 40:
            kind, at = _two(data, 0)[0], 20
        else:
            return None

        if kind == _IPV4:
            first = data[at]
            if first >> 4 != 4 or _two(data, at + 6)[0] & 0x1FFF:
                return None  # not really IPv4, or a later fragment
            header = (first & 15) * 4
            total = _two(data, at + 2)[0]
            end = min(at + total, size) if total >= header else size
            ttl, number = data[at + 8], data[at + 9]
            src, dst = data[at + 12:at + 16], data[at + 16:at + 20]
            if header < 20:
                return None
        elif kind == _IPV6 and size >= at + 40:
            if data[at] >> 4 != 6:
                return None
            header = 40
            length = _two(data, at + 4)[0]
            end = min(at + 40 + length, size) if length else size
            number, ttl = data[at + 6], data[at + 7]
            src, dst = data[at + 8:at + 24], data[at + 24:at + 40]
        else:
            return None

        network = at
        at += header
        if number == UDP_NUMBER:
            if end < at + 8:
                return None
            sport, dport = _ports(data, at)
            length = _two(data, at + 4)[0]
            if length < 8 or sport in self.udp_ports or dport in self.udp_ports:
                return None
            return Head("UDP", _name(src), _name(dst), sport, dport, ttl, number,
                        at, at + 8, min(at + length, end), network)
        if number == TCP_NUMBER:
            if end < at + 20:
                return None
            sport, dport = _ports(data, at)
            start = at + (data[at + 12] >> 4) * 4
            if start < at + 20 or start > end or (
                sport in self.tcp_ports or dport in self.tcp_ports
            ):
                return None
            return Head("TCP", _name(src), _name(dst), sport, dport, ttl, number,
                        at, start, end, network)
        if number in _NAMED and number not in self.known:
            return Head(_NAMED[number], _name(src), _name(dst), None, None, ttl, number,
                        -1, end, end, network)
        return None


_TCP_FLAGS = "FSRPAUECN"


def tcp_flags(data: bytes, transport: int) -> str:
    bits = _two(data, transport + 12)[0] & 0x1FF
    return "".join(letter for i, letter in enumerate(_TCP_FLAGS) if bits >> i & 1)


def head_from_scapy(packet) -> Head:
    """The same facts, from a packet Scapy has taken apart."""
    src = dst = ""
    sport = dport = ttl = None
    if packet.haslayer("IP"):
        ip = packet["IP"]
        src, dst, ttl = ip.src, ip.dst, ip.ttl
    elif packet.haslayer("IPv6"):
        ip = packet["IPv6"]
        src, dst, ttl = ip.src, ip.dst, ip.hlim
    if packet.haslayer("UDP"):
        sport, dport = packet["UDP"].sport, packet["UDP"].dport
    elif packet.haslayer("TCP"):
        sport, dport = packet["TCP"].sport, packet["TCP"].dport
    proto = next((name for name in ("DNS", "UDP", "TCP", "ICMP", "ARP") if packet.haslayer(name)),
                 packet.__class__.__name__)
    number = UDP_NUMBER if packet.haslayer("UDP") else (
        TCP_NUMBER if packet.haslayer("TCP") else 0)
    return Head(proto, src, dst, sport, dport, ttl, number, -1, 0, 0)


def layer_class(linktype: int | None):
    """Scapy's class for a link-layer type, or None."""
    return conf.l2types.num2layer.get(linktype)
