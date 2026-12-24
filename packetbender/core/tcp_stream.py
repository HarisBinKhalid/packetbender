"""Keeping TCP connections consistent while packets are edited.

TCP numbers every byte, so making one packet longer means every later
packet of that connection, and the acknowledgements coming back, need new
numbers. ``settle`` works those out from the numbers that were captured,
which keeps repeated edits, reverts and undo from drifting apart.

SIP messages also ignore packet boundaries on TCP. A message is found by its
Content-Length, and one that spans several packets is shown whole on the
packet where it starts (``record.sip``). The others are marked with
``record.continues``. After an edit the message is spread over the same
packets again.
"""

from __future__ import annotations

import copy
import re
import struct
from bisect import bisect_right
from dataclasses import dataclass, field

from scapy.layers.inet import IP, TCP
from scapy.packet import Padding, Raw

from .decode import TCP_NUMBER
from .sip_message import CONTENT_LENGTH_NAMES, SipMessage, looks_like_sip

_HEAD_END = re.compile(rb"\r?\n\r?\n")
_CONTENT_LENGTH = re.compile(
    rb"^(?:" + "|".join(CONTENT_LENGTH_NAMES).encode() + rb")[ \t]*:[ \t]*(\d+)[ \t]*\r?$",
    re.IGNORECASE | re.MULTILINE,
)
# Beyond this it isn't a real message, and must not swallow the connection.
_MAX_MESSAGE = 1 << 20


@dataclass(frozen=True, slots=True)
class TcpOrigin:
    """Where a packet sat in its connection when it was captured."""
    connection: tuple
    source: tuple  # the sending (address, port)
    seq: int
    ack: int | None
    length: int  # payload on the wire
    have: int  # payload actually captured
    sack: tuple = ()  # numbers in the selective acknowledgement option

    @property
    def end(self) -> int:
        return self.seq + self.length

    def __deepcopy__(self, _memo):
        return self


@dataclass(frozen=True)
class SipPart:
    """The message a packet carries a later piece of."""
    start_line: str
    call_id: str


@dataclass
class _View:
    """How a packet's payload relates to SIP messages."""
    sip: SipMessage | None = None
    before: bytes = b""
    after: bytes = b""
    rest: bytes = b""
    continues: SipPart | None = None


@dataclass
class _Pending:
    """A message still waiting for the packets that complete it."""
    start: object
    before: bytes
    first_in_packet: bool
    data: bytearray
    parts: list = field(default_factory=list)  # (record, bytes of it)


def payload_length(record) -> int:
    head = record.head
    if head.transport >= 0:
        return head.end - head.start
    tcp = record.packet[TCP]
    if type(tcp.payload) is Raw and not tcp.payload.payload:
        return len(tcp.payload.load)
    padding = tcp.payload.getlayer(Padding)
    return len(tcp.payload) - (len(padding) if padding is not None else 0)


def _sack_edges(tcp) -> tuple:
    return tuple(n for name, value in tcp.options if name == "SAck" for n in value)


def _numbers(record) -> tuple[int, int]:
    """The current sequence and acknowledgement numbers."""
    head = record.head
    if head.transport >= 0:
        return struct.unpack_from("!II", record.encode(), head.transport + 4)
    tcp = record.packet[TCP]
    return tcp.seq, tcp.ack


def _payload(record) -> bytes:
    if record.head.transport >= 0:
        return record.payload
    payload = record.packet[TCP].payload
    return bytes(payload.load) if type(payload) is Raw else b""


# ----------------------------------------------------------------------
# Setting up a capture
# ----------------------------------------------------------------------
def link(records: list) -> None:
    """Work out connections and split messages for a capture just read."""
    opened: dict[tuple, tuple[int, int | None]] = {}  # endpoints -> (nth use, SYN number)
    directions: dict[tuple, list] = {}
    for record in records:
        head = record.head
        if head.number != TCP_NUMBER:
            continue
        source, target = (head.src, head.sport), (head.dst, head.dport)
        if head.transport >= 0:
            data = record.encode()
            seq, ack, offset, flags = struct.unpack_from("!IIBB", data, head.transport + 4)
            syn, acks = flags & 2, flags & 16
            have = length = head.end - head.start
            missing = (record.wirelen or 0) - len(data)
            if missing > 0:  # cut short by the capture
                length += missing
            # Options are rarely needed, and slow to take apart.
            sack = _sack_edges(record.peek_packet()[TCP]) if offset > 0x50 and (
                b"\x05" in data[head.transport + 20:head.start]
            ) else ()
        else:
            tcp = record.peek_packet()[TCP]
            ip = tcp.underlayer
            source, target = (getattr(ip, "src", ""), tcp.sport), (getattr(ip, "dst", ""), tcp.dport)
            seq, ack, syn, acks = tcp.seq, tcp.ack, tcp.flags.S, tcp.flags.A
            have = length = payload_length(record)
            if isinstance(ip, IP) and ip.len and ip.ihl and tcp.dataofs:
                length = max(ip.len - 4 * (ip.ihl + tcp.dataofs), have)
            sack = _sack_edges(tcp)
        ends = tuple(sorted((source, target)))
        nth, first = opened.setdefault(ends, (0, None))
        if syn and not acks and first != seq:
            # The same ports used again for a new connection.
            nth += first is not None or bool(directions.get(((ends, nth), source)))
            opened[ends] = (nth, seq)
        record.tcp = TcpOrigin((ends, nth), source, seq, ack if acks else None, length, have, sack)
        directions.setdefault((record.tcp.connection, source), []).append(record)
    for group in directions.values():
        views, _splits = _assemble(group)
        for record in group:
            _show(record, views[id(record)])


# ----------------------------------------------------------------------
# Messages
# ----------------------------------------------------------------------
def _distance(number: int, base: int) -> int:
    """How far a sequence number is past ``base``, allowing for wrapping."""
    return ((number - base + (1 << 31)) & 0xFFFFFFFF) - (1 << 31)


def _message_length(data: bytes) -> int | None:
    """None until the headers are complete."""
    head = _HEAD_END.search(data)
    if head is None:
        return None
    found = _CONTENT_LENGTH.search(data[:head.start()] + b"\n")
    return head.end() + int(found.group(1)) if found else len(data)


def _scan(payload: bytes, offset: int = 0):
    """(start, end) of each SIP message in a payload. ``end`` is None for a
    last one that isn't complete."""
    while True:
        begin = len(payload) - len(payload[offset:].lstrip())
        if not looks_like_sip(payload[begin:]):
            return
        length = _message_length(payload[begin:])
        if length is None or begin + length > len(payload):
            yield begin, None
            return
        yield begin, begin + length
        offset = begin + length


def _assemble(records: list) -> tuple[dict[int, _View], list[_Pending]]:
    """Find the messages in one direction of a connection. Returns each
    record's view by id(), and the editable messages that span packets."""
    views = {id(r): _View() for r in records}
    splits: list[_Pending] = []
    base = records[0].tcp.seq
    segments, repeats, seen = [], [], {}
    for record in records:
        if not (record.tcp.length or _payload(record)):
            continue
        key = (record.tcp.seq, record.tcp.length)
        if key in seen:
            repeats.append((record, seen[key]))
        else:
            seen[key] = record
            segments.append(record)
    segments.sort(key=lambda r: _distance(r.tcp.seq, base))

    def finish(pending: _Pending) -> None:
        data = bytes(pending.data)
        length = _message_length(data)
        message = SipMessage.parse(data) if length is not None else None
        line = data.lstrip().split(b"\n", 1)[0].decode("utf-8", errors="replace").strip()
        part = SipPart(line, message.call_id() if message else "")
        for record, _size in pending.parts[1:]:
            views[id(record)].continues = part
        if message is None or not pending.first_in_packet:
            return
        message.missing = max(length - len(data), 0)
        view = views[id(pending.start)]
        view.sip, view.before = message, pending.before
        view.rest = data[pending.parts[0][1]:]
        if len(pending.parts) > 1:
            splits.append(pending)

    pending, expected = None, None
    for record in segments:
        payload = _payload(record)
        start = _distance(record.tcp.seq, base)
        end = start + record.tcp.length
        if expected is not None and record.tcp.length and end <= expected:
            repeats.append((record, None))  # e.g. a keep-alive
            continue
        if pending and (start != expected or len(pending.data) > _MAX_MESSAGE):
            finish(pending)
            pending = None
        expected = end if record.tcp.have == record.tcp.length else None
        offset = 0
        if pending:
            size = len(pending.data)
            length = _message_length(bytes(pending.data) + payload)
            offset = len(payload) if length is None else min(max(length - size, 0), len(payload))
            pending.data += payload[:offset]
            pending.parts.append((record, offset))
            if length is not None and length <= size + len(payload):
                finish(pending)
                pending = None
        if pending:
            continue
        for nth, (begin, stop) in enumerate(_scan(payload, offset)):
            if stop is None:
                pending = _Pending(record, payload[:begin], nth == 0, bytearray(payload[begin:]),
                                   [(record, len(payload) - begin)])
            elif nth == 0:
                view = views[id(record)]
                view.sip = SipMessage.parse(payload[begin:stop])
                view.before, view.after = payload[:begin], payload[stop:]
    if pending:
        finish(pending)

    for record, original in repeats:
        payload = _payload(record)
        first = next(_scan(payload), None)
        view = views[id(record)]
        if first and first[1] is not None:
            view.sip = SipMessage.parse(payload[first[0]:first[1]])
            view.before, view.after = payload[:first[0]], payload[first[1]:]
        elif original is not None:
            source = views[id(original)]
            view.continues = source.continues or (
                SipPart(source.sip.start_line, source.sip.call_id()) if source.sip else None
            )
    return views, splits


def _show(record, view: _View) -> None:
    record.show_sip(view.sip)
    record.sip_before, record.sip_after = view.before, view.after
    record.sip_rest, record.continues = view.rest, view.continues
    if view.continues is not None:
        record.show_sip(view.sip)


def _shows(record, view: _View) -> bool:
    return (
        (record.sip, record.sip_before, record.sip_after, record.sip_rest, record.continues)
        == (view.sip, view.before, view.after, view.rest, view.continues)
    )


def message_positions(records: list, positions) -> list[int]:
    """The given packets, and every other one that carries a piece of a
    message in them."""
    found = set(positions)
    # Only these can be part of a message that spans packets.
    split = [p for p in found if records[p].sip_rest or records[p].continues is not None]
    if split:
        groups = _directions(records, {records[p].tcp.connection for p in split})
        for group in groups.values():
            at = {id(r): p for p, r in group}
            if found.isdisjoint(at.values()):
                continue
            for message in _assemble([r for _p, r in group])[1]:
                members = {at[id(r)] for r, _size in message.parts}
                if not found.isdisjoint(members):
                    found |= members
    return sorted(found)


# ----------------------------------------------------------------------
# Sequence numbers
# ----------------------------------------------------------------------
class _Shift:
    """How far edits moved each byte one side sent."""

    def __init__(self, records: list) -> None:
        self.base = records[0].tcp.seq if records else 0
        moved, seen = [], set()
        for record in records:
            origin = record.tcp
            key = (origin.seq, origin.length)
            if key in seen:
                continue  # sent again: the same bytes
            seen.add(key)
            grown = payload_length(record) - origin.have
            if grown:
                moved.append((_distance(origin.end, self.base), grown))
        moved.sort()
        self.ends = [end for end, _grown in moved]
        self.totals = [0]
        for _end, grown in moved:
            self.totals.append(self.totals[-1] + grown)

    def __call__(self, number: int) -> int:
        before = bisect_right(self.ends, _distance(number, self.base))
        return (number + self.totals[before]) & 0xFFFFFFFF


def settle(before: list, after: list, progress=None) -> tuple[list, int]:
    """Make the connections of the packets that differ between two versions
    of a capture consistent again. Returns a list to use instead of
    ``after``, and how many packets beyond the edited ones it changed."""
    old = {id(r) for r in before}
    new = {id(r) for r in after}
    touched = {r.tcp.connection for r in after if r.tcp and id(r) not in old}
    touched |= {r.tcp.connection for r in before if r.tcp and id(r) not in new}
    if not touched:
        return after, 0
    after = list(after)
    ours: set[int] = set()  # copies made here, by position
    extra: set[int] = set()

    def edit(position: int):
        """A record that may be changed without affecting undo."""
        record = after[position]
        if position not in ours and id(record) in old:
            after[position] = record = copy.deepcopy(record)
            extra.add(position)
            if progress is not None and len(extra) % 100 == 99:
                progress(len(extra))
        ours.add(position)
        return record

    old_groups = _directions(before, touched)
    new_groups = _directions(after, touched)

    for key, group in old_groups.items():
        if key in new_groups and any(r.sip_rest for _p, r in group):
            _spread([r for _p, r in group], after, new_groups[key], edit)

    records_of = {key: [after[p] for p, _r in group] for key, group in new_groups.items()}
    was = {key: _Shift([r for _p, r in group]) for key, group in old_groups.items()}
    now = {key: _Shift(group) for key, group in records_of.items()}
    unmoved = _Shift([])
    for key, group in new_groups.items():
        connection, source = key
        other = next((end for end in connection[0] if end != source), source)
        reply = (connection, other)
        for position, _record in group:
            _renumber(
                after[position], position, edit,
                (was.get(key, unmoved), now[key]),
                (was.get(reply, unmoved), now.get(reply, unmoved)),
            )

    for key, group in new_groups.items():
        records = [after[p] for p, _r in group]
        views, _splits = _assemble(records)
        for (position, _r), record in zip(group, records):
            view = views[id(record)]
            if _shows(record, view):
                continue
            if id(record) in old:
                after[position] = record = copy.copy(record)
            _show(record, view)
    for position in extra:
        after[position].release()  # raises here if a packet got too large
    return after, len(extra)


def _directions(records: list, connections: set) -> dict[tuple, list]:
    groups: dict[tuple, list] = {}
    for position, record in enumerate(records):
        if record.tcp is not None and record.tcp.connection in connections:
            groups.setdefault((record.tcp.connection, record.tcp.source), []).append(
                (position, record)
            )
    return groups


def _spread(before: list, after: list, group: list, edit) -> None:
    """Write edited messages over the packets that carry their later parts."""
    views, splits = _assemble(before)
    positions: dict[tuple, list[int]] = {}
    for position, record in group:
        positions.setdefault((record.tcp.seq, record.tcp.length), []).append(position)

    def copies(record) -> list[int]:
        return positions.get((record.tcp.seq, record.tcp.length), [])

    for split in splits:
        old_rest = views[id(split.start)].rest
        rest = next((after[p].sip_rest for p in copies(split.start)
                     if after[p].sip is not None and after[p].sip_rest != old_rest), None)
        if rest is None:
            continue
        carriers = [(r, size) for r, size in split.parts[1:] if copies(r)]
        for i, (record, size) in enumerate(carriers):
            # Packets keep their size; the last one takes up the difference.
            piece = rest if i == len(carriers) - 1 else rest[:size]
            rest = rest[len(piece):]
            for position in copies(record):
                target = edit(position)
                target.replace_payload(piece + _payload(target)[size:])


def _renumber(record, position: int, edit, sent: tuple, acknowledged: tuple) -> None:
    origin = record.tcp
    seq, ack = _numbers(record)

    def moved(current: int, captured: int, shifts: tuple) -> int:
        was, now = shifts[0](captured), shifts[1](captured)
        # A number the user typed stays as it is.
        return now if current in (was, captured) else current

    changes = {}
    if moved(seq, origin.seq, sent) != seq:
        changes["seq"] = moved(seq, origin.seq, sent)
    if origin.ack is not None and moved(ack, origin.ack, acknowledged) != ack:
        changes["ack"] = moved(ack, origin.ack, acknowledged)
    if origin.sack:
        tcp = record.packet[TCP]
        current = _sack_edges(tcp)
        edges = [moved(*edge, acknowledged) for edge in zip(current, origin.sack)]
        if len(current) == len(origin.sack) and tuple(edges) != current:
            edges = iter(edges)
            changes["options"] = [
                (name, tuple(next(edges) for _v in value)) if name == "SAck" else (name, value)
                for name, value in tcp.options
            ]
    if changes:
        record = edit(position)
        if "options" in changes or not record.set_header(**changes):
            for name, value in changes.items():
                setattr(record.packet[TCP], name, value)
            record.apply_edits()
