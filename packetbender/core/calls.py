"""Calls and RTP streams: what a capture contains, seen as conversations
rather than packets, and how they differ from what was captured.

``analyse`` looks at one version of a capture. ``compare_calls`` and
``compare_streams`` pair up two of them. Packets are matched by their
``index``, which copies of a record keep, so a stream is recognized as the
same one even after its addresses, SSRC and numbering all changed.
"""

from __future__ import annotations

import re
import sys
from collections import Counter
from dataclasses import dataclass, field
from functools import cached_property
from typing import NamedTuple

from .edits import FieldChange, diff_records
from .rtp_message import RTP_HEADER_LEN

# Payload types with a fixed meaning (RFC 3551).
STATIC_CODECS = {
    0: "PCMU/8000", 3: "GSM/8000", 4: "G723/8000", 8: "PCMA/8000", 9: "G722/8000",
    18: "G729/8000",
}
# A bigger jump than this is a sender starting over, not lost packets (RFC 3550).
_MAX_DROPOUT = 3000


class RtpPacket(NamedTuple):
    position: int
    index: int
    time: float
    sequence: int
    timestamp: int
    payload_type: int
    ssrc: int
    marker: int
    size: int


@dataclass
class RtpStream:
    src: str
    sport: int
    dst: str
    dport: int
    ssrc: int
    packets: list[RtpPacket] = field(default_factory=list)
    codecs: dict[int, str] = field(default_factory=dict)  # by payload type
    call_id: str = ""

    @property
    def positions(self) -> list[int]:
        return [p.position for p in self.packets]

    @property
    def start(self) -> float:
        return self.packets[0].time

    @property
    def duration(self) -> float:
        return self.packets[-1].time - self.packets[0].time

    @cached_property
    def payload_types(self) -> list[int]:
        """The ones used, most common first."""
        return [t for t, _n in Counter(p.payload_type for p in self.packets).most_common()]

    def codec(self, payload_type: int) -> str:
        return self.codecs.get(payload_type) or STATIC_CODECS.get(
            payload_type, f"Type {payload_type}"
        )

    @property
    def codec_names(self) -> str:
        names = dict.fromkeys(self.codec(t).split("/")[0] for t in self.payload_types)
        return ", ".join(names)

    @cached_property
    def extended(self) -> list[int]:
        """Sequence numbers that keep counting where the real ones wrap."""
        result, last = [], None
        for packet in self.packets:
            if last is None:
                last = packet.sequence
            else:
                last += ((packet.sequence - last + 0x8000) & 0xFFFF) - 0x8000
            result.append(last)
        return result

    @cached_property
    def lost_before(self) -> dict[int, int]:
        """How many packets are missing just before each packet that has a
        gap in front of it, by its place in ``packets``."""
        gaps, have = {}, sorted(range(len(self.packets)), key=lambda i: self.extended[i])
        for a, b in zip(have, have[1:]):
            jump = self.extended[b] - self.extended[a] - 1
            if 0 < jump < _MAX_DROPOUT:
                gaps[b] = jump
        return gaps

    @property
    def lost(self) -> int:
        return sum(self.lost_before.values())

    @property
    def loss_percent(self) -> float:
        expected = len(self.packets) - self.duplicates + self.lost
        return 100 * self.lost / expected if expected else 0.0

    @property
    def duplicates(self) -> int:
        return len(self.packets) - len(set(self.extended))

    @property
    def out_of_order(self) -> int:
        return sum(1 for a, b in zip(self.extended, self.extended[1:]) if b < a)

    @cached_property
    def longest_gap(self) -> float:
        times = [p.time for p in self.packets]
        return max((b - a for a, b in zip(times, times[1:])), default=0.0)

    @cached_property
    def jitter(self) -> float:
        """In seconds, as RFC 3550 defines it."""
        value = 0.0
        for a, b in zip(self.packets, self.packets[1:]):
            if a.payload_type != b.payload_type:
                continue
            rate = self.codec(b.payload_type).split("/")
            rate = int(rate[1]) if len(rate) > 1 and rate[1].isdigit() and int(rate[1]) else 8000
            ticks = ((b.timestamp - a.timestamp + (1 << 31)) & 0xFFFFFFFF) - (1 << 31)
            if abs(ticks) > rate * 10:
                continue  # started over
            value += (abs(b.time - a.time - ticks / rate) - value) / 16
        return value


@dataclass
class Call:
    call_id: str
    positions: list[int] = field(default_factory=list)  # packets starting a SIP message
    parts: list[int] = field(default_factory=list)  # the rest of messages over TCP
    streams: list[RtpStream] = field(default_factory=list)
    media: dict[tuple, dict[int, str]] = field(default_factory=dict)  # (ip, port) -> codecs
    method: str = ""
    caller: str = ""
    callee: str = ""
    start: float = 0.0
    end: float = 0.0
    status: str = ""
    answered: float | None = None

    @property
    def duration(self) -> float:
        return self.end - (self.start if self.answered is None else self.answered)

    @property
    def all_positions(self) -> list[int]:
        media = [p for s in self.streams for p in s.positions]
        return sorted([*self.positions, *self.parts, *media])


@dataclass
class Analysis:
    records: list
    calls: list[Call]
    streams: list[RtpStream]

    def call_of(self, stream: RtpStream) -> Call | None:
        """The call whose SDP announced a stream."""
        return next((c for c in self.calls if any(s is stream for s in c.streams)), None)

    def around(self, position: int) -> tuple[str, list[int]]:
        """("call" or "stream", its packets) for the packet's conversation."""
        return self._conversations.get(position, ("", []))

    @cached_property
    def _conversations(self) -> dict[int, tuple[str, list[int]]]:
        found = {}
        for stream in self.streams:
            entry = ("stream", stream.positions)
            found.update(dict.fromkeys(stream.positions, entry))
        for call in self.calls:
            entry = ("call", call.all_positions)
            found.update(dict.fromkeys(call.positions + call.parts, entry))
        return found


# ----------------------------------------------------------------------
# Finding calls and streams
# ----------------------------------------------------------------------
_NAME = re.compile(r'^\s*"([^"]+)"')
_USER = re.compile(r"(?:sips?|tel):([^@;>\s]+)")


def _party(header: str | None) -> str:
    header = header or ""
    found = _NAME.search(header) or _USER.search(header)
    return found.group(1) if found else header.split(";")[0].strip("<> ")


def _read_sdp(body: bytes, media: dict) -> None:
    session = address = ""
    current: list[tuple] = []  # (port, codecs) waiting for a possible c= line

    def close() -> None:
        for port, codecs in current:
            media.setdefault((address or session, port), {}).update(codecs)

    for line in body.decode("utf-8", errors="replace").splitlines():
        kind, _, value = line.partition("=")
        words = value.split()
        if kind == "c" and len(words) >= 3:
            if current:
                address = words[2].split("/")[0]
            else:
                session = words[2].split("/")[0]
        elif kind == "m" and len(words) >= 2:
            close()
            address, port = "", words[1].split("/")[0]
            current = [(int(port), {})] if port.isdigit() and int(port) else []
        elif kind == "a" and value.startswith("rtpmap:") and len(words) >= 2 and current:
            number = words[0][len("rtpmap:"):]
            if number.isdigit():
                current[0][1][int(number)] = words[1]
    close()


class _Message(NamedTuple):
    """What matters about a SIP message for following its call."""
    call_id: str
    method: str  # of the request, also for its responses
    status: str  # "200 OK", or "" for a request
    code: int
    caller: str
    callee: str
    media: dict  # as in Call.media


def _read_message(sip) -> _Message:
    status, code = "", 0
    if sip.is_response():
        method = sip.cseq_method() or ""
        status = sip.start_line.partition(" ")[2].strip()
        number = status.split(" ", 1)[0]
        code = int(number) if number.isdigit() else 0
    else:
        method = sip.start_line.split(" ", 1)[0]
    media: dict = {}
    if sip.body and (sip.content_type() in ("application/sdp", "") or b"\nm=" in sip.body):
        _read_sdp(sip.body, media)
    return _Message(
        sys.intern(sip.call_id()), sys.intern(method), sys.intern(status), code,
        sys.intern(_party(sip.get("From") or sip.get("f"))),
        sys.intern(_party(sip.get("To") or sip.get("t"))), media,
    )


def _follow(call: Call, message: _Message, time: float) -> None:
    """Update a call with its next message."""
    call.end = max(call.end, time)
    if not message.status:
        if message.method == "BYE":
            call.status = "Ended"
        elif message.method == "CANCEL" and call.answered is None:
            call.status = "Cancelled"
    elif message.method == call.method:
        if call.method != "INVITE":
            call.status = message.status
        elif call.status in ("Ended", "Cancelled"):
            pass
        elif 200 <= message.code < 300:
            call.status = "Answered"
            call.answered = time if call.answered is None else call.answered
        elif message.code >= 300 and call.answered is None:
            call.status = message.status
        elif 180 <= message.code < 200 and call.answered is None:
            call.status = "Ringing"
    for end, codecs in message.media.items():
        call.media.setdefault(end, {}).update(codecs)


def _rtp_facts(record, position: int) -> tuple:
    """(stream key, packet), or nothing if it isn't really RTP."""
    rtp, head = record.rtp_header(), record.head
    if rtp.marker and 72 <= rtp.payload_type <= 76:
        return ()  # what RTCP looks like when read as RTP (RFC 5761)
    return (
        (head.src, head.sport, head.dst, head.dport, rtp.ssrc),
        RtpPacket(position, record.index, record.time, rtp.sequence, rtp.timestamp,
                  rtp.payload_type, rtp.ssrc, rtp.marker, len(record.payload) - RTP_HEADER_LEN),
    )


def analyse(records: list) -> Analysis:
    calls: dict[str, Call] = {}
    streams: dict[tuple, RtpStream] = {}
    for position, record in enumerate(records):
        kind = record.kind
        if kind == "rtp":
            facts = record.facts
            if facts is None:
                facts = record.facts = _rtp_facts(record, position)
            if not facts:
                continue
            key, packet = facts
            stream = streams.get(key)
            if stream is None:
                stream = streams[key] = RtpStream(*key)
            stream.packets.append(
                packet if packet.position == position else packet._replace(position=position)
            )
            continue
        if record.continues is not None and record.continues.call_id in calls and (
            record.is_sip_part
        ):
            calls[record.continues.call_id].parts.append(position)
        if kind == "sip":
            message = record.facts
            if message is None:
                message = record.facts = _read_message(record.peek_sip())
            time = record.time
            call = calls.get(message.call_id)
            if call is None:
                call = calls[message.call_id] = Call(
                    message.call_id, method=message.method, start=time, end=time,
                    caller=message.caller, callee=message.callee,
                    status="No answer" if message.method == "INVITE" else "No response",
                )
            call.positions.append(position)
            _follow(call, message, time)

    # A lone packet is more likely something else that resembles RTP.
    found = [s for s in streams.values() if len(s.packets) > 1]
    by_end: dict[tuple, list[Call]] = {}
    for call in calls.values():
        for end in call.media:
            by_end.setdefault(end, []).append(call)
    for stream in found:
        ends = ((stream.dst, stream.dport), (stream.src, stream.sport))
        candidates = [call for end in ends for call in by_end.get(end, ())]
        if not candidates:
            continue
        # Ports get reused, so prefer the call that began last before it.
        call = max(candidates, key=lambda c: (c.start <= stream.start,
                                              c.start if c.start <= stream.start else -c.start))
        stream.call_id = call.call_id
        for end in reversed(ends):  # the receiver's description decides
            stream.codecs.update(call.media.get(end, {}))
        call.streams.append(stream)
    return Analysis(records, list(calls.values()), found)


# ----------------------------------------------------------------------
# Comparing two versions
# ----------------------------------------------------------------------
@dataclass(frozen=True)
class Difference:
    """A change, and how many packets it was made to."""
    label: str
    text: str
    count: int


@dataclass
class Step:
    """One line of a call: a message, or a stream starting. ``before`` and
    ``after`` are positions, or None where the message doesn't exist."""
    before: int | None
    after: int | None
    changes: list = field(default_factory=list)
    streams: tuple | None = None  # (before, after) for a stream

    @property
    def state(self) -> str:
        if self.streams is not None:
            before, after = self.streams
            if before is None or after is None:
                return "added" if before is None else "removed"
            return "changed" if self.changes else ""
        if self.before is None or self.after is None:
            return "added" if self.before is None else "removed"
        return "changed" if self.changes else ""


def _pair(before: list, after: list, before_ids, after_ids) -> list[tuple]:
    """Match items that share the most packets. Those left over are paired
    with None. Ordered as in ``after``, then what's gone."""
    owner = {i: n for n, item in enumerate(before) for i in before_ids(item)}
    votes = Counter(
        (owner[i], n) for n, item in enumerate(after) for i in after_ids(item) if i in owner
    )
    match: dict[int, int] = {}
    used: set[int] = set()
    for (old, new), _count in votes.most_common():
        if new not in match and old not in used:
            match[new] = old
            used.add(old)
    pairs = [(before[match[n]] if n in match else None, item) for n, item in enumerate(after)]
    return pairs + [(item, None) for n, item in enumerate(before) if n not in used]


def pair_calls(before: Analysis, after: Analysis) -> list[tuple]:
    return _pair(
        before.calls, after.calls,
        lambda c: [before.records[p].index for p in c.positions],
        lambda c: [after.records[p].index for p in c.positions],
    )


def pair_streams(before: list[RtpStream], after: list[RtpStream]) -> list[tuple]:
    def indexes(stream):
        return [p.index for p in stream.packets]
    return _pair(before, after, indexes, indexes)


def message_changes(before, after) -> list:
    """What was edited in one packet, leaving out the TCP numbers that
    follow from other edits."""
    if before is after:
        return []
    return [
        c for c in diff_records(before, after)
        if not (isinstance(c, FieldChange) and c.layer_name == "TCP"
                and c.field in ("seq", "ack", "options"))
    ]


def call_steps(before: Analysis, after: Analysis, pair: tuple) -> list[Step]:
    """A call's messages and streams in order, each old one next to what
    became of it."""
    old_call, new_call = pair
    old = {before.records[p].index: p for p in (old_call.positions if old_call else ())}
    steps: list[tuple] = []
    seen = set()
    for position in new_call.positions if new_call else ():
        index = after.records[position].index
        was = old.get(index) if index not in seen else None  # a second one is a copy
        seen.add(index)
        changes = [] if was is None else message_changes(
            before.records[was], after.records[position]
        )
        steps.append(((index, position), Step(was, position, changes)))
    steps += [((index, -1), Step(p, None)) for index, p in old.items() if index not in seen]
    streams = pair_streams(old_call.streams if old_call else [],
                           new_call.streams if new_call else [])
    for was, now in streams:
        first = (now or was).packets[0]
        steps.append(((first.index, first.position), Step(
            was.packets[0].position if was else None, now.packets[0].position if now else None,
            stream_changes(before, after, (was, now)) if was and now else [], (was, now),
        )))
    return [step for _key, step in sorted(steps, key=lambda s: s[0])]


def summarize(steps: list[Step]) -> list[Difference]:
    """The distinct edits made to a call's messages, and to how many."""
    messages = [s for s in steps if s.streams is None]
    counts = Counter((c.label, c.describe()) for s in messages for c in s.changes)
    result = [Difference(label, text, n) for (label, text), n in counts.most_common()]
    for state, word in (("removed", "deleted"), ("added", "added")):
        count = sum(1 for s in messages if s.state == state)
        if count:
            result.append(Difference("Messages", word, count))
    return result


def _shift_text(moves: Counter, bits: int) -> str:
    if len(moves) > 1:
        return "renumbered"
    move = next(iter(moves))
    return f"moved by {move - (1 << bits) if move >= 1 << (bits - 1) else move:+,}"


def stream_changes(before: Analysis, after: Analysis, pair: tuple) -> list[Difference]:
    """How a stream differs from what was captured."""
    was, now = pair
    result: list[Difference] = []
    old = {p.index: p for p in was.packets}
    kept = [(old[p.index], p) for p in now.packets if p.index in old]
    for label, a, b in (("Source", (was.src, was.sport), (now.src, now.sport)),
                        ("Destination", (was.dst, was.dport), (now.dst, now.dport))):
        if a != b:
            result.append(Difference(label, f"{a[0]}:{a[1]} → {b[0]}:{b[1]}", len(kept)))
    if was.ssrc != now.ssrc:
        result.append(Difference("SSRC", f"0x{was.ssrc:08x} → 0x{now.ssrc:08x}", len(kept)))
    types = Counter((a.payload_type, b.payload_type) for a, b in kept
                    if a.payload_type != b.payload_type)
    for (a, b), count in types.most_common():
        result.append(Difference("Payload type", f"{a} → {b}", count))
    for label, name, bits in (("Sequence numbers", "sequence", 16),
                              ("Timestamps", "timestamp", 32)):
        moves = Counter((getattr(b, name) - getattr(a, name)) % (1 << bits) for a, b in kept)
        moves.pop(0, None)
        if moves:
            result.append(Difference(label, _shift_text(moves, bits), sum(moves.values())))
    media = markers = 0
    for a, b in kept:
        x, y = before.records[a.position], after.records[b.position]
        if x is not y:
            media += x.rtp_media != y.rtp_media
            markers += a.marker != b.marker
    if markers:
        result.append(Difference("Marker", "changed", markers))
    if media:
        result.append(Difference("Audio", "replaced", media))
    indexes = Counter(p.index for p in now.packets)
    gone = sum(1 for p in was.packets if p.index not in indexes)
    extra = len(now.packets) - sum(1 for i in indexes if i in old)
    if gone:
        result.append(Difference("Packets", "removed", gone))
    if extra:
        result.append(Difference("Packets", "added", extra))
    return result
