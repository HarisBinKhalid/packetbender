"""Keeping a call's SDP in step with an edited RTP stream.

SDP says where each side wants to receive media and what its payload types
mean, so moving or retyping a stream makes the SIP messages describe
something that isn't there any more. ``plan_sdp`` works out the new bodies.
Lines that don't need to change stay exactly as they are.
"""

from __future__ import annotations

import copy

from .calls import STATIC_CODECS, Call, RtpStream

_TYPED = ("rtpmap", "fmtp", "rtcp-fb")  # attributes that start with a payload type


class _Body:
    """An SDP body as lines, which may sit inside a multipart one."""

    def __init__(self, body: bytes) -> None:
        self.lines, self.endings = [], []
        for line in body.splitlines(keepends=True):
            text = line.rstrip(b"\r\n")
            self.lines.append(text.decode("utf-8", errors="surrogateescape"))
            self.endings.append(line[len(text):])

    def __bytes__(self) -> bytes:
        return b"".join(
            line.encode("utf-8", errors="surrogateescape") + ending
            for line, ending in zip(self.lines, self.endings)
        )

    def insert(self, at: int, line: str) -> None:
        if not self.endings[at - 1]:
            self.endings[at - 1] = b"\r\n"
        self.lines.insert(at, line)
        self.endings.insert(at, self.endings[at - 1])

    def sections(self) -> list[tuple[int, int]]:
        """(first line, end) of each media description."""
        starts = [i for i, line in enumerate(self.lines) if line.startswith("m=")]
        ends = []
        for start, following in zip(starts, [*starts[1:], len(self.lines)]):
            end = start
            while end < following and self.lines[end][1:2] == "=":
                end += 1  # up to a blank line or the next part's boundary
            ends.append(end)
        return list(zip(starts, ends))

    def connection(self, start: int, end: int) -> int | None:
        return next((i for i in range(start, end) if self.lines[i].startswith("c=")), None)

    def address(self, line: int | None) -> str:
        words = self.lines[line].split() if line is not None else []
        return words[2].split("/")[0] if len(words) > 2 else ""

    def set_address(self, line: int, address: str) -> None:
        words = self.lines[line].split()
        words[2] = "/".join([address, *words[2].split("/")[1:]])
        self.lines[line] = " ".join(words)

    def port(self, line: int) -> int:
        words = self.lines[line].split()
        port = words[1].split("/")[0] if len(words) > 1 else ""
        return int(port) if port.isdigit() else 0


def _move(body: _Body, nth: int, old: tuple, new: tuple) -> None:
    """Point a media description at another address and port."""
    sections = body.sections()
    start, end = sections[nth]
    words = body.lines[start].split()
    words[1] = words[1].replace(str(old[1]), str(new[1]), 1)
    body.lines[start] = " ".join(words)
    for i in range(start, end):
        name, _, value = body.lines[i].partition(":")
        parts = value.split(" ")
        if name == "a=rtcp" and parts[0] == str(old[1] + 1):
            parts[0] = str(new[1] + 1)
            if parts[-1] == old[0]:
                parts[-1] = new[0]
        elif name == "a=candidate" and len(parts) > 5 and parts[4] == old[0] and (
            parts[5] in (str(old[1]), str(old[1] + 1))
        ):
            parts[4:6] = new[0], str(int(parts[5]) - old[1] + new[1])
        else:
            continue
        body.lines[i] = f"{name}:{' '.join(parts)}"

    if new[0] == old[0]:
        return
    own = body.connection(start, end)
    if own is not None:
        body.set_address(own, new[0])
        return
    shared = body.connection(0, sections[0][0])
    others = any(
        body.connection(a, b) is None and body.port(a)
        for i, (a, b) in enumerate(sections) if i != nth
    )
    if not others:
        body.set_address(shared, new[0])
        return
    # Other media still use the shared address, so give this its own.
    at = start + 1
    while at < end and body.lines[at].startswith("i="):
        at += 1
    body.insert(at, body.lines[shared])
    body.set_address(at, new[0])


def _retype(body: _Body, nth: int, old: int, new: int, codec: str, same_codec: bool) -> None:
    """Give a payload type in a media description another number."""
    start, end = body.sections()[nth]
    words = body.lines[start].split()
    types = words[3:]
    if str(old) not in types:
        return
    if str(new) in types:
        # Already described; just prefer it.
        a, b = types.index(str(old)), types.index(str(new))
        if b > a:
            types[a], types[b] = types[b], types[a]
        body.lines[start] = " ".join(words[:3] + types)
        return
    types[types.index(str(old))] = str(new)
    body.lines[start] = " ".join(words[:3] + types)
    described = False
    for i in reversed(range(start + 1, end)):
        name, _, value = body.lines[i].partition(":")
        number, _, rest = value.partition(" ")
        if name[:2] != "a=" or name[2:] not in _TYPED or number != str(old):
            continue
        if name == "a=rtpmap":
            described = True
            body.lines[i] = f"a=rtpmap:{new} {rest if same_codec or not codec else codec}"
        elif same_codec:
            body.lines[i] = f"{name}:{new} {rest}"
        else:  # settings of a codec that's gone
            del body.lines[i], body.endings[i]
    if not described and codec and new not in STATIC_CODECS:
        start, end = body.sections()[nth]
        at = next((i for i in range(start, end) if body.lines[i].startswith("a=")), end)
        body.insert(at, f"a=rtpmap:{new} {codec}")


def _update(data: bytes, ends: list[tuple], retype: tuple | None) -> bytes:
    """``ends`` holds (old end, new end, whether to change the type there)."""
    body = _Body(data)
    todo = []
    for nth, (start, stop) in enumerate(body.sections()):
        own = body.connection(start, stop)
        shared = body.connection(0, body.sections()[0][0])
        at = (body.address(shared if own is None else own), body.port(start))
        todo += [(nth, *end) for end in ends if end[0] == at]
    for nth, old, new, typed in todo:
        if new != old:
            _move(body, nth, old, new)
        if typed and retype is not None:
            _retype(body, nth, *retype)
    return bytes(body)


def way_back(call: Call | None, stream: RtpStream) -> RtpStream | None:
    """The stream going the other way, if there is one."""
    here, there = (stream.src, stream.sport), (stream.dst, stream.dport)
    return next((s for s in (call.streams if call else ())
                 if (s.src, s.sport) == there and (s.dst, s.dport) == here), None)


def plan_sdp(records: list, call: Call | None, stream: RtpStream, edit) -> dict[int, bytes]:
    """The new body of each SIP message of the call whose SDP describes
    what a ``StreamEdit`` changes, by position."""
    src, dst = (stream.src, stream.sport), (stream.dst, stream.dport)

    def moved(end: tuple, address: str | None, port: int | None) -> tuple:
        return (end[0] if address is None else address, end[1] if port is None else port)

    retype, both = None, False
    if edit.payload_type is not None and edit.payload_type != edit.from_type:
        old = stream.codec(edit.from_type)
        known = "" if old.startswith("Type ") else old
        codec = f"{edit.convert_to}/8000" if edit.convert_to else (
            STATIC_CODECS.get(edit.payload_type, known))
        retype = (edit.from_type, edit.payload_type, codec, codec.lower() == known.lower())
        # The receiver decides what types mean. The sender's own description
        # follows only if nothing it receives still uses the old number.
        back = way_back(call, stream)
        both = back is None or edit.from_type not in back.payload_types
    ends = [(dst, moved(dst, edit.dst, edit.dport), True),
            (src, moved(src, edit.src, edit.sport), both)]
    if call is None or (retype is None and all(old == new for old, new, _typed in ends)):
        return {}
    result = {}
    for position in call.positions:
        sip = records[position].peek_sip()
        if sip is None or b"m=" not in sip.body:
            continue
        body = _update(sip.body, ends, retype)
        if body != sip.body:
            result[position] = body
    return result


def apply_sdp(records: list, bodies: dict[int, bytes]) -> list:
    """A new list of records with the planned bodies in place."""
    result = list(records)
    for position, body in bodies.items():
        record = result[position] = copy.deepcopy(records[position])
        record.sip.body = body
        record.apply_edits()
        record.release()
    return result
