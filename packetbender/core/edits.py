"""Turn an edit made to one packet into changes other packets can share.

The user edits a single packet in the editor. ``diff_records`` compares
that packet before and after, giving a list of changes ("IP source went
from A to B"), and ``apply_changes`` replays them on any other packet the
user chose to include. There's no separate bulk-edit form to fill in.

Every change is planned against a packet's current state before any of it
is carried out, so swapping two values (A -> B together with B -> A)
can't undo itself halfway through.
"""

from __future__ import annotations

import copy
import re
from dataclasses import dataclass
from difflib import SequenceMatcher
from typing import Callable

from .layer_fields import COMPUTED_FIELDS, display_value, field_rows, nth_layer
from .sdp_message import SdpMessage
from .sip_message import CONTENT_LENGTH_NAMES, SipHeader

# How a packet qualifies for a change.
MATCH_SAME = "same"  # it holds exactly the value that was edited
MATCH_TEXT = "text"  # it contains the piece of text that was edited
MATCH_ANY = "any"  # it has the field at all, whatever the value

# A value on one side of a conversation is on the other side in replies.
OPPOSITE_FIELD = {
    "src": "dst", "dst": "src",
    "sport": "dport", "dport": "sport",
    "psrc": "pdst", "pdst": "psrc",
    "hwsrc": "hwdst", "hwdst": "hwsrc",
}

RTP_FIELDS = (
    "version", "padding", "extension", "csrc_count",
    "marker", "payload_type", "sequence", "timestamp", "ssrc",
)

Action = Callable[[], None]


@dataclass(frozen=True)
class ApplyOptions:
    match: str = MATCH_SAME
    both_directions: bool = False


# ----------------------------------------------------------------------
# Text matching
# ----------------------------------------------------------------------
_WORD = re.compile(r"[\w.]")


def changed_token(old: str, new: str) -> tuple[str, str]:
    """The smallest whole token that differs between two strings, e.g.
    ``<sip:bob@10.0.0.1>`` -> ``<sip:bob@10.0.0.9>`` gives
    ``("10.0.0.1", "10.0.0.9")`` rather than ``("1", "9")``."""
    start = 0
    while start < min(len(old), len(new)) and old[start] == new[start]:
        start += 1
    end = 0
    while end < min(len(old), len(new)) - start and old[-1 - end] == new[-1 - end]:
        end += 1
    while start > 0 and _WORD.match(old[start - 1]):
        start -= 1
    while end > 0 and _WORD.match(old[len(old) - end]):
        end -= 1
    return old[start:len(old) - end], new[start:len(new) - end]


def replace_token(text: str, old: str, new: str) -> str:
    if not old:
        return text
    pattern = re.escape(old)
    if _WORD.match(old[0]):
        pattern = r"(?<![\w.])" + pattern
    if _WORD.match(old[-1]):
        # A trailing dot only continues the token if something follows it.
        pattern += r"(?!\w|\.\w)"
    return re.sub(pattern, lambda _m: new, text)


def _short(text: str, limit: int = 48) -> str:
    text = " ".join(text.split())
    if not text:
        return "(empty)"
    return text if len(text) <= limit else text[:limit - 1] + "…"


def _arrow(old: str, new: str) -> str:
    """"old → new", focused on the part that changed when it's long."""
    if len(old) > 48 or len(new) > 48:
        old_token, new_token = changed_token(old, new)
        if old_token and new_token:
            old, new = old_token, new_token
    return f"{_short(old)} → {_short(new)}"


# ----------------------------------------------------------------------
# Changes
# ----------------------------------------------------------------------
class Change:
    label: str = ""

    def plan(self, record, options: ApplyOptions) -> list[Action]:
        """What this change would do to ``record``; empty if nothing."""
        raise NotImplementedError

    def describe(self) -> str:
        raise NotImplementedError


@dataclass
class FieldChange(Change):
    """A generic L2-L4 header field."""
    layer_name: str
    nth: int
    field: str
    old: str
    new: str
    value: object

    @property
    def label(self) -> str:
        return f"{self.layer_name} {self.field}"

    @property
    def has_opposite(self) -> bool:
        return self.field in OPPOSITE_FIELD

    def describe(self) -> str:
        return _arrow(self.old, self.new)

    def plan(self, record, options):
        quick = _quick_values(record, self.layer_name) if self.nth == 0 else None
        if quick is not None and self.field in quick:
            def read(name):
                return str(quick[name])
        else:
            layer = nth_layer(record.packet, self.layer_name, self.nth)
            if layer is None:
                return []

            def read(name):
                return display_value(layer.getfieldval(name))

        def write(name):
            if not (self.nth == 0 and _set_quickly(record, self.layer_name, name, self.value)):
                target = nth_layer(record.packet, self.layer_name, self.nth)
                setattr(target, name, copy.copy(self.value))

        fields = [self.field]
        if options.both_directions and options.match != MATCH_ANY and self.has_opposite:
            fields.append(OPPOSITE_FIELD[self.field])

        actions = []
        for name in fields:
            current = read(name)
            if current == self.new:
                continue
            if options.match == MATCH_ANY or current == self.old:
                actions.append(lambda name=name: write(name))
        return actions


# What a field Scapy shows is called in a record's head.
_QUICK_FIELDS = {
    "IP": {"src": "src", "dst": "dst", "ttl": "ttl"},
    "IPv6": {"src": "src", "dst": "dst", "hlim": "ttl"},
    "UDP": {"sport": "sport", "dport": "dport"},
    "TCP": {"sport": "sport", "dport": "dport"},
}


def _quick_values(record, layer_name: str) -> dict | None:
    """Current values that can be read without Scapy, or None if it's
    needed. They say nothing about edits not applied yet."""
    names, head = _QUICK_FIELDS.get(layer_name), record.head
    if names is None or record.is_dissected or head.transport < 0:
        return None
    if layer_name not in (head.proto, "IPv6" if ":" in head.src else "IP"):
        return None
    return {name: getattr(head, known) for name, known in names.items()}


def _set_quickly(record, layer_name: str, name: str, value) -> bool:
    if _quick_values(record, layer_name) is None:
        return False
    known = _QUICK_FIELDS[layer_name].get(name)
    return known is not None and record.set_header(**{known: value})


@dataclass
class PinChange(Change):
    """A length/checksum switched between automatic and a fixed value."""
    layer_name: str
    field: str
    value: int | None  # None: back to automatic

    @property
    def label(self) -> str:
        return f"{self.layer_name} {self.field}"

    def describe(self) -> str:
        return "automatic" if self.value is None else f"fixed at {self.value}"

    def plan(self, record, options):
        layer = nth_layer(record.packet, self.layer_name, 0)
        if layer is None:
            return []
        key = (self.layer_name, self.field)
        if self.value is None:
            return [lambda: record.manual_fields.discard(key)] if key in record.manual_fields else []
        if key in record.manual_fields and layer.getfieldval(self.field) == self.value:
            return []

        def pin():
            record.manual_fields.add(key)
            setattr(layer, self.field, self.value)
        return [pin]


@dataclass
class StartLineChange(Change):
    old: str
    new: str
    label = "SIP start line"

    def describe(self) -> str:
        return _arrow(self.old, self.new)

    def plan(self, record, options):
        if not record.has_sip:
            return []
        current = record.sip.start_line
        if options.match == MATCH_TEXT:
            target = replace_token(current, *changed_token(self.old, self.new))
        elif current == self.old or (
            # Never turn a BYE into an INVITE, or a request into a response.
            options.match == MATCH_ANY and self._kind(current) == self._kind(self.old)
        ):
            target = self.new
        else:
            return []
        if target == current:
            return []
        return [lambda: setattr(record.sip, "start_line", target)]

    @staticmethod
    def _kind(line: str) -> str:
        parts = line.split()
        return " ".join(parts[:2]) if line.startswith("SIP/") else (parts or [""])[0]


@dataclass
class HeaderChange(Change):
    """A SIP header that was edited (or renamed)."""
    old_name: str
    old: str
    new_name: str
    new: str
    nth: int  # among headers sharing this name

    @property
    def label(self) -> str:
        return self.old_name

    def describe(self) -> str:
        if self.old_name != self.new_name:
            return f"{self.old_name} → {_short(self.new_name + ': ' + self.new)}"
        return _arrow(self.old, self.new)

    def plan(self, record, options):
        if not record.has_sip:
            return []
        named = _headers_named(record.sip, self.old_name)
        if options.match == MATCH_ANY:
            targets = [(h, self.new) for h in named[self.nth:self.nth + 1]]
        elif options.match == MATCH_TEXT and self.old != self.new:
            tokens = changed_token(self.old, self.new)
            targets = [(h, replace_token(h.value, *tokens)) for h in named]
            targets = [(h, value) for h, value in targets if value != h.value]
        else:
            targets = [(h, self.new) for h in named if h.value == self.old]

        def update(header, value):
            header.name, header.value = self.new_name, value
        return [
            lambda h=h, value=value: update(h, value) for h, value in targets
            if (h.name, h.value) != (self.new_name, value)
        ]


@dataclass
class HeaderAdded(Change):
    name: str
    value: str

    @property
    def label(self) -> str:
        return self.name

    def describe(self) -> str:
        return f"added {_short(self.value)}"

    def plan(self, record, options):
        if not record.has_sip or any(
            h.value == self.value for h in _headers_named(record.sip, self.name)
        ):
            return []
        return [lambda: record.sip.headers.append(SipHeader(self.name, self.value))]


@dataclass
class HeaderRemoved(Change):
    name: str
    value: str
    nth: int

    @property
    def label(self) -> str:
        return self.name

    def describe(self) -> str:
        return "removed"

    def plan(self, record, options):
        if not record.has_sip:
            return []
        named = _headers_named(record.sip, self.name)
        if options.match == MATCH_ANY:
            targets = named[self.nth:self.nth + 1]
        else:
            targets = [h for h in named if h.value == self.value]

        def remove(header):
            # By identity: duplicate headers compare equal.
            record.sip.headers = [h for h in record.sip.headers if h is not header]
        return [lambda h=h: remove(h) for h in targets]


@dataclass
class LineChange(Change):
    """One line of a text body (an SDP attribute, a line of XML, ...)."""
    kind: str
    old: str
    new: str
    nth: int  # among lines sharing this key

    @property
    def label(self) -> str:
        key = _line_key(self.old)
        return f"SDP {key}=" if key else "Body line"

    def describe(self) -> str:
        if _line_key(self.old) and _line_key(self.old) == _line_key(self.new):
            return _arrow(self.old[2:], self.new[2:])
        return _arrow(self.old, self.new)

    def plan(self, record, options):
        text = _text_payload(record, self.kind)
        if text is None:
            return []
        lines = text.splitlines()
        key = _line_key(self.old)
        same_key = [i for i, line in enumerate(lines) if _line_key(line) == key]
        if options.match == MATCH_ANY and key:
            targets = [(i, self.new) for i in same_key[self.nth:self.nth + 1]]
        elif options.match == MATCH_TEXT:
            tokens = changed_token(self.old, self.new)
            targets = [(i, replace_token(lines[i], *tokens)) for i in same_key]
        else:
            targets = [(i, self.new) for i, line in enumerate(lines) if line == self.old]
        return [
            lambda i=i, line=line: _replace_line(record, self.kind, i, line)
            for i, line in targets if lines[i] != line
        ]


@dataclass
class PayloadChange(Change):
    """A body rewritten as a whole, not just line by line."""
    kind: str
    content_type: str
    old: bytes
    new: bytes

    @property
    def label(self) -> str:
        return {"sip": "SIP body", "sdp": "SDP", "xml": "XML"}.get(self.kind, "Payload")

    def describe(self) -> str:
        return f"replaced ({len(self.old)} → {len(self.new)} bytes)"

    def plan(self, record, options):
        if payload_kind(record) != self.kind:
            return []
        current = get_payload(record)
        if current == self.new:
            return []
        if options.match == MATCH_ANY:
            if self.kind == "sip" and record.sip.content_type() != self.content_type:
                return []
        elif current != self.old:
            return []
        return [lambda: set_payload(record, self.new)]


@dataclass
class RtpChange(Change):
    field: str
    old: int
    new: int

    @property
    def label(self) -> str:
        return f"RTP {self.field.replace('_', ' ')}"

    def describe(self) -> str:
        if self.field == "ssrc":
            return f"0x{self.old:08x} → 0x{self.new:08x}"
        return f"{self.old} → {self.new}"

    def plan(self, record, options):
        if not record.has_rtp:
            return []
        current = getattr(record.rtp, self.field)
        if current == self.new or (options.match != MATCH_ANY and current != self.old):
            return []
        return [lambda: setattr(record.rtp, self.field, self.new)]


# ----------------------------------------------------------------------
# Payload access shared by every kind of record
# ----------------------------------------------------------------------
def payload_kind(record) -> str | None:
    if record.is_sip_part:
        return None  # edited where the message starts
    if record.has_sip:
        return "sip"
    if record.has_rtp:
        return "rtp"
    if record.has_sdp:
        return "sdp"
    if record.has_xml:
        return "xml"
    head = record.head
    if head.transport >= 0 and not record.is_dissected:
        return "raw" if head.end > head.start else None
    return "raw" if record.packet.haslayer("Raw") else None


def get_payload(record) -> bytes:
    kind = payload_kind(record)
    if kind == "sip":
        return record.sip.body
    if kind == "sdp":
        return record.sdp.serialize()
    if kind == "xml":
        return record.xml.encode("utf-8")
    if kind == "raw":
        return record.current_payload()
    return b""


def set_payload(record, payload: bytes) -> None:
    kind = payload_kind(record)
    if kind == "sip":
        record.sip.body = payload
    elif kind == "sdp":
        record.sdp = SdpMessage.parse(payload) or SdpMessage()
    elif kind == "xml":
        record.xml = payload.decode("utf-8")
    elif kind == "raw":
        record.packet["Raw"].load = payload


def _text_payload(record, kind: str) -> str | None:
    """The payload as text, or None if it isn't text (or another kind)."""
    if payload_kind(record) != kind:
        return None
    try:
        text = get_payload(record).decode("utf-8")
    except UnicodeDecodeError:
        return None
    return text if all(c.isprintable() or c in "\r\n\t" for c in text) else None


def _replace_line(record, kind: str, index: int, new: str) -> None:
    lines = _text_payload(record, kind).splitlines(keepends=True)
    ending = lines[index][len(lines[index].rstrip("\r\n")):]
    lines[index] = new + ending
    set_payload(record, "".join(lines).encode("utf-8"))


def _line_key(line: str) -> str:
    return line[0] if len(line) > 1 and line[1] == "=" and line[0].isalpha() else ""


def _headers_named(sip, name: str) -> list[SipHeader]:
    return [h for h in sip.headers if h.name.lower() == name.lower()]


# ----------------------------------------------------------------------
# Diffing
# ----------------------------------------------------------------------
def diff_records(before, after) -> list[Change]:
    """Everything the user changed between two versions of one packet.
    Values PacketBender computes itself (lengths, checksums) don't count
    unless the user pinned them."""
    changes: list[Change] = []
    changes += _diff_layers(before, after)
    if before.has_sip and after.has_sip:
        if before.sip.start_line != after.sip.start_line:
            changes.append(StartLineChange(before.sip.start_line, after.sip.start_line))
        changes += _diff_headers(before.sip, after.sip)
    if before.has_rtp and after.has_rtp:
        for name in RTP_FIELDS:
            old, new = getattr(before.rtp, name), getattr(after.rtp, name)
            if old != new:
                changes.append(RtpChange(name, old, new))
    changes += _diff_payload(before, after)
    return changes


def _diff_layers(before, after) -> list[Change]:
    changes: list[Change] = []
    # Keyed rather than zipped: editing a type field can make other fields
    # appear or disappear.
    after_rows = {(r.layer_index, r.field_name): r for r in field_rows(after.packet)}
    for old in field_rows(before.packet):
        new = after_rows.get((old.layer_index, old.field_name))
        if new is not None and not old.is_computed and old.value != new.value:
            changes.append(FieldChange(
                old.layer_name, old.nth, old.field_name, old.value, new.value,
                new.layer.getfieldval(new.field_name),
            ))
    for layer_name, names in COMPUTED_FIELDS.items():
        new_layer = nth_layer(after.packet, layer_name, 0)
        if new_layer is None:
            continue
        for name in names:
            key = (layer_name, name)
            if key not in after.manual_fields:
                if key in before.manual_fields:
                    changes.append(PinChange(layer_name, name, None))
                continue
            value = new_layer.getfieldval(name)
            old_layer = nth_layer(before.packet, layer_name, 0)
            if key not in before.manual_fields or old_layer.getfieldval(name) != value:
                changes.append(PinChange(layer_name, name, value))
    return changes


def _diff_headers(before, after) -> list[Change]:
    def pairs(sip):
        return [(h.name, h.value) for h in sip.headers
                if h.name.lower() not in CONTENT_LENGTH_NAMES]

    old, new = pairs(before), pairs(after)

    def nth(index):
        name = old[index][0].lower()
        return sum(1 for n, _v in old[:index] if n.lower() == name)

    changes: list[Change] = []
    matcher = SequenceMatcher(None, old, new, autojunk=False)
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag == "equal":
            continue
        removed, added = list(range(i1, i2)), list(range(j1, j2))
        # Pair up edits by name first; a same-sized block whose names
        # differ is a rename in place.
        for i in list(removed):
            j = next((j for j in added if new[j][0].lower() == old[i][0].lower()), None)
            if j is None and len(removed) == len(added) == 1:
                j = added[0]
            if j is not None:
                changes.append(HeaderChange(*old[i], *new[j], nth=nth(i)))
                removed.remove(i)
                added.remove(j)
        changes += [HeaderRemoved(*old[i], nth=nth(i)) for i in removed]
        changes += [HeaderAdded(*new[j]) for j in added]
    return changes


def _diff_payload(before, after) -> list[Change]:
    kind = payload_kind(before)
    old, new = get_payload(before), get_payload(after)
    if old == new:
        return []
    old_text, new_text = _text_payload(before, kind), _text_payload(after, kind)
    if old_text is not None and new_text is not None:
        old_lines, new_lines = old_text.splitlines(), new_text.splitlines()
        if len(old_lines) == len(new_lines) and old_lines != new_lines:
            return [
                LineChange(kind, a, b, nth=sum(
                    1 for line in old_lines[:i] if _line_key(line) == _line_key(a)
                ))
                for i, (a, b) in enumerate(zip(old_lines, new_lines)) if a != b
            ]
    content_type = before.sip.content_type() if kind == "sip" else ""
    return [PayloadChange(kind, content_type, old, new)]


# ----------------------------------------------------------------------
# Applying
# ----------------------------------------------------------------------
def would_change(record, changes: list[Change], options: ApplyOptions) -> bool:
    try:
        return any(change.plan(record, options) for change in changes)
    finally:
        record.release()


def apply_changes(record, changes: list[Change], options: ApplyOptions):
    """A changed copy of ``record``, or None if nothing applies to it.
    The original is never touched, which is what makes undo possible."""
    if not would_change(record, changes, options):
        return None
    edited = copy.deepcopy(record)
    actions = [action for change in changes for action in change.plan(edited, options)]
    for action in actions:
        action()
    edited.apply_edits()
    edited.release()  # some invalid values only fail here
    return edited
