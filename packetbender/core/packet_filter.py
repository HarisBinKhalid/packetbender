"""The filter bar's language: parsing, checking and suggestions.

A filter is either plain text, searched for everywhere in a packet, or an
expression in the style of Wireshark's display filters::

    ip.src == 10.0.0.1 and not rtp
    sip.method == INVITE or sip.call_id contains abc
    udp.port >= 5060 and "some text"

Plain text needs no special syntax, so ``parse`` first decides which of the
two was meant. Something that is clearly an attempt at an expression but
has a mistake raises ``FilterError`` instead of silently being searched for
as text and matching nothing.
"""

from __future__ import annotations

import ipaddress
import re
from collections import Counter
from dataclasses import dataclass
from difflib import get_close_matches
from itertools import islice
from typing import Callable

from .decode import TCP_NUMBER, UDP_NUMBER
from .header_fields import IP_ADDRESS, MAC, NUMBER, TEXT, header_fields
from .sdp_message import SDP_FIELDS

FLAG = "flag"


@dataclass
class PacketView:
    """What a filter can see of a packet."""
    record: object
    position: int
    summary: dict
    text: Callable[[], str]  # everything searchable, lower case


@dataclass(frozen=True)
class Field:
    name: str
    description: str
    kind: str
    values: Callable[[PacketView], list]
    is_common: bool = True  # suggested before others


def _head(name: str, *protocols: str):
    """A value from the packet's headers, for some protocols only."""
    def values(view: PacketView) -> list:
        head = view.record.head
        if protocols and head.number not in [_NUMBERS[p] for p in protocols]:
            return []
        value = getattr(head, name)
        return [] if value is None or value == "" else [value]
    return values


_NUMBERS = {"UDP": UDP_NUMBER, "TCP": TCP_NUMBER}


def _either(*getters):
    return lambda view: [value for getter in getters for value in getter(view)]


def _has_layer(name: str):
    return lambda view: [view.record.has_layer(name)]


# Compact header forms (RFC 3261 and extensions).
_COMPACT = {
    "from": "f", "to": "t", "via": "v", "contact": "m", "call_id": "i", "subject": "s",
    "content_type": "c", "content_length": "l", "content_encoding": "e", "supported": "k",
}


def _header(key: str):
    names = {key, _COMPACT.get(key, key)}

    def values(view: PacketView) -> list:
        sip, part = view.record.peek_sip(), view.record.continues
        # Later parts of a message count too, so a call keeps all its packets.
        found = [part.call_id] if part is not None and key == "call_id" else []
        if sip is None:
            return found
        return found + [h.value for h in sip.headers if h.name.lower().replace("-", "_") in names]
    return values


def _sip_method(view: PacketView) -> list:
    sip = view.record.peek_sip()
    if sip is None:
        return []
    method = sip.cseq_method() if sip.is_response() else sip.start_line.split(" ", 1)[0]
    return [method] if method else []


def _start_line(view: PacketView) -> list:
    sip = view.record.peek_sip()
    return [] if sip is None else [sip.start_line]


def _sip_status(view: PacketView) -> list:
    sip = view.record.peek_sip()
    if sip is None or not sip.is_response():
        return []
    parts = sip.start_line.split()
    return [int(parts[1])] if len(parts) > 1 and parts[1].isdigit() else []


def _sdp(line_type: str):
    prefix = f"{line_type}="

    def values(view: PacketView) -> list:
        record = view.record
        if record.sdp is not None:
            return [line.value for line in record.sdp.lines if line.type == line_type]
        sip = record.peek_sip()
        if sip is None or not sip.body:
            return []
        lines = sip.body.decode("utf-8", errors="replace").splitlines()
        return [line[2:] for line in lines if line.startswith(prefix)]
    return values


def _rtp(name: str):
    def values(view: PacketView) -> list:
        rtp = view.record.rtp_header()
        return [] if rtp is None else [getattr(rtp, name)]
    return values


_ip_src, _ip_dst = _head("src"), _head("dst")

FIELDS: dict[str, Field] = {f.name: f for f in (
    Field("sip", "SIP packets", FLAG,
          lambda v: [v.record.has_sip or v.record.continues is not None]),
    Field("rtp", "RTP packets", FLAG, lambda v: [v.record.has_rtp]),
    Field("sdp", "Packets carrying SDP", FLAG,
          lambda v: [v.record.has_sdp or bool(_sdp("v")(v))]),
    Field("xml", "XML packets", FLAG, lambda v: [v.record.has_xml]),
    Field("udp", "UDP packets", FLAG, _has_layer("UDP")),
    Field("tcp", "TCP packets", FLAG, _has_layer("TCP")),
    Field("icmp", "ICMP packets", FLAG, _has_layer("ICMP")),
    Field("arp", "ARP packets", FLAG, _has_layer("ARP")),
    Field("dns", "DNS packets", FLAG, _has_layer("DNS")),
    Field("edited", "Packets you have edited", FLAG, lambda v: [v.summary["modified"]]),

    Field("ip.addr", "Source or destination IP", IP_ADDRESS, _either(_ip_src, _ip_dst)),
    Field("ip.src", "Source IP", IP_ADDRESS, _ip_src),
    Field("ip.dst", "Destination IP", IP_ADDRESS, _ip_dst),
    Field("ip.ttl", "Time to live", NUMBER, _head("ttl")),
    Field("port", "Any UDP or TCP port", NUMBER,
          _either(_head("sport"), _head("dport"))),
    Field("udp.port", "Source or destination UDP port", NUMBER, _either(_head("sport", "UDP"), _head("dport", "UDP"))),
    Field("udp.srcport", "Source UDP port", NUMBER, _head("sport", "UDP")),
    Field("udp.dstport", "Destination UDP port", NUMBER, _head("dport", "UDP")),
    Field("tcp.port", "Source or destination TCP port", NUMBER, _either(_head("sport", "TCP"), _head("dport", "TCP"))),
    Field("tcp.srcport", "Source TCP port", NUMBER, _head("sport", "TCP")),
    Field("tcp.dstport", "Destination TCP port", NUMBER, _head("dport", "TCP")),
    Field("eth.addr", "Source or destination MAC", MAC, lambda v: v.record.mac_addresses()),
    Field("eth.src", "Source MAC", MAC, lambda v: v.record.mac_addresses()[:1]),
    Field("eth.dst", "Destination MAC", MAC, lambda v: v.record.mac_addresses()[1:]),

    Field("sip.method", "Request method, also for its responses", TEXT, _sip_method),
    Field("sip.status", "Response code", NUMBER, _sip_status),
    Field("sip.start_line", "SIP start line", TEXT, _start_line, False),
    Field("sip.call_id", "Call-ID header", TEXT, _header("call_id")),
    Field("sip.from", "From header", TEXT, _header("from")),
    Field("sip.to", "To header", TEXT, _header("to")),
    Field("sip.body", "Message body", TEXT, lambda v: (
        [v.record.peek_sip().body.decode("utf-8", errors="replace")]
        if v.record.has_sip and v.record.peek_sip().body else []
    )),
    *(Field(f"sdp.{name}", f"SDP {letter}= line", TEXT, _sdp(letter), letter in "cma")
      for letter, name in SDP_FIELDS.items()),

    Field("rtp.ssrc", "Stream identifier", NUMBER, _rtp("ssrc")),
    Field("rtp.payload_type", "Payload type", NUMBER, _rtp("payload_type")),
    Field("rtp.seq", "Sequence number", NUMBER, _rtp("sequence")),
    Field("rtp.timestamp", "Timestamp", NUMBER, _rtp("timestamp")),
    Field("rtp.marker", "Marker bit", NUMBER, _rtp("marker")),
    *(Field(f"rtp.{name}", f"RTP {name.replace('_', ' ')}", NUMBER, _rtp(name), False)
      for name in ("version", "padding", "extension", "csrc_count")),

    Field("frame.number", "Packet number", NUMBER, lambda v: [v.position + 1]),
    Field("frame.len", "Packet length in bytes", NUMBER, lambda v: [v.summary["length"]]),
    *(Field(*field, False) for field in header_fields()),
)}


def header_field_name(header: str) -> str:
    """What filters call a SIP header, or "" if it can't have a name."""
    key = header.strip().lower().replace("-", "_")
    key = next((full for full, short in _COMPACT.items() if short == key), key)
    return f"sip.{key}" if re.fullmatch(r"\w{2,}", key) else ""


def find_field(name: str) -> Field | None:
    """A field by name. Any SIP header is one, whether or not the capture
    has it."""
    name = name.strip().lower()
    if name not in FIELDS and re.fullmatch(r"sip\.\w{2,}", name):
        key = name[4:]
        return Field(name, f"{key.replace('_', '-').title()} header", TEXT, _header(key))
    return FIELDS.get(name)


def show_values(field: Field, view: PacketView) -> str:
    """A field's values as text, for a column."""
    return ",  ".join(dict.fromkeys(_show(field, v) for v in field.values(view)))


class FilterError(Exception):
    """A mistake in a filter. ``correction`` is the whole filter with the
    mistake fixed, when there's a good guess. ``unfinished`` means it's fine
    so far and only needs more typing at the end."""

    def __init__(
        self, message: str, correction: str | None = None, unfinished: bool = False
    ) -> None:
        super().__init__(message)
        self.correction = correction
        self.unfinished = unfinished


def sip_header_names(record) -> set[str]:
    """Quicker than taking the message apart, as this looks at every one."""
    if record.kind != "sip":
        return set()
    head = record.payload[len(record.sip_before):].replace(b"\r\n", b"\n").split(b"\n\n", 1)[0]
    return {line.partition(b":")[0].strip().decode("utf-8", "replace")
            for line in head.split(b"\n")[1:] if b":" in line}


# ----------------------------------------------------------------------
# What's in the capture
# ----------------------------------------------------------------------
class CaptureIndex:
    """Fields and values that occur in a capture, for suggestions. Values
    are collected only when needed, from the first packets only, so this
    stays quick on large captures."""

    SAMPLE = 5000

    def __init__(self, views=(), header_names=None) -> None:
        """``views`` can be any iterable. ``header_names`` are those of the
        whole capture, if known; otherwise they're taken from ``views``."""
        self._views = list(islice(views, self.SAMPLE))
        self._values: dict[str, list] = {}
        self.fields = dict(FIELDS)
        if header_names is None:
            header_names = set().union(*(sip_header_names(v.record) for v in self._views))
        for header in sorted(header_names):
            key = header.lower().replace("-", "_")
            name = f"sip.{key}"
            if name not in self.fields and re.fullmatch(r"\w{2,}", key):
                self.fields[name] = Field(name, f"{header} header", TEXT, _header(key))

    def values(self, name: str) -> list:
        """Distinct values of a field, most common first."""
        if name not in self._values:
            field = self.fields[name]
            counts = Counter(v for view in self._views for v in field.values(view))
            self._values[name] = [value for value, _n in counts.most_common()]
        return self._values[name]


# ----------------------------------------------------------------------
# Parsing
# ----------------------------------------------------------------------
_TOKEN = re.compile(r'''
    (?P<space>\s+)
  | (?P<string>"(?:[^"\\]|\\.)*"?)
  | (?P<op>==|!=|>=|<=|&&|\|\||[=<>!()])
  | (?P<word>[^\s"=<>!()&|]+|[&|])
''', re.VERBOSE)
COMPARISONS = ("==", "!=", ">=", "<=", "=", ">", "<", "contains")


@dataclass(frozen=True)
class Token:
    kind: str  # "word", "string" or "op"
    text: str
    start: int
    end: int

    @property
    def key(self) -> str:
        return self.text.lower() if self.kind != "string" else ""

    @property
    def value(self) -> str:
        if self.kind != "string":
            return self.text
        body = self.text[1:-1] if self.is_closed else self.text[1:]
        return re.sub(r"\\(.)", r"\1", body)

    @property
    def is_closed(self) -> bool:
        return len(self.text) > 1 and re.fullmatch(r'"(?:[^"\\]|\\.)*"', self.text) is not None


def tokenize(text: str) -> list[Token]:
    return [
        Token(m.lastgroup, m.group(), m.start(), m.end())
        for m in _TOKEN.finditer(text) if m.lastgroup != "space"
    ]


def quote(value) -> str:
    """A value as it should be written in a filter."""
    text = str(value)
    if re.fullmatch(r"[\w.:@+/*-]+", text) and text.lower() not in ("and", "or", "not", "contains"):
        return text
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _is_expression(tokens: list[Token], fields: dict) -> bool:
    """Whether the text is meant as an expression rather than as words to
    search for. Text copied from a packet (``a=sendrecv``,
    ``<sip:bob@example.com>;tag=1``) must count as the latter."""
    for token, following in zip(tokens, tokens[1:]):
        if (token.key in fields and following.key in COMPARISONS
                and fields[token.key].kind != FLAG):
            return True
    while tokens and tokens[0].key in ("not", "!", "("):
        tokens = tokens[1:]
    if not tokens or tokens[0].kind != "word":
        return False
    first, following = tokens[0].key, tokens[1].key if len(tokens) > 1 else ""
    if first in fields:
        if fields[first].kind != FLAG:
            return "." in first or following in COMPARISONS
        return following in ("", "and", "or", "&&", "||", ")", *COMPARISONS)
    if following in ("==", "!=", ">=", "<="):
        return True
    dotted = re.fullmatch(r"[a-z]\w*(\.[\w-]*)+", first) is not None
    if following in COMPARISONS:
        return dotted
    return dotted and len(tokens) == 1 and (
        any(name.startswith(first) for name in fields)
        or bool(get_close_matches(first, fields, 1, 0.8))
    )


class Filter:
    """A parsed filter. ``matches`` says whether a packet passes it."""

    def __init__(self, matches: Callable[[PacketView], bool], is_expression: bool) -> None:
        self.matches = matches
        self.is_expression = is_expression


def parse(text: str, index: CaptureIndex | None = None) -> Filter | None:
    """The filter for ``text``, or None if it's blank."""
    text = text.strip()
    if not text:
        return None
    fields = (index or CaptureIndex()).fields
    tokens = tokenize(text)
    if _is_expression(tokens, fields):
        return Filter(_Parser(text, tokens, fields).parse(), True)
    if len(tokens) == 1 and tokens[0].kind == "string" and tokens[0].is_closed:
        text = tokens[0].value
    return Filter(_contains_text(text), False)


def explain_no_match(text: str, index: CaptureIndex) -> FilterError:
    """What to say about a filter that no packet matches. If plain text was
    probably meant as an expression ("udpp", "port 5060"), offer that."""
    text = text.strip()
    if parse(text, index).is_expression:
        return FilterError("No packets match this filter")
    message = f"No packets contain “{text}”"
    tokens = tokenize(text)
    last = tokens[-1].key
    if len(tokens) == 1:
        endings = index.fields
    else:  # "sip an" on the way to "sip and"
        endings = ("and", "or") if tokens[0].key in index.fields else ()
    unfinished = bool(last) and any(e.startswith(last) for e in endings)
    if unfinished:
        return FilterError(message, unfinished=True)
    for candidate in _likely_expressions(text, tokens, index.fields):
        try:
            if parse(candidate, index).is_expression:
                return FilterError(f"{message}. Did you mean {candidate}?", candidate)
        except FilterError:
            continue
    return FilterError(message)


def _likely_expressions(text: str, tokens: list[Token], fields: dict):
    first = tokens[0]
    rest = text[first.end:].strip()
    names = {"ip": ["ip.addr"], "mac": ["eth.addr"]}.get(first.key, [])
    names = names + ([first.key] if first.key in fields
                     else get_close_matches(first.key, fields, 2, 0.6))
    names += [n for n in fields if n.endswith(f".{first.key}")][:1]
    for name in names:
        if not rest:
            yield name
        elif fields[name].kind == FLAG:
            yield f"{name} and {rest}"
            yield f"{name} {rest}"
        else:
            yield f"{name} {rest}"
            yield f"{name} == {rest}"
            yield f"{name} contains {rest}"


def _contains_text(text: str) -> Callable[[PacketView], bool]:
    needle = text.lower()
    return lambda view: needle in view.text()


class _Parser:
    def __init__(self, text: str, tokens: list[Token], fields: dict) -> None:
        self.text = text
        self.tokens = tokens
        self.fields = fields
        self.at = 0

    def parse(self):
        result = self._or()
        token = self._peek()
        if token is not None:
            if token.text == ")":
                raise FilterError("There's a “)” without a matching “(”")
            raise FilterError(
                f"Add “and” or “or” before “{token.text}”, or put text with spaces in quotes"
            )
        return result

    def _peek(self) -> Token | None:
        return self.tokens[self.at] if self.at < len(self.tokens) else None

    def _accept(self, *keys: str) -> Token | None:
        token = self._peek()
        if token is not None and token.key in keys:
            self.at += 1
            return token
        return None

    def _or(self):
        parts = [self._and()]
        while self._accept("or", "||"):
            parts.append(self._and())
        return parts[0] if len(parts) == 1 else lambda v: any(p(v) for p in parts)

    def _and(self):
        parts = [self._term()]
        while self._accept("and", "&&"):
            parts.append(self._term())
        return parts[0] if len(parts) == 1 else lambda v: all(p(v) for p in parts)

    def _term(self):
        if self._accept("not", "!"):
            inner = self._term()
            return lambda v: not inner(v)
        if self._accept("("):
            inner = self._or()
            if not self._accept(")"):
                raise FilterError("Add the missing “)”", self.text + ")", self._peek() is None)
            return inner

        token = self._peek()
        if token is None:
            last = self.tokens[-1].text
            raise FilterError(f"The filter is unfinished after “{last}”", unfinished=True)
        self.at += 1
        following = self._peek()
        compares = following is not None and following.key in COMPARISONS
        field = self.fields.get(token.key) if token.kind == "word" else None
        if field is None:
            if token.kind == "op" or token.key in ("and", "or", "contains"):
                raise FilterError(f"“{token.text}” isn't expected here")
            if token.kind == "string" and not token.is_closed:
                raise FilterError("Add the closing quote", self.text + '"', True)
            if compares or (token.kind == "word" and self._resembles_field(token.key)):
                raise self._unknown(token)
            return _contains_text(token.value)
        if field.kind == FLAG:
            if compares:
                raise FilterError(f"“{field.name}” is used on its own, without “{following.text}”")
            return lambda v: field.values(v)[0]
        if not compares:
            # "con" on the way to "contains" is still just unfinished.
            starts_operator = following is not None and following is self.tokens[-1] and (
                "contains".startswith(following.key)
            )
            raise FilterError(
                f"{field.name} needs a comparison, such as {field.name} == value",
                unfinished=following is None or starts_operator,
            )
        self.at += 1
        return self._comparison(field, following)

    def _resembles_field(self, key: str) -> bool:
        return "." in key and key[0].isalpha() and (
            any(name.startswith(key) for name in self.fields)
            or bool(get_close_matches(key, self.fields, 1, 0.8))
        )

    def _unknown(self, token: Token) -> FilterError:
        names = [n for n in self.fields if self.fields[n].kind != FLAG]
        key = token.key.replace("-", "_")
        close = [n for n in names if n == key] or get_close_matches(key, names, 1, 0.6) or [
            n for n in names if n.startswith(key) or n.endswith(f".{key}")
        ]
        message = f"There's no field called “{token.text}”"
        at_end = token is self.tokens[-1] and any(n.startswith(key) for n in names)
        if not close:
            return FilterError(message)
        return FilterError(
            f"{message}. Did you mean {close[0]}?",
            self.text[:token.start] + close[0] + self.text[token.end:],
            at_end,
        )

    def _comparison(self, field: Field, op_token: Token):
        op = "==" if op_token.key == "=" else op_token.key
        token = self._peek()
        if token is None or token.kind == "op" or token.key in ("and", "or"):
            raise FilterError(
                f"Add a value after “{field.name} {op_token.text}”", unfinished=token is None
            )
        if token.kind == "string" and not token.is_closed:
            raise FilterError("Add the closing quote", self.text + '"', True)
        self.at += 1
        wanted = token.value

        if op == "contains":
            needle = wanted.lower()
            return lambda v: any(needle in str(x).lower() for x in field.values(v))
        if op in (">", "<", ">=", "<=") and field.kind != NUMBER:
            raise FilterError(f"{field.name} isn't a number, so use ==, != or contains")

        try:
            test = _value_test(field, op, wanted)
        except FilterError as error:
            error.unfinished = self._peek() is None and _may_become(field.kind, wanted)
            raise
        if op == "!=":
            # Every value differs, and there is one: "ip.src != x" shouldn't
            # list packets that have no IP address at all.
            def differs(view):
                values = field.values(view)
                return bool(values) and not any(test(x) for x in values)
            return differs
        return lambda v: any(test(x) for x in field.values(v))


def _may_become(kind: str, typed: str) -> bool:
    """Whether typing more could turn this into a valid value."""
    if kind == IP_ADDRESS:
        octets = typed.split(".")
        ipv4 = len(octets) <= 4 and all(
            re.fullmatch(r"\d{0,3}", o) and int(o or 0) < 256 for o in octets
        )
        return ipv4 or re.fullmatch(r"[0-9a-fA-F:]*:[0-9a-fA-F:.]*", typed) is not None
    if kind == MAC:
        return re.fullmatch(r"([0-9a-fA-F]{2}[:-]){0,5}[0-9a-fA-F]{0,2}", typed) is not None
    return typed.lower() == "0x"


def _value_test(field: Field, op: str, wanted: str) -> Callable[[object], bool]:
    if field.kind == NUMBER:
        try:
            number = int(wanted, 0)
        except ValueError:
            raise FilterError(f"{field.name} needs a number, not “{wanted}”") from None
        return {
            ">": lambda x: x > number, "<": lambda x: x < number,
            ">=": lambda x: x >= number, "<=": lambda x: x <= number,
        }.get(op, lambda x: x == number)
    if field.kind == IP_ADDRESS:
        try:
            network = ipaddress.ip_network(wanted, strict=False)
        except ValueError:
            raise FilterError(
                f"“{wanted}” isn't a complete IP address. "
                f"To match part of one, use {field.name} contains {wanted}"
            ) from None
        return lambda x: ipaddress.ip_address(x) in network
    if field.kind == MAC:
        mac = wanted.lower().replace("-", ":")
        if not re.fullmatch(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}", mac):
            raise FilterError(
                f"“{wanted}” isn't a complete MAC address. "
                f"To match part of one, use {field.name} contains {wanted}"
            )
        return lambda x: x.lower() == mac
    text = wanted.lower()
    return lambda x: x.lower() == text


# ----------------------------------------------------------------------
# Suggestions
# ----------------------------------------------------------------------
MAX_SUGGESTIONS = 9
# Fields searched when a bare word is typed, e.g. "10.2" or "inv".
_LOOKUP_FIELDS = ("ip.addr", "sip.method", "port", "sip.call_id", "sip.from", "sip.to")
_OPERATORS = {
    "==": "is", "!=": "is not", "contains": "has this text inside",
    ">": "is greater than", "<": "is less than",
}


@dataclass(frozen=True)
class Suggestion:
    text: str  # what's inserted
    detail: str
    start: int  # the range it replaces
    end: int
    is_complete: bool  # leaves a filter that can be used as it is


def suggest(text: str, cursor: int, index: CaptureIndex) -> list[Suggestion]:
    """What could come next at the cursor, best guesses first."""
    tokens = [t for t in tokenize(text) if t.start < cursor]
    typing = tokens[-1] if tokens and tokens[-1].end >= cursor and (
        tokens[-1].kind != "op"
    ) else None
    before = tokens[:-1] if typing else tokens
    start, end = (typing.start, typing.end) if typing else (cursor, cursor)
    typed = (text[start:cursor] if typing else "").strip('"').lower()
    previous = before[-1].key if before else ""
    field = index.fields.get(before[-2].key) if len(before) > 1 else None

    def make(options) -> list[Suggestion]:
        found, seen = [], set()
        for option, detail, complete in options:
            if option.lower() not in seen and option != text[start:end]:
                seen.add(option.lower())
                found.append(Suggestion(option, detail, start, end, complete))
        return found[:MAX_SUGGESTIONS]

    if previous in COMPARISONS and field is not None and field.kind != FLAG:
        values = [_show(field, v) for v in index.values(field.name)]
        matching = [v for v in values if typed in v.lower() and len(v) <= 200]
        matching.sort(key=lambda v: not v.lower().startswith(typed))
        return make((quote(v), "in this capture", True) for v in matching)

    if previous in index.fields and index.fields[previous].kind != FLAG:
        kind = index.fields[previous].kind
        return make(
            (op, detail, False) for op, detail in _OPERATORS.items()
            if op.startswith(typed) and (kind == NUMBER or op not in "<>")
        )

    if before and previous not in ("and", "or", "not", "&&", "||", "!", "("):
        ends_value = len(before) > 2 and before[-2].key in COMPARISONS
        if ends_value or (previous in index.fields):
            return make(
                (word, detail, False) for word, detail in
                (("and", "both must match"), ("or", "either can match")) if word.startswith(typed)
            )
        return []

    if not typed and before == [] and text.strip():
        return []

    def rank(name: str) -> tuple:
        last = name.rsplit(".", 1)[-1]
        return (not index.fields[name].is_common, not name.startswith(typed),
                not last.startswith(typed), name.count("."), name)

    names = [
        n for n, f in index.fields.items()
        if (n.startswith(typed) if "." in typed else  # "ip." shouldn't offer "sip."
            typed in n or (len(typed) > 2 and typed in f.description.lower()))
    ]
    names.sort(key=rank if typed else lambda n: not index.fields[n].is_common)
    options = [
        (n, index.fields[n].description, index.fields[n].kind == FLAG) for n in names
    ]
    if len(typed) > 1:
        found = [
            (f"{name} == {quote(_show(index.fields[name], value))}", index.fields[name].description,
             True)
            for name in _LOOKUP_FIELDS for value in index.values(name)
            if typed in str(value).lower() and len(str(value)) <= 200
        ]
        # Values the user is clearly typing come before loosely related fields.
        direct = [o for o in options if o[0].startswith(typed)]
        options = direct + found[:5] + [o for o in options if o not in direct]
    return make(options)


def _show(field: Field, value) -> str:
    return f"0x{value:08x}" if field.name == "rtp.ssrc" else str(value)
