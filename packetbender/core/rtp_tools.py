"""Edits to a whole RTP stream: identity, numbering, addresses and audio.

``StreamEdit`` says what to do. ``plan`` works out every packet's new header
values without touching any packet, which is quick enough to preview while
typing, and ``apply`` carries it out on copies.
"""

from __future__ import annotations

import copy
import ipaddress
import wave
from array import array
from dataclasses import dataclass

from .calls import RtpPacket, RtpStream

PCMU, PCMA = "PCMU", "PCMA"
SAMPLE_RATE = 8000  # of both


@dataclass(frozen=True)
class StreamEdit:
    """None leaves something as it is."""
    ssrc: int | None = None
    from_type: int | None = None  # which packets the payload type and audio edits apply to
    payload_type: int | None = None
    convert_to: str | None = None  # PCMU or PCMA: re-encode the audio
    sequence_start: int | None = None
    close_gaps: bool = False
    timestamp_start: int | None = None
    src: str | None = None
    sport: int | None = None
    dst: str | None = None
    dport: int | None = None
    samples: array | None = None  # new audio for a G.711 stream; empty is silence
    copy_from: tuple = ()  # media of another stream's packets
    repeat: bool = False

    @property
    def is_empty(self) -> bool:
        return self == StreamEdit(from_type=self.from_type, repeat=self.repeat)


def g711_name(stream: RtpStream, payload_type: int) -> str | None:
    name = stream.codec(payload_type).split("/")[0].upper()
    return name if name in (PCMU, PCMA) else None


def check_address(text: str, current: str) -> str:
    """A valid address of the same kind as the current one."""
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        raise ValueError(f"“{text}” isn't an IP address") from None
    if address.version != ipaddress.ip_address(current).version:
        raise ValueError(f"“{text}” isn't an IPv{ipaddress.ip_address(current).version} address")
    return str(address)


# ----------------------------------------------------------------------
# G.711
# ----------------------------------------------------------------------
def _decode_ulaw(byte: int) -> int:
    byte = ~byte & 0xFF
    value = (((byte & 0x0F) << 3) + 0x84 << ((byte & 0x70) >> 4)) - 0x84
    return -value if byte & 0x80 else value


def _decode_alaw(byte: int) -> int:
    byte ^= 0x55
    exponent = (byte & 0x70) >> 4
    value = ((byte & 0x0F) << 4) + 8
    if exponent:
        value = value + 0x100 << exponent - 1
    return value if byte & 0x80 else -value


_DECODED = {
    PCMU: [_decode_ulaw(b) for b in range(256)],
    PCMA: [_decode_alaw(b) for b in range(256)],
}
_encoders: dict[str, bytes] = {}


def _encoder(codec: str) -> bytes:
    """The closest code for every 16-bit sample, in steps of 4."""
    if codec not in _encoders:
        levels = sorted((value, code) for code, value in enumerate(_DECODED[codec]))
        table, i = bytearray(), 0
        for sample in range(-32768, 32768, 4):
            while i + 1 < len(levels) and (
                abs(levels[i + 1][0] - sample) <= abs(levels[i][0] - sample)
            ):
                i += 1
            table.append(levels[i][1])
        _encoders[codec] = bytes(table)
    return _encoders[codec]


def encode(samples, codec: str) -> bytes:
    table = _encoder(codec)
    return bytes(table[(s + 32768) >> 2] for s in samples)


def convert(data: bytes, source: str, target: str) -> bytes:
    if source == target:
        return data
    table = _encoder(target)
    return data.translate(bytes(table[(s + 32768) >> 2] for s in _DECODED[source]))


def read_wav(path: str) -> array:
    """A WAV file as 16-bit mono samples at 8 kHz."""
    try:
        with wave.open(path, "rb") as f:
            channels, width, rate = f.getnchannels(), f.getsampwidth(), f.getframerate()
            data = f.readframes(f.getnframes())
    except (wave.Error, EOFError) as exc:
        raise ValueError(f"This isn't an uncompressed WAV file ({exc})") from None
    if width == 1:
        samples = array("h", ((b - 128) << 8 for b in data))
    else:
        # The top two bytes of each little-endian sample.
        size = len(data) - len(data) % width
        top = bytearray(size // width * 2)
        top[0::2], top[1::2] = data[width - 2:size:width], data[width - 1:size:width]
        samples = array("h", (
            int.from_bytes(top[i:i + 2], "little", signed=True) for i in range(0, len(top), 2)
        ))
    if channels > 1:
        samples = array("h", (
            sum(samples[i:i + channels]) // channels
            for i in range(0, len(samples) - channels + 1, channels)
        ))
    if not samples:
        raise ValueError("This WAV file has no audio in it")
    if rate == SAMPLE_RATE:
        return samples
    step = rate / SAMPLE_RATE
    last = len(samples) - 1
    result = array("h")
    for n in range(int(len(samples) / step)):
        # Averaging over the step keeps high notes from folding into low ones.
        start = n * step
        if step > 1:
            chunk = samples[int(start):max(int(start + step), int(start) + 1)]
            result.append(sum(chunk) // len(chunk))
        else:
            i = int(start)
            a, b = samples[i], samples[min(i + 1, last)]
            result.append(int(a + (b - a) * (start - i)))
    return result


# ----------------------------------------------------------------------
# Editing a stream
# ----------------------------------------------------------------------
def _audio_range(record) -> tuple[int, int]:
    """Where the audio is in ``rtp_media``, which also holds the CSRC list,
    any header extension, and padding."""
    rtp, media = record.rtp, record.rtp_media
    start, end = 4 * rtp.csrc_count, len(media)
    if rtp.extension and len(media) >= start + 4:
        start += 4 + 4 * int.from_bytes(media[start + 2:start + 4], "big")
    if rtp.padding and media:
        end -= media[-1]
    return (start, end) if start <= end else (len(media), len(media))


def media_of(records: list, stream: RtpStream, payload_type: int) -> tuple:
    """The audio of each packet of a stream, to copy into another."""
    result = []
    for packet in stream.packets:
        if packet.payload_type == payload_type:
            record = records[packet.position]
            start, end = _audio_range(record)
            result.append(record.rtp_media[start:end])
    return tuple(result)


def plan(stream: RtpStream, edit: StreamEdit) -> list[RtpPacket]:
    """Each packet with its new header values."""
    numbers = stream.extended
    first = numbers[0]
    if edit.close_gaps:
        rank = {n: i for i, n in enumerate(sorted(set(numbers)))}
        low = min(numbers)
        numbers = [low + rank[n] for n in numbers]
        first = numbers[0]
    move = 0 if edit.sequence_start is None else edit.sequence_start - first
    ticks = 0 if edit.timestamp_start is None else (
        edit.timestamp_start - stream.packets[0].timestamp)
    result = []
    for number, packet in zip(numbers, stream.packets):
        is_type = packet.payload_type == edit.from_type
        result.append(packet._replace(
            sequence=(number + move) & 0xFFFF,
            timestamp=(packet.timestamp + ticks) & 0xFFFFFFFF,
            ssrc=packet.ssrc if edit.ssrc is None else edit.ssrc,
            payload_type=edit.payload_type if is_type and edit.payload_type is not None
            else packet.payload_type,
        ))
    return result


def _new_audio(record, packet, stream, edit, nth: int, first_timestamp: int) -> bytes | None:
    """This packet's new audio, or None to keep it."""
    start, end = _audio_range(record)
    codec = g711_name(stream, packet.payload_type)
    target = edit.convert_to or codec
    if edit.copy_from:
        if nth < len(edit.copy_from) or edit.repeat:
            return edit.copy_from[nth % len(edit.copy_from)]
        return None
    if edit.samples is not None and codec:
        # Placed by timestamp, so pauses in the stream stay pauses.
        size, samples = end - start, edit.samples
        at = (packet.timestamp - first_timestamp) & 0xFFFFFFFF
        if samples and edit.repeat:
            part = [samples[(at + i) % len(samples)] for i in range(size)]
        else:
            part = list(samples[at:at + size])
        return encode(part + [0] * (size - len(part)), target)
    if edit.convert_to and codec:
        return convert(record.rtp_media[start:end], codec, edit.convert_to)
    return None


def apply(records: list, stream: RtpStream, edit: StreamEdit, progress=None) -> tuple[list, int]:
    """A new list of records with the stream edited, and how many packets
    changed."""
    result = list(records)
    planned = plan(stream, edit)
    typed = [p for p in stream.packets if p.payload_type == edit.from_type]
    first_timestamp = typed[0].timestamp if typed else 0
    changed = nth = 0
    for done, (old, new) in enumerate(zip(stream.packets, planned), 1):
        record = copy.deepcopy(records[old.position])
        if old.payload_type == edit.from_type:
            audio = _new_audio(record, old, stream, edit, nth, first_timestamp)
            nth += 1
            if audio is not None:
                start, end = _audio_range(record)
                record.rtp_media = record.rtp_media[:start] + audio + record.rtp_media[end:]
        for name in ("sequence", "timestamp", "ssrc", "payload_type"):
            if getattr(record.rtp, name) != getattr(new, name):
                setattr(record.rtp, name, getattr(new, name))
        ends = {name: value for name in ("src", "sport", "dst", "dport")
                if (value := getattr(edit, name)) is not None
                and value != getattr(record.head, name)}
        if ends and not record.set_header(**ends):
            udp = record.packet["UDP"]
            for name, value in ends.items():
                setattr(udp if name.endswith("port") else udp.underlayer, name, value)
        if record.is_modified() or records[old.position].is_modified():
            record.apply_edits()
            if record.encode() != records[old.position].encode():
                record.release()
                result[old.position] = record
                changed += 1
        if progress is not None and done % 100 == 0:
            progress(done)
    return result, changed
