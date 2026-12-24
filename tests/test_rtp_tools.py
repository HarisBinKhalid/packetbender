"""Editing whole RTP streams."""

import math
import wave
from array import array

import pytest
from scapy.layers.inet import IP, UDP
from scapy.layers.l2 import Ether

from packetbender.core.calls import analyse
from packetbender.core.rtp_tools import (
    PCMA,
    PCMU,
    StreamEdit,
    apply,
    check_address,
    convert,
    encode,
    media_of,
    plan,
    read_wav,
)
from tests.test_calls import A, B, load, rtp, udp


def _stream(tmp_path, packets):
    records = load(tmp_path, packets)
    return records, analyse(records).streams[0]


def _packets(numbers, **kwargs):
    return [udp(A, 1, B, 2, rtp(n, **kwargs), i * 0.02) for i, n in enumerate(numbers)]


def test_identity_numbering_and_addresses(tmp_path):
    records, stream = _stream(tmp_path, _packets([65534, 65535, 0 + 65536, 65538]))
    edit = StreamEdit(ssrc=5, sequence_start=65535, timestamp_start=2**32 - 160,
                      src="1.1.1.1", sport=10, dst="2.2.2.2", dport=20)
    after, changed = apply(records, stream, edit)
    assert changed == 4
    assert [r.rtp.sequence for r in after] == [65535, 0, 1, 3]  # the gap stays
    assert [r.rtp.timestamp for r in after] == [2**32 - 160, 0, 160, 480]
    assert {r.rtp.ssrc for r in after} == {5}
    for record in after:
        # What's saved holds the same values, with valid lengths and checksums.
        packet = Ether(record.encode())
        assert (packet[IP].src, packet[UDP].sport) == ("1.1.1.1", 10)
        assert (packet[IP].dst, packet[UDP].dport) == ("2.2.2.2", 20)
        checksum = packet[UDP].chksum
        del packet[UDP].chksum
        assert Ether(bytes(packet))[UDP].chksum == checksum
    assert not any(r.is_modified() for r in records)


def test_closing_gaps_keeps_order_and_repeats(tmp_path):
    _records, stream = _stream(tmp_path, _packets([10, 14, 13, 13, 20]))
    numbers = [p.sequence for p in plan(stream, StreamEdit(close_gaps=True, sequence_start=0))]
    assert numbers == [0, 2, 1, 1, 3]


def test_payload_type_applies_to_one_type_only(tmp_path):
    packets = _packets([1, 2]) + [udp(A, 1, B, 2, rtp(3, 101), 1)]
    records, stream = _stream(tmp_path, packets)
    after, changed = apply(records, stream, StreamEdit(from_type=0, payload_type=96))
    assert [r.rtp.payload_type for r in after] == [96, 96, 101] and changed == 2
    assert after[2] is records[2]


def test_nothing_to_change(tmp_path):
    records, stream = _stream(tmp_path, _packets([1, 2]))
    after, changed = apply(records, stream, StreamEdit(ssrc=7))
    assert changed == 0 and after == records
    assert StreamEdit(from_type=0, repeat=True).is_empty
    assert not StreamEdit(samples=array("h")).is_empty


def test_known_g711_values():
    assert encode([0, 32124, -32124], PCMU) == b"\xff\x80\x00"
    assert encode([8, 32256, -32256], PCMA) == b"\xd5\xaa\x2a"
    assert convert(b"\xff\x80\x00", PCMU, PCMA) == b"\xd5\xaa\x2a"


@pytest.mark.parametrize("codec", [PCMU, PCMA])
def test_converting_and_back_is_close(codec):
    other = PCMA if codec == PCMU else PCMU
    tone = [int(12000 * math.sin(i / 5)) for i in range(400)]
    data = encode(tone, codec)
    assert encode(tone, codec) == convert(data, codec, codec)
    back = convert(convert(data, codec, other), other, codec)
    assert sum(a != b for a, b in zip(back, data)) < len(data) / 3


def _wav(path, samples, rate=8000, channels=1, width=2):
    with wave.open(str(path), "wb") as f:
        f.setnchannels(channels)
        f.setsampwidth(width)
        f.setframerate(rate)
        f.writeframes(b"".join(
            (s + 128).to_bytes(1, "little") if width == 1
            else s.to_bytes(width, "little", signed=True) for s in samples))
    return str(path)


def test_wav_formats(tmp_path):
    path = tmp_path / "a.wav"
    assert list(read_wav(_wav(path, [1, -2, 3]))) == [1, -2, 3]
    assert list(read_wav(_wav(path, [1, 3, -5, -7], channels=2))) == [2, -6]
    assert list(read_wav(_wav(path, [0, 1, -128], width=1))) == [0, 256, -32768]
    assert list(read_wav(_wav(path, [256 * 5, -256], width=3))) == [5, -1]
    assert list(read_wav(_wav(path, [10, 20, 30, 50], rate=16000))) == [15, 40]
    assert len(read_wav(_wav(path, [0] * 4000, rate=4000))) == 8000
    assert len(read_wav(_wav(path, [0] * 44100, rate=44100))) == 8000
    path.write_bytes(b"not a wav file")
    with pytest.raises(ValueError):
        read_wav(str(path))


def test_new_audio_follows_timestamps(tmp_path):
    # A pause of one packet: that part of the new audio isn't heard.
    records, stream = _stream(tmp_path, _packets([1, 2, 4]))
    samples = array("h", [1000] * 160 + [2000] * 160 + [3000] * 160 + [4000] * 80)
    after, _ = apply(records, stream, StreamEdit(from_type=0, samples=samples))
    first, second, silence = (encode([n], PCMU) for n in (1000, 2000, 0))
    end = encode([4000], PCMU)
    assert [r.rtp_media for r in after] == [
        first * 160, second * 160, end * 80 + silence * 80]
    after, _ = apply(records, stream, StreamEdit(from_type=0, samples=samples, repeat=True))
    assert after[2].rtp_media == end * 80 + first * 80
    quiet, _ = apply(after, analyse(after).streams[0], StreamEdit(from_type=0, samples=()))
    assert {r.rtp_media for r in quiet} == {silence * 160}


def test_audio_leaves_csrc_extension_and_padding_alone(tmp_path):
    before, tail = b"CSRC" + b"\xbe\xde\x00\x01exts", b"\x00\x00\x03"
    records, stream = _stream(tmp_path, _packets(
        [1, 2], audio=before + b"\x01" * 160 + tail, csrc_count=1, extension=1, padding=1))
    after, _ = apply(records, stream, StreamEdit(from_type=0, samples=()))
    assert after[0].rtp_media == before + b"\xff" * 160 + tail


def test_audio_from_another_stream(tmp_path):
    packets = _packets([1, 2, 3], payload_type=96) + _packets(
        [1, 2], payload_type=97, ssrc=8, audio=b"other")
    records = load(tmp_path, packets)
    ours, theirs = analyse(records).streams
    edit = StreamEdit(from_type=96, copy_from=media_of(records, theirs, 97))
    after, changed = apply(records, ours, edit)
    assert changed == 2 and [r.rtp_media[:5] for r in after[:2]] == [b"other"] * 2
    assert Ether(after[0].encode())[UDP].len == 8 + 12 + 5
    after, changed = apply(records, ours, StreamEdit(
        from_type=96, copy_from=edit.copy_from, repeat=True))
    assert changed == 3


def test_addresses_are_checked():
    assert check_address("1.2.3.4", "9.9.9.9") == "1.2.3.4"
    for bad in ("example.com", "::1", ""):
        with pytest.raises(ValueError):
            check_address(bad, "9.9.9.9")
