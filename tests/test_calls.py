"""Finding calls and RTP streams, and comparing them with the capture."""

import copy

import pytest
from scapy.layers.inet import IP, UDP
from scapy.layers.l2 import Ether
from scapy.packet import Raw
from scapy.utils import wrpcap

from packetbender.core.calls import (
    analyse,
    call_steps,
    pair_calls,
    pair_streams,
    stream_changes,
    summarize,
)
from packetbender.core.pcap_model import PcapModel
from packetbender.core.rtp_message import RtpHeader

A, B, MEDIA = "10.0.0.1", "10.0.0.2", "10.0.0.3"


def udp(src, sport, dst, dport, payload, time):
    packet = (Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(src=src, dst=dst)
              / UDP(sport=sport, dport=dport) / Raw(payload))
    packet.time = 1_700_000_000 + time
    return packet


def sdp(host, port, codec="0"):
    return (f"v=0\r\nc=IN IP4 {host}\r\nm=audio {port} RTP/AVP {codec} 96\r\n"
            "a=rtpmap:96 AMR-WB/16000\r\n")


def sip(line, call="call-1", method="INVITE", body=""):
    kind = "Content-Type: application/sdp\r\n" if body else ""
    return (f"{line}\r\nFrom: \"Alice\" <sip:alice@x>;tag=1\r\nTo: <sip:bob@y>\r\n"
            f"Call-ID: {call}\r\nCSeq: 1 {method}\r\n{kind}"
            f"Content-Length: {len(body)}\r\n\r\n{body}").encode()


def rtp(seq, payload_type=0, ssrc=7, audio=b"\xff" * 160, **fields):
    header = RtpHeader(sequence=seq % 65536, timestamp=(seq * 160) % 2**32, ssrc=ssrc,
                       payload_type=payload_type, **fields)
    return bytes(header) + audio


def call_packets(rtp_count=20, first=65530, payload_type=0):
    packets = [
        udp(A, 5060, B, 5060, sip("INVITE sip:bob@y SIP/2.0", body=sdp(A, 4000)), 0),
        udp(B, 5060, A, 5060, sip("SIP/2.0 180 Ringing"), 0.1),
        udp(B, 5060, A, 5060, sip("SIP/2.0 200 OK", body=sdp(MEDIA, 6000)), 1),
    ]
    for i in range(rtp_count):
        packets.append(udp(A, 4000, MEDIA, 6000, rtp(first + i, payload_type), 1 + i * 0.02))
    packets += [
        udp(A, 5060, B, 5060, sip("BYE sip:bob@y SIP/2.0", method="BYE"), 5),
        udp(B, 5060, A, 5060, sip("SIP/2.0 200 OK", method="BYE"), 5.1),
    ]
    return packets


def load(tmp_path, packets):
    path = str(tmp_path / "in.pcap")
    wrpcap(path, packets)
    model = PcapModel()
    model.load(path)
    return model.records


@pytest.fixture
def records(tmp_path):
    return load(tmp_path, call_packets())


def _change(records, positions, change):
    after = list(records)
    for p in positions:
        after[p] = copy.deepcopy(records[p])
        change(after[p])
        after[p].apply_edits()
    return after


def test_a_call_and_its_stream(records):
    found = analyse(records)
    call, = found.calls
    stream, = found.streams
    assert (call.caller, call.callee, call.status, len(call.positions)) == (
        "Alice", "bob", "Ended", 5)
    assert call.answered - call.start == pytest.approx(1)
    assert call.duration == pytest.approx(4.1)
    assert call.streams == [stream] and stream.call_id == "call-1"
    assert (stream.codec_names, stream.lost, stream.duplicates) == ("PCMU", 0, 0)  # wraps
    assert stream.jitter == pytest.approx(0, abs=1e-6)
    assert found.around(5) == ("stream", list(range(3, 23)))
    assert found.around(0) == ("call", list(range(25)))
    assert found.around(None) == ("", [])


@pytest.mark.parametrize("messages, status", [
    ([], "No answer"),
    ([("SIP/2.0 180 Ringing", "INVITE")], "Ringing"),
    ([("SIP/2.0 486 Busy Here", "INVITE")], "486 Busy Here"),
    ([("SIP/2.0 200 OK", "INVITE")], "Answered"),
    ([("CANCEL sip:b SIP/2.0", "CANCEL"), ("SIP/2.0 487 Terminated", "INVITE")], "Cancelled"),
])
def test_call_status(tmp_path, messages, status):
    packets = [udp(A, 1, B, 2, sip("INVITE sip:b SIP/2.0"), 0)]
    packets += [udp(B, 2, A, 1, sip(line, method=method), i + 1)
                for i, (line, method) in enumerate(messages)]
    assert analyse(load(tmp_path, packets)).calls[0].status == status


def test_loss_order_and_repeats(tmp_path):
    order = [10, 11, 14, 13, 13, 16]  # 12 and 15 never arrive
    stream, = analyse(load(tmp_path, [
        udp(A, 1, B, 2, rtp(n), i * 0.02) for i, n in enumerate(order)
    ])).streams
    assert (stream.lost, stream.out_of_order, stream.duplicates) == (2, 1, 1)
    assert stream.loss_percent == pytest.approx(100 * 2 / 7)


def test_rtcp_and_lone_packets_are_not_streams(tmp_path):
    rtcp = [udp(A, 1, B, 3, rtp(i, 72, marker=1), i) for i in range(3)]
    assert analyse(load(tmp_path, [*rtcp, udp(A, 9, B, 9, rtp(1), 5)])).streams == []


def test_unchanged_call_has_no_differences(records):
    before, after = analyse(records), analyse(list(records))
    steps = call_steps(before, after, *pair_calls(before, after))
    assert [s.state for s in steps] == [""] * 6
    assert summarize(steps) == []


def test_edits_deletions_and_copies_are_matched_up(records):
    def rename(record):
        record.sip.set("Call-ID", "new")
        record.packet[IP].src = "9.9.9.9"
    after = _change(records, [0, 1, 2, 23, 24], rename)
    after.insert(1, copy.deepcopy(after[0]))  # a copy of the INVITE
    del after[2]  # the 180
    before, now = analyse(records), analyse(after)
    pair, = pair_calls(before, now)  # the same call, though its ID changed
    steps = call_steps(before, now, pair)
    assert [s.state for s in steps] == [
        "changed", "added", "removed", "changed", "", "changed", "changed"]
    found = [(d.label, d.text, d.count) for d in summarize(steps)]
    assert ("Call-ID", "call-1 → new", 4) in found
    assert ("Messages", "deleted", 1) in found and ("Messages", "added", 1) in found


def test_stream_differences(records):
    def edit(record):
        record.rtp.ssrc = 9
        record.rtp.sequence = (record.rtp.sequence + 100) % 65536
        record.rtp_media = b"\x00" * 160
        record.packet[UDP].dport = 6002
    after = _change(records, range(3, 23), edit)
    del after[10]
    before, now = analyse(records), analyse(after)
    pair, = pair_streams(before.streams, now.streams)
    found = {(d.label, d.text): d.count for d in stream_changes(before, now, pair)}
    assert found == {
        ("Destination", "10.0.0.3:6000 → 10.0.0.3:6002"): 19,
        ("SSRC", "0x00000007 → 0x00000009"): 19,
        ("Sequence numbers", "moved by +100"): 19,
        ("Audio", "replaced"): 19,
        ("Packets", "removed"): 1,
    }
