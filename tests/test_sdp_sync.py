"""SDP following an edited RTP stream."""

from packetbender.core.calls import analyse
from packetbender.core.rtp_tools import StreamEdit, apply
from packetbender.core.sdp_sync import apply_sdp, plan_sdp
from tests.test_calls import A, B, MEDIA, call_packets, load, rtp, sdp, sip, udp

AUDIO = f"""v=0
o=- 1 1 IN IP4 {MEDIA}
c=IN IP4 {MEDIA}
t=0 0
m=audio 6000 RTP/AVP 0 8 101
a=rtcp:6001 IN IP4 {MEDIA}
a=candidate:1 1 UDP 2130706431 {MEDIA} 6000 typ host
a=candidate:1 2 UDP 2130706430 {MEDIA} 6001 typ host
a=rtpmap:0 PCMU/8000
a=fmtp:0 mode=x
a=rtpmap:101 telephone-event/8000
a=extra:
a=sendrecv
""".replace("\n", "\r\n")
VIDEO = "m=video 7000 RTP/AVP 97\r\na=rtpmap:97 H264/90000\r\n"


def _body(tmp_path, answer, edit, payload_type=0):
    """The SDP of the 200 OK after a stream edit."""
    packets = call_packets(payload_type=payload_type)
    packets[2] = udp(B, 5060, A, 5060, sip("SIP/2.0 200 OK", body=answer), 1)
    records = load(tmp_path, packets)
    found = analyse(records)
    stream, = found.streams
    bodies = plan_sdp(records, found.calls[0], stream, edit)
    return bodies.get(2, records[2].sip.body).decode()


def test_moving_the_receiver(tmp_path):
    edit = StreamEdit(from_type=0, dst="10.9.9.9", dport=8000)
    assert _body(tmp_path, AUDIO, edit) == (
        AUDIO.replace(f"c=IN IP4 {MEDIA}", "c=IN IP4 10.9.9.9").replace("audio 6000", "audio 8000")
        .replace(f"rtcp:6001 IN IP4 {MEDIA}", "rtcp:8001 IN IP4 10.9.9.9")
        .replace(f"{MEDIA} 6000", "10.9.9.9 8000").replace(f"{MEDIA} 6001", "10.9.9.9 8001")
    )  # the o= line identifies the session, and stays


def test_an_address_shared_with_other_media_stays(tmp_path):
    edit = StreamEdit(from_type=0, dst="10.9.9.9")
    body = _body(tmp_path, AUDIO + VIDEO, edit)
    assert f"t=0 0\r\nm=audio 6000 RTP/AVP 0 8 101\r\nc=IN IP4 10.9.9.9\r\na=rtcp" in body
    assert f"\r\nc=IN IP4 {MEDIA}\r\nt=0 0" in body and body.endswith(VIDEO)
    # Media that was turned down doesn't use it.
    body = _body(tmp_path, AUDIO + VIDEO.replace("7000", "0"), edit)
    assert body.count("c=") == 1 and "c=IN IP4 10.9.9.9" in body


def test_media_with_its_own_address(tmp_path):
    own = AUDIO.replace("a=rtcp:", f"c=IN IP4 {MEDIA}/127\r\na=rtcp:", 1).replace(
        f"c=IN IP4 {MEDIA}\r\nt", "c=IN IP4 1.1.1.1\r\nt")
    body = _body(tmp_path, own, StreamEdit(from_type=0, dst="10.9.9.9"))
    assert "c=IN IP4 10.9.9.9/127" in body and "c=IN IP4 1.1.1.1" in body


def test_payload_types(tmp_path):
    def change(answer=AUDIO, **edit):
        return _body(tmp_path, answer, StreamEdit(from_type=0, **edit))
    # The same codec under another number.
    body = change(payload_type=111)
    assert "RTP/AVP 111 8 101" in body
    assert "a=rtpmap:111 PCMU/8000\r\na=fmtp:111 mode=x\r\na=rtpmap:101" in body
    # One that's already offered is preferred instead.
    body = change(payload_type=8, convert_to="PCMA")
    assert "RTP/AVP 8 0 101" in body and "a=rtpmap:0 PCMU/8000" in body
    # Another codec, without the settings of the old one.
    body = change(AUDIO.replace("0 8 101", "0 101"), payload_type=8, convert_to="PCMA")
    assert "RTP/AVP 8 101" in body and "a=rtpmap:8 PCMA/8000\r\na=rtpmap:101" in body
    # A fixed number doesn't need explaining, but others do.
    plain = f"v=0\r\nc=IN IP4 {MEDIA}\r\nm=audio 6000 RTP/AVP 0"
    assert change(plain, payload_type=96) == plain[:-1] + "96\r\na=rtpmap:96 PCMU/8000\r\n"


def test_multipart_bodies(tmp_path):
    body = f"--x\r\nContent-Type: application/sdp\r\n\r\n{AUDIO}\r\n--x\r\n\r\nm=not sdp\r\n--x--\r\n"
    edited = _body(tmp_path, body, StreamEdit(from_type=0, dport=8000))
    assert "m=audio 8000" in edited and edited.endswith("\r\n\r\n--x\r\n\r\nm=not sdp\r\n--x--\r\n")


def test_both_sides_follow_unless_the_way_back_differs(tmp_path):
    packets = call_packets()
    back = [udp(MEDIA, 6000, A, 4000, rtp(i, ssrc=9), 1 + i / 50) for i in range(5)]
    edit = StreamEdit(from_type=0, payload_type=100, src="10.9.9.9", sport=4400)

    def plan(records):
        found = analyse(records)
        stream = next(s for s in found.streams if s.ssrc == 7)
        return records, stream, plan_sdp(records, found.calls[0], stream, edit)

    records, stream, bodies = plan(load(tmp_path, packets))
    assert set(bodies) == {0, 2}
    assert b"c=IN IP4 10.9.9.9\r\nm=audio 4400 RTP/AVP 100 96" in bodies[0]
    assert b"m=audio 6000 RTP/AVP 100 96" in bodies[2]

    # The edited stream still belongs to the call afterwards.
    after = apply_sdp(apply(records, stream, edit)[0], bodies)
    call, = analyse(after).calls
    assert call.streams[0].src == "10.9.9.9" and call.streams[0].codec(100) == "PCMU/8000"
    assert not records[0].differs and after[0].differs
    assert after[0].sip.get("Content-Length") == str(len(after[0].sip.body))

    _records, _stream, bodies = plan(load(tmp_path, packets[:3] + back + packets[3:]))
    assert b"m=audio 4400 RTP/AVP 0 96" in bodies[0]  # still receives type 0


def test_nothing_to_do(tmp_path):
    records = load(tmp_path, call_packets())
    found = analyse(records)
    stream, = found.streams
    for edit in (StreamEdit(from_type=0, ssrc=5), StreamEdit(from_type=0, payload_type=0)):
        assert plan_sdp(records, found.calls[0], stream, edit) == {}
    edit = StreamEdit(from_type=0, dport=1)
    assert plan_sdp(records, None, stream, edit) == {}
    assert sdp(MEDIA, 6000).encode() == records[2].sip.body
