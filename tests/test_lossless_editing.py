"""Edits must not be lost, and anything not edited must stay untouched."""

import pytest
from scapy.layers.inet import IP, UDP
from scapy.layers.l2 import Ether
from scapy.packet import Raw
from scapy.utils import RawPcapReader, wrpcap

from packetbender.core.pcap_model import PcapModel
from packetbender.core.sip_message import SipMessage
from packetbender.gui.main_window import MainWindow

SDP = b"v=0\r\no=- 0 0 IN IP4 10.0.0.1\r\ns=-\r\n"
# Unusual but legal formatting ("Via:x", compact "l") that a re-serialize
# would normalize away.
SIP = (
    b"INVITE sip:bob@example.com SIP/2.0\r\nVia:SIP/2.0/UDP a\r\nCall-ID: abc\r\n"
    b"Content-Type: application/sdp\r\nl: %d\r\n\r\n" % len(SDP)
) + SDP
BINARY = b"\x01\r\n\xa0\r\x00\n\xff"
XML = b"<?xml version='1.0'?>\r\n<a>\r\n</a>"
PAYLOADS = [SIP, BINARY, XML, SDP]


def _pkt(payload):
    # A deliberately wrong checksum, as seen with checksum offloading.
    return (
        Ether(src="aa:aa:aa:aa:aa:aa", dst="bb:bb:bb:bb:bb:bb")
        / IP(src="10.0.0.1", dst="10.0.0.2")
        / UDP(sport=5060, dport=5060, chksum=0x1234)
        / Raw(load=payload)
    )


@pytest.fixture
def pcap(tmp_path):
    path = str(tmp_path / "in.pcap")
    wrpcap(path, [_pkt(p) for p in PAYLOADS])
    return path


@pytest.fixture
def window(app, pcap):
    w = MainWindow()
    w.open_file(pcap)
    return w


def _raw_packets(path):
    with RawPcapReader(path) as reader:
        return [data for data, _meta in reader]


def _payload(window, index):
    return bytes(window.model.records[index].packet[Raw].load)


# --- saving ---------------------------------------------------------------

def test_save_without_edits_is_byte_identical(pcap, tmp_path):
    out = str(tmp_path / "out.pcap")
    model = PcapModel()
    model.load(pcap)
    model.save(out)
    assert _raw_packets(out) == _raw_packets(pcap)


def test_save_only_changes_the_edited_packet(pcap, tmp_path):
    out = str(tmp_path / "out.pcap")
    model = PcapModel()
    model.load(pcap)
    model.records[0].sip.set("Call-ID", "new-id")
    model.save(out)
    before, after = _raw_packets(pcap), _raw_packets(out)
    assert b"Call-ID: new-id\r\n" in after[0]
    assert after[0].endswith(b"\r\n\r\n" + SDP)
    assert after[1:] == before[1:]


# --- SIP parsing ----------------------------------------------------------

def test_sip_body_keeps_its_line_endings():
    assert SipMessage.parse(SIP).body == SDP
    assert SipMessage.parse(b"BYE x SIP/2.0\nA: b\n\nx\ny\r\n").body == b"x\ny\r\n"


def test_compact_content_length_is_updated_not_duplicated():
    msg = SipMessage.parse(SIP)
    msg.body = b"12345"
    out = msg.serialize()
    assert b"\r\nl: 5\r\n" in out
    assert b"Content-Length" not in out


def test_content_length_is_added_when_missing():
    assert b"Content-Length: 0\r\n" in SipMessage.parse(b"BYE x SIP/2.0\r\n\r\n").serialize()


# --- GUI ------------------------------------------------------------------

def test_layer_edit_survives_switching_packets(window):
    window.packet_table.selectRow(0)
    assert not window.dirty
    window.editor.set_field("IP", "src", "9.9.9.9")
    window.packet_table.selectRow(2)

    assert window.model.records[0].packet[IP].src == "9.9.9.9"
    assert window.current_index == 2
    assert window.packet_table.selected_positions() == [2]
    assert not window.dirty


def test_applied_layer_edit_can_be_reverted(window):
    window.packet_table.selectRow(0)
    for src in ("9.9.9.9", "10.0.0.1"):
        window.editor.set_field("IP", "src", src)
        window._apply_pending()
        assert window.model.records[0].packet[IP].src == src


@pytest.mark.parametrize("index", range(len(PAYLOADS)))
def test_layer_edit_leaves_payload_bytes_alone(window, index):
    window.packet_table.selectRow(index)
    window.editor.set_field("IP", "ttl", "5")
    window._apply_pending()
    assert window.model.records[index].packet[IP].ttl == 5
    assert _payload(window, index) == PAYLOADS[index]


def test_editing_sip_body_text_keeps_crlf(window):
    window.packet_table.selectRow(0)
    edit = window.editor.body_edit
    edit.setPlainText(edit.toPlainText().replace("10.0.0.1", "7.7.7.7"))
    window._apply_pending()
    expected = SDP.replace(b"10.0.0.1", b"7.7.7.7")
    assert _payload(window, 0).endswith(b"l: %d\r\n\r\n" % len(expected) + expected)


@pytest.mark.parametrize("tab", ["sip_sdp_tab", "body_tab", "layers_tab"])
def test_sdp_table_edit_applies_whichever_tab_is_open(window, tab):
    editor = window.editor
    window.packet_table.selectRow(0)
    editor.sip_sdp_table.item(2, 1).setText("call")
    editor.tabs.setCurrentWidget(getattr(editor, tab))
    window._apply_pending()
    assert _payload(window, 0).endswith(b"\r\n\r\n" + SDP.replace(b"s=-", b"s=call"))
    assert editor.tabs.currentWidget() is getattr(editor, tab)


@pytest.mark.parametrize("field, text", [
    ("ttl", "not a number"), ("ttl", "300"), ("src", "10.0.0."), ("version", "99"),
])
def test_invalid_edit_stays_put_and_changes_nothing(window, field, text):
    window.packet_table.selectRow(0)
    window.editor.set_field("IP", field, text)
    window.packet_table.selectRow(1)

    assert window.current_index == 0
    assert window.packet_table.selected_positions() == [0]
    assert field in window.apply_bar.error.text()
    assert not window.apply_bar.apply_btn.isEnabled()
    assert not window.model.records[0].is_modified()

    window._discard_pending()
    window.packet_table.selectRow(1)
    assert window.current_index == 1
