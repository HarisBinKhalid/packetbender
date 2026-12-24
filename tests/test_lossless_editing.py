"""Edits must not be lost, and anything not edited must stay untouched."""

import pytest
from PyQt6.QtWidgets import QApplication
from scapy.layers.inet import IP, UDP
from scapy.layers.l2 import Ether
from scapy.packet import Raw
from scapy.utils import RawPcapReader, wrpcap

from packetbender.core.bulk_edit import bulk_set_sip_header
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


@pytest.fixture(scope="module")
def app():
    return QApplication.instance() or QApplication([])


@pytest.fixture
def window(app, pcap):
    w = MainWindow()
    w.model.load(pcap)
    w._populate_packet_table()
    return w


def _raw_packets(path):
    with RawPcapReader(path) as reader:
        return [data for data, _meta in reader]


def _layer_item(window, layer, name, col=2):
    row = next(
        i for i, r in enumerate(window.layer_rows)
        if (r.layer_name, r.field_name) == (layer, name)
    )
    return window.layer_table.item(row, col)


def _payload(window, index):
    return bytes(window.model.records[index].packet[Raw].load)


def _selected_rows(window):
    return [r.row() for r in window.packet_table.selectionModel().selectedRows()]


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
    bulk_set_sip_header(model.records, "Call-ID", "", "new-id")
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
    _layer_item(window, "IP", "src").setText("9.9.9.9")
    window.packet_table.selectRow(2)

    assert window.model.records[0].packet[IP].src == "9.9.9.9"
    assert window.current_index == 2
    assert _selected_rows(window) == [2]
    assert not window.dirty


def test_applied_layer_edit_can_be_reverted(window):
    window.packet_table.selectRow(0)
    for src in ("9.9.9.9", "10.0.0.1"):
        _layer_item(window, "IP", "src").setText(src)
        window._apply_editor_to_record()
        assert window.model.records[0].packet[IP].src == src


@pytest.mark.parametrize("index", range(len(PAYLOADS)))
def test_layer_edit_leaves_payload_bytes_alone(window, index):
    window.packet_table.selectRow(index)
    _layer_item(window, "IP", "ttl").setText("5")
    window._apply_editor_to_record()
    assert window.model.records[index].packet[IP].ttl == 5
    assert _payload(window, index) == PAYLOADS[index]


def test_editing_sip_body_text_keeps_crlf(window):
    window.packet_table.selectRow(0)
    window.body_edit.setPlainText(window.body_edit.toPlainText().replace("10.0.0.1", "7.7.7.7"))
    window._apply_editor_to_record()
    expected = SDP.replace(b"10.0.0.1", b"7.7.7.7")
    assert _payload(window, 0).endswith(b"l: %d\r\n\r\n" % len(expected) + expected)


def test_editing_sip_sdp_table_keeps_crlf_and_open_tab(window):
    window.packet_table.selectRow(0)
    window.tabs.setCurrentWidget(window.sip_tab)
    window.sip_body_tabs.setCurrentWidget(window.sip_sdp_tab)
    window.sip_sdp_table.item(2, 1).setText("call")
    window._apply_editor_to_record()
    assert _payload(window, 0).endswith(b"\r\n\r\n" + SDP.replace(b"s=-", b"s=call"))
    assert window.tabs.currentWidget() is window.sip_tab
    assert window.sip_body_tabs.currentWidget() is window.sip_sdp_tab


def test_bulk_edit_is_not_undone_by_a_stale_editor(window, monkeypatch):
    from PyQt6.QtWidgets import QDialog, QMessageBox

    from packetbender.gui import main_window as mw

    def fake_exec(dialog):
        dialog.header_name_edit.setText("Call-ID")
        dialog.header_new_value_edit.setText("bulk-id")
        return QDialog.DialogCode.Accepted

    monkeypatch.setattr(mw.BulkEditDialog, "exec", fake_exec)
    monkeypatch.setattr(QMessageBox, "information", lambda *a, **k: None)
    window.packet_table.selectRow(0)
    window._open_bulk_edit_dialog()
    window._apply_editor_to_record()
    assert window.model.records[0].sip.get("Call-ID") == "bulk-id"


def test_invalid_edit_is_rejected_without_changing_the_packet(window, monkeypatch, pcap, tmp_path):
    from PyQt6.QtWidgets import QMessageBox

    warnings = []
    monkeypatch.setattr(QMessageBox, "warning", lambda *a, **k: warnings.append(a))
    window.packet_table.selectRow(0)
    _layer_item(window, "IP", "ttl").setText("not a number")
    window.packet_table.selectRow(1)

    assert len(warnings) == 1
    assert window.current_index == 1
    assert _selected_rows(window) == [1]
    out = str(tmp_path / "out.pcap")
    window.model.save(out)
    assert _raw_packets(out) == _raw_packets(pcap)
