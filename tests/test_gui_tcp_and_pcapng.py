"""Editing TCP connections and saving pcapng files through the window."""

from PyQt6.QtWidgets import QFileDialog
from scapy.layers.inet import TCP
from scapy.utils import wrpcapng

from packetbender.core.pcap_model import PcapModel
from packetbender.gui.main_window import MainWindow
from tests.test_tcp_stream import Talk, _sip


def _window(app, tmp_path):
    message = _sip()
    talk = Talk().send("A", message[:60]).send("A", message[60:]).send("A", _sip("b"))
    path = str(tmp_path / "in.pcapng")
    wrpcapng(path, talk.packets)
    window = MainWindow()
    window.open_file(path)
    return window


def test_editing_a_split_message(app, tmp_path):
    window = _window(app, tmp_path)
    before = window.model.records
    assert [window.packet_table.source.summary(p)["proto"] for p in range(3)] == [
        "SIP/SDP", "SIP", "SIP/SDP"]

    window._open_editor(1)  # a later part leads to where the message starts
    assert window.editor.tabs.tabText(1) == "SIP"
    window.editor.message_start_requested.emit()
    assert window.current_index == 0

    window.editor.header_table.item(0, 1).setText("a-much-longer-id")
    assert window._apply_pending()
    seqs = [r.packet[TCP].seq for r in window.model.records]
    old = [r.packet[TCP].seq for r in before]
    assert [a - b for a, b in zip(seqs, old)] == [0, 15, 15]
    assert "TCP numbering was updated in 2 packets" in window.status.currentMessage()

    window.packet_table.selectRow(1)
    window._revert_selected()  # any part reverts the whole message
    assert [r.is_modified() for r in window.model.records] == [False] * 3, [(r.packet.summary(), r.encode(), r.captured) for r in window.model.records] + [window.status.currentMessage()]
    window.undo()
    window.undo()
    assert window.model.records is before


def test_pcapng_is_saved_as_pcapng(app, tmp_path, monkeypatch):
    window = _window(app, tmp_path)
    asked = []

    def choose(_parent, _title, suggested, filters):
        asked.append((suggested, filters))
        return str(tmp_path / "out"), filters.split(";;")[0]
    monkeypatch.setattr(QFileDialog, "getSaveFileName", choose)
    assert window._save_as()
    assert asked[0][0].endswith("in_edited.pcapng")
    assert (tmp_path / "out.pcapng").read_bytes() == (tmp_path / "in.pcapng").read_bytes()
    model = PcapModel()
    model.load(str(tmp_path / "out.pcapng"))
    assert model.is_pcapng
