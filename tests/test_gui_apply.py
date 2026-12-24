"""Applying an edit from the packet editor to many packets, undo, and
packet-level actions."""

import pytest
from PyQt6.QtWidgets import QFileDialog, QMessageBox
from scapy.layers.inet import IP, UDP
from scapy.layers.l2 import Ether
from scapy.packet import Raw
from scapy.utils import rdpcap, wrpcap

from packetbender.gui.main_window import MainWindow


def _sip(method):
    return (f"{method} sip:bob@x SIP/2.0\r\nCall-ID: shared\r\nCSeq: 1 {method}\r\n"
            "Content-Length: 0\r\n\r\n").encode()


@pytest.fixture
def window(app, tmp_path):
    def pkt(src, dst, sport, payload):
        return (Ether(src="aa:aa:aa:aa:aa:aa", dst="bb:bb:bb:bb:bb:bb") / IP(src=src, dst=dst)
                / UDP(sport=sport, dport=5060) / Raw(load=payload))
    path = str(tmp_path / "in.pcap")
    wrpcap(path, [
        pkt("10.0.0.1", "10.0.0.2", 5060, _sip("INVITE")),
        pkt("10.0.0.2", "10.0.0.1", 5061, _sip("ACK")),
        pkt("10.0.0.1", "10.0.0.2", 5062, b"not sip"),
        pkt("10.0.0.9", "10.0.0.2", 5063, b"not sip"),
    ])
    w = MainWindow()
    w.open_file(path)
    w.packet_table.selectRow(0)
    return w


def _sources(window):
    return [r.packet[IP].src for r in window.model.records]


def _call_ids(window):
    return [r.sip.get("Call-ID") for r in window.model.records if r.has_sip]


def _edit_call_id(window, value):
    window.editor.header_table.item(0, 1).setText(value)


def _button(window):
    window._refresh_pending()
    return window.apply_bar.apply_btn.text()


def test_default_scope_is_this_packet(window):
    window.editor.set_field("IP", "src", "9.9.9.9")
    assert _button(window) == "Apply to 1 packet"
    assert window._apply_pending()
    assert _sources(window) == ["9.9.9.9", "10.0.0.2", "10.0.0.1", "10.0.0.9"]


def test_apply_to_all_with_live_count(window):
    window.editor.set_field("IP", "src", "9.9.9.9")
    window.apply_bar.set_scope("all")
    assert _button(window) == "Apply to 2 packets"
    window.apply_bar.both_check.setChecked(True)
    assert _button(window) == "Apply to 3 packets"
    window.apply_bar.both_check.setChecked(False)
    window.apply_bar.match_combo.setCurrentIndex(2)
    assert _button(window) == "Apply to 4 packets"
    window._apply_pending()
    assert _sources(window) == ["9.9.9.9"] * 4


def test_sip_header_applies_to_all_matching(window):
    _edit_call_id(window, "renamed")
    window.apply_bar.set_scope("all")
    assert _button(window) == "Apply to 2 packets"
    window._apply_pending()
    assert _call_ids(window) == ["renamed", "renamed"]


def test_apply_to_filtered_packets_after_filtering_mid_edit(window):
    _edit_call_id(window, "renamed")
    window._filter_by("5061")  # only the ACK; hides the packet being edited
    assert window.current_index == 0 and window.dirty
    window.apply_bar.set_scope("filtered")
    assert _button(window) == "Apply to 1 packet"
    window._apply_pending()
    assert _call_ids(window) == ["shared", "renamed"]
    # Edited packets don't disappear just because they changed.
    assert window.packet_table.shown_positions() == [1]


def test_apply_to_selected_packets(window):
    window.editor.set_field("IP", "ttl", "9")
    window.packet_table.selectionModel().select(
        window.packet_table.proxy.index(3, 0),
        window.packet_table.selectionModel().SelectionFlag.Select
        | window.packet_table.selectionModel().SelectionFlag.Rows,
    )
    assert window.current_index == 0 and window.dirty  # still editing
    window.apply_bar.set_scope("selected")
    window._apply_pending()
    assert [r.packet[IP].ttl for r in window.model.records] == [9, 64, 64, 9]


def test_unavailable_scopes_are_disabled(window):
    items = window.apply_bar.scope_combo.model()
    assert [items.item(i).isEnabled() for i in range(5)] == [True, True, False, False, True]
    window._filter_by("5061")
    assert items.item(3).isEnabled()
    window.apply_bar.set_scope("filtered")
    window._clear_filter()
    assert window.apply_bar.scope() == "this"


def test_switching_packets_never_applies_beyond_the_edited_one(window):
    window.editor.set_field("IP", "src", "9.9.9.9")
    window.apply_bar.set_scope("all")
    window.packet_table.selectRow(3)
    assert _sources(window) == ["9.9.9.9", "10.0.0.2", "10.0.0.1", "10.0.0.9"]


def test_undo_and_redo(window):
    original = window.model.records
    window.editor.set_field("IP", "src", "9.9.9.9")
    window.apply_bar.set_scope("all")
    window._apply_pending()
    assert window.has_unsaved_changes
    window.undo()
    assert window.model.records is original
    assert not window.has_unsaved_changes
    assert window.editor.field_item("IP", "src").text(1) == "10.0.0.1"
    window.redo()
    assert _sources(window)[0] == "9.9.9.9"


def test_undo_first_discards_the_edit_in_progress(window):
    window.editor.set_field("IP", "src", "9.9.9.9")
    window.undo()
    assert not window.dirty
    assert window.editor.field_item("IP", "src").text(1) == "10.0.0.1"


def test_typing_a_value_back_is_not_a_change(window):
    window.editor.set_field("IP", "src", "9.9.9.9")
    window.editor.set_field("IP", "src", "10.0.0.1")
    window._refresh_pending()
    assert not window.dirty
    assert not window.has_unsaved_changes


def test_typing_a_checksum_turns_off_auto(window):
    window.editor.set_field("UDP", "chksum", "4660")
    window._apply_pending()
    assert window.model.records[0].packet[UDP].chksum == 4660
    window.editor.set_auto("UDP", "chksum", True)
    window._apply_pending()
    assert Ether(window.model.records[0].encode())[UDP].chksum != 4660


def test_delete_duplicate_and_undo(window, tmp_path):
    window._duplicate_selected()
    assert _sources(window) == ["10.0.0.1", "10.0.0.1", "10.0.0.2", "10.0.0.1", "10.0.0.9"]
    window.packet_table.selectRow(4)
    window._delete_selected()
    assert len(window.model.records) == 4
    assert window.current_index == 3
    out = str(tmp_path / "out.pcap")
    window._write(out)
    assert len(rdpcap(out)) == 4
    window.undo()
    window.undo()
    assert len(window.model.records) == 4
    assert window.packet_table.row_count() == 4


def test_deleting_every_packet_is_undoable(window):
    window.packet_table.selectAll()
    window._delete_selected()
    assert window.model.records == [] and window.current_index is None
    window.undo()
    assert len(window.model.records) == 4


def test_revert_restores_the_captured_packet(window):
    before = bytes(window.model.records[0].packet)
    when = window.model.records[0].packet.time
    window.editor.set_field("IP", "src", "9.9.9.9")
    window._apply_pending()
    window._revert_selected()
    record = window.model.records[0]
    assert (bytes(record.packet), record.packet.time) == (before, when)
    assert not record.is_modified()


def test_save_remembers_where_and_clears_unsaved(window, tmp_path, monkeypatch):
    out = str(tmp_path / "edited")
    monkeypatch.setattr(QFileDialog, "getSaveFileName", lambda *a, **k: (out, ""))
    window.editor.set_field("IP", "src", "9.9.9.9")
    assert window.windowTitle().startswith("●") is False  # preview not run yet
    assert window._save()  # includes the edit in progress
    assert rdpcap(out + ".pcap")[0][IP].src == "9.9.9.9"
    assert not window.has_unsaved_changes

    monkeypatch.setattr(QFileDialog, "getSaveFileName", None)  # must not ask again
    window.editor.set_field("IP", "src", "8.8.8.8")
    assert window._save()
    assert rdpcap(out + ".pcap")[0][IP].src == "8.8.8.8"


def test_save_only_filtered_packets(window, tmp_path, monkeypatch):
    out = str(tmp_path / "part.pcap")
    monkeypatch.setattr(QFileDialog, "getSaveFileName", lambda *a, **k: (out, ""))
    window._filter_by("shared")
    window._save_filtered()
    assert len(rdpcap(out)) == 2


@pytest.mark.parametrize("answer, closes", [("Cancel", False), ("Discard", True)])
def test_closing_with_unsaved_changes_asks(window, monkeypatch, answer, closes):
    window.editor.set_field("IP", "src", "9.9.9.9")
    window._apply_pending()
    monkeypatch.setattr(
        QMessageBox, "question", lambda *a: getattr(QMessageBox.StandardButton, answer)
    )
    assert window.close() is closes


def test_unreadable_file_keeps_the_open_capture(window, tmp_path, monkeypatch):
    shown = []
    monkeypatch.setattr(QMessageBox, "critical", lambda *a: shown.append(a))
    bad = tmp_path / "bad.pcap"
    bad.write_bytes(b"this is not a capture")
    assert not window.open_file(str(bad))
    assert shown and len(window.model.records) == 4


def test_switching_theme_keeps_the_edit_in_progress(window):
    window.editor.set_field("IP", "src", "9.9.9.9")
    window._toggle_theme()
    assert window.dirty
    assert window.editor.field_item("IP", "src").text(1) == "9.9.9.9"


def test_new_checksum_is_shown_after_applying(window):
    window.editor.set_field("IP", "ttl", "9")
    window._apply_pending()
    expected = IP(bytes(window.model.records[0].packet[IP])).chksum
    assert window.editor.field_item("IP", "chksum").text(1) == str(expected)
