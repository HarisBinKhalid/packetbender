"""The calls and RTP streams views, and editing from them."""

import pytest
from PyQt6.QtCore import QPoint, QPointF, Qt
from PyQt6.QtGui import QWheelEvent
from PyQt6.QtTest import QTest
from PyQt6.QtWidgets import QApplication, QFileDialog, QMessageBox
from scapy.utils import wrpcap

from packetbender.gui.call_view import clock
from packetbender.gui.main_window import MainWindow
from tests.test_calls import call_packets
from tests.test_rtp_tools import _wav


@pytest.fixture
def window(app, tmp_path):
    path = str(tmp_path / "in.pcap")
    wrpcap(path, call_packets())
    w = MainWindow()
    w.show()
    w.open_file(path)
    return w


def _states(window):
    return [r.state for r in window.call_view.now.canvas.rungs]


def _calls(window):
    window.navigation.set_value("calls")
    return window.call_view


def _streams(window):
    window.navigation.set_value("streams")
    return window.stream_view


def test_double_clicking_a_message_opens_it(window):
    view = _calls(window)
    assert window.navigation.buttons["calls"].count == 1
    canvas = view.now.canvas
    assert [r.kind for r in canvas.rungs].count("RTP") == 1
    at = QPoint(200, canvas.row_top(1) + 20)
    QTest.mouseClick(canvas, Qt.MouseButton.LeftButton, pos=at)
    assert window.current_index == canvas.current == 1 and not window.editor.isVisible()
    QTest.mouseDClick(canvas, Qt.MouseButton.LeftButton, pos=at)
    assert window.current_index == 1 and window.editor.isVisible()
    QTest.keyClick(canvas, Qt.Key.Key_Down)
    assert window.current_index == 2
    window._close_editor()
    QTest.keyClick(canvas, Qt.Key.Key_Return)
    assert window.current_index == 2 and window.editor.isVisible()
    window.grab()  # draws everything


def test_a_stream_in_a_call(window):
    view = _calls(window)
    canvas = view.now.canvas
    row = next(i for i, r in enumerate(canvas.rungs) if r.kind == "RTP")
    at = QPoint(200, canvas.row_top(row) + 20)
    QTest.mouseClick(canvas, Qt.MouseButton.LeftButton, pos=at)
    assert canvas.current == canvas.rungs[row].key and window.current_index == 3
    assert window.navigation.value() == "calls" and not window.editor.isVisible()
    QTest.mouseDClick(canvas, Qt.MouseButton.LeftButton, pos=at)
    assert window.navigation.value() == "calls" and window.editor.isVisible()
    assert [a.text() for a in view._menu(0).actions()] == ["Edit"]
    go = view._menu(canvas.rungs[row].key).actions()[0]
    assert go.text() == "Go to RTP stream"
    go.trigger()
    assert window.navigation.value() == "streams" and window.stream_view.table.chosen() == [0]


def test_an_invalid_edit_keeps_its_message_marked(window):
    view = _calls(window)
    view.now.opened.emit(1)
    window.editor.set_field("IP", "ttl", "nonsense")
    view.now.clicked.emit(0)
    assert window.current_index == view.now.canvas.current == 1


def test_a_wide_call_scrolls_sideways(app, tmp_path):
    hosts = [f"10.0.{n}.1" for n in range(10)]
    packets = []
    for a, b in zip(hosts, hosts[1:]):
        packet = call_packets()[0].copy()
        packet["IP"].src, packet["IP"].dst = a, b
        packets.append(packet)
    path = str(tmp_path / "wide.pcap")
    wrpcap(path, packets)
    window = MainWindow()
    window.resize(1000, 700)
    window.show()
    window.open_file(path)
    view = _calls(window)
    view.mode.set_value("both")
    app.processEvents()
    assert view.width() < 1000
    bars = [ladder.scroll.horizontalScrollBar() for ladder in (view.now, view.captured)]
    assert bars[0].maximum() > 0 and bars[0].value() == 0
    view.now.moved.emit(8)  # the arrow is brought into view
    assert bars[0].value() == bars[1].value() == view.now.heads.offset > 0
    window.grab()


def test_editing_a_whole_call_shows_in_the_comparison(window):
    view = _calls(window)
    view.now.opened.emit(0)
    window.editor.header_table.item(2, 1).setText("renamed")
    window.apply_bar.set_scope("conversation")
    window._refresh_pending()
    assert window.apply_bar.apply_btn.text() == "Apply to 5 packets"
    window._apply_pending()
    assert _states(window).count("changed") == 5
    assert "Call-ID:  call-1 → renamed   (5 packets)" in view.changes.text.text()

    window.packet_table.highlight([1])
    window._delete_selected()
    assert len(_states(window)) == 5  # the deleted one leaves no hole here
    view.mode.set_value("both")
    window.grab()
    old, new = view.captured.canvas.rungs, view.now.canvas.rungs
    assert [r.state for r in old].count("removed") == 1 and not new[1].source
    assert [r.height for r in old] == [r.height for r in new]
    while window._undo:
        window.undo()
    assert view.changes.text.text() == "This call is as it was captured."


def test_editing_a_stream(window):
    _calls(window).stream_requested.emit(5)
    view = _streams(window)
    editor = view.editor
    assert not editor.apply_btn.isEnabled()
    editor.sequence.setText("70000")
    assert not editor.error.isHidden() and not editor.apply_btn.isEnabled()
    editor.sequence.setText("100")
    editor.ssrc.setText("0xabc")
    assert editor.apply_btn.text() == "Apply to 20 packets"
    assert "65530 – 13  →  100 – 119" in editor.preview.text()
    editor.apply_btn.click()
    media = [r.rtp for r in window.model.records if r.has_rtp]
    assert [r.sequence for r in media] == list(range(100, 120))
    assert {r.ssrc for r in media} == {0xABC}
    assert "SSRC:  0x00000007 → 0x00000abc" in view.changes.text.text()
    assert editor.ssrc.text() == "0x00000abc"
    view.tabs.setCurrentIndex(1)
    assert view.packet_model.index(0, 3).data() == "65530 → 100"
    window.grab()
    window.undo()
    assert not any(r.is_modified() for r in window.model.records)


def test_audio_choices(window, tmp_path, monkeypatch):
    editor = _streams(window).editor
    path = _wav(tmp_path / "a.wav", [5000] * 8000)
    monkeypatch.setattr(QFileDialog, "getOpenFileName", lambda *_a, **_k: (path, ""))
    editor.audio.setCurrentIndex(2)
    assert "1.0 seconds" in editor.audio_note.text()
    editor.new_type.setText("8")
    assert not editor.convert.isHidden()
    editor.convert.setChecked(True)
    editor.update_sdp.setChecked(True)
    editor.apply_btn.click()
    media = [r for r in window.model.records if r.has_rtp]
    assert {r.rtp.payload_type for r in media} == {8}
    assert len({r.rtp_media for r in media}) == 1 and media[0].rtp_media != b"\xff" * 160

    # Choosing no file, or a bad one, goes back to keeping the audio.
    monkeypatch.setattr(QFileDialog, "getOpenFileName", lambda *_a, **_k: ("", ""))
    editor.audio.setCurrentIndex(2)
    assert editor.audio.currentIndex() == 0 and not editor.apply_btn.isEnabled()


def test_an_edit_in_progress_is_kept_when_editing_its_stream(window):
    window._open_editor(5)
    marker = window.editor.rtp_edits["marker"]
    marker.clear()
    QTest.keyClicks(marker, "1")
    editor = _streams(window).editor
    editor.ssrc.setText("9")
    editor.apply_btn.click()
    record = window.model.records[5]
    assert (record.rtp.marker, record.rtp.ssrc) == (1, 9)


def test_showing_calls_and_streams_in_the_list(window):
    _calls(window).filter_btn.click()
    assert window.navigation.value() == "packets"
    assert window.packet_table.shown_positions() == [0, 1, 2, 23, 24]
    _streams(window).filter_btn.click()
    assert window.packet_table.shown_positions() == list(range(3, 23))


def test_a_capture_without_calls(app, tmp_path):
    path = str(tmp_path / "in.pcap")
    wrpcap(path, call_packets()[3:4])
    window = MainWindow()
    window.show()
    window.open_file(path)
    for view in (_calls(window), _streams(window)):
        assert not view.filter_btn.isEnabled()
        window.grab()
    window._toggle_theme()


def _click(table, row, column, modifier=Qt.KeyboardModifier.NoModifier):
    where = table.visualRect(table.model().index(row, column)).center()
    QTest.mouseClick(table.viewport(), Qt.MouseButton.LeftButton, modifier, where)


@pytest.fixture
def several(app, tmp_path):
    packets = call_packets()
    for n in range(1, 4):
        extra = [p.copy() for p in call_packets() if p.haslayer("UDP") and p["UDP"].dport != 5060
                 and p["UDP"].sport != 5060]
        for p in extra:
            p["UDP"].sport += 100 * n
        packets += extra[:-n]
    path = str(tmp_path / "several.pcap")
    wrpcap(path, packets)
    w = MainWindow()
    w.show()
    w.open_file(path)
    return w


def test_choosing_several_streams(several):
    view = _streams(several)
    table = view.table
    assert table.rowCount() == 4 and table.chosen() == [0]
    _click(table, 2, 0)  # a checkbox adds its row
    assert table.chosen() == [0, 2]
    _click(table, 0, 0)  # and takes it away
    assert table.chosen() == [2]
    _click(table, 3, 1, Qt.KeyboardModifier.ControlModifier)
    assert table.chosen() == [2, 3]
    _click(table, 1, 1)
    assert table.chosen() == [1]
    _click(table, 3, 1, Qt.KeyboardModifier.ShiftModifier)
    assert table.chosen() == [1, 2, 3]
    _click(table, 1, 0)
    _click(table, 2, 0)
    _click(table, 3, 0)
    assert table.chosen() == [] and not view.tabs.isEnabled()


def test_comparing_several_streams(several):
    view = _streams(several)
    view.table.choose([0, 1, 3])
    several.grab()
    assert view.facts.columnCount() == 4
    packets = [view.facts.item(4, c).text() for c in range(4)]
    assert packets == ["Packets", "20", "19", "17"]
    assert not view.tabs.isTabEnabled(2)

    view.tabs.setCurrentIndex(1)
    assert view.packet_model.rowCount() == 56 and not view.packets.isColumnHidden(1)
    view.filter_btn.click()
    assert len(several.packet_table.shown_positions()) == 56

    # The choice survives an edit elsewhere.
    several.packet_table.highlight([0])
    several._duplicate_selected()
    several.navigation.set_value("streams")
    assert view.table.chosen() == [0, 1, 3]
    view.table.choose([1])
    assert view.tabs.isTabEnabled(2) and view.packets.isColumnHidden(1)


def _sdp_ports(window):
    return [line for r in window.model.records if r.has_sip
            for line in r.sip.body.decode().split("\r\n") if line.startswith("m=")]


def test_updating_the_sdp_with_a_stream(window, monkeypatch):
    editor = _streams(window).editor
    assert not editor.update_sdp.isHidden()
    editor.dport.setText("7000")
    assert "1 SIP message will still describe" in editor.preview.text()
    asked = []
    monkeypatch.setattr(editor, "_ask_about_sdp", lambda n: asked.append(n))  # cancel
    editor.apply_btn.click()
    assert asked == [1] and not window._undo
    monkeypatch.setattr(editor, "_ask_about_sdp", lambda n: False)
    editor.apply_btn.click()
    assert _sdp_ports(window)[1].startswith("m=audio 6000")
    window.undo()

    editor.dport.setText("7000")
    monkeypatch.setattr(editor, "_ask_about_sdp", lambda n: pytest.fail("asked"))
    editor.update_sdp.setChecked(True)
    assert editor.apply_btn.text() == "Apply to 21 packets"
    editor.apply_btn.click()
    assert _sdp_ports(window)[1].startswith("m=audio 7000")
    window.undo()  # one step for both
    assert not any(r.differs for r in window.model.records)

    # Nothing to ask when the SDP isn't affected.
    editor.update_sdp.setChecked(False)
    editor.ssrc.setText("5")
    editor.apply_btn.click()
    assert len(window._undo) == 1


def test_the_question_about_the_sdp(window, monkeypatch):
    editor = _streams(window).editor
    for text, answer in (("Update SDP too", True), ("Leave SDP as it is", False), (None, None)):
        def press(box, text=text):
            for button in box.buttons():
                if button.text() == text or (
                    text is None and box.standardButton(button) == QMessageBox.StandardButton.Cancel
                ):
                    button.click()
        monkeypatch.setattr(QMessageBox, "exec", press)
        assert editor._ask_about_sdp(2) is answer


def _wheel(widget, x, turn, modifier):
    at = QPointF(x, 10)
    QApplication.sendEvent(widget, QWheelEvent(
        at, widget.mapToGlobal(at), QPoint(), QPoint(0, turn), Qt.MouseButton.NoButton, modifier,
        Qt.ScrollPhase.NoScrollPhase, False,
    ))


def test_lengths_round_up_to_whole_minutes():
    assert [clock(s) for s in (0, 59.94, 59.98, 599.98)] == ['0.0 s', '59.9 s', '1:00.0', '10:00.0']


def test_zooming_the_timeline(window):
    view = _streams(window)
    line, strips = view.timeline, view.timeline.strips
    whole = line.length
    assert strips.shown == whole and not line.bar.isEnabled() and not line.fit.isEnabled()
    line.zoom_in.click()
    if whole > 2 * line.SHORTEST:
        assert strips.shown == pytest.approx(whole / 2)
    assert strips.shown < whole and line.bar.isEnabled()
    line.bar.setValue(line.bar.maximum())
    assert strips.offset + strips.shown == pytest.approx(whole, abs=0.002)
    window.grab()

    # An edit that leaves the times alone keeps the zoom.
    kept = strips.offset, strips.shown
    view.editor.ssrc.setText("5")
    view.editor.apply_btn.click()
    assert (strips.offset, strips.shown) == kept

    _wheel(strips, 100, 120, Qt.KeyboardModifier.ShiftModifier)
    assert strips.offset < kept[0]
    line.fit.click()
    assert (strips.offset, strips.shown) == (0, whole)
    left, width = strips.area()
    _wheel(strips, left + width, 120, Qt.KeyboardModifier.ControlModifier)
    assert strips.shown < whole and strips.offset + strips.shown == pytest.approx(whole)
    for _ in range(20):
        line.zoom_in.click()
    assert strips.shown == pytest.approx(line.SHORTEST) and not line.zoom_in.isEnabled()
