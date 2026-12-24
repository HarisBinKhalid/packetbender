"""The filter bar and editing values, driven with real key presses and
clicks."""

import pytest
from PyQt6.QtCore import Qt
from PyQt6.QtTest import QTest
from PyQt6.QtWidgets import QLineEdit
from scapy.layers.inet import IP, UDP
from scapy.layers.l2 import Ether
from scapy.packet import Raw
from scapy.utils import wrpcap

from packetbender.gui import theme
from packetbender.gui.main_window import MainWindow

Key = Qt.Key


@pytest.fixture
def window(app, tmp_path):
    sip = b"INVITE sip:b@x SIP/2.0\r\nCall-ID: abc\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n"
    path = str(tmp_path / "in.pcap")
    wrpcap(path, [
        Ether(src="aa:aa:aa:aa:aa:aa", dst="bb:bb:bb:bb:bb:bb") / IP(src=src, dst="10.0.0.2")
        / UDP(sport=5060, dport=5060) / Raw(load)
        for src, load in (("10.0.0.1", sip), ("10.0.0.1", b"x"), ("10.0.0.9", b"x"))
    ])
    w = MainWindow()
    w.resize(1300, 800)
    w.show()
    w.open_file(path)
    w._open_editor(0)
    app.processEvents()
    w.filter_edit.setFocus()
    return w


def _type(window, text):
    QTest.keyClicks(window.filter_edit, text)


def _press(window, *keys):
    for key in keys:
        QTest.keyClick(window.filter_edit, key)


def _suggested(window):
    popup = window.filter_edit.popup
    if not popup.isVisible():
        return []
    return [popup.topLevelItem(i).data(0, Qt.ItemDataRole.UserRole).text
            for i in range(popup.topLevelItemCount())]


def _looks(window):
    return [n for n in ("valid", "unfinished", "invalid") if window.filter_edit.property(n)]


def _shown(window):
    return window.packet_table.shown_positions()


def test_building_a_filter_from_suggestions(window):
    _type(window, "ip.s")
    assert _suggested(window)[0] == "ip.src"
    _press(window, Key.Key_Tab)
    assert window.filter_edit.text() == "ip.src "
    assert _suggested(window)[0] == "=="
    _press(window, Key.Key_Tab)
    assert _suggested(window) == ["10.0.0.1", "10.0.0.9"]
    _press(window, Key.Key_Down, Key.Key_Down, Key.Key_Return)
    assert window.filter_edit.text() == "ip.src == 10.0.0.9"
    assert _shown(window) == [2]
    assert _suggested(window) == []


def test_typing_does_not_filter_until_enter(window):
    _type(window, "sip")
    assert _shown(window) == [0, 1, 2]
    _press(window, Key.Key_Return)  # not taken over by the open suggestions
    assert _shown(window) == [0]


def test_bar_shows_valid_unfinished_and_wrong(window):
    _type(window, "ip.src == 10.0.0")
    assert _looks(window) == ["unfinished"]
    assert not window.filter_bar.problem.isVisible()
    _type(window, ".1")
    window.filter_bar._check(look=True)  # what happens after a pause
    assert _looks(window) == ["valid"]
    _type(window, "999")
    assert _looks(window) == ["invalid"]
    assert window.filter_bar.problem.isVisible()
    window.filter_edit.clear()
    assert _looks(window) == []
    _type(window, "invite")
    window.filter_bar._check(look=True)
    assert _looks(window) == ["valid"]


def test_colour_updates_by_itself_after_a_pause(window):
    _type(window, "nonsense")
    QTest.qWait(window.filter_bar.MATCH_DELAY_MS + 150)
    assert _looks(window) == ["invalid"]
    assert "No packets contain" in window.filter_bar.message.text()


@pytest.mark.parametrize("text, correction", [
    ("udpp", "udp"), ("spi", "sip"), ("port 5060", "port == 5060"),
    ("sip udp", "sip and udp"), ("ip 10.0", "ip.addr contains 10.0"), ("nonsense", None), ("ip.src == 9.9.9.9", None), ("tcp", None),
])
def test_filter_matching_nothing_is_never_applied(window, text, correction):
    window._filter_by("sip")
    window.filter_edit.selectAll()
    _type(window, text)
    _press(window, Key.Key_Return)
    assert _shown(window) == [0]  # the last good filter, not an empty list
    assert _looks(window) == ["invalid"]
    assert window.filter_bar.problem.isVisible()
    if correction is None:
        assert not window.filter_bar.fix_btn.isVisible()
    else:
        window.filter_bar.fix_btn.click()
        assert window.filter_edit.text() == correction
        _press(window, Key.Key_Return)
        assert _looks(window) == ["valid"] and _shown(window)


def test_wrong_filter_is_not_applied_and_can_be_fixed(window):
    window._filter_by("sip")
    window.filter_edit.selectAll()
    _type(window, "ip.srx == 10.0.0.9")
    _press(window, Key.Key_Return)
    assert _shown(window) == [0]  # still the last good filter
    assert "ip.src" in window.filter_bar.message.text()
    window.filter_bar.fix_btn.click()
    assert window.filter_edit.text() == "ip.src == 10.0.0.9"
    _press(window, Key.Key_Return)
    assert _shown(window) == [2]


def test_submitting_an_unfinished_filter_explains_why(window):
    _type(window, "ip.src ==")
    _press(window, Key.Key_Return)
    assert _looks(window) == ["invalid"]
    assert "Add a value" in window.filter_bar.message.text()
    assert _shown(window) == [0, 1, 2]


def test_escape_closes_suggestions_then_clears(window):
    window._filter_by("sip")
    _type(window, " a")
    assert _suggested(window)
    _press(window, Key.Key_Escape)
    assert _suggested(window) == [] and window.filter_edit.text() == "sip a"
    _press(window, Key.Key_Escape)
    assert window.filter_edit.text() == "" and _shown(window) == [0, 1, 2]


def test_suggestions_close_when_leaving_the_bar(window):
    _type(window, "ip")
    window.filter_edit.clearFocus()
    assert _suggested(window) == []


def test_suggestions_follow_edits(window):
    window.editor.set_field("IP", "src", "7.7.7.7")
    window._apply_pending()
    window.filter_edit.setFocus()
    _type(window, "ip.src == 7")
    assert _suggested(window) == ["7.7.7.7"]


def _click(view, index):
    QTest.mouseClick(
        view.viewport(), Qt.MouseButton.LeftButton, pos=view.visualRect(index).center()
    )
    return view.viewport().findChild(QLineEdit)


def test_one_click_edits_a_boxed_layer_value(window):
    tree = window.editor.layer_tree
    item = window.editor.field_item("Ether", "src")
    index = tree.indexFromItem(item, 1)
    assert tree.itemDelegate().is_editable(index)
    box = _click(tree, index)
    assert box is not None
    box.selectAll()
    QTest.keyClicks(box, "aa:aa:aa:aa:aa:01")
    window._apply_pending()  # without leaving the box first
    assert window.model.records[0].packet[Ether].src == "aa:aa:aa:aa:aa:01"


def test_typing_in_a_box_is_checked_live_and_escape_cancels(window, app):
    editor = window.editor
    editor.tabs.setCurrentWidget(editor.sip_tab)
    box = _click(editor.header_table, editor.header_table.model().index(0, 1))
    box.setCursorPosition(1)
    QTest.keyClicks(box, "XY")
    assert box.text() == "aXYbc"  # the cursor stayed put
    window._refresh_pending()
    assert window.apply_bar.summary.text() == "Call-ID:  abc → aXYbc"
    QTest.keyClick(box, Key.Key_Escape)
    app.processEvents()
    window._refresh_pending()
    assert not window.dirty
    assert editor.header_table.item(0, 1).text() == "abc"


def test_read_only_values_do_not_open(window):
    editor = window.editor
    tree = editor.layer_tree
    index = tree.indexFromItem(editor.field_item("IP", "options"), 1)
    tree.scrollTo(index)
    assert not tree.itemDelegate().is_editable(index)
    assert _click(tree, index) is None

    editor.tabs.setCurrentWidget(editor.sip_tab)
    table = editor.header_table
    call_id, length = table.model().index(0, 1), table.model().index(2, 1)
    assert _click(table, length) is None  # Content-Length
    assert _click(table, call_id) is not None


def test_field_names_follow_the_theme(window):
    window._toggle_theme()
    item = window.editor.field_item("IP", "src")
    assert item.foreground(0).color() == theme.qcolor("muted")
    assert not window.dirty
