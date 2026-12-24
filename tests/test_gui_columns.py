"""Choosing columns, and using values from the editor as filters and columns."""

import gc

import pytest
from PyQt6.QtCore import QPoint, Qt, QTimer
from PyQt6.QtGui import QContextMenuEvent
from PyQt6.QtTest import QTest
from PyQt6.QtWidgets import QApplication, QLineEdit, QMenu
from scapy.utils import wrpcap

from packetbender.gui import columns
from packetbender.gui.columns import ColumnDialog, make_column
from packetbender.gui.main_window import MainWindow
from packetbender.gui.packet_table import Cancelled
from tests.test_calls import call_packets


@pytest.fixture
def window(app, tmp_path):
    path = str(tmp_path / "in.pcap")
    wrpcap(path, call_packets())
    w = MainWindow()
    w.show()
    w.open_file(path)
    return w


def _titles(window):
    return [c.title for c in window.packet_table.columns()]


def _texts(window, key):
    table = window.packet_table
    at = table.column_index(key)
    return [table.proxy.index(r, at).data() for r in range(table.row_count())]


def _press(menu, start):
    action, = [a for a in menu.actions() if a.text().startswith(start)]
    assert action.isEnabled(), start
    action.trigger()


def _labels(menu):
    return [a.text() for a in menu.actions() if a.text()]


def test_adding_and_removing_a_field(window):
    table = window.packet_table
    table.highlight([4])
    table.add_column(make_column("sip.call_id"))
    assert _titles(window)[-2:] == ["Call-ID", "Info"]
    assert _texts(window, "sip.call_id")[:4] == ["call-1", "call-1", "call-1", ""]
    assert table.selected_positions() == [4]
    window.grab()
    table.remove_column(table.column_index("proto"))
    assert "Protocol" not in _titles(window)
    window.grab()  # the badge drawing went with it
    _press(table.column_menu(), "Protocol")
    _press(table.column_menu(table.column_index("sip.call_id")), "Remove “Call-ID”")
    assert _titles(window)[-2:] == ["Protocol", "Info"]
    _press(table.column_menu(), "Back to the usual")
    assert _titles(window) == [c.title for c in columns.default_columns()]


def test_sorting_by_a_field(window):
    table = window.packet_table
    table.add_column(make_column("rtp.seq"))
    at = table.column_index("rtp.seq")
    table.sortByColumn(at, Qt.SortOrder.DescendingOrder)
    assert _texts(window, "rtp.seq")[:3] == ["65535", "65534", "65533"]
    assert _texts(window, "rtp.seq")[-1] == ""
    # Still sorted by it after other columns change around it.
    table.remove_column(table.column_index("time"))
    assert _texts(window, "rtp.seq")[0] == "65535"
    assert table.horizontalHeader().sortIndicatorSection() == table.column_index("rtp.seq")
    table.remove_column(table.column_index("rtp.seq"))
    assert table.shown_positions() == list(range(25))


def test_cancelling_a_slow_sort(window):
    table = window.packet_table
    table.add_column(make_column("ip.id"))
    shown = table.shown_positions()

    def cancel():
        raise Cancelled
    table.proxy.progress = cancel
    table.sortByColumn(table.column_index("ip.id"), Qt.SortOrder.DescendingOrder)
    QApplication.processEvents()
    assert table.shown_positions() == shown
    assert table.horizontalHeader().sortIndicatorSection() == 0


def test_dragged_columns_are_remembered(window, tmp_path):
    table = window.packet_table
    table.add_column(make_column("tcp.flags", "Flags"))
    header = table.horizontalHeader()
    header.moveSection(header.visualIndex(table.column_index("info")), 1)
    table.setColumnWidth(table.column_index("src"), 201)
    assert _titles(window)[:2] == ["#", "Info"]
    table.add_column(make_column("ip.id"))  # keeps the order
    assert _titles(window)[:2] == ["#", "Info"]
    window._remember_columns()
    again = MainWindow()
    assert _titles(again) == _titles(window)
    assert again.packet_table.columnWidth(again.packet_table.column_index("src")) == 201


def test_saved_columns_that_make_no_sense():
    usual = columns.default_columns()
    for text in (None, "", "nonsense", "[]", "{}", "[1]", '[["gone.field", "x", 5]]'):
        assert columns.load(text) == usual
    kept = columns.load('[["info", "I", 90], ["old.field", "x", 90], ["sip.x_new", "", 1]]')
    assert [(c.key, c.title, c.width) for c in kept] == [
        ("info", "I", 90), ("sip.x_new", "X-New", 30)]


def test_the_column_dialog(window, monkeypatch):
    table = window.packet_table
    dialog = ColumnDialog(window, {"info"})
    assert not dialog.ok.isEnabled()
    dialog.field.setEditText("Info")
    assert not dialog.ok.isEnabled() and "already" in dialog.note.text()
    dialog.field.setEditText("SIP.Contact")
    assert dialog.ok.isEnabled() and dialog.column().title == "Contact"

    def fill(dialog):
        dialog.field.setEditText("ip.checksum")
        dialog.title.setText("Sum")
        return ColumnDialog.DialogCode.Accepted
    monkeypatch.setattr(ColumnDialog, "exec", fill)
    table.edit_column(table.column_index("length"))
    assert "Length" not in _titles(window) and _titles(window)[-2:] == ["Sum", "Info"]
    assert _texts(window, "ip.checksum")[0].isdigit()


def _menu_from(window, act):
    """The menu that right-clicking something in the editor gives."""
    seen = []
    window.editor.value_menu_requested.disconnect()
    window.editor.value_menu_requested.connect(
        lambda value, _where, menu: seen.append(window._value_menu(value, menu)))
    act()
    menu, = seen
    return menu


def _right_click(view, index):
    view.customContextMenuRequested.emit(view.visualRect(index).center())


def test_using_a_header_from_the_editor(window):
    window._open_editor(0)
    editor = window.editor
    editor.tabs.setCurrentWidget(editor.sip_tab)
    table = editor.header_table
    menu = _menu_from(window, lambda: _right_click(table, table.model().index(2, 1)))
    assert _labels(menu)[:3] == [
        "Copy value", "Show only packets with call-1", "Hide packets with call-1"]
    _press(menu, "Add “Call-ID” as a column")
    assert "Call-ID" in _titles(window)
    assert "Remove the “Call-ID” column" in _labels(
        _menu_from(window, lambda: _right_click(table, table.model().index(2, 0))))
    _press(menu, "Show only")
    assert window.packet_table.shown_positions() == [0, 1, 2, 23, 24]

    # On top of that filter.
    editor.tabs.setCurrentWidget(editor.layers_tab)
    item = editor.field_item("IP", "src")
    index = editor.layer_tree.indexFromItem(item, 1)
    _press(_menu_from(window, lambda: _right_click(editor.layer_tree, index)), "Also hide it")
    assert window.packet_table.shown_positions() == [1, 2, 24]


def test_a_value_being_typed_in(window):
    window._open_editor(0)
    tree = window.editor.layer_tree
    item = window.editor.field_item("IP", "ttl")
    tree.editItem(item, 1)
    gc.collect()  # must not break the connections of the box
    box = tree.findChild(QLineEdit)
    box.selectAll()
    QTest.keyClicks(box, "9")
    menu = _menu_from(window, lambda: box.customContextMenuRequested.emit(QPoint(2, 2)))
    # The usual text actions, and what the packet has rather than what's typed.
    assert any("Paste" in text for text in _labels(menu))
    _press(menu, "Hide packets with 64")
    assert not window.filter_bar.problem.isHidden()  # they all have it
    assert item.text(1) == "9" and window.dirty


def test_rtp_values_and_selected_text(window):
    window._open_editor(5)
    edit = window.editor.rtp_edits["sequence"]
    menu = _menu_from(window, lambda: edit.customContextMenuRequested.emit(QPoint(2, 2)))
    _press(menu, "Show only packets with 65532")
    assert window.packet_table.shown_positions() == [5]
    _press(menu, "Add “Sequence number” as a column")

    window._clear_filter()
    window._open_editor(0)
    body = window.editor.body_edit
    cursor = body.document().find("audio 4000")
    body.setTextCursor(cursor)
    menu = _menu_from(window, lambda: body.customContextMenuRequested.emit(QPoint(2, 2)))
    assert not any("column" in text for text in _labels(menu))
    _press(menu, "Show only packets with audio 4000")
    assert window.packet_table.shown_positions() == [0]


def test_filtering_from_the_packet_list(window):
    table = window.packet_table
    table.add_column(make_column("sip.method"))
    menu = window._packet_menu(23, table.column_index("sip.method"))
    assert isinstance(menu, QMenu)
    _press(menu, "Show only packets with BYE")
    assert table.shown_positions() == [23, 24]
    _press(window._packet_menu(23, table.column_index("src")), "Show packets to and from")
    assert len(table.shown_positions()) == 25


def test_right_clicking_a_header(window):
    table = window.packet_table
    header = table.horizontalHeader()
    at = QPoint(header.sectionViewportPosition(1) + 10, 10)
    where = header.viewport().mapToGlobal(at)
    del header
    gc.collect()  # used to crash the app on the next right-click
    seen = []

    def look():
        menu = QApplication.activePopupWidget()
        seen.extend(_labels(menu))
        menu.close()
    QTimer.singleShot(0, look)
    QApplication.sendEvent(
        table.horizontalHeader().viewport(),
        QContextMenuEvent(QContextMenuEvent.Reason.Mouse, at, where),
    )
    assert "Change “Time”…" in seen and "Remove “Time”" in seen
