import pytest
from PyQt6.QtCore import Qt
from scapy.layers.inet import IP, UDP
from scapy.layers.l2 import Ether
from scapy.packet import Raw
from scapy.utils import rdpcap, wrpcap

from packetbender.gui.main_window import MainWindow
from packetbender.gui.packet_table import COLUMN_DEFS

INVITE = (
    b"INVITE sip:bob@biloxi.example.com SIP/2.0\r\n"
    b"Via: SIP/2.0/UDP client.atlanta.example.com:5060\r\n"
    b"From: Alice <sip:alice@atlanta.example.com>;tag=1\r\n"
    b"To: Bob <sip:bob@biloxi.example.com>\r\n"
    b"Call-ID: abc@atlanta.example.com\r\n"
    b"CSeq: 1 INVITE\r\n"
    b"Content-Type: application/sdp\r\n"
    b"Content-Length: 40\r\n"
    b"\r\n"
    b"v=0\r\no=- 0 0 IN IP4 10.0.0.1\r\nm=audio 4000 RTP/AVP 0\r\n"
)


@pytest.fixture
def window(app, tmp_path):
    packets = []
    lengths = [61, 2265, 115, 1827]
    for i, length in enumerate(lengths):
        payload = INVITE if i == 0 else (b"x" * (length - 42))
        pkt = (
            Ether(src="aa:aa:aa:aa:aa:aa", dst="bb:bb:bb:bb:bb:bb")
            / IP(src="10.0.0.1", dst="10.0.0.2")
            / UDP(sport=5060 + i, dport=5060)
            / Raw(load=payload)
        )
        pkt.time = 1_700_000_000 + i  # text filters look at times too
        packets.append(pkt)

    path = str(tmp_path / "test.pcap")
    wrpcap(path, packets)

    w = MainWindow()
    w.open_file(path)
    return w


def _column(window, key):
    return next(i for i, c in enumerate(COLUMN_DEFS) if c[0] == key)


def _texts(window, key):
    table = window.packet_table
    return [table.proxy.index(r, _column(window, key)).data() for r in range(table.row_count())]


def test_default_column_visibility(window):
    default_hidden = {"Src Port", "Dst Port", "TTL"}
    for col, (_key, label, *_rest) in enumerate(COLUMN_DEFS):
        assert window.packet_table.isColumnHidden(col) == (label in default_hidden)


def test_column_can_be_shown_and_hidden(window):
    src_port_col = next(i for i, c in enumerate(COLUMN_DEFS) if c[0] == "src_port")
    assert window.packet_table.isColumnHidden(src_port_col)
    window.packet_table.setColumnHidden(src_port_col, False)
    assert not window.packet_table.isColumnHidden(src_port_col)


def test_length_column_sorts_numerically_not_lexicographically(window):
    column = _column(window, "length")
    window.packet_table.sortByColumn(column, Qt.SortOrder.AscendingOrder)
    asc = [int(t) for t in _texts(window, "length")]
    assert asc == sorted(asc)

    window.packet_table.sortByColumn(column, Qt.SortOrder.DescendingOrder)
    desc = [int(t) for t in _texts(window, "length")]
    assert desc == sorted(desc, reverse=True)


def test_selection_tracks_correct_record_after_sorting(window):
    window.packet_table.sortByColumn(_column(window, "length"), Qt.SortOrder.DescendingOrder)
    window.packet_table.selectRow(0)
    # The largest packet (2265 bytes) should now be row 0 after a
    # descending sort, and selecting it must resolve to its real record,
    # not whatever happens to be at index 0 in model.records.
    assert len(window.model.records[window.current_index].packet) == 2265


def test_filter_does_not_apply_until_enter_is_pressed(window):
    window.filter_edit.setText("2265")
    assert window.packet_table.row_count() == 4
    window.filter_bar.submit()
    assert window.packet_table.row_count() == 1


def test_filter_matches_deep_sip_content_not_shown_in_columns(window):
    window.filter_edit.setText("application/sdp")
    window.filter_bar.submit()
    shown = window.packet_table.shown_positions()
    assert len(shown) == 1
    assert window.model.records[shown[0]].has_sip


def test_clearing_filter_shows_all_rows(window):
    window._filter_by("2265")
    window._clear_filter()
    assert window.packet_table.row_count() == 4


def test_protocol_chip_filters_and_combines_with_text(window):
    window._set_chip("SIP")  # includes SIP/SDP
    assert window.packet_table.shown_positions() == [0]
    window._set_chip("UDP")
    assert window.packet_table.shown_positions() == [1, 2, 3]
    window.filter_edit.setText("2265")
    window.filter_bar.submit()
    assert window.packet_table.shown_positions() == [1]


def test_filter_without_matches_offers_a_way_back(window):
    window._filter_by("2265")
    window._set_chip("SIP")  # nothing is both
    assert window.list_stack.currentIndex() == 1
    window._clear_filter()
    assert window.list_stack.currentIndex() == 0


def test_default_sort_is_ascending_by_packet_number(window):
    assert _texts(window, "index") == ["1", "2", "3", "4"]


def test_editor_panel_closed_by_default(window, app):
    # isVisible() reflects actual on-screen state, which requires the
    # window to actually be shown - not just constructed.
    window.show()
    app.processEvents()

    assert not window.editor.isVisible()


def test_editor_panel_reopens_via_double_click_and_can_be_closed_again(window, app):
    window.show()
    app.processEvents()

    window.packet_table.open_requested.emit(1)
    assert window.editor.isVisible()
    assert window.current_index == 1

    window._close_editor()
    assert not window.editor.isVisible()


def test_editing_one_layer_field_does_not_corrupt_untouched_fields(window, tmp_path):
    # Regression test: editing only IP.dst via the Layers tab used to
    # also reapply every OTHER displayed field's text, including
    # IP.options (a list, displayed as "[]"). Reapplying that as the
    # literal string "[]" encoded garbage bytes into the IP header,
    # desyncing it from the IHL/length fields and shifting the UDP header
    # that followed - Wireshark reported this as a length error.
    window.packet_table.selectRow(0)
    record = window.model.records[window.current_index]
    assert record.packet["IP"].options == []  # sanity: this is what dissection sets

    window.editor.set_field("IP", "dst", "10.0.0.99")
    assert window._apply_pending()

    out_path = str(tmp_path / "out.pcap")
    window.model.save(out_path)
    reloaded = rdpcap(out_path)[0]

    assert reloaded["IP"].dst == "10.0.0.99"
    assert reloaded["IP"].options == []
    assert reloaded["IP"].len == len(bytes(reloaded["IP"]))
    assert reloaded["UDP"].len == len(bytes(reloaded["UDP"]))
