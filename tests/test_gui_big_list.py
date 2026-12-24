import pytest
from PyQt6.QtCore import Qt
from scapy.layers.inet import IP, UDP
from scapy.layers.l2 import Ether
from scapy.packet import Raw
from scapy.utils import wrpcap

from packetbender.gui import main_window
from packetbender.gui.columns import standard
from packetbender.gui.main_window import MainWindow


@pytest.fixture(scope="module")
def capture(tmp_path_factory):
    path = str(tmp_path_factory.mktemp("big") / "big.pcap")
    packets = []
    for i in range(3000):
        packet = Ether(src="aa:aa:aa:aa:aa:aa", dst="bb:bb:bb:bb:bb:bb") / IP(src=f"10.0.{i % 7}.1", dst="10.0.0.2") / UDP(
            sport=5000 + i % 50, dport=6000) / Raw(b"%d" % i)
        packet.time = 1000 + i
        packets.append(packet)
    wrpcap(path, packets)
    return path


@pytest.fixture
def window(app, capture):
    w = MainWindow()
    w.open_file(capture)
    return w


def _column(window, key):
    if window.packet_table.column_index(key) < 0:
        window.packet_table.add_column(standard(key))
    return window.packet_table.column_index(key)


def test_only_rows_that_are_shown_are_worked_out(window):
    assert len(window.packet_table.source._summaries) < 500


def test_sorting_keeps_the_selection(window):
    table = window.packet_table
    table.highlight([10, 20])
    table.sortByColumn(_column(window, "src_port"), Qt.SortOrder.DescendingOrder)
    assert table.selected_positions() == [10, 20]
    ports = [window.model.records[p].head.sport for p in table.shown_positions()]
    assert ports == sorted(ports, reverse=True)
    table.sortByColumn(0, Qt.SortOrder.DescendingOrder)
    assert table.shown_positions()[0] == 2999
    table.sortByColumn(0, Qt.SortOrder.AscendingOrder)
    assert table.shown_positions() == list(range(3000))


def test_filtering_a_sorted_list(window):
    table = window.packet_table
    table.sortByColumn(_column(window, "src_port"), Qt.SortOrder.DescendingOrder)
    window._filter_by("ip.src == 10.0.3.1")
    shown = table.shown_positions()
    assert set(shown) == set(range(3, 3000, 7))
    assert all(table.position_at_row(table.row_of(p)) == p for p in shown)
    assert table.row_of(0) is None


def test_select_all(window):
    window.packet_table.selectAll()
    assert window.packet_table.selected_positions() == list(range(3000))


def test_a_filter_too_slow_to_check_while_typing(window, monkeypatch):
    monkeypatch.setattr(main_window, "QUICK_CHECK_S", -1)
    bar = window.filter_bar
    bar.edit.setText("udp.port == 1")
    bar._check()
    assert not bar.edit.property("invalid") and not bar.edit.property("valid")
    bar.submit()  # looks at everything
    assert window.packet_table.proxy.visible is None  # and finds nothing
