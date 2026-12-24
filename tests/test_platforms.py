"""Behaviour that differs between Linux and Windows."""

import os
import struct
from pathlib import Path

from PyQt6.QtGui import QImage, QKeySequence

from packetbender.gui import packet_table
from packetbender.gui.main_window import MainWindow


def test_time_is_shown_even_if_the_os_cannot_convert_it(monkeypatch):
    class WindowsDatetime(packet_table.datetime):
        @classmethod
        def fromtimestamp(cls, *_args):
            raise OSError(22, "Invalid argument")

    monkeypatch.setattr(packet_table, "datetime", WindowsDatetime)
    assert packet_table._format_time(1.5) == "1970-01-01 00:00:01.500000 UTC"


def test_redo_accepts_both_platforms_shortcuts(app):
    shortcuts = MainWindow().redo_action.shortcuts()
    assert {s.toString() for s in shortcuts} == {"Ctrl+Shift+Z", "Ctrl+Y"}
    assert QKeySequence(QKeySequence.StandardKey.Redo) in shortcuts


def test_recent_files_treat_windows_paths_differing_in_case_as_one(app, monkeypatch, tmp_path):
    window = MainWindow()
    monkeypatch.setattr(os.path, "normcase", str.lower)
    window._remember_recent(str(tmp_path / "Call.pcap"))
    window._remember_recent(str(tmp_path / "call.PCAP"))
    assert window._recent() == [str(tmp_path / "call.PCAP")]


def test_windows_icon_has_every_size(app):
    root = Path(__file__).parent.parent
    data = (root / "assets" / "packetbender.ico").read_bytes()
    _reserved, kind, count = struct.unpack_from("<HHH", data)
    assert kind == 1
    sizes = []
    for i in range(count):
        entry = struct.unpack_from("<BBBBHHII", data, 6 + 16 * i)
        length, offset = entry[6:]
        image = QImage.fromData(data[offset:offset + length])
        assert image.width() == image.height() == (entry[0] or 256)
        sizes.append(image.width())
    assert {16, 32, 48, 256} <= set(sizes)
    assert "icon='assets/packetbender.ico'" in (root / "packetbender.spec").read_text("utf-8")
