"""Behaviour that differs between Linux and Windows."""

import os

from PyQt6.QtGui import QKeySequence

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
