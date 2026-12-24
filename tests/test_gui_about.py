from PyQt6.QtGui import QDesktopServices
from PyQt6.QtTest import QTest
from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import QLabel, QPushButton
from scapy.utils import wrpcap

from packetbender import __version__, about
from packetbender.gui.main_window import MainWindow
from packetbender.gui.navigation import _short
from tests.test_calls import call_packets


def _words(page):
    return [w.text() for w in page.findChildren(QLabel)]


def test_pages_before_and_after_opening_a_capture(app, tmp_path):
    window = MainWindow()
    window.show()
    nav, pages = window.navigation, window.pages
    assert not nav.buttons["calls"].isEnabled()
    window._go_to_view("calls")
    assert nav.value() == "packets"
    assert f"v{__version__}" in _words(nav)

    window.activateWindow()  # shortcuts need this
    assert QTest.qWaitForWindowActive(window)
    QTest.keyClick(window, Qt.Key.Key_F1)
    assert pages.currentWidget() is window.features_page
    nav.set_value("versions")
    assert pages.currentWidget() is window.versions_page
    window._toggle_theme()
    window.grab()
    nav.set_value("packets")
    assert pages.currentWidget() is window.welcome_page

    nav.set_value("versions")
    path = str(tmp_path / "in.pcap")
    wrpcap(path, call_packets())
    window.open_file(path)
    assert pages.currentWidget() is window.capture_page and nav.value() == "packets"
    assert nav.buttons["calls"].isEnabled() and nav.buttons["streams"].count == 1
    nav.set_value("features")
    window._focus_filter()
    assert pages.currentWidget() is window.capture_page


def test_everything_is_listed(app, monkeypatch):
    window = MainWindow()
    words = _words(window.features_page)
    assert all(what in words for topic in about.FEATURES for what, _how in topic.features)
    words = _words(window.versions_page)
    assert words.count("This version") == 1
    assert all(v.number in words for v in about.VERSIONS)
    opened = []
    monkeypatch.setattr(QDesktopServices, "openUrl", lambda url: opened.append(url.toString()))
    window.versions_page.findChild(QPushButton).click()
    assert opened == [about.PROJECT_URL]


def test_short_counts():
    assert [_short(n) for n in (7, 999, 1000, 12_345, 3_291_000)] == [
        "7", "999", "1k", "12.3k", "3.3M"]
