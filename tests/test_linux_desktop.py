import subprocess
import sys

import pytest

from packetbender import linux_desktop

pytestmark = pytest.mark.skipif(
    not sys.platform.startswith("linux"), reason="launcher entries are Linux-only"
)


@pytest.fixture(autouse=True)
def data_home(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    commands = []
    monkeypatch.setattr(linux_desktop, "_run", lambda *command: commands.append(command[0]))
    return commands


def test_install_update_and_uninstall():
    assert linux_desktop.install("/opt/packetbender", "<svg/>")
    assert linux_desktop.icon_path().read_text() == "<svg/>"
    assert 'Exec="/opt/packetbender" %f' in linux_desktop.launcher_path().read_text()
    assert not linux_desktop.install("/opt/packetbender", "<svg/>")  # nothing to do
    assert linux_desktop.install("/moved/packetbender", "<svg/>")
    assert "/moved/" in linux_desktop.launcher_path().read_text()
    linux_desktop.uninstall("/moved/packetbender")
    assert not linux_desktop.launcher_path().exists()
    assert not linux_desktop.icon_path().exists()


def test_another_apps_icon_cache_is_refreshed(data_home):
    # A stale cache would hide the icon from the desktop.
    theme = linux_desktop.icon_path().parents[2]
    theme.mkdir(parents=True)
    (theme / "icon-theme.cache").write_bytes(b"")
    linux_desktop.install("/opt/packetbender", "<svg/>")
    assert "gtk-update-icon-cache" in data_home
    data_home.clear()
    linux_desktop.install("/opt/packetbender", "<svg/>")
    assert data_home == []
    linux_desktop.install("/opt/packetbender", "<svg/>", force=True)
    assert "gtk-update-icon-cache" in data_home


def test_launcher_name_is_the_app_id():
    # How Wayland desktops connect a window to its icon.
    assert linux_desktop.launcher_path().stem == linux_desktop.APP_ID


def test_paths_with_special_characters_are_quoted():
    path = '/home/a b/100%/$x"y'
    quoted = linux_desktop._exec_argument(path)
    unescaped = quoted.replace("\\\\", "\\").replace("%%", "%")
    # The quoting rules are the shell's, for double quotes.
    shown = subprocess.run(["sh", "-c", f"printf %s {unescaped}"], capture_output=True, text=True)
    assert shown.stdout == path
