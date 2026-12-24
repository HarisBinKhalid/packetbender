"""Registers PacketBender with the Linux desktop.

A Linux executable can't contain an icon. The dock, the applications menu
and the file manager take it from a launcher entry (a ``.desktop`` file) and
an icon in the user's data folder, so without those the app shows up with a
generic icon. Nothing here is used on Windows, where the ``.exe`` carries its
own icon.

Everything is per-user and undone by ``uninstall``.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

# Must match the launcher's file name: Wayland desktops find a window's icon
# by looking for "<app id>.desktop".
APP_ID = "packetbender"


def _data_home() -> Path:
    return Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local" / "share")


def launcher_path() -> Path:
    return _data_home() / "applications" / f"{APP_ID}.desktop"


def icon_path() -> Path:
    return _data_home() / "icons" / "hicolor" / "scalable" / "apps" / f"{APP_ID}.svg"


def _exec_argument(path: str) -> str:
    """Quote a path as the Desktop Entry specification asks: escaped for the
    quoted argument, then again for the string value."""
    for char in '\\"`$':
        path = path.replace(char, "\\" + char)
    return '"' + path.replace("\\", "\\\\").replace("%", "%%") + '"'


def launcher(executable: str) -> str:
    return "\n".join((
        "[Desktop Entry]",
        "Type=Application",
        "Name=PacketBender",
        "Comment=View and edit packets in capture files",
        f"Exec={_exec_argument(executable)} %f",
        f"Icon={APP_ID}",
        "Terminal=false",
        "Categories=Network;",
        "MimeType=application/vnd.tcpdump.pcap;",
        f"StartupWMClass={APP_ID}",
        "",
    ))


def install(executable: str, icon_svg: str, force: bool = False) -> bool:
    """Add or update the launcher entry. Returns whether anything changed;
    ``force`` refreshes the desktop's caches even if nothing did."""
    executable = os.path.abspath(executable)
    changed = False
    for path, content in ((icon_path(), icon_svg), (launcher_path(), launcher(executable))):
        if path.exists() and path.read_text(encoding="utf-8") == content:
            continue
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        changed = True
    if changed or force:
        _refresh()
    return changed


def _refresh() -> None:
    """Make running desktops notice added or removed files."""
    _run("update-desktop-database", str(launcher_path().parent))
    theme = icon_path().parents[2]
    if not theme.is_dir():
        return
    # Another app may have left an icon cache here. Desktops trust it over
    # the actual files as long as it's newer than this folder.
    os.utime(theme)
    if (theme / "icon-theme.cache").exists():
        _run("gtk-update-icon-cache", "-q", "-f", "-t", str(theme))


def set_file_icon(executable: str) -> None:
    """Show the icon on the executable itself in GNOME's file manager."""
    executable = os.path.abspath(executable)
    _run("gio", "set", executable, "metadata::custom-icon", icon_path().as_uri())
    try:
        os.utime(executable)  # makes an open file manager window notice
    except OSError:
        pass


def uninstall(executable: str) -> None:
    for path in (launcher_path(), icon_path()):
        path.unlink(missing_ok=True)
    _refresh()
    _run("gio", "set", "-t", "unset", os.path.abspath(executable), "metadata::custom-icon")


def _run(*command: str) -> None:
    """Run a desktop tool if it's there. These only refresh caches and
    cosmetics, so failing is fine."""
    if shutil.which(command[0]) is None:
        return
    env = dict(os.environ)
    # PyInstaller points this at its bundled libraries, which break system
    # programs; it keeps the original value alongside.
    original = env.pop("LD_LIBRARY_PATH_ORIG", None)
    env.pop("LD_LIBRARY_PATH", None)
    if original:
        env["LD_LIBRARY_PATH"] = original
    try:
        subprocess.run(command, env=env, capture_output=True, timeout=10, check=False)
    except (OSError, subprocess.SubprocessError):
        pass
