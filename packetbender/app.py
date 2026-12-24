"""Application entry point."""

from __future__ import annotations

import sys

from PyQt6.QtWidgets import QApplication

from packetbender import linux_desktop
from packetbender.gui import theme
from packetbender.gui.main_window import APP_NAME, MainWindow


def main() -> int:
    is_linux = sys.platform.startswith("linux")
    is_packaged = getattr(sys, "frozen", False)  # set by PyInstaller
    if is_linux and is_packaged:
        asked = "--install" in sys.argv[1:]
        if "--uninstall" in sys.argv[1:]:
            linux_desktop.uninstall(sys.executable)
            print("Removed PacketBender from the applications menu.")
            return 0
        try:
            changed = linux_desktop.install(sys.executable, theme.LOGO_SVG, force=asked)
            if changed or asked:
                linux_desktop.set_file_icon(sys.executable)
        except OSError as exc:  # e.g. a read-only home; only the icon is lost
            print(f"Couldn't add PacketBender to the desktop: {exc}", file=sys.stderr)
        if asked:
            print(f"Added PacketBender to the applications menu: {linux_desktop.launcher_path()}")
            return 0

    app = QApplication(sys.argv)
    app.setApplicationName(APP_NAME)
    app.setDesktopFileName(linux_desktop.APP_ID)
    window = MainWindow()
    window.show()
    # Lets a capture be opened with `packetbender file.pcap` or a file
    # manager's "Open with".
    if len(app.arguments()) > 1:
        window.open_file(app.arguments()[1])
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
