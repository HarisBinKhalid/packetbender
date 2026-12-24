"""Application entry point."""

from __future__ import annotations

import sys

from PyQt6.QtWidgets import QApplication

from packetbender.gui.main_window import APP_NAME, MainWindow


def main() -> int:
    app = QApplication(sys.argv)
    app.setApplicationName(APP_NAME)
    window = MainWindow()
    window.show()
    # Lets a capture be opened with `packetbender file.pcap` or a file
    # manager's "Open with".
    if len(app.arguments()) > 1:
        window.open_file(app.arguments()[1])
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
