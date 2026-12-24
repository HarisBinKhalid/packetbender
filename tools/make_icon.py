"""Write assets/packetbender.ico, the executable's icon, from the logo drawn
in the app. Run this after changing the logo in packetbender/gui/theme.py:

    python tools/make_icon.py
"""

import struct
import sys
from pathlib import Path

from PyQt6.QtCore import QBuffer, QIODevice
from PyQt6.QtGui import QGuiApplication

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from packetbender.gui import theme  # noqa: E402

# What Windows uses for lists, the taskbar and large tiles at common scalings.
SIZES = (16, 20, 24, 32, 40, 48, 64, 128, 256)


def png(size: int) -> bytes:
    buffer = QBuffer()
    buffer.open(QIODevice.OpenModeFlag.WriteOnly)
    theme.logo(size, scale=1).save(buffer, "PNG")
    return bytes(buffer.data())


def ico(images: dict[int, bytes]) -> bytes:
    """An .ico is a small directory followed by the images themselves."""
    directory = struct.pack("<HHH", 0, 1, len(images))
    offset = len(directory) + 16 * len(images)
    for size, data in images.items():
        side = size % 256  # 256 is stored as 0
        directory += struct.pack("<BBBBHHII", side, side, 0, 0, 1, 32, len(data), offset)
        offset += len(data)
    return directory + b"".join(images.values())


if __name__ == "__main__":
    app = QGuiApplication(sys.argv)
    target = ROOT / "assets" / "packetbender.ico"
    target.parent.mkdir(exist_ok=True)
    target.write_bytes(ico({size: png(size) for size in SIZES}))
    print(f"Wrote {target}")
