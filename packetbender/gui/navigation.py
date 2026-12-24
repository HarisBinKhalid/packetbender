"""The bar at the side that switches between the parts of the app."""

from __future__ import annotations

from PyQt6.QtCore import QRectF, QSize, Qt, pyqtSignal
from PyQt6.QtGui import QColor, QIcon, QPainter
from PyQt6.QtWidgets import QButtonGroup, QFrame, QToolButton, QVBoxLayout

from packetbender.gui import theme
from packetbender.gui.widgets import label


def _short(count: int) -> str:
    for size, letter in ((1_000_000, "M"), (1000, "k")):
        if count >= size:
            return f"{count / size:.1f}".removesuffix(".0") + letter
    return str(count)


class _Button(QToolButton):
    """An icon above its name, with a count in the corner."""

    def __init__(self, text: str) -> None:
        super().__init__()
        self.count = 0
        self.setText(text)
        self.setObjectName("nav")
        self.setCheckable(True)
        self.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextUnderIcon)
        self.setIconSize(QSize(22, 22))
        self.setFixedSize(82, 60)

    def set_count(self, count: int) -> None:
        self.count = count
        name = f"{self.text()}, {count:,}"
        self.setAccessibleName(name)
        self.setToolTip(name)
        self.update()

    def paintEvent(self, event) -> None:  # noqa: N802 - Qt override
        super().paintEvent(event)
        if not self.count:
            return
        colors, painter = theme.current(), QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        font = painter.font()
        font.setBold(True)
        font.setPixelSize(10)
        painter.setFont(font)
        text = _short(self.count)
        width = max(painter.fontMetrics().horizontalAdvance(text) + 10, 18)
        box = QRectF(min(self.width() / 2 + 6, self.width() - width - 3), 5, width, 17)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(QColor(colors.accent if self.isChecked() else colors.border))
        painter.drawRoundedRect(box, 8.5, 8.5)
        painter.setPen(QColor(colors.on_accent if self.isChecked() else colors.text))
        painter.drawText(box, Qt.AlignmentFlag.AlignCenter, text)


class Navigation(QFrame):
    changed = pyqtSignal()

    def __init__(self, places: tuple, more: tuple, version: str) -> None:
        """``places`` and ``more`` hold (value, name, icon); ``more`` goes at
        the bottom, above the version."""
        super().__init__()
        self.setObjectName("navigation")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(6, 10, 6, 8)
        layout.setSpacing(4)
        self._group = QButtonGroup(self)
        self._icons: dict[str, str] = {}
        self.buttons: dict[str, _Button] = {}
        for value, name, icon in (*places, *more):
            if more and value == more[0][0]:
                layout.addStretch()
            button = self.buttons[value] = _Button(name)
            self._icons[value] = icon
            self._group.addButton(button)
            layout.addWidget(button)
        version_label = label(f"v{version}", "muted")
        version_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(version_label)
        self.buttons[places[0][0]].setChecked(True)
        self._group.buttonToggled.connect(lambda _b, on: on and self.changed.emit())

    def value(self) -> str:
        return next(v for v, b in self.buttons.items() if b.isChecked())

    def set_value(self, value: str) -> None:
        self.buttons[value].setChecked(True)

    def refresh_theme(self) -> None:
        colors = theme.current()
        for value, button in self.buttons.items():
            icon = theme.icon(self._icons[value], colors.muted)
            chosen = theme.icon(self._icons[value], colors.accent)
            icon.addPixmap(chosen.pixmap(QSize(22, 22), 3.0), QIcon.Mode.Normal, QIcon.State.On)
            button.setIcon(icon)
