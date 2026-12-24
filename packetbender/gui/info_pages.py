"""The pages about the app itself: what it can do, and what changed."""

from __future__ import annotations

from PyQt6.QtCore import QUrl, Qt
from PyQt6.QtGui import QDesktopServices
from PyQt6.QtWidgets import (
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QScrollArea,
    QVBoxLayout,
    QWidget,
)

from packetbender import __version__
from packetbender.about import FEATURES, PROJECT_URL, SHORTCUTS, VERSIONS
from packetbender.gui import theme
from packetbender.gui.widgets import label


class _Page(QScrollArea):
    """A centred column that scrolls."""

    def __init__(self, title: str, subtitle: str) -> None:
        super().__init__()
        self.setWidgetResizable(True)
        self.setAccessibleName(title)
        page = QWidget()
        self.setWidget(page)
        outer = QHBoxLayout(page)
        outer.setContentsMargins(24, 24, 24, 24)
        column = QWidget()
        column.setMaximumWidth(1040)
        outer.addStretch(1)
        outer.addWidget(column, 100)
        outer.addStretch(1)
        self.column = QVBoxLayout(column)
        self.column.setContentsMargins(0, 0, 0, 0)
        self.column.setSpacing(14)
        self.top = QHBoxLayout()
        words = QVBoxLayout()
        words.addWidget(label(title, "hero"))
        words.addWidget(label(subtitle, "muted", wrap=True))
        self.top.addLayout(words, 1)
        self.column.addLayout(self.top)

    @staticmethod
    def card() -> tuple[QFrame, QVBoxLayout]:
        frame = QFrame()
        frame.setObjectName("card")
        layout = QVBoxLayout(frame)
        layout.setContentsMargins(20, 16, 20, 18)
        layout.setSpacing(4)
        return frame, layout


class FeaturesPage(_Page):
    def __init__(self) -> None:
        super().__init__("Features", "What you can do in PacketBender, and where to find it.")
        self._icons: list[tuple[QLabel, str]] = []
        columns = QHBoxLayout()
        columns.setSpacing(14)
        sides = [QVBoxLayout(), QVBoxLayout()]
        for side in sides:
            side.setSpacing(14)
            columns.addLayout(side, 1)
        for i, topic in enumerate(FEATURES):
            card, layout = self.card()
            heading = QHBoxLayout()
            picture = QLabel()
            picture.setFixedSize(20, 20)
            self._icons.append((picture, topic.icon))
            heading.addWidget(picture)
            heading.addSpacing(4)
            heading.addWidget(label(topic.title, "title"), 1)
            layout.addLayout(heading)
            for what, how in topic.features:
                layout.addSpacing(6)
                layout.addWidget(label(what, "strong", wrap=True))
                layout.addWidget(label(how, "muted", wrap=True))
            sides[i % 2].addWidget(card)
        for side in sides:
            side.addStretch()
        self.column.addLayout(columns)

        card, layout = self.card()
        layout.addWidget(label("Keyboard shortcuts", "title"))
        layout.addSpacing(6)
        grid = QGridLayout()
        grid.setHorizontalSpacing(16)
        grid.setVerticalSpacing(6)
        half = (len(SHORTCUTS) + 1) // 2
        for i, (keys, what) in enumerate(SHORTCUTS):
            row, side = i % half, i // half * 2
            grid.addWidget(label(keys, "strong"), row, side)
            grid.addWidget(label(what, "muted"), row, side + 1)
        grid.setColumnStretch(1, 1)
        grid.setColumnStretch(3, 1)
        layout.addLayout(grid)
        self.column.addWidget(card)
        self.column.addStretch()

    def refresh_theme(self) -> None:
        for picture, name in self._icons:
            picture.setPixmap(theme.icon(name, theme.current().accent).pixmap(18, 18))


class VersionsPage(_Page):
    def __init__(self) -> None:
        super().__init__("Versions", f"You're using PacketBender {__version__}.")
        link = QPushButton("Project page")
        link.setToolTip(f"Open {PROJECT_URL} in your browser")
        link.clicked.connect(lambda: QDesktopServices.openUrl(QUrl(PROJECT_URL)))
        self.top.addWidget(link, 0, Qt.AlignmentFlag.AlignTop)
        for version in VERSIONS:
            card, layout = self.card()
            heading = QHBoxLayout()
            heading.setSpacing(10)
            heading.addWidget(label(version.number, "title"))
            if version.number == __version__:
                heading.addWidget(label("This version", "current"))
            heading.addStretch()
            heading.addWidget(label(version.date, "muted"))
            layout.addLayout(heading)
            layout.addWidget(label(version.summary, "strong", wrap=True))
            for title, lines in (("NEW", version.new), ("IMPROVED", version.improved),
                                 ("FIXED", version.fixed)):
                if not lines:
                    continue
                layout.addSpacing(8)
                layout.addWidget(label(title, "section"))
                for line in lines:
                    row = QHBoxLayout()
                    row.setSpacing(8)
                    row.addWidget(label("•", "muted"), 0, Qt.AlignmentFlag.AlignTop)
                    row.addWidget(label(line, wrap=True), 1)
                    layout.addLayout(row)
            self.column.addWidget(card)
        self.column.addStretch()
