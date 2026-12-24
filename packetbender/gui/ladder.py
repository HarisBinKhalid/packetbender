"""A call drawn as a ladder: one column per host, one arrow per message."""

from __future__ import annotations

from dataclasses import dataclass, field

from PyQt6.QtCore import QEvent, QPoint, QPointF, QRectF, Qt, pyqtSignal
from PyQt6.QtGui import QColor, QPainter, QPen, QPolygonF
from PyQt6.QtWidgets import QScrollArea, QSizePolicy, QToolTip, QVBoxLayout, QWidget

from packetbender.gui import theme

_GUTTER = 74  # for the times
_COLUMN = 160  # at least; it scrolls sideways if there are too many
_ROW, _NOTE = 40, 17
_HEAD = 34


@dataclass
class Rung:
    """One line of the ladder. ``source`` is empty for a line that only
    exists in the other version, which leaves a space to keep them level."""
    key: int  # which step of the call this is
    time: float = 0.0
    source: str = ""
    target: str = ""
    text: str = ""
    kind: str = "SIP"  # a protocol name, for its colour
    state: str = ""  # "changed", "added" or "removed"
    note: str = ""
    details: list[str] = field(default_factory=list)
    has_note: bool = False  # here or in the other version

    @property
    def height(self) -> int:
        return _ROW + (_NOTE if self.has_note else 0)


class _Heads(QWidget):
    """The host names. Stays put while the ladder scrolls."""

    def __init__(self, ladder: "_Canvas") -> None:
        super().__init__()
        self.ladder = ladder
        self.offset = 0  # how far the ladder is scrolled sideways
        self.setFixedHeight(_HEAD)

    def scroll_to(self, offset: int) -> None:
        self.offset = offset
        self.update()

    def paintEvent(self, _event) -> None:  # noqa: N802 - Qt override
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        colors = theme.current()
        font = painter.font()
        font.setBold(True)
        painter.setFont(font)
        painter.translate(-self.offset, 0)
        width = self.ladder.column_width()
        for host, x in self.ladder.columns().items():
            text = painter.fontMetrics().elidedText(
                host, Qt.TextElideMode.ElideMiddle, int(width) - 24
            )
            wide = painter.fontMetrics().horizontalAdvance(text) + 18
            box = QRectF(x - wide / 2, 3, wide, _HEAD - 9)
            painter.setPen(QPen(QColor(colors.border), 1))
            painter.setBrush(QColor(colors.raised))
            painter.drawRoundedRect(box, 6, 6)
            painter.setPen(QColor(colors.text))
            painter.drawText(box, Qt.AlignmentFlag.AlignCenter, text)


class _Canvas(QWidget):
    clicked = pyqtSignal(int)
    moved = pyqtSignal(int)  # to a rung, with the keyboard
    opened = pyqtSignal(int)
    menu_requested = pyqtSignal(int, QPoint)  # and where on the screen

    def __init__(self) -> None:
        super().__init__()
        self.rungs: list[Rung] = []
        self.current: int | None = None
        self.hovered: int | None = None
        self.setMouseTracking(True)
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)

    # Layout ------------------------------------------------------------
    def set_rungs(self, rungs: list[Rung]) -> None:
        self.rungs = rungs
        self.hovered = None
        self._hosts = list(dict.fromkeys(
            host for r in rungs if r.source for host in (r.source, r.target)
        ))
        self.setFixedHeight(sum(r.height for r in rungs) + 12)
        self.setMinimumWidth(_GUTTER + _COLUMN * max(len(self._hosts), 2))
        self.update()

    def column_width(self) -> float:
        return (self.width() - _GUTTER) / max(len(self._hosts), 1)

    def columns(self) -> dict[str, float]:
        width = self.column_width()
        return {h: _GUTTER + width * (i + 0.5) for i, h in enumerate(self._hosts)}

    def row_top(self, row: int) -> int:
        return sum(r.height for r in self.rungs[:row])

    def row_of(self, key: int | None) -> int | None:
        return next((i for i, r in enumerate(self.rungs) if r.key == key and r.source), None)

    def _row_at(self, y: float) -> int | None:
        top = 0
        for i, rung in enumerate(self.rungs):
            top += rung.height
            if y < top:
                return i if rung.source else None
        return None

    # Drawing -----------------------------------------------------------
    def paintEvent(self, event) -> None:  # noqa: N802 - Qt override
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        colors = theme.current()
        columns = self.columns()
        painter.setPen(QPen(QColor(colors.border), 1.5))
        for x in columns.values():
            painter.drawLine(QPointF(x, 0), QPointF(x, self.height()))
        top = 0
        for i, rung in enumerate(self.rungs):
            if rung.source and top < event.rect().bottom() and (
                top + rung.height > event.rect().top()
            ):
                self._paint_rung(painter, rung, top, columns, i)
            top += rung.height

    def _paint_rung(self, painter, rung: Rung, top: int, columns: dict, row: int) -> None:
        colors = theme.current()
        if rung.key == self.current or row == self.hovered:
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(QColor(
                colors.selection if rung.key == self.current else colors.raised
            ))
            painter.drawRoundedRect(QRectF(4, top + 1, self.width() - 8, rung.height - 2), 6, 6)
        color = QColor({
            "changed": colors.edited, "added": colors.success, "removed": colors.danger,
        }.get(rung.state) or colors.protocol_color(rung.kind))

        base = painter.font()
        painter.setPen(QColor(colors.muted))
        painter.drawText(QRectF(12, top, _GUTTER - 12, _ROW),
                         Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter,
                         f"{rung.time:.3f}")

        a, b = columns[rung.source], columns[rung.target]
        to_self = a == b
        if to_self:
            b = a + self.column_width() * 0.3
        y, ahead = top + 28, 1 if b > a else -1
        is_media = rung.kind == "RTP"
        style = Qt.PenStyle.DashLine if rung.state == "removed" else Qt.PenStyle.SolidLine
        painter.setPen(QPen(color, 4 if is_media else 1.8, style, Qt.PenCapStyle.FlatCap))
        painter.drawLine(QPointF(a, y), QPointF(b - ahead * 8, y))
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(color)
        size = 6 if is_media else 4.5
        painter.drawPolygon(QPolygonF([
            QPointF(b, y), QPointF(b - ahead * 10, y - size), QPointF(b - ahead * 10, y + size)
        ]))

        font = painter.font()
        font.setBold(True)
        painter.setFont(font)
        painter.setPen(color if rung.state else QColor(colors.text))
        left, width = min(a, b), abs(b - a)
        if to_self:
            width = self.width() - left - 8
        mark = {"changed": "● ", "added": "+ ", "removed": "− "}.get(rung.state, "")
        # Leaves the arrow's ends clear of text.
        room = QRectF(left + 8, top + 5, width - 16, 19)
        align = Qt.AlignmentFlag.AlignLeft if to_self else Qt.AlignmentFlag.AlignHCenter
        painter.drawText(room, align | Qt.AlignmentFlag.AlignVCenter,
                         painter.fontMetrics().elidedText(
                             mark + rung.text, Qt.TextElideMode.ElideRight, int(room.width())))
        painter.setFont(base)
        if rung.note:
            font = painter.font()
            font.setPointSizeF(font.pointSizeF() * 0.88)
            painter.setFont(font)
            painter.setPen(QColor(colors.muted))
            room = QRectF(_GUTTER, top + _ROW - 6, self.width() - _GUTTER - 8, _NOTE + 2)
            painter.drawText(room, Qt.AlignmentFlag.AlignCenter,
                             painter.fontMetrics().elidedText(
                                 rung.note, Qt.TextElideMode.ElideRight, int(room.width())))
            painter.setFont(base)

    # Input -------------------------------------------------------------
    def mouseMoveEvent(self, event) -> None:  # noqa: N802 - Qt override
        row = self._row_at(event.position().y())
        if row != self.hovered:
            self.hovered = row
            self.setCursor(Qt.CursorShape.ArrowCursor if row is None
                           else Qt.CursorShape.PointingHandCursor)
            self.update()

    def leaveEvent(self, _event) -> None:  # noqa: N802 - Qt override
        self.hovered = None
        self.update()

    def mousePressEvent(self, event) -> None:  # noqa: N802 - Qt override
        row = self._row_at(event.position().y())
        if row is not None and event.button() == Qt.MouseButton.LeftButton:
            self.clicked.emit(self.rungs[row].key)

    def mouseDoubleClickEvent(self, event) -> None:  # noqa: N802 - Qt override
        row = self._row_at(event.position().y())
        if row is not None and event.button() == Qt.MouseButton.LeftButton:
            self.opened.emit(self.rungs[row].key)

    def contextMenuEvent(self, event) -> None:  # noqa: N802 - Qt override
        where = event.globalPos()
        if event.reason() == event.Reason.Keyboard:
            row = self.row_of(self.current)
            if row is not None:
                where = self.mapToGlobal(QPoint(_GUTTER, self.row_top(row) + _ROW))
        else:
            row = self._row_at(event.pos().y())
        if row is not None:
            self.menu_requested.emit(self.rungs[row].key, where)

    def keyPressEvent(self, event) -> None:  # noqa: N802 - Qt override
        step = {Qt.Key.Key_Up: -1, Qt.Key.Key_Down: 1}.get(event.key())
        keys = [r.key for r in self.rungs if r.source]
        if event.key() in (Qt.Key.Key_Return, Qt.Key.Key_Enter) and self.current in keys:
            self.opened.emit(self.current)
            return
        if step is None or not keys:
            super().keyPressEvent(event)
            return
        at = keys.index(self.current) + step if self.current in keys else 0
        self.moved.emit(keys[max(0, min(at, len(keys) - 1))])

    def event(self, event) -> bool:
        if event.type() == QEvent.Type.ToolTip:
            row = self._row_at(event.pos().y())
            details = self.rungs[row].details if row is not None else []
            # Plain text: packet data must not be read as markup.
            QToolTip.showText(event.globalPos(), "\n".join(details[:12]), self)
            return True
        return super().event(event)


class Ladder(QWidget):
    """A ladder with its heading, in a scroll area."""
    # Each gives the rung's key.
    clicked = pyqtSignal(int)
    moved = pyqtSignal(int)
    opened = pyqtSignal(int)
    menu_requested = pyqtSignal(int, QPoint)

    def __init__(self, name: str) -> None:
        super().__init__()
        self.canvas = _Canvas()
        self.canvas.set_rungs([])
        self.canvas.setAccessibleName(name)
        self.heads = _Heads(self.canvas)
        self.scroll = QScrollArea()
        self.scroll.setWidget(self.canvas)
        self.scroll.setWidgetResizable(True)
        self.scroll.horizontalScrollBar().valueChanged.connect(self.heads.scroll_to)
        self.scroll.viewport().installEventFilter(self)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        layout.addWidget(self.heads)
        layout.addWidget(self.scroll, 1)
        self.canvas.clicked.connect(self.clicked)
        self.canvas.moved.connect(self.moved)
        self.canvas.opened.connect(self.opened)
        self.canvas.menu_requested.connect(self.menu_requested)

    def set_rungs(self, rungs: list[Rung]) -> None:
        self.canvas.set_rungs(rungs)
        self.heads.update()

    def mark(self, key: int | None) -> None:
        self.canvas.current = key
        self.canvas.update()

    def set_current(self, key: int | None) -> None:
        """Mark a rung and scroll to it. One that's already marked stays
        where it is, so that it doesn't move between two clicks."""
        if key == self.canvas.current:
            return
        self.mark(key)
        row = self.canvas.row_of(key)
        if row is not None:
            columns, rung = self.canvas.columns(), self.canvas.rungs[row]
            a, b = columns[rung.source], columns[rung.target]
            room = self.scroll.viewport().width() // 2
            self.scroll.ensureVisible(int(a + b) // 2, self.canvas.row_top(row) + 20,
                                      min(int(abs(b - a) / 2) + 20, room), 40)

    def eventFilter(self, _watched, event) -> bool:  # noqa: N802 - Qt override
        if event.type() == QEvent.Type.Resize:
            self.heads.update()
        return False
