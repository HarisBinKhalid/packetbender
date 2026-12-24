"""Small reusable pieces shared by the packet list and the editor."""

from __future__ import annotations

from PyQt6.QtCore import QPointF, QRectF, Qt
from PyQt6.QtGui import QColor, QPainter, QPen
from PyQt6.QtWidgets import (
    QComboBox,
    QLabel,
    QStyle,
    QStyledItemDelegate,
    QStyleOptionViewItem,
    QWidget,
)

from packetbender.gui import theme

# Holds the text an editable cell was loaded with, so an edited one can be
# marked until it's applied.
ORIGINAL_ROLE = Qt.ItemDataRole.UserRole + 1


def set_state(widget: QWidget, name: str, value: bool) -> None:
    """Set a property the stylesheet reacts to, e.g. ``edited``."""
    if widget.property(name) != value:
        widget.setProperty(name, value)
        widget.style().unpolish(widget)
        widget.style().polish(widget)


def label(text: str = "", name: str = "", wrap: bool = False) -> QLabel:
    result = QLabel(text)
    result.setTextFormat(Qt.TextFormat.PlainText)  # packet data isn't markup
    result.setObjectName(name)
    result.setWordWrap(wrap)
    return result


def picture(pixmap) -> QLabel:
    result = QLabel()
    result.setPixmap(pixmap)
    result.setFixedSize(pixmap.deviceIndependentSize().toSize())
    return result


class ComboBox(QComboBox):
    """A stylesheet-bordered QComboBox loses its arrow; draw one back."""

    def paintEvent(self, event) -> None:  # noqa: N802 - Qt override
        super().paintEvent(event)
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.setPen(QPen(QColor(theme.current().muted), 1.8))
        x, y = self.width() - 15, self.height() / 2
        painter.drawPolyline([QPointF(x - 4, y - 2), QPointF(x, y + 2), QPointF(x + 4, y - 2)])

    def wheelEvent(self, event) -> None:  # noqa: N802 - Qt override
        # Scrolling past this must not silently change what Apply will do.
        event.ignore()


class EditedDelegate(QStyledItemDelegate):
    """Highlights cells whose text differs from what was loaded."""

    def initStyleOption(self, option: QStyleOptionViewItem, index) -> None:  # noqa: N802
        super().initStyleOption(option, index)
        original = index.data(ORIGINAL_ROLE)
        if original is not None and original != index.data(Qt.ItemDataRole.DisplayRole):
            option.font.setBold(True)
            color = QColor(theme.current().edited)
            option.palette.setColor(option.palette.ColorRole.Text, color)
            option.palette.setColor(option.palette.ColorRole.HighlightedText, color)


class BadgeDelegate(QStyledItemDelegate):
    """Draws a protocol name as a tinted pill."""

    def paint(self, painter: QPainter, option, index) -> None:
        opt = QStyleOptionViewItem(option)
        self.initStyleOption(opt, index)
        text, opt.text = opt.text, ""
        opt.widget.style().drawControl(
            QStyle.ControlElement.CE_ItemViewItem, opt, painter, opt.widget
        )
        color = QColor(theme.current().protocol_color(text))
        font = opt.font
        font.setBold(True)
        font.setPointSizeF(font.pointSizeF() * 0.85)
        painter.save()
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.setFont(font)
        metrics = painter.fontMetrics()
        height = metrics.height() + 4
        rect = QRectF(
            option.rect.x() + 8, option.rect.center().y() - height / 2 + 0.5,
            min(metrics.horizontalAdvance(text) + 16, option.rect.width() - 10), height,
        )
        tint = QColor(color)
        tint.setAlpha(38)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(tint)
        painter.drawRoundedRect(rect, height / 2, height / 2)
        painter.setPen(color)
        painter.drawText(rect, Qt.AlignmentFlag.AlignCenter, text)
        painter.restore()
