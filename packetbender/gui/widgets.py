"""Small reusable pieces shared by the packet list and the editor."""

from __future__ import annotations

from PyQt6.QtCore import QEvent, QPointF, QRectF, Qt
from PyQt6.QtGui import QColor, QPainter, QPen
from PyQt6.QtWidgets import (
    QComboBox,
    QLabel,
    QLineEdit,
    QStyle,
    QStyledItemDelegate,
    QStyleOptionViewItem,
    QWidget,
)

from packetbender.gui import theme

# Holds the text an editable cell was loaded with, so an edited one can be
# marked until it's applied.
ORIGINAL_ROLE = Qt.ItemDataRole.UserRole + 1
# True for a value that's calculated unless the user types over it.
AUTO_ROLE = Qt.ItemDataRole.UserRole + 3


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


class ValueDelegate(QStyledItemDelegate):
    """Draws values so it's plain which can be edited: those sit in an input
    box, with a pencil under the mouse. Others are bare muted text, with a
    lock where a value would be. Edited values stand out until applied."""

    ROW_HEIGHT = 34

    def __init__(self, parent, value_columns: tuple[int, ...]) -> None:
        super().__init__(parent)
        self.value_columns = value_columns
        parent.setMouseTracking(True)

    def sizeHint(self, option, index):  # noqa: N802 - Qt override
        size = super().sizeHint(option, index)
        size.setHeight(self.ROW_HEIGHT)
        return size

    def is_editable(self, index) -> bool:
        return index.column() in self.value_columns and bool(
            index.flags() & Qt.ItemFlag.ItemIsEditable
        )

    @staticmethod
    def _box(option) -> QRectF:
        return QRectF(option.rect).adjusted(2.5, 3.5, -4.5, -3.5)

    def paint(self, painter: QPainter, option, index) -> None:
        # Spanned rows (layer titles) and checkboxes draw as usual.
        if index.column() not in self.value_columns or index.data(ORIGINAL_ROLE) is None:
            super().paint(painter, option, index)
            return
        opt = QStyleOptionViewItem(option)
        self.initStyleOption(opt, index)
        text, opt.text = opt.text, ""
        opt.widget.style().drawControl(
            QStyle.ControlElement.CE_ItemViewItem, opt, painter, opt.widget
        )
        colors = theme.current()
        editable = self.is_editable(index)
        edited = index.data(ORIGINAL_ROLE) != text
        hovered = editable and bool(option.state & QStyle.StateFlag.State_MouseOver)
        box = self._box(option)

        painter.save()
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        if editable:
            border = colors.edited if edited else colors.accent if hovered else colors.border
            painter.setPen(QPen(QColor(border), 1))
            painter.setBrush(QColor(colors.raised))
            painter.drawRoundedRect(box, 5, 5)
        icon_name = "edit" if hovered else None if editable else "lock"
        text_rect = box.adjusted(8, 0, -8, 0)
        if icon_name:
            size = 14
            theme.icon(icon_name, colors.muted).paint(
                painter, int(box.right()) - size - 6, int(box.center().y() - size / 2), size, size
            )
            text_rect.setRight(text_rect.right() - size - 4)
        font = opt.font
        font.setBold(edited)
        painter.setFont(font)
        muted = not editable or index.data(AUTO_ROLE)
        painter.setPen(QColor(
            colors.edited if edited else colors.muted if muted else colors.text
        ))
        shown = painter.fontMetrics().elidedText(
            text.replace("\n", " "), Qt.TextElideMode.ElideRight, int(text_rect.width())
        )
        painter.drawText(
            text_rect, Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter, shown
        )
        painter.restore()

    def createEditor(self, parent, option, index):  # noqa: N802 - Qt override
        editor = super().createEditor(parent, option, index)
        if isinstance(editor, QLineEdit):
            # Pass on each keystroke, so the value is checked and can be
            # applied without having to leave the box first.
            editor.setProperty("before", index.data())
            editor.textEdited.connect(lambda _text: self.commitData.emit(editor))
        return editor

    def setEditorData(self, editor, index) -> None:  # noqa: N802 - Qt override
        # Our own commits come back here; resetting the text would move the
        # cursor while typing.
        if not isinstance(editor, QLineEdit) or editor.text() != index.data():
            super().setEditorData(editor, index)

    def eventFilter(self, editor, event) -> bool:  # noqa: N802 - Qt override
        if (isinstance(editor, QLineEdit) and event.type() == QEvent.Type.KeyPress
                and event.key() == Qt.Key.Key_Escape):
            editor.setText(editor.property("before"))
            self.commitData.emit(editor)
        return super().eventFilter(editor, event)

    def updateEditorGeometry(self, editor, option, _index) -> None:  # noqa: N802
        editor.setGeometry(self._box(option).toAlignedRect())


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
