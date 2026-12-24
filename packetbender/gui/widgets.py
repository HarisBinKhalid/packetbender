"""Small reusable pieces shared by the packet list and the editor."""

from __future__ import annotations

from PyQt6.QtCore import (
    QEvent,
    QItemSelection,
    QItemSelectionModel,
    QPersistentModelIndex,
    QPointF,
    QRectF,
    Qt,
    pyqtSignal,
)
from PyQt6.QtGui import QColor, QMouseEvent, QPainter, QPen
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QButtonGroup,
    QCheckBox,
    QComboBox,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QStyle,
    QStyledItemDelegate,
    QStyleOptionButton,
    QStyleOptionViewItem,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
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


def _draw_check(painter: QPainter, center: QPointF, checked: bool, enabled: bool = True) -> None:
    """Qt's own checkboxes hardly show on a dark background."""
    colors = theme.current()
    box = QRectF(0, 0, 16, 16)
    box.moveCenter(center)
    painter.save()
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    fill = colors.accent if enabled else colors.border
    painter.setPen(QPen(QColor(fill if checked or not enabled else colors.muted), 1.4))
    painter.setBrush(QColor(fill if checked else colors.surface))
    painter.drawRoundedRect(box, 4, 4)
    if checked:
        painter.setPen(QPen(QColor(colors.on_accent if enabled else colors.muted), 2))
        painter.drawPolyline([box.topLeft() + QPointF(*p) for p in ((4, 8), (7, 11), (12, 5))])
    painter.restore()


class CheckBox(QCheckBox):
    def paintEvent(self, event) -> None:  # noqa: N802 - Qt override
        super().paintEvent(event)
        option = QStyleOptionButton()
        self.initStyleOption(option)
        box = self.style().subElementRect(
            QStyle.SubElement.SE_CheckBoxIndicator, option, self)
        _draw_check(QPainter(self), QRectF(box).center(), self.isChecked(), self.isEnabled())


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
    # The box being typed in was right-clicked: it, its index, where.
    menu_requested = pyqtSignal(object, object, object)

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
            editor.setProperty("place", QPersistentModelIndex(index))
            editor.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
            # Not lambdas that hold the editor: Qt made it, so Python may
            # clear them while they're still connected (see HANDOFF.md).
            editor.textEdited.connect(self._on_typed)
            editor.customContextMenuRequested.connect(self._on_editor_menu)
        return editor

    def _on_typed(self, _text: str) -> None:
        self.commitData.emit(self.sender())

    def _on_editor_menu(self, pos) -> None:
        editor = self.sender()
        self.menu_requested.emit(editor, editor.property("place"), editor.mapToGlobal(pos))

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


class Choice(QWidget):
    """A row of buttons of which one is pressed."""
    changed = pyqtSignal()

    def __init__(self, options: tuple[tuple[str, str], ...]) -> None:
        super().__init__()
        row = QHBoxLayout(self)
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(6)
        self._group = QButtonGroup(self)
        self.buttons: dict[str, QPushButton] = {}
        for value, text in options:
            button = QPushButton(text)
            button.setObjectName("chip")
            button.setCheckable(True)
            self._group.addButton(button)
            self.buttons[value] = button
            row.addWidget(button)
        next(iter(self.buttons.values())).setChecked(True)
        self._group.buttonToggled.connect(lambda _b, on: on and self.changed.emit())

    def value(self) -> str:
        return next(v for v, b in self.buttons.items() if b.isChecked())

    def set_value(self, value: str) -> None:
        self.buttons[value].setChecked(True)


class _CheckDelegate(QStyledItemDelegate):
    """A checkbox that's ticked while its row is selected."""

    def paint(self, painter: QPainter, option, index) -> None:
        super().paint(painter, option, index)
        _draw_check(painter, QRectF(option.rect).center(),
                    bool(option.state & QStyle.StateFlag.State_Selected))


class ListTable(QTableWidget):
    """A short read-only list to choose from. Rows that differ from the
    capture are marked. With ``several``, more than one can be chosen: with
    the checkboxes, or with Shift or Ctrl as in any list."""

    MAX_ROWS = 5  # shown before it scrolls

    def __init__(self, columns: tuple[str, ...], widths: tuple[int, ...], name: str,
                 several: bool = False) -> None:
        self.several = several
        if several:
            columns, widths = ("", *columns), (38, *widths)
        super().__init__(0, len(columns))
        self.setAccessibleName(name)
        self.setHorizontalHeaderLabels(columns)
        self.setShowGrid(False)
        self.setWordWrap(False)
        self.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.setSelectionMode(
            QAbstractItemView.SelectionMode.ExtendedSelection if several
            else QAbstractItemView.SelectionMode.SingleSelection
        )
        if several:
            self.setItemDelegateForColumn(0, _CheckDelegate(self))
        self.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.verticalHeader().hide()
        self.verticalHeader().setDefaultSectionSize(32)
        header = self.horizontalHeader()
        header.setHighlightSections(False)
        header.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        header.setStretchLastSection(True)
        for i, width in enumerate(widths):
            self.setColumnWidth(i, width)

    def selectionCommand(self, index, event=None):  # noqa: N802 - Qt override
        flag = QItemSelectionModel.SelectionFlag
        if self.several and index.isValid() and index.column() == 0 and isinstance(
            event, QMouseEvent
        ) and not event.modifiers() & Qt.KeyboardModifier.ShiftModifier:
            # A checkbox changes only its own row.
            pressed = event.type() in (QEvent.Type.MouseButtonPress,
                                       QEvent.Type.MouseButtonDblClick)
            return flag.Toggle | flag.Rows if pressed else flag.NoUpdate
        return super().selectionCommand(index, event)

    def chosen(self) -> list[int]:
        return sorted(i.row() for i in self.selectionModel().selectedRows())

    def choose(self, rows: list[int]) -> None:
        model, flag = self.selectionModel(), QItemSelectionModel.SelectionFlag
        selection = QItemSelection()
        for row in rows:
            index = self.model().index(row, 0)
            selection.select(index, index)
        if rows:
            model.setCurrentIndex(self.model().index(rows[0], int(self.several)), flag.NoUpdate)
        model.select(selection, flag.ClearAndSelect | flag.Rows)

    def show_rows(self, rows: list[tuple[str, tuple]], chosen: list[int]) -> None:
        """``rows`` holds (state, texts); state as in ``calls.Step``."""
        colors = theme.current()
        shades = {"changed": colors.edited, "added": colors.success, "removed": colors.danger}
        self.setRowCount(len(rows))
        for r, (state, texts) in enumerate(rows):
            if self.several:
                tick = QTableWidgetItem()
                tick.setToolTip("Tick several to compare them")
                self.setItem(r, 0, tick)
            for c, text in enumerate(texts, int(self.several)):
                mark = c == int(self.several) and state
                item = QTableWidgetItem(f"●  {text}" if mark else text)
                item.setToolTip(text)
                if mark:
                    item.setForeground(QColor(shades[state]))
                    item.setToolTip(f"{text}\n{state.capitalize()} since it was captured")
                self.setItem(r, c, item)
        height = self.horizontalHeader().sizeHint().height() + 4
        self.setFixedHeight(height + 32 * max(1, min(len(rows), self.MAX_ROWS))
                            + self.horizontalScrollBar().sizeHint().height())
        self.choose(chosen if rows else [])


class ChangeList(QFrame):
    """What was edited, one line per distinct change."""

    MAX_LINES = 5

    def __init__(self, margin: int = 14) -> None:
        super().__init__()
        layout = QVBoxLayout(self)
        layout.setContentsMargins(margin, 0, margin, 0)
        self.text = label(wrap=True)
        layout.addWidget(self.text)
        self._has_changes = False

    def show_changes(self, changes: list, otherwise: str) -> None:
        """``changes`` holds ``calls.Difference`` objects."""
        def line(change) -> str:
            packets = f"{change.count:,} packet{'' if change.count == 1 else 's'}"
            return f"●  {change.label}:  {change.text}   ({packets})"
        lines = [line(c) for c in changes[:self.MAX_LINES]]
        if len(changes) > self.MAX_LINES:
            lines.append(f"and {len(changes) - self.MAX_LINES} more")
            self.setToolTip("\n".join(line(c) for c in changes[:40]))
        else:
            self.setToolTip("")
        self._has_changes = bool(lines)
        self.text.setText("\n".join(lines) or otherwise)
        self.setVisible(bool(lines or otherwise))
        self.refresh_theme()

    def refresh_theme(self) -> None:
        colors = theme.current()
        self.text.setStyleSheet(f"color: {colors.edited if self._has_changes else colors.muted};")
