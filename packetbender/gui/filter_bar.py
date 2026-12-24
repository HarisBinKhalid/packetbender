"""The filter bar: checks what's typed and suggests what could come next."""

from __future__ import annotations

from PyQt6.QtCore import QEvent, QPoint, Qt, QTimer, pyqtSignal
from PyQt6.QtGui import QFontMetrics, QIcon
from PyQt6.QtWidgets import (
    QHBoxLayout,
    QLineEdit,
    QPushButton,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from packetbender.core.packet_filter import (
    CaptureIndex,
    FilterError,
    explain_no_match,
    parse,
    suggest,
)
from packetbender.gui import theme
from packetbender.gui.widgets import label, set_state

_SUGGESTION = Qt.ItemDataRole.UserRole


class SuggestionList(QTreeWidget):
    """Floats over the window under the filter bar. It's an ordinary child
    widget that never takes focus, so typing continues undisturbed and it
    behaves the same under every window system."""

    def __init__(self, edit: QLineEdit) -> None:
        super().__init__(edit)
        self.setObjectName("suggestions")
        self.setColumnCount(2)
        self.setHeaderHidden(True)
        self.setRootIsDecorated(False)
        self.setIndentation(0)
        self.setUniformRowHeights(True)
        self.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        self.setMouseTracking(True)
        self.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.itemEntered.connect(self.setCurrentItem)
        self.hide()

    def show_suggestions(self, suggestions: list, edit: QLineEdit) -> None:
        self.clear()
        if not suggestions:
            self.hide()
            return
        window = edit.window()
        if self.parent() is not window:
            self.setParent(window)
        width = edit.width()
        metrics = QFontMetrics(self.font())
        for s in suggestions:
            shown = metrics.elidedText(s.text, Qt.TextElideMode.ElideRight, int(width * 0.6))
            item = QTreeWidgetItem([shown, s.detail])
            item.setData(0, _SUGGESTION, s)
            item.setToolTip(0, s.text if shown != s.text else "")
            item.setForeground(1, theme.qcolor("muted"))
            self.addTopLevelItem(item)
        self.setCurrentItem(None)
        self.resizeColumnToContents(0)
        self.ensurePolished()
        row = max(self.sizeHintForRow(0), 24)
        self.setGeometry(
            *self._below(edit, window), width, row * len(suggestions) + 2 * self.frameWidth() + 10
        )
        self.show()
        self.raise_()

    @staticmethod
    def _below(edit: QLineEdit, window: QWidget) -> tuple[int, int]:
        corner = edit.mapTo(window, QPoint(0, edit.height() + 4))
        return corner.x(), corner.y()

    def move_current(self, step: int) -> None:
        count = self.topLevelItemCount()
        row = self.indexOfTopLevelItem(self.currentItem()) if self.currentItem() else -1
        # One past either end is "nothing chosen", back to what was typed.
        row = (row + 1 + step) % (count + 1) - 1
        self.setCurrentItem(self.topLevelItem(row) if row >= 0 else None)

    def current(self):
        item = self.currentItem()
        return item.data(0, _SUGGESTION) if item is not None else None


class FilterEdit(QLineEdit):
    """Up/Down choose a suggestion, Tab accepts it (or the first one), Enter
    accepts a chosen one and otherwise submits, Esc backs out."""

    submitted = pyqtSignal()
    cleared = pyqtSignal()

    def __init__(self) -> None:
        super().__init__()
        self.index = CaptureIndex()
        self.popup = SuggestionList(self)
        self.popup.itemClicked.connect(lambda item, _c: self.accept(item.data(0, _SUGGESTION)))
        self.textEdited.connect(lambda _text: self.suggest())

    def suggest(self) -> None:
        if not self.isVisible():
            return
        found = suggest(self.text(), self.cursorPosition(), self.index)
        self.popup.show_suggestions(found, self)

    def accept(self, suggestion) -> None:
        text = self.text()
        before, after = text[:suggestion.start], text[suggestion.end:]
        inserted = suggestion.text
        if not suggestion.is_complete and not after.startswith(" "):
            inserted += " "
        self.setText(before + inserted + after)
        self.setCursorPosition(len(before) + len(inserted))
        self.popup.hide()
        self.textEdited.emit(self.text())
        if suggestion.is_complete:
            # Choosing a finished filter is as deliberate as pressing Enter.
            self.popup.hide()
            self.submitted.emit()

    # Tab has to be caught here: it moves focus before keyPressEvent.
    def event(self, event) -> bool:
        if (event.type() == QEvent.Type.KeyPress and event.key() == Qt.Key.Key_Tab
                and self.popup.isVisible()):
            item = self.popup.topLevelItem(0)
            self.accept(self.popup.current() or item.data(0, _SUGGESTION))
            return True
        return super().event(event)

    def keyPressEvent(self, event) -> None:  # noqa: N802 - Qt override
        key = event.key()
        if key in (Qt.Key.Key_Down, Qt.Key.Key_Up):
            if self.popup.isVisible():
                self.popup.move_current(1 if key == Qt.Key.Key_Down else -1)
            elif key == Qt.Key.Key_Down:
                self.suggest()
        elif key in (Qt.Key.Key_Return, Qt.Key.Key_Enter) and not (
            event.modifiers() & Qt.KeyboardModifier.ControlModifier
        ):
            chosen = self.popup.current() if self.popup.isVisible() else None
            self.popup.hide()
            if chosen is not None:
                self.accept(chosen)
            else:
                self.submitted.emit()
        elif key == Qt.Key.Key_Escape:
            if self.popup.isVisible():
                self.popup.hide()
            else:
                self.cleared.emit()
        else:
            super().keyPressEvent(event)

    def focusOutEvent(self, event) -> None:  # noqa: N802 - Qt override
        self.popup.hide()
        super().focusOutEvent(event)

    def resizeEvent(self, event) -> None:  # noqa: N802 - Qt override
        super().resizeEvent(event)
        if self.popup.isVisible():
            self.suggest()  # moves it along


class FilterBar(QWidget):
    """The edit plus a line explaining a mistake. ``applied`` carries the
    parsed filter (None for no filter). It's never emitted for one that is
    wrong or matches nothing, so the list keeps showing the last good filter.

    ``has_matches(filter, thorough)`` tells whether any packet passes a
    filter. Unless asked to be thorough, it may give up and return None."""

    MATCH_DELAY_MS = 200

    applied = pyqtSignal(object)
    cleared = pyqtSignal()

    def __init__(self, has_matches) -> None:
        super().__init__()
        self._has_matches = has_matches
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(4)
        self.edit = FilterEdit()
        self.edit.setPlaceholderText("Filter, e.g. ip.src == 10.0.0.1, or search for any text")
        self.edit.setAccessibleName("Filter packets")
        self.edit.setToolTip(
            "Type to get suggestions, then press Enter to apply.\n"
            "Combine filters with and, or, not and ( )."
        )
        leading = QLineEdit.ActionPosition.LeadingPosition
        trailing = QLineEdit.ActionPosition.TrailingPosition
        self.search_action = self.edit.addAction(QIcon(), leading)
        self.clear_action = self.edit.addAction(QIcon(), trailing)
        self.clear_action.setToolTip("Clear the filter (Esc)")
        self.clear_action.triggered.connect(self.cleared)
        layout.addWidget(self.edit)

        self.problem = QWidget()
        row = QHBoxLayout(self.problem)
        row.setContentsMargins(4, 0, 0, 0)
        self.message = label(name="error", wrap=True)
        self.fix_btn = QPushButton()
        self.fix_btn.setObjectName("link")
        self.fix_btn.clicked.connect(self._use_correction)
        row.addWidget(self.message, 1)
        row.addWidget(self.fix_btn)
        layout.addWidget(self.problem)

        self._correction: str | None = None
        # Looking through every packet waits for a pause in typing.
        self._match_timer = QTimer(self)
        self._match_timer.setSingleShot(True)
        self._match_timer.setInterval(self.MATCH_DELAY_MS)
        self._match_timer.timeout.connect(lambda: self._check(look=True))
        self.edit.textChanged.connect(lambda _text: self._check())
        self.edit.submitted.connect(self.submit)
        self.edit.cleared.connect(self.cleared)
        self._check()

    def text(self) -> str:
        return self.edit.text()

    def set_text(self, text: str) -> None:
        self.edit.setText(text)
        self.edit.popup.hide()

    def set_index(self, index: CaptureIndex) -> None:
        self.edit.index = index
        self._check()

    def _check(self, submitting: bool = False, look: bool = False):
        """Colour the bar for what's typed. Returns the filter, or False if
        it's invalid. An unfinished filter is only called a mistake once it's
        submitted, not while it's still being typed. ``look`` also checks
        that it matches something."""
        self._match_timer.stop()
        self.clear_action.setVisible(bool(self.edit.text()))
        try:
            found = parse(self.edit.text(), self.edit.index)
            matches = None
            if found is not None and (look or submitting):
                matches = self._has_matches(found, submitting)
                if matches is False:
                    raise explain_no_match(self.edit.text(), self.edit.index)
        except FilterError as error:
            if error.unfinished and not submitting:
                self._show_problem("", None)
                self._set_look("unfinished")
            else:
                self._show_problem(str(error), error.correction)
                self._set_look("invalid")
            return False
        self._show_problem("", None)
        if found is None or look or submitting:
            self._set_look("valid" if matches else "")
        else:
            # Correct so far; green once it's known to match something.
            self._set_look("valid" if self.edit.property("valid") else "")
            self._match_timer.start()
        return found

    def _set_look(self, look: str) -> None:
        for name in ("valid", "unfinished", "invalid"):
            set_state(self.edit, name, name == look)

    def _show_problem(self, message: str, correction: str | None) -> None:
        self._correction = correction
        self.message.setText(message)
        self.fix_btn.setVisible(correction is not None)
        self.fix_btn.setText("Fix it")
        self.fix_btn.setToolTip((correction or "").replace("&", "&&"))
        self.problem.setVisible(bool(message))

    def _use_correction(self) -> None:
        self.set_text(self._correction)
        self.edit.setFocus()

    def submit(self) -> None:
        found = self._check(submitting=True)
        if found is not False and (found is None or self.edit.property("valid")):
            self.applied.emit(found)

    def refresh_theme(self) -> None:
        self.search_action.setIcon(theme.icon("search", theme.current().muted))
        self.clear_action.setIcon(theme.icon("close", theme.current().muted))
