"""The packet list: a model over the capture's records, plus sorting and
filtering on top.

A packet is identified by its *position* in the capture everywhere outside
this module. Rows on screen are something else once the list is sorted or
filtered; use ``position_at_row`` / ``row_of`` to convert.
"""

from __future__ import annotations

from collections import Counter
from contextlib import nullcontext
from datetime import datetime, timedelta, timezone

from PyQt6.QtCore import (
    QAbstractProxyModel,
    QAbstractTableModel,
    QItemSelection,
    QItemSelectionModel,
    QModelIndex,
    Qt,
    pyqtSignal,
)
from PyQt6.QtGui import QAction, QColor
from PyQt6.QtWidgets import QAbstractItemView, QHeaderView, QMenu, QTableView

from packetbender.core.packet_filter import NUMBER, show_values
from packetbender.gui import theme
from packetbender.gui.columns import STANDARD, Column, ColumnDialog, default_columns, standard
from packetbender.gui.widgets import BadgeDelegate

def _format_time(timestamp: float) -> str:
    """Date and time in the local zone. Windows can't convert timestamps
    around or before 1970, which hand-made captures often have, so those are
    shown in UTC."""
    try:
        when, zone = datetime.fromtimestamp(timestamp), ""
    except (OSError, OverflowError, ValueError):
        epoch = datetime(1970, 1, 1, tzinfo=timezone.utc)
        when, zone = epoch + timedelta(seconds=timestamp), " UTC"
    return when.strftime("%Y-%m-%d %H:%M:%S.%f") + zone


class Cancelled(Exception):
    """Raised by progress callbacks once the user cancels."""


class RecordView:
    """A packet as filters and columns see it (see ``PacketView``), working
    out only what they ask for."""
    __slots__ = ("record", "position", "_source")

    def __init__(self, record, position: int, source) -> None:
        self.record, self.position, self._source = record, position, source

    @property
    def summary(self) -> "RecordView":
        return self

    def __getitem__(self, key: str):
        if key == "modified":
            return self.record.differs
        return self.record.length if key == "length" else self.record.summary()[key]

    def text(self) -> str:
        """Everything in the standard columns and the payload, in lower case."""
        row = " ".join(self._source.text(self.position, key) for key in STANDARD)
        return f"{row} {self.record.searchable_text()}".lower()


class PacketTableModel(QAbstractTableModel):
    """Works out a row only when it's shown, so size hardly matters."""

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.records: list = []
        self.columns = default_columns()
        self._fields = [c.field for c in self.columns]
        self._start_time = 0.0
        self._forget()

    def _forget(self) -> None:
        self._summaries: dict[int, dict] = {}  # of rows shown lately
        self._counts: dict[str, int] | None = None
        self._modified: int | None = None

    def set_records(self, records: list, reset: bool = False) -> None:
        """Show ``records``. When only some packets were replaced by edited
        versions, just those rows are refreshed, so the selection, scroll
        position and order stay put."""
        if len(records) == len(self.records) and records and not reset:
            changed = [i for i, (a, b) in enumerate(zip(self.records, records)) if a is not b]
            self.records = records
            self._forget()
            if changed:
                self.dataChanged.emit(
                    self.index(changed[0], 0), self.index(changed[-1], len(self.columns) - 1)
                )
            return
        self.beginResetModel()
        self.records = records
        self._forget()
        self._start_time = records[0].time if records else 0.0
        self.endResetModel()

    def set_columns(self, columns: list[Column]) -> None:
        self.beginResetModel()
        self.columns = columns
        self._fields = [c.field for c in columns]  # looking them up is slow
        self._summaries.clear()
        self.endResetModel()

    def view(self, position: int) -> RecordView:
        return RecordView(self.records[position], position, self)

    def column_text(self, position: int, column: int) -> str:
        field = self._fields[column]
        if field is None:
            return self.text(position, self.columns[column].key)
        known = self.summary(position)
        if field.name not in known:
            known[field.name] = show_values(field, self.view(position))
        return known[field.name]

    def summary(self, position: int) -> dict:
        found = self._summaries.get(position)
        if found is None:
            if len(self._summaries) > 500:
                self._summaries.clear()
            record = self.records[position]
            found = self._summaries[position] = record.summary()
            found["modified"] = record.differs
        return found

    @property
    def modified_count(self) -> int:
        if self._modified is None:
            self._modified = sum(1 for r in self.records if r.differs)
        return self._modified

    def protocol_counts(self) -> dict[str, int]:
        if self._counts is None:
            self._counts = dict(Counter(r.proto for r in self.records))
        return self._counts

    def text(self, position: int, key: str) -> str:
        value = self._value(position, key)
        if value is None:
            return ""
        return f"{value:.6f}" if key == "time" else str(value)

    def _value(self, position: int, key: str):
        if key == "index":
            return position + 1  # numbered like Wireshark
        value = self.summary(position)[key]
        return value - self._start_time if key == "time" else value

    def sort_key(self, column: int):
        """A function from a position to what it's sorted by."""
        key, field = self.columns[column].key, self._fields[column]
        records = self.records
        if key == "index":
            return None
        if field is not None:
            is_number = field.kind == NUMBER

            def by_field(position: int):
                values = field.values(RecordView(records[position], position, self))
                if not values:
                    return (0,)  # before every value
                return (1, values[0] if is_number else str(values[0]).lower())
            return by_field
        if key in ("time", "length"):
            return lambda p: getattr(records[p], key)
        if key in ("proto", "info"):
            return lambda p: getattr(records[p], key).lower()
        name = {"src_port": "sport", "dst_port": "dport"}.get(key, key)
        if name in ("src", "dst"):
            return lambda p: getattr(records[p].head, name).lower()

        def number(position: int):
            value = getattr(records[position].head, name)
            return -1 if value is None else value
        return number

    # Qt overrides ------------------------------------------------------
    def rowCount(self, parent=QModelIndex()) -> int:  # noqa: N802
        return 0 if parent.isValid() else len(self.records)

    def columnCount(self, parent=QModelIndex()) -> int:  # noqa: N802
        return 0 if parent.isValid() else len(self.columns)

    def headerData(self, section, orientation, role=Qt.ItemDataRole.DisplayRole):  # noqa: N802
        if orientation != Qt.Orientation.Horizontal:
            return None
        if role == Qt.ItemDataRole.DisplayRole:
            return self.columns[section].title
        if role == Qt.ItemDataRole.ToolTipRole:
            field = self._fields[section]
            return (f"{field.description} ({field.name})\n" if field else "") + (
                "Click to sort, drag to move, right-click to change")
        if role == Qt.ItemDataRole.TextAlignmentRole:
            return Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter
        return None

    def data(self, index, role=Qt.ItemDataRole.DisplayRole):
        if not index.isValid():
            return None
        position, column = index.row(), index.column()
        key = self.columns[column].key
        modified = self.records[position].differs
        if role == Qt.ItemDataRole.DisplayRole:
            text = self.column_text(position, column)
            return f"{text}  ●" if key == "index" and modified else text
        if role == Qt.ItemDataRole.ForegroundRole:
            if key == "index" and modified:
                return QColor(theme.current().edited)
            if key in ("index", "time", "length"):
                return QColor(theme.current().muted)
        if role == Qt.ItemDataRole.ToolTipRole:
            if key == "index" and modified:
                return "Edited since it was captured"
            if key == "time":
                return _format_time(self.records[position].time)
            if key == "info":
                return self.summary(position)["info"] or None
            if self._fields[column] is not None:
                return self.column_text(position, column) or None
        return None


_CELL_FLAGS = Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsSelectable


class PacketProxy(QAbstractProxyModel):
    """Which positions are shown, and in what order. Qt's own version calls
    back into Python for every comparison, which takes minutes for a large
    capture; this sorts and filters everything at once.

    The filter isn't re-evaluated after edits, so changing the very value you
    filtered by doesn't make the packets vanish from under you."""
    sort_cancelled = pyqtSignal()

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.visible: set[int] | None = None
        # The column sorted by, or None for the order of the capture.
        self._order: tuple[Column | None, Qt.SortOrder] = (None, Qt.SortOrder.AscendingOrder)
        self.progress = nullcontext  # opens a progress dialog, if work turns out slow
        self._positions = range(0)  # by row
        self._rows: dict[int, int] | None = None  # by position, made when needed

    def setSourceModel(self, source) -> None:  # noqa: N802 - Qt override
        super().setSourceModel(source)
        source.modelAboutToBeReset.connect(self.beginResetModel)
        source.modelReset.connect(self._on_reset)
        source.dataChanged.connect(self._on_changed)

    def _on_reset(self) -> None:
        self._positions, self._rows = range(0), None  # while a dialog may be shown
        if self.sorted_by()[0] < 0:  # that column is gone
            self._order = (None, Qt.SortOrder.AscendingOrder)
        try:
            self._arrange()
        except Cancelled:
            self._order = (None, Qt.SortOrder.AscendingOrder)
            self._arrange()
        self.endResetModel()

    def _on_changed(self, _first, _last) -> None:
        if len(self._positions):
            self.dataChanged.emit(
                self.index(0, 0),
                self.index(len(self._positions) - 1, self.columnCount() - 1),
            )

    def _arrange(self) -> None:
        source = self.sourceModel()
        positions = range(len(source.records))
        if self.visible is not None:
            positions = sorted(p for p in self.visible if p < len(positions))
        column, order = self._order
        at = next((i for i, c in enumerate(source.columns) if c is column), None)
        key = None if at is None else source.sort_key(at)
        descending = order == Qt.SortOrder.DescendingOrder
        if key is not None:
            keys = {}
            with self.progress() as progress:
                for done, position in enumerate(positions, 1):
                    keys[position] = key(position)
                    if progress is not None and done % 1000 == 0:
                        progress(done)
            positions = sorted(positions, key=keys.__getitem__, reverse=descending)
        elif descending:
            positions = positions[::-1]
        self._positions, self._rows = positions, None

    def set_visible(self, positions: set[int] | None) -> None:
        self.beginResetModel()
        self.visible = positions
        self._on_reset()

    def sort(self, column: int, order=Qt.SortOrder.AscendingOrder) -> None:
        columns, before = self.sourceModel().columns, self._order
        wanted = (columns[column] if 0 <= column < len(columns) else None, order)
        if wanted[0] is before[0] and order == before[1]:
            return
        shown = self._positions
        self._order = wanted
        try:
            self._arrange()
        except Cancelled:
            self._order = before
            self.sort_cancelled.emit()
            return
        # Views may only see the new order between the two signals.
        arranged, self._positions, self._rows = self._positions, shown, None
        self.layoutAboutToBeChanged.emit()
        old = self.persistentIndexList()
        moved = [(shown[i.row()], i.column()) for i in old]
        self._positions, self._rows = arranged, None
        self.changePersistentIndexList(
            old, [self.index(self.row_of(p), c) for p, c in moved]
        )
        self.layoutChanged.emit()

    def sorted_by(self) -> tuple[int, Qt.SortOrder]:
        """The column sorted by, or -1."""
        column, order = self._order
        return next((i for i, c in enumerate(self.sourceModel().columns)
                     if c is column or (column is None and c.key == "index")), -1), order

    def position_at(self, row: int) -> int:
        return self._positions[row]

    def row_of(self, position: int) -> int | None:
        if isinstance(self._positions, range):
            return self._positions.index(position) if position in self._positions else None
        if self._rows is None:
            self._rows = {p: row for row, p in enumerate(self._positions)}
        return self._rows.get(position)

    # Qt overrides ------------------------------------------------------
    def flags(self, index):
        # Asked for every cell when selecting everything.
        return _CELL_FLAGS

    def rowCount(self, parent=QModelIndex()) -> int:  # noqa: N802
        return 0 if parent.isValid() else len(self._positions)

    def columnCount(self, parent=QModelIndex()) -> int:  # noqa: N802
        return 0 if parent.isValid() else len(self.sourceModel().columns)

    def index(self, row, column, parent=QModelIndex()):
        if parent.isValid() or not (0 <= row < len(self._positions)
                                    and 0 <= column < len(self.sourceModel().columns)):
            return QModelIndex()
        return self.createIndex(row, column)

    def parent(self, _index=None):
        return QModelIndex()

    def mapToSource(self, index):  # noqa: N802
        if not index.isValid():
            return QModelIndex()
        return self.sourceModel().index(self._positions[index.row()], index.column())

    def mapFromSource(self, index):  # noqa: N802
        row = self.row_of(index.row()) if index.isValid() else None
        return QModelIndex() if row is None else self.index(row, index.column())

    def data(self, index, role=Qt.ItemDataRole.DisplayRole):
        return self.sourceModel().data(self.mapToSource(index), role)

    def headerData(self, section, orientation, role=Qt.ItemDataRole.DisplayRole):  # noqa: N802
        return self.sourceModel().headerData(section, orientation, role)


class PacketTable(QTableView):
    selection_changed = pyqtSignal()
    open_requested = pyqtSignal(int)
    menu_requested = pyqtSignal(int, int, object)  # position, column, global pos
    columns_changed = pyqtSignal()

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.source = PacketTableModel(self)
        self.proxy = PacketProxy(self)
        self.proxy.setSourceModel(self.source)
        self.setModel(self.proxy)
        # A header that highlights selected columns checks every single cell.
        self.horizontalHeader().setSelectionModel(QItemSelectionModel(self.proxy, self))
        self._quiet = False

        self.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        self.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.setShowGrid(False)
        self.setWordWrap(False)
        self.setVerticalScrollMode(QAbstractItemView.ScrollMode.ScrollPerPixel)
        self.setHorizontalScrollMode(QAbstractItemView.ScrollMode.ScrollPerPixel)
        self.verticalHeader().hide()
        self.verticalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Fixed)
        self.verticalHeader().setDefaultSectionSize(32)
        self._badges, self._badge_column = BadgeDelegate(self), -1

        header = self.horizontalHeader()
        header.setHighlightSections(False)
        header.setStretchLastSection(True)
        header.setSectionsMovable(True)
        header.setMinimumSectionSize(30)
        header.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        header.customContextMenuRequested.connect(self._on_header_menu)
        self._style_columns()
        header.sectionMoved.connect(self._on_columns_moved)
        # Explicit, because Qt's default indicator is column 0 *descending*.
        header.setSortIndicator(0, Qt.SortOrder.AscendingOrder)
        self.setSortingEnabled(True)
        self.proxy.sort_cancelled.connect(
            lambda: self._show_sorting(), Qt.ConnectionType.QueuedConnection
        )

        self.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.customContextMenuRequested.connect(self._on_menu)
        self.doubleClicked.connect(
            lambda i: self.open_requested.emit(self.position_at_row(i.row()))
        )
        self.selectionModel().selectionChanged.connect(self._on_selection_changed)

    # Content -----------------------------------------------------------
    def set_records(self, records: list, reset: bool = False) -> None:
        """``reset`` marks a different capture, as opposed to an edited one."""
        resized = reset or len(records) != len(self.source.records)
        self._quiet = True
        if resized:
            self.proxy.visible = None
        self.source.set_records(records, reset)
        self._quiet = False

    def set_visible_positions(self, positions: set[int] | None) -> None:
        self._quiet = True
        self.proxy.set_visible(positions)
        self._quiet = False

    # Rows and positions ------------------------------------------------
    def row_count(self) -> int:
        return self.proxy.rowCount()

    def position_at_row(self, row: int) -> int:
        return self.proxy.position_at(row)

    def row_of(self, position: int) -> int | None:
        return self.proxy.row_of(position)

    def shown_positions(self) -> list[int]:
        return [self.position_at_row(r) for r in range(self.row_count())]

    def selected_positions(self) -> list[int]:
        # By range, as everything may be selected.
        rows = {row for part in self.selectionModel().selection()
                for row in range(part.top(), part.bottom() + 1)}
        return sorted(self.proxy.position_at(row) for row in rows)

    def highlight(self, positions: list[int]) -> None:
        """Select packets without reporting it as the user moving."""
        self._quiet = True
        selection = QItemSelection()
        first = None
        for position in positions:
            row = self.row_of(position)
            if row is not None:
                first = row if first is None else first
                index = self.proxy.index(row, 0)
                selection.select(index, index)
        flags = QItemSelectionModel.SelectionFlag
        if first is not None:
            index = self.proxy.index(first, 0)
            self.selectionModel().setCurrentIndex(index, flags.NoUpdate)
            self.scrollTo(index)
        self.selectionModel().select(selection, flags.ClearAndSelect | flags.Rows)
        self._quiet = False

    # Events ------------------------------------------------------------
    def _on_selection_changed(self, *_args) -> None:
        if not self._quiet:
            self.selection_changed.emit()

    def keyPressEvent(self, event) -> None:  # noqa: N802 - Qt override
        if event.key() in (Qt.Key.Key_Return, Qt.Key.Key_Enter) and not event.modifiers():
            if self.currentIndex().isValid():
                self.open_requested.emit(self.position_at_row(self.currentIndex().row()))
            return
        super().keyPressEvent(event)

    def _on_menu(self, pos) -> None:
        index = self.indexAt(pos)
        if index.isValid():
            self.menu_requested.emit(
                self.position_at_row(index.row()), index.column(),
                self.viewport().mapToGlobal(pos),
            )

    # Columns -----------------------------------------------------------
    def columns(self) -> list[Column]:
        """As they are on screen: in the order they were dragged to, with
        their current widths."""
        header, result = self.horizontalHeader(), []
        for visual in range(header.count()):
            at = header.logicalIndex(visual)
            column = self.source.columns[at]
            if visual < header.count() - 1:  # the last one fills what's left
                column.width = header.sectionSize(at)
            result.append(column)
        return result

    def set_columns(self, columns: list[Column]) -> None:
        """Show other columns, leaving the selection and scrolling alone."""
        selected, scroll = self.selected_positions(), self.verticalScrollBar().value()
        header = self.horizontalHeader()
        self._quiet = True
        header.blockSignals(True)
        for at in range(header.count()):  # undo any dragging
            header.moveSection(header.visualIndex(at), at)
        header.blockSignals(False)
        self.source.set_columns(columns)
        self._style_columns()
        self._show_sorting()
        self.highlight(selected)
        self.verticalScrollBar().setValue(scroll)
        self._quiet = False
        self.columns_changed.emit()

    def _style_columns(self) -> None:
        for at, column in enumerate(self.source.columns):
            self.setColumnWidth(at, column.width)
        if self._badge_column >= 0:
            self.setItemDelegateForColumn(self._badge_column, None)
        self._badge_column = self.column_index("proto")
        if self._badge_column >= 0:
            self.setItemDelegateForColumn(self._badge_column, self._badges)

    def _show_sorting(self) -> None:
        at, order = self.proxy.sorted_by()
        header = self.horizontalHeader()
        header.blockSignals(True)
        header.setSortIndicator(at, order)
        header.blockSignals(False)
        header.viewport().update()

    def _on_columns_moved(self, *_args) -> None:
        if not self._quiet:
            self.columns_changed.emit()

    def column_index(self, key: str) -> int:
        """Where a column is, or -1."""
        return next((i for i, c in enumerate(self.source.columns) if c.key == key), -1)

    def add_column(self, column: Column, after: int = -1) -> None:
        """Next to ``after``, or in front of Info, which fills the rest."""
        columns = self.columns()
        if self.column_index(column.key) >= 0:
            return
        if after >= 0:
            place = columns.index(self.source.columns[after]) + 1
        else:
            place = len(columns) - (columns[-1].key == "info")
        self.set_columns([*columns[:place], column, *columns[place:]])
        self.scrollTo(self.proxy.index(max(self.currentIndex().row(), 0),
                                       self.column_index(column.key)))

    def remove_column(self, at: int) -> None:
        gone = self.source.columns[at]
        self.set_columns([c for c in self.columns() if c is not gone])

    def edit_column(self, at: int | None, after: int = -1) -> None:
        """Ask what a column should show; None adds one."""
        old = None if at is None else self.source.columns[at]
        dialog = ColumnDialog(self, {c.key for c in self.source.columns}, old)
        if dialog.exec() != ColumnDialog.DialogCode.Accepted:
            return
        new = dialog.column()
        if old is None:
            self.add_column(new, after)
            return
        new.width = max(new.width, old.width)
        self.set_columns([new if c is old else c for c in self.columns()])

    def _on_header_menu(self, pos) -> None:
        header = self.horizontalHeader()
        self.show_column_menu(header.mapToGlobal(pos), header.logicalIndexAt(pos))

    def show_column_menu(self, where, at: int = -1) -> None:
        self.column_menu(at).exec(where)

    def column_menu(self, at: int = -1) -> QMenu:
        """``at`` is the column that was clicked, if any."""
        menu = QMenu(self)

        def add(text: str, slot) -> QAction:
            action = menu.addAction(text)
            action.triggered.connect(lambda _checked=False: slot())
            return action

        only = len(self.source.columns) == 1
        if at >= 0:
            title = self.source.columns[at].title.replace("&", "&&")
            add(f"Change “{title}”…", lambda: self.edit_column(at))
            add(f"Remove “{title}”", lambda: self.remove_column(at)).setEnabled(not only)
            menu.addSeparator()
        add("Add a column…", lambda: self.edit_column(None, at))
        menu.addSeparator()
        for key in STANDARD:
            found = self.column_index(key)
            action = QAction(standard(key).title, menu)
            action.setCheckable(True)
            action.setChecked(found >= 0)
            action.setEnabled(found < 0 or not only)
            action.triggered.connect(lambda _on, k=key, f=found: (
                self.remove_column(f) if f >= 0 else self.add_column(standard(k))
            ))
            menu.addAction(action)
        for i, column in enumerate(self.source.columns):
            if column.key not in STANDARD:
                action = add(column.title.replace("&", "&&"), lambda i=i: self.remove_column(i))
                action.setCheckable(True)
                action.setChecked(True)
        menu.addSeparator()
        add("Back to the usual columns", lambda: self.set_columns(default_columns()))
        return menu
