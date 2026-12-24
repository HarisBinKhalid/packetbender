"""The packet list: a model over the capture's records, plus sorting and
filtering on top.

A packet is identified by its *position* in the capture everywhere outside
this module. Rows on screen are something else once the list is sorted or
filtered; use ``position_at_row`` / ``row_of`` to convert.
"""

from __future__ import annotations

from collections import Counter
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

from packetbender.gui import theme
from packetbender.gui.widgets import BadgeDelegate

# (summary dict key, header label, visible by default, is numeric, width).
COLUMN_DEFS = (
    ("index", "#", True, True, 66),
    ("time", "Time", True, True, 88),
    ("src", "Source", True, False, 116),
    ("dst", "Destination", True, False, 116),
    ("src_port", "Src Port", False, True, 80),
    ("dst_port", "Dst Port", False, True, 80),
    ("ttl", "TTL", False, True, 60),
    ("proto", "Protocol", True, False, 92),
    ("length", "Length", True, True, 68),
    ("info", "Info", True, False, 90),
)
_KEYS = [c[0] for c in COLUMN_DEFS]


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


class PacketTableModel(QAbstractTableModel):
    """Works out a row only when it's shown, so size hardly matters."""

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.records: list = []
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
                    self.index(changed[0], 0), self.index(changed[-1], len(COLUMN_DEFS) - 1)
                )
            return
        self.beginResetModel()
        self.records = records
        self._forget()
        self._start_time = records[0].time if records else 0.0
        self.endResetModel()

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
        key = COLUMN_DEFS[column][0]
        records = self.records
        if key == "index":
            return None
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
        return 0 if parent.isValid() else len(COLUMN_DEFS)

    def headerData(self, section, orientation, role=Qt.ItemDataRole.DisplayRole):  # noqa: N802
        if orientation != Qt.Orientation.Horizontal:
            return None
        if role == Qt.ItemDataRole.DisplayRole:
            return COLUMN_DEFS[section][1]
        if role == Qt.ItemDataRole.TextAlignmentRole:
            return Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter
        return None

    def data(self, index, role=Qt.ItemDataRole.DisplayRole):
        if not index.isValid():
            return None
        position, key = index.row(), COLUMN_DEFS[index.column()][0]
        modified = self.records[position].differs
        if role == Qt.ItemDataRole.DisplayRole:
            text = self.text(position, key)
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
        return None


_CELL_FLAGS = Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsSelectable


class PacketProxy(QAbstractProxyModel):
    """Which positions are shown, and in what order. Qt's own version calls
    back into Python for every comparison, which takes minutes for a large
    capture; this sorts and filters everything at once.

    The filter isn't re-evaluated after edits, so changing the very value you
    filtered by doesn't make the packets vanish from under you."""

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.visible: set[int] | None = None
        self._order = (0, Qt.SortOrder.AscendingOrder)
        self._positions = range(0)  # by row
        self._rows: dict[int, int] | None = None  # by position, made when needed

    def setSourceModel(self, source) -> None:  # noqa: N802 - Qt override
        super().setSourceModel(source)
        source.modelAboutToBeReset.connect(self.beginResetModel)
        source.modelReset.connect(self._on_reset)
        source.dataChanged.connect(self._on_changed)

    def _on_reset(self) -> None:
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
        key = source.sort_key(column)
        descending = order == Qt.SortOrder.DescendingOrder
        if key is not None:
            positions = sorted(positions, key=key, reverse=descending)
        elif descending:
            positions = positions[::-1]
        self._positions, self._rows = positions, None

    def set_visible(self, positions: set[int] | None) -> None:
        self.beginResetModel()
        self.visible = positions
        self._arrange()
        self.endResetModel()

    def sort(self, column: int, order=Qt.SortOrder.AscendingOrder) -> None:
        if (column, order) == self._order:
            return
        self.layoutAboutToBeChanged.emit()
        old = self.persistentIndexList()
        moved = [(self._positions[i.row()], i.column()) for i in old]
        self._order = (column, order)
        self._arrange()
        self.changePersistentIndexList(
            old, [self.index(self.row_of(p), c) for p, c in moved]
        )
        self.layoutChanged.emit()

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
        return 0 if parent.isValid() else len(COLUMN_DEFS)

    def index(self, row, column, parent=QModelIndex()):
        if parent.isValid() or not (0 <= row < len(self._positions)
                                    and 0 <= column < len(COLUMN_DEFS)):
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
    menu_requested = pyqtSignal(int, str, object)  # position, column key, global pos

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
        self.setItemDelegateForColumn(_KEYS.index("proto"), BadgeDelegate(self))

        header = self.horizontalHeader()
        header.setHighlightSections(False)
        header.setStretchLastSection(True)
        header.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        header.customContextMenuRequested.connect(self._show_column_menu)
        for col, (_key, _label, visible, _numeric, width) in enumerate(COLUMN_DEFS):
            self.setColumnHidden(col, not visible)
            self.setColumnWidth(col, width)
        # Explicit, because Qt's default indicator is column 0 *descending*.
        header.setSortIndicator(0, Qt.SortOrder.AscendingOrder)
        self.setSortingEnabled(True)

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
                self.position_at_row(index.row()), COLUMN_DEFS[index.column()][0],
                self.viewport().mapToGlobal(pos),
            )

    def _show_column_menu(self, pos) -> None:
        menu = QMenu(self)
        for col, (_key, title, *_rest) in enumerate(COLUMN_DEFS):
            action = QAction(title, menu)
            action.setCheckable(True)
            action.setChecked(not self.isColumnHidden(col))
            action.toggled.connect(lambda checked, c=col: self.setColumnHidden(c, not checked))
            menu.addAction(action)
        menu.exec(self.horizontalHeader().mapToGlobal(pos))
