"""The packet list: a model over the capture's records, plus sorting and
filtering on top.

A packet is identified by its *position* in the capture everywhere outside
this module. Rows on screen are something else once the list is sorted or
filtered; use ``position_at_row`` / ``row_of`` to convert.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from PyQt6.QtCore import (
    QAbstractTableModel,
    QItemSelection,
    QItemSelectionModel,
    QModelIndex,
    QSortFilterProxyModel,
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
    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.records: list = []
        self._summaries: list[dict] = []
        self._start_time = 0.0

    def set_records(self, records: list, reset: bool = False) -> None:
        """Show ``records``. When only some packets were replaced by edited
        versions, just those rows are refreshed, so the selection, scroll
        position and order stay put."""
        if len(records) == len(self.records) and records and not reset:
            changed = [i for i, (a, b) in enumerate(zip(self.records, records)) if a is not b]
            self.records = records
            for i in changed:
                self._summaries[i] = self._summarize(records[i])
            if changed:
                self.dataChanged.emit(
                    self.index(changed[0], 0), self.index(changed[-1], len(COLUMN_DEFS) - 1)
                )
            return
        known = {id(r): s for r, s in zip(self.records, self._summaries)}
        self.beginResetModel()
        summaries = [known.get(id(r)) or self._summarize(r) for r in records]
        self.records, self._summaries = records, summaries
        self._start_time = summaries[0]["time"] if summaries else 0.0
        self.endResetModel()

    @staticmethod
    def _summarize(record) -> dict:
        summary = record.summary()
        summary["modified"] = record.is_modified()
        return summary

    def summary(self, position: int) -> dict:
        return self._summaries[position]

    @property
    def modified_count(self) -> int:
        return sum(1 for s in self._summaries if s["modified"])

    def protocol_counts(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for s in self._summaries:
            counts[s["proto"]] = counts.get(s["proto"], 0) + 1
        return counts

    def text(self, position: int, key: str) -> str:
        value = self._value(position, key)
        if value is None:
            return ""
        return f"{value:.6f}" if key == "time" else str(value)

    def _value(self, position: int, key: str):
        if key == "index":
            return position + 1  # numbered like Wireshark
        value = self._summaries[position][key]
        return value - self._start_time if key == "time" else value

    def sort_value(self, position: int, column: int):
        key, _label, _visible, numeric, _width = COLUMN_DEFS[column]
        value = self._value(position, key)
        return (float("-inf") if value is None else value) if numeric else str(value).lower()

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
        modified = self._summaries[position]["modified"]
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
                return _format_time(self._summaries[position]["time"])
            if key == "info":
                return self._summaries[position]["info"] or None
        return None


class PacketProxy(QSortFilterProxyModel):
    """Shows a fixed set of positions. The filter isn't re-evaluated after
    edits, so changing the very value you filtered by doesn't make the
    packets vanish from under you."""

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.visible: set[int] | None = None
        self.setDynamicSortFilter(False)

    def filterAcceptsRow(self, source_row, _parent) -> bool:  # noqa: N802
        return self.visible is None or source_row in self.visible

    def lessThan(self, left, right) -> bool:  # noqa: N802
        source = self.sourceModel()
        return source.sort_value(left.row(), left.column()) < source.sort_value(
            right.row(), right.column()
        )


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
        if resized:
            self._resort()
        self._quiet = False

    def set_visible_positions(self, positions: set[int] | None) -> None:
        self._quiet = True
        self.proxy.visible = positions
        self.proxy.invalidateFilter()
        self._resort()
        self._quiet = False

    def _resort(self) -> None:
        header = self.horizontalHeader()
        self.proxy.sort(header.sortIndicatorSection(), header.sortIndicatorOrder())

    # Rows and positions ------------------------------------------------
    def row_count(self) -> int:
        return self.proxy.rowCount()

    def position_at_row(self, row: int) -> int:
        return self.proxy.mapToSource(self.proxy.index(row, 0)).row()

    def row_of(self, position: int) -> int | None:
        index = self.proxy.mapFromSource(self.source.index(position, 0))
        return index.row() if index.isValid() else None

    def shown_positions(self) -> list[int]:
        return [self.position_at_row(r) for r in range(self.row_count())]

    def selected_positions(self) -> list[int]:
        return sorted(
            self.proxy.mapToSource(i).row() for i in self.selectionModel().selectedRows()
        )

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
