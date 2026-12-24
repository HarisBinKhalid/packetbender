"""The RTP streams in a capture: how each compares with what was captured,
its packets, and the tools that edit it as a whole."""

from __future__ import annotations

from PyQt6.QtCore import QAbstractTableModel, QModelIndex, QRectF, Qt, pyqtSignal
from PyQt6.QtGui import QColor, QPainter
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QCheckBox,
    QHBoxLayout,
    QHeaderView,
    QPushButton,
    QTableView,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from packetbender.core.calls import Analysis, RtpStream, pair_streams, stream_changes
from packetbender.gui import theme
from packetbender.gui.call_view import clock
from packetbender.gui.stream_editor import StreamEditor
from packetbender.gui.widgets import ChangeList, ListTable, label

COLUMNS = (
    ("Packet", "", 80), ("Time", "time", 90), ("Sequence", "sequence", 130),
    ("Timestamp", "timestamp", 200), ("Type", "payload_type", 90), ("Marker", "marker", 74),
    ("Audio bytes", "size", 110), ("", "", 90),
)


class Timeline(QWidget):
    """Both versions of a stream over time: where packets are, and where
    they're missing or edited."""

    def __init__(self) -> None:
        super().__init__()
        self.setFixedHeight(92)
        self._strips: list[tuple[str, RtpStream | None, set[int]]] = []

    def show_streams(self, was, now, edited: set[int]) -> None:
        """``edited`` holds places in ``now.packets``."""
        self._strips = [("As captured", was, set()), ("Now", now, edited)]
        self.update()

    def paintEvent(self, _event) -> None:  # noqa: N802 - Qt override
        painter = QPainter(self)
        colors = theme.current()
        streams = [s for _name, s, _e in self._strips if s is not None]
        if not streams:
            return
        start = min(s.start for s in streams)
        length = max(max(s.start + s.duration for s in streams) - start, 0.001)
        left, width = 92, max(self.width() - 92 - 14, 1)
        for row, (name, stream, edited) in enumerate(self._strips):
            top = 4 + row * 34
            painter.setPen(QColor(colors.muted))
            painter.drawText(QRectF(0, top, left - 8, 26), Qt.AlignmentFlag.AlignLeft
                             | Qt.AlignmentFlag.AlignVCenter, name)
            painter.fillRect(QRectF(left, top, width, 26), QColor(colors.raised))
            if stream is None:
                continue
            # One colour per pixel column; what matters most wins.
            marks: dict[int, int] = {}
            lost = stream.lost_before
            for i, packet in enumerate(stream.packets):
                x = int((packet.time - start) / length * (width - 1))
                marks[x] = max(marks.get(x, 0), 1 if i in edited else 0)
                if i in lost:
                    marks[x] = 2
            gap = QColor(colors.danger)
            gap.setAlpha(110)
            for i in lost:
                a, b = ((stream.packets[n].time - start) / length * width for n in (i - 1, i))
                painter.fillRect(QRectF(left + a, top, max(b - a, 2), 26), gap)
            shades = [colors.protocol_color("RTP"), colors.edited, colors.danger]
            for x, level in sorted(marks.items(), key=lambda m: m[1]):
                painter.fillRect(QRectF(left + x, top, 2 if level == 2 else 1.4, 26),
                                 QColor(shades[level]))
        painter.setPen(QColor(colors.muted))
        below = QRectF(left, 70, width, 20)
        painter.drawText(below, Qt.AlignmentFlag.AlignLeft, "0 s")
        painter.drawText(below, Qt.AlignmentFlag.AlignRight, clock(length))
        painter.drawText(below, Qt.AlignmentFlag.AlignHCenter, "amber: edited    red: missing")


class StreamPacketModel(QAbstractTableModel):
    """Every packet of a stream, with its old value where it changed."""

    def __init__(self, parent) -> None:
        super().__init__(parent)
        self.rows: list[tuple] = []  # (before, after, edited), either may be None
        self._start = 0.0

    def show_rows(self, rows: list[tuple], start: float) -> None:
        self.beginResetModel()
        self.rows, self._start = rows, start
        self.endResetModel()

    def rowCount(self, parent=QModelIndex()) -> int:  # noqa: N802
        return 0 if parent.isValid() else len(self.rows)

    def columnCount(self, parent=QModelIndex()) -> int:  # noqa: N802
        return 0 if parent.isValid() else len(COLUMNS)

    def headerData(self, section, orientation, role=Qt.ItemDataRole.DisplayRole):  # noqa: N802
        if orientation == Qt.Orientation.Horizontal and role == Qt.ItemDataRole.DisplayRole:
            return COLUMNS[section][0]
        return None

    def data(self, index, role=Qt.ItemDataRole.DisplayRole):
        before, after, edited = self.rows[index.row()]
        packet, column = after or before, index.column()
        name = COLUMNS[column][1]
        changed = name and before and after and (
            getattr(before, name) != getattr(after, name)
        )
        if role == Qt.ItemDataRole.DisplayRole:
            if column == 0:
                return f"{packet.position + 1:,}" if after else "—"
            if column == len(COLUMNS) - 1:
                return "Removed" if after is None else "Added" if before is None else (
                    "Edited" if edited else "")
            if name == "time":
                return f"{packet.time - self._start:.6f}"
            value = str(getattr(packet, name))
            return f"{getattr(before, name)} → {value}" if changed else value
        if role == Qt.ItemDataRole.ForegroundRole:
            colors = theme.current()
            if after is None:
                return QColor(colors.danger)
            if before is None:
                return QColor(colors.success)
            if changed or (edited and column == len(COLUMNS) - 1):
                return QColor(colors.edited)
            if column < 2:
                return QColor(colors.muted)
        return None


class StreamView(QWidget):
    packet_requested = pyqtSignal(int)
    filter_requested = pyqtSignal(object)  # an RtpStream

    def __init__(self) -> None:
        super().__init__()
        self._before = self._after = Analysis([], [], [])
        self._modified: set[int] = set()
        self._pairs: list[tuple] = []
        self._key: int | None = None
        self._loading = False

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(8)
        self.table = ListTable(
            ("Source", "Destination", "SSRC", "Codec", "Packets", "Lost", "Jitter", "Length"),
            (160, 160, 100, 110, 74, 74, 70, 70), "RTP streams",
        )
        self.table.itemSelectionChanged.connect(self._on_chosen)
        layout.addWidget(self.table)

        self.tabs = QTabWidget()
        self.tabs.tabBar().setDrawBase(False)
        self.tabs.addTab(self._build_compare(), "Compare")
        self.tabs.addTab(self._build_packets(), "Packets")
        self.editor = StreamEditor()
        self.tabs.addTab(self.editor, "Edit stream")
        self.tabs.currentChanged.connect(lambda _i: self._show_packets())
        self.filter_btn = QPushButton("Show in packet list")
        self.filter_btn.clicked.connect(self._filter)
        self.tabs.setCornerWidget(self.filter_btn)
        box = QHBoxLayout()
        box.setContentsMargins(14, 0, 14, 6)
        box.addWidget(self.tabs)
        layout.addLayout(box, 1)

    def _build_compare(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(0, 10, 0, 0)
        layout.setSpacing(10)
        self.changes = ChangeList(margin=0)
        layout.addWidget(self.changes)
        self.timeline = Timeline()
        layout.addWidget(self.timeline)
        self.facts = QTableWidget(0, 3)
        self.facts.setAccessibleName("Stream before and after")
        self.facts.setHorizontalHeaderLabels(("", "As captured", "Now"))
        self.facts.verticalHeader().hide()
        self.facts.verticalHeader().setDefaultSectionSize(30)
        self.facts.setShowGrid(False)
        self.facts.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.facts.setSelectionMode(QAbstractItemView.SelectionMode.NoSelection)
        self.facts.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        header = self.facts.horizontalHeader()
        header.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        header.setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        layout.addWidget(self.facts, 1)
        return page

    def _build_packets(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(0, 8, 0, 0)
        self.only_changed = QCheckBox("Only packets that changed")
        self.only_changed.toggled.connect(lambda _on: self._show_packets())
        layout.addWidget(self.only_changed)
        self.packets = QTableView()
        self.packets.setAccessibleName("Packets of this stream")
        self.packet_model = StreamPacketModel(self)
        self.packets.setModel(self.packet_model)
        self.packets.setShowGrid(False)
        self.packets.setWordWrap(False)
        self.packets.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.packets.verticalHeader().hide()
        self.packets.verticalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Fixed)
        self.packets.verticalHeader().setDefaultSectionSize(30)
        header = self.packets.horizontalHeader()
        header.setHighlightSections(False)
        header.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        header.setStretchLastSection(True)
        for i, (_title, _name, width) in enumerate(COLUMNS):
            self.packets.setColumnWidth(i, width)
        self.packets.doubleClicked.connect(self._open_packet)
        layout.addWidget(self.packets, 1)
        layout.addWidget(label("Double-click a packet to edit just that one.", "muted"))
        return page

    # Content -----------------------------------------------------------
    def show_analysis(self, before: Analysis, after: Analysis, modified: set[int]) -> None:
        self._before, self._after, self._modified = before, after, modified
        self._pairs = pair_streams(before.streams, after.streams)
        rows, chosen = [], 0
        for i, pair in enumerate(self._pairs):
            was, now = pair
            stream = now or was
            if self._pair_key(pair) == self._key:
                chosen = i
            state = "added" if was is None else "removed" if now is None else (
                "changed" if len(was.packets) != len(now.packets)
                or any(p in modified for p in now.positions) else "")
            rows.append((state, (
                f"{stream.src}:{stream.sport}", f"{stream.dst}:{stream.dport}",
                f"0x{stream.ssrc:08x}", stream.codec_names, f"{len(stream.packets):,}",
                f"{stream.loss_percent:.1f}%", f"{stream.jitter * 1000:.1f} ms",
                clock(stream.duration),
            )))
        self._loading = True
        self.table.show_rows(rows, chosen)
        self._loading = False
        self._show_stream()

    @staticmethod
    def _pair_key(pair: tuple) -> int:
        return (pair[0] or pair[1]).packets[0].index

    def show_stream_of(self, position: int) -> None:
        for i, (_was, now) in enumerate(self._pairs):
            if now is not None and position in now.positions:
                self.table.selectRow(i)
                return

    def pair(self) -> tuple:
        row = self.table.currentRow()
        return self._pairs[row] if 0 <= row < len(self._pairs) else (None, None)

    def _on_chosen(self) -> None:
        if not self._loading:
            self._show_stream()

    def _show_stream(self) -> None:
        was, now = pair = self.pair()
        self.tabs.setEnabled(was is not None or now is not None)
        self.filter_btn.setEnabled(now is not None)
        self._key = self._pair_key(pair) if was or now else None
        self.editor.show_stream(now, self._after)
        both = was is not None and now is not None
        self.changes.show_changes(
            stream_changes(self._before, self._after, pair) if both else [],
            "" if not (was or now) else "This stream is as it was captured." if both
            else "This stream was removed." if now is None else "This stream was added.",
        )
        edited = {i for i, p in enumerate(now.packets) if p.position in self._modified} if (
            now) else set()
        self.timeline.show_streams(was, now, edited)
        rows = list(zip(self._facts(was), self._facts(now))) if was or now else []
        self.facts.setRowCount(len(rows))
        for r, ((title, a), (_title, b)) in enumerate(rows):
            for c, text in enumerate((title, a, b)):
                item = QTableWidgetItem(text)
                if c == 0:
                    item.setForeground(theme.qcolor("muted"))
                elif c == 2 and a != b:
                    item.setForeground(theme.qcolor("edited"))
                    font = item.font()
                    font.setBold(True)
                    item.setFont(font)
                self.facts.setItem(r, c, item)
        self._show_packets()

    @staticmethod
    def _facts(stream: RtpStream | None) -> list[tuple[str, str]]:
        titles = ("Source", "Destination", "SSRC", "Codec", "Packets", "Sequence numbers",
                  "Timestamps", "Lost", "Out of order", "Repeated", "Jitter", "Longest gap",
                  "Length")
        if stream is None:
            return [(title, "—") for title in titles]
        first, last = stream.packets[0], stream.packets[-1]
        return list(zip(titles, (
            f"{stream.src}:{stream.sport}", f"{stream.dst}:{stream.dport}",
            f"0x{stream.ssrc:08x}",
            ", ".join(f"{stream.codec(t)} ({t})" for t in stream.payload_types),
            f"{len(stream.packets):,}", f"{first.sequence} – {last.sequence}",
            f"{first.timestamp} – {last.timestamp}",
            f"{stream.lost:,} ({stream.loss_percent:.1f}%)", f"{stream.out_of_order:,}",
            f"{stream.duplicates:,}", f"{stream.jitter * 1000:.1f} ms",
            f"{stream.longest_gap * 1000:.0f} ms", clock(stream.duration),
        )))

    def _show_packets(self) -> None:
        if self.tabs.currentIndex() != 1:
            return
        was, now = self.pair()
        old = {p.index: p for p in was.packets} if was else {}
        rows, seen = [], set()
        for packet in now.packets if now else ():
            before = old.get(packet.index) if packet.index not in seen else None
            seen.add(packet.index)
            rows.append((before, packet, packet.position in self._modified))
        rows += [(p, None, False) for i, p in old.items() if i not in seen]
        rows.sort(key=lambda r: (r[1] or r[0]).index)
        if self.only_changed.isChecked():
            rows = [r for r in rows if r[0] is None or r[1] is None or r[2]]
        records = self._after.records or self._before.records
        self.packet_model.show_rows(rows, float(records[0].packet.time) if records else 0.0)

    # Actions -----------------------------------------------------------
    def _open_packet(self, index) -> None:
        packet = self.packet_model.rows[index.row()][1]
        if packet is not None:
            self.packet_requested.emit(packet.position)

    def _filter(self) -> None:
        now = self.pair()[1]
        if now is not None:
            self.filter_requested.emit(now)

    def refresh_theme(self) -> None:
        self.changes.refresh_theme()
        self.table.viewport().update()
        self._show_stream()
