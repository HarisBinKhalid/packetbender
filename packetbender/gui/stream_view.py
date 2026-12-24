"""The RTP streams in a capture: how each compares with what was captured,
its packets, and the tools that edit it as a whole."""

from __future__ import annotations

from PyQt6.QtCore import QAbstractTableModel, QModelIndex, QRectF, Qt, pyqtSignal
from PyQt6.QtGui import QColor, QPainter
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QHBoxLayout,
    QHeaderView,
    QPushButton,
    QScrollBar,
    QTableView,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from packetbender.core.calls import Analysis, RtpStream, pair_streams, stream_changes
from packetbender.gui import theme
from packetbender.gui.call_view import clock
from packetbender.gui.stream_editor import StreamEditor
from packetbender.gui.widgets import ChangeList, CheckBox, ListTable, label

COMPARE, PACKETS, EDIT = range(3)  # tabs
MAX_COMPARED = 8  # streams shown next to each other

COLUMNS = (
    ("Packet", "", 80), ("From", "", 160), ("Time", "time", 90), ("Sequence", "sequence", 130),
    ("Timestamp", "timestamp", 200), ("Type", "payload_type", 90), ("Marker", "marker", 74),
    ("Audio bytes", "size", 110), ("", "", 90),
)


class _Strips(QWidget):
    """The drawing of a ``Timeline``: ``shown`` seconds from ``offset``."""
    zoom_requested = pyqtSignal(float, float)  # by how much, and around which time
    scroll_requested = pyqtSignal(float)  # by how many seconds

    def __init__(self) -> None:
        super().__init__()
        self.strips: list[tuple[str, RtpStream | None, set[int]]] = []
        self.start = 0.0
        self.offset = 0.0
        self.shown = 1.0

    def area(self) -> tuple[int, int]:
        """Where the strips start, and how wide they are."""
        names = [self.fontMetrics().horizontalAdvance(s[0]) for s in self.strips]
        left = 16 + max(names, default=0)
        return left, max(self.width() - left - 14, 1)

    def paintEvent(self, _event) -> None:  # noqa: N802 - Qt override
        if not any(stream for _name, stream, _edited in self.strips):
            return
        painter = QPainter(self)
        colors = theme.current()
        left, width = self.area()
        begin = self.start + self.offset
        for row, (name, stream, edited) in enumerate(self.strips):
            top = 4 + row * 34
            painter.setPen(QColor(colors.muted))
            painter.drawText(QRectF(0, top, left - 8, 26), Qt.AlignmentFlag.AlignLeft
                             | Qt.AlignmentFlag.AlignVCenter, name)
            strip = QRectF(left, top, width, 26)
            painter.fillRect(strip, QColor(colors.raised))
            if stream is None:
                continue
            # One colour per pixel column; what matters most wins.
            marks: dict[int, int] = {}
            lost = stream.lost_before
            for i, packet in enumerate(stream.packets):
                x = int((packet.time - begin) / self.shown * (width - 1))
                if 0 <= x < width:
                    marks[x] = max(marks.get(x, 0), 2 if i in lost else 1 if i in edited else 0)
            painter.setClipRect(strip)
            gap = QColor(colors.danger)
            gap.setAlpha(110)
            for i in lost:
                a, b = ((stream.packets[n].time - begin) / self.shown * width
                        for n in (i - 1, i))
                if b >= 0 and a <= width:
                    painter.fillRect(QRectF(left + a, top, max(b - a, 2), 26), gap)
            shades = [colors.protocol_color("RTP"), colors.edited, colors.danger]
            for x, level in sorted(marks.items(), key=lambda m: m[1]):
                painter.fillRect(QRectF(left + x, top, 2 if level == 2 else 1.4, 26),
                                 QColor(shades[level]))
            painter.setClipping(False)
        painter.setPen(QColor(colors.muted))
        below = QRectF(left, 2 + 34 * len(self.strips), width, 20)
        painter.drawText(below, Qt.AlignmentFlag.AlignLeft, clock(self.offset))
        painter.drawText(below, Qt.AlignmentFlag.AlignRight, clock(self.offset + self.shown))
        painter.drawText(below, Qt.AlignmentFlag.AlignHCenter, "amber: edited    red: missing")

    def wheelEvent(self, event) -> None:  # noqa: N802 - Qt override
        turn, modifiers = event.angleDelta(), event.modifiers()
        if modifiers & Qt.KeyboardModifier.ControlModifier and turn.y():
            left, width = self.area()
            at = min(max((event.position().x() - left) / width, 0), 1)
            self.zoom_requested.emit(1.25 ** (turn.y() / 120), self.offset + at * self.shown)
            return
        # Some systems already turn Shift and the wheel into a sideways scroll.
        across = turn.x() or (
            turn.y() if modifiers & Qt.KeyboardModifier.ShiftModifier else 0
        )
        if across:
            self.scroll_requested.emit(-across / 120 * self.shown / 10)
        else:
            event.ignore()


class Timeline(QWidget):
    """Streams over time: where packets are, and where they're missing or
    edited. Long ones can be zoomed into and scrolled."""

    SHORTEST = 0.2  # seconds shown when zoomed in all the way

    def __init__(self) -> None:
        super().__init__()
        self.length = 0.001
        self.strips = _Strips()
        self.strips.setToolTip("Ctrl+wheel to zoom, Shift+wheel to scroll")
        self.strips.zoom_requested.connect(self.zoom)
        self.strips.scroll_requested.connect(
            lambda seconds: self._show_from(self.strips.offset + seconds)
        )
        self.bar = QScrollBar(Qt.Orientation.Horizontal)
        self.bar.setAccessibleName("Scroll the timeline")
        self.bar.valueChanged.connect(self._on_scrolled)
        self.zoom_out, self.zoom_in, self.fit = QToolButton(), QToolButton(), QToolButton()
        row = QHBoxLayout()
        row.setSpacing(2)
        row.addWidget(self.bar, 1)
        for button, text, name, slot in (
            (self.zoom_out, "−", "Zoom out", lambda: self.zoom(0.5)),
            (self.zoom_in, "+", "Zoom in", lambda: self.zoom(2)),
            (self.fit, "Fit", "Show the whole timeline", lambda: self.zoom(0)),
        ):
            button.setText(text)
            button.setToolTip(name)
            button.setAccessibleName(name)
            button.clicked.connect(slot)
            row.addWidget(button)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(2)
        layout.addWidget(self.strips)
        layout.addLayout(row)
        self.show_streams([])

    def show_streams(self, strips: list[tuple]) -> None:
        """``strips`` holds (name, stream or None, edited places in its
        ``packets``). The zoom is kept if they cover the same time."""
        streams = [s for _name, s, _edited in strips if s is not None]
        start = min((s.start for s in streams), default=0.0)
        length = max(max((s.start + s.duration for s in streams), default=0.0) - start, 0.001)
        self.strips.strips = strips
        self.strips.setFixedHeight(24 + 34 * max(len(strips), 1))
        if (start, length) != (self.strips.start, self.length):
            self.strips.start, self.length, self.strips.shown = start, length, length
            self.strips.offset = 0.0
        self._show_from(self.strips.offset)

    def zoom(self, factor: float, around: float | None = None) -> None:
        """Zoom in by ``factor``, or show everything if it's 0. ``around``
        is a time that stays in place; the middle if not given."""
        old = self.strips.shown
        new = self.length if not factor else min(
            max(old / factor, min(self.SHORTEST, self.length)), self.length
        )
        if around is None:
            around = self.strips.offset + old / 2
        self.strips.shown = new
        self._show_from(around - (around - self.strips.offset) * new / old)

    def _show_from(self, offset: float) -> None:
        shown = self.strips.shown
        self.strips.offset = min(max(offset, 0.0), self.length - shown)
        self.bar.blockSignals(True)  # it counts whole milliseconds
        self.bar.setRange(0, int((self.length - shown) * 1000))
        self.bar.setPageStep(max(int(shown * 1000), 1))
        self.bar.setSingleStep(max(int(shown * 100), 1))
        self.bar.setValue(int(self.strips.offset * 1000))
        self.bar.blockSignals(False)
        zoomed = shown < self.length
        self.bar.setEnabled(zoomed)
        self.zoom_out.setEnabled(zoomed)
        self.fit.setEnabled(zoomed)
        self.zoom_in.setEnabled(shown > self.SHORTEST)
        self.strips.update()

    def _on_scrolled(self, value: int) -> None:
        self.strips.offset = min(value / 1000, self.length - self.strips.shown)
        self.strips.update()


class StreamPacketModel(QAbstractTableModel):
    """Every packet of a stream, with its old value where it changed."""

    def __init__(self, parent) -> None:
        super().__init__(parent)
        # (before, after, edited, source); before or after may be None.
        self.rows: list[tuple] = []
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
        before, after, edited, source = self.rows[index.row()]
        packet, column = after or before, index.column()
        name = COLUMNS[column][1]
        changed = name and before and after and (
            getattr(before, name) != getattr(after, name)
        )
        if role == Qt.ItemDataRole.DisplayRole:
            if column == 0:
                return f"{packet.position + 1:,}" if after else "—"
            if column == 1:
                return source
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
            if column < 3:
                return QColor(colors.muted)
        return None


class StreamView(QWidget):
    packet_requested = pyqtSignal(int)
    filter_requested = pyqtSignal(list)  # RtpStreams

    def __init__(self) -> None:
        super().__init__()
        self._before = self._after = Analysis([], [], [])
        self._modified: set[int] = set()
        self._pairs: list[tuple] = []
        self._keys: set[int] = set()  # of the chosen streams
        self._loading = False

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(8)
        self.table = ListTable(
            ("Source", "Destination", "SSRC", "Codec", "Packets", "Lost", "Jitter", "Length"),
            (160, 160, 100, 110, 74, 74, 70, 70), "RTP streams", several=True,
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
        self.facts.setAccessibleName("Comparison")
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
        self.only_changed = CheckBox("Only packets that changed")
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
        rows, chosen = [], []
        for i, pair in enumerate(self._pairs):
            was, now = pair
            stream = now or was
            if self._pair_key(pair) in self._keys:
                chosen.append(i)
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
        self.table.show_rows(rows, chosen or [0])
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

    def pairs(self) -> list[tuple]:
        """The chosen streams, each as (as captured, now)."""
        return [self._pairs[row] for row in self.table.chosen()]

    def _on_chosen(self) -> None:
        if not self._loading:
            self._show_stream()

    def _show_stream(self) -> None:
        pairs = self.pairs()
        self._keys = {self._pair_key(pair) for pair in pairs}
        self.tabs.setEnabled(bool(pairs))
        self.filter_btn.setEnabled(any(now for _was, now in pairs))
        single = len(pairs) == 1
        self.tabs.setTabEnabled(EDIT, single)
        self.tabs.setTabToolTip(EDIT, "" if single else "Choose one stream to edit it")
        self.editor.show_stream(pairs[0][1] if single else None, self._after)
        self.packets.setColumnHidden(1, single)
        if len(pairs) > 1:
            self._compare_streams(pairs)
        else:
            self._compare_versions(*(pairs[0] if pairs else (None, None)))
        self._show_packets()

    def _edited(self, stream: RtpStream | None) -> set[int]:
        return {i for i, p in enumerate(stream.packets) if p.position in self._modified} if (
            stream) else set()

    def _compare_versions(self, was, now) -> None:
        """One stream, before and after."""
        both = was is not None and now is not None
        self.changes.show_changes(
            stream_changes(self._before, self._after, (was, now)) if both else [],
            "Choose a stream above. Tick several to compare them." if not (was or now)
            else "This stream is as it was captured." if both
            else "This stream was removed." if now is None else "This stream was added.",
        )
        strips = [("As captured", was, set()), ("Now", now, self._edited(now))]
        self.timeline.show_streams(strips if was or now else [])
        self._show_facts(
            ("As captured", "Now"), (self._facts(was), self._facts(now)) if was or now else (),
            lambda _title, values: ["", "edited" if values[0] != values[1] else ""],
        )

    def _compare_streams(self, pairs: list[tuple]) -> None:
        """Several streams next to each other, as they are now."""
        shown = pairs[:MAX_COMPARED]
        note = f"Comparing {len(pairs)} streams as they are now."
        if len(pairs) > len(shown):
            note = f"Comparing the first {len(shown)} of the {len(pairs)} streams you chose."
        self.changes.show_changes([], note)
        streams = [now or was for was, now in shown]
        names = [f"{s.src}:{s.sport}" for s in streams]
        # Streams from the same port are told apart by SSRC.
        names = [n if names.count(n) == 1 else f"{n}  0x{s.ssrc:08x}"
                 for n, s in zip(names, streams)]
        self.timeline.show_streams([
            (name, stream, self._edited(now))
            for name, stream, (_was, now) in zip(names, streams, shown)
        ])

        def edits(was, now) -> str:
            if was is None or now is None:
                return "Added" if was is None else "Removed"
            changes = stream_changes(self._before, self._after, (was, now))
            return ", ".join(dict.fromkeys(c.label for c in changes)) or "None"

        columns = [[*self._facts(s), ("Edits", edits(*pair))] for s, pair in zip(streams, shown)]
        quality = {
            "Lost": [s.loss_percent for s in streams], "Jitter": [s.jitter for s in streams],
            "Out of order": [s.out_of_order for s in streams],
            "Repeated": [s.duplicates for s in streams],
            "Longest gap": [s.longest_gap for s in streams],
        }

        def shades(title, _values):
            numbers = quality.get(title, [0])
            worst = max(numbers)
            return ["danger" if worst and n == worst and min(numbers) < worst else ""
                    for n in numbers] if title in quality else [""] * len(streams)
        self._show_facts(names, columns, shades)

    def _show_facts(self, names, columns, shades) -> None:
        """``columns`` holds [(title, value), ...] for each of ``names``, and
        ``shades(title, values)`` gives the colour to stress each value in."""
        rows = list(zip(*columns))
        self.facts.setColumnCount(1 + len(names))
        self.facts.setHorizontalHeaderLabels(("", *names))
        self.facts.setRowCount(len(rows))
        for r, row in enumerate(rows):
            title, values = row[0][0], [value for _title, value in row]
            for c, (text, shade) in enumerate(
                zip((title, *values), ("muted", *shades(title, values)))
            ):
                item = QTableWidgetItem(text)
                item.setToolTip(text)
                if shade:
                    item.setForeground(theme.qcolor(shade))
                if shade and c:
                    font = item.font()
                    font.setBold(True)
                    item.setFont(font)
                self.facts.setItem(r, c, item)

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
        if self.tabs.currentIndex() != PACKETS:
            return
        rows = []
        for was, now in self.pairs():
            source = f"{(now or was).src}:{(now or was).sport}"
            old, seen = {p.index: p for p in was.packets} if was else {}, set()
            for packet in now.packets if now else ():
                before = old.get(packet.index) if packet.index not in seen else None
                seen.add(packet.index)
                rows.append((before, packet, packet.position in self._modified, source))
            rows += [(p, None, False, source) for i, p in old.items() if i not in seen]
        rows.sort(key=lambda r: (r[1] or r[0]).index)
        if self.only_changed.isChecked():
            rows = [r for r in rows if r[0] is None or r[1] is None or r[2]]
        records = self._after.records or self._before.records
        self.packet_model.show_rows(rows, records[0].time if records else 0.0)

    # Actions -----------------------------------------------------------
    def _open_packet(self, index) -> None:
        packet = self.packet_model.rows[index.row()][1]
        if packet is not None:
            self.packet_requested.emit(packet.position)

    def _filter(self) -> None:
        self.filter_requested.emit([now for _was, now in self.pairs() if now is not None])

    def refresh_theme(self) -> None:
        self.changes.refresh_theme()
        self.table.viewport().update()
        self._show_stream()
