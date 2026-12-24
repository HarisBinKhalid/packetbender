"""The calls in a capture: a list, and the chosen one as a ladder, next to
how it was captured if wanted."""

from __future__ import annotations

from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtWidgets import QHBoxLayout, QMenu, QPushButton, QVBoxLayout, QWidget

from packetbender.core.calls import Analysis, Difference, call_steps, pair_calls, summarize
from packetbender.gui import theme
from packetbender.gui.ladder import Ladder, Rung
from packetbender.gui.widgets import ChangeList, Choice, ListTable, label

NOW, BOTH, CAPTURED = "now", "both", "captured"


def clock(seconds: float) -> str:
    minutes, rest = divmod(round(max(seconds, 0), 1), 60)
    return f"{int(minutes)}:{rest:04.1f}" if minutes else f"{rest:.1f} s"


class CallView(QWidget):
    packet_chosen = pyqtSignal(int)
    packet_requested = pyqtSignal(int)  # to edit it
    stream_requested = pyqtSignal(int)  # a packet of the stream
    filter_requested = pyqtSignal(str)  # a Call-ID

    def __init__(self) -> None:
        super().__init__()
        self._before = self._after = Analysis([], [], [])
        self._pairs: list[tuple] = []
        self._steps: list = []
        self._key: int | None = None  # the chosen call, by its first packet's index
        self._loading = False

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(8)
        self.table = ListTable(
            ("From", "To", "Status", "Start", "Length", "Messages", "Streams"),
            (130, 130, 150, 74, 74, 82, 70), "Calls",
        )
        self.table.itemSelectionChanged.connect(self._on_chosen)
        layout.addWidget(self.table)

        row = QHBoxLayout()
        row.setContentsMargins(14, 0, 14, 0)
        self.mode = Choice(((NOW, "Now"), (BOTH, "Side by side"), (CAPTURED, "As captured")))
        self.mode.changed.connect(self._show_mode)
        row.addWidget(self.mode)
        row.addStretch()
        self.filter_btn = QPushButton("Show in packet list")
        self.filter_btn.clicked.connect(self._filter)
        row.addWidget(self.filter_btn)
        layout.addLayout(row)

        self.changes = ChangeList()
        layout.addWidget(self.changes)

        ladders = QHBoxLayout()
        ladders.setContentsMargins(6, 0, 6, 0)
        ladders.setSpacing(6)
        self.captured_box, self.captured = self._ladder("AS CAPTURED")
        self.now_box, self.now = self._ladder("NOW")
        ladders.addWidget(self.captured_box, 1)
        ladders.addWidget(self.now_box, 1)
        layout.addLayout(ladders, 1)
        hint = label("Double-click to edit. Right-click an RTP stream to go to it.", "muted")
        hint.setContentsMargins(14, 0, 14, 4)
        layout.addWidget(hint)
        # Side by side, both scroll as one.
        for bar in ("verticalScrollBar", "horizontalScrollBar"):
            a, b = getattr(self.captured.scroll, bar)(), getattr(self.now.scroll, bar)()
            a.valueChanged.connect(b.setValue)
            b.valueChanged.connect(a.setValue)
        self._show_mode()

    def _ladder(self, title: str) -> tuple[QWidget, Ladder]:
        box = QWidget()
        layout = QVBoxLayout(box)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(4)
        heading = label(title, "section")
        heading.setAlignment(Qt.AlignmentFlag.AlignHCenter)
        layout.addWidget(heading)
        box.heading = heading
        ladder = Ladder(f"Call, {title.lower()}")
        ladder.clicked.connect(self._on_clicked)
        ladder.moved.connect(self._on_moved)
        ladder.opened.connect(self._on_opened)
        ladder.menu_requested.connect(self._show_menu)
        layout.addWidget(ladder, 1)
        return box, ladder

    # Content -----------------------------------------------------------
    def show_analysis(self, before: Analysis, after: Analysis, modified: set[int]) -> None:
        self._before, self._after = before, after
        self._pairs = pair_calls(before, after)
        rows, chosen = [], 0
        for i, pair in enumerate(self._pairs):
            was, now = pair
            call = now or was
            if self._pair_key(pair) == self._key:
                chosen = i
            state = "added" if was is None else "removed" if now is None else (
                "changed" if (
                    any(p in modified for p in now.all_positions)
                    or len(now.all_positions) != len(was.all_positions)
                ) else "")
            rows.append((state, (
                call.caller, call.callee, call.status, f"{self._time(call.start):.3f}",
                clock(call.duration), f"{len(call.positions):,}", f"{len(call.streams):,}",
            )))
        self._loading = True
        self.table.show_rows(rows, [chosen])
        self._loading = False
        self._show_call()

    def _pair_key(self, pair: tuple) -> int:
        was, now = pair
        analysis, call = (self._before, was) if was else (self._after, now)
        return analysis.records[call.positions[0]].index

    def _time(self, moment: float) -> float:
        records = self._after.records or self._before.records
        return moment - records[0].time if records else 0.0

    def show_call_of(self, index: int) -> None:
        """Choose the call holding the packet with this load index."""
        for i, (was, now) in enumerate(self._pairs):
            for analysis, call in ((self._after, now), (self._before, was)):
                if call and any(analysis.records[p].index == index for p in call.positions):
                    self.table.selectRow(i)
                    return

    def _on_chosen(self) -> None:
        if not self._loading:
            self._show_call()

    def _show_call(self) -> None:
        row = self.table.currentRow()
        has_call = 0 <= row < len(self._pairs)
        self.filter_btn.setEnabled(has_call)
        if not has_call:
            self._steps, self._key = [], None
            self.changes.show_changes([], "")
            self.now.set_rungs([])
            self.captured.set_rungs([])
            return
        pair = self._pairs[row]
        if self._key != self._pair_key(pair):
            self._key = self._pair_key(pair)
            self.set_current(None)
        self._steps = call_steps(self._before, self._after, pair)
        media = [
            Difference(f"RTP {d.label[0].lower()}{d.label[1:]}" if not d.label.isupper()
                       else f"RTP {d.label}", d.text, d.count)
            for step in self._steps if step.streams for d in step.changes
        ]
        self.changes.show_changes(
            summarize(self._steps) + media, "This call is as it was captured."
        )
        for ladder, now in ((self.captured, False), (self.now, True)):
            rungs = [self._rung(i, s, now) for i, s in enumerate(self._steps)]
            if self.mode.value() != BOTH:
                rungs = [r for r in rungs if r.source]  # nothing to line up with
            ladder.set_rungs(rungs)

    def _rung(self, key: int, step, now: bool) -> Rung:
        position = step.after if now else step.before
        side_by_side = self.mode.value() == BOTH
        note = ""
        if step.state == "changed":
            change = step.changes[0]
            text = change.text if step.streams else change.describe()
            note = f"{change.label}: {text}"
            if len(step.changes) > 1:
                note += f"  (+{len(step.changes) - 1} more)"
        if position is None:
            return Rung(key)
        analysis = self._after if now else self._before
        record = analysis.records[position]
        summary = record.summary()
        source, target = summary["src"], summary["dst"]
        if source == target:
            source, target = (f"{source}:{summary['src_port']}",
                              f"{target}:{summary['dst_port']}")
        rung = Rung(
            key, self._time(summary["time"]), source, target, state=step.state,
            note=note if now else "", has_note=bool(note) and (now or side_by_side),
        )
        if step.streams:
            stream = step.streams[1 if now else 0]
            rung.kind = "RTP"
            rung.text = (f"{stream.codec_names}  ·  {len(stream.packets):,} packets  ·  "
                         f"{clock(stream.duration)}")
            rung.details = [f"{c.label}: {c.text}" for c in step.changes]
        else:
            line = record.sip.start_line
            method = record.sip.cseq_method()
            rung.text = (
                f"{line.split(' ', 1)[-1]}{f' ({method})' if method else ''}"
                if record.sip.is_response() else line.split(" ", 1)[0]
            )
            if record.sip.body and record.sip.content_type() == "application/sdp":
                rung.text += "  + SDP"
            rung.details = [line, *(f"{c.label}: {c.describe()}" for c in step.changes)]
        return rung

    def _show_mode(self) -> None:
        mode = self.mode.value()
        self.captured_box.setVisible(mode != NOW)
        self.now_box.setVisible(mode != CAPTURED)
        for box in (self.captured_box, self.now_box):
            box.heading.setVisible(mode == BOTH)
        self._show_call()

    def set_current(self, position: int | None) -> None:
        """Mark the message or stream that the current packet belongs to."""
        key = None if position is None else next(
            (i for i, s in enumerate(self._steps) if s.after == position or (
                s.streams and s.streams[1] and position in s.streams[1].positions)),
            None,
        )
        self.now.set_current(key)
        self.captured.set_current(key)

    # Actions -----------------------------------------------------------
    def _position(self, key: int) -> int | None:
        """The message, or a stream's first packet. None if it was removed."""
        step = self._steps[key]
        if step.streams:
            return step.streams[1].positions[0] if step.streams[1] else None
        return step.after

    def _on_clicked(self, key: int) -> None:
        self.now.mark(key)
        self.captured.mark(key)
        if self._position(key) is not None:
            self.packet_chosen.emit(self._position(key))

    def _on_moved(self, key: int) -> None:
        self.now.set_current(key)
        self.captured.set_current(key)
        self._on_clicked(key)

    def _on_opened(self, key: int) -> None:
        if self._position(key) is not None:
            self.packet_requested.emit(self._position(key))

    def _show_menu(self, key: int, where) -> None:
        self._on_clicked(key)
        self._menu(key).exec(where)

    def _menu(self, key: int) -> QMenu:
        position, is_stream = self._position(key), bool(self._steps[key].streams)
        menu = QMenu(self)
        if is_stream:
            go = menu.addAction("Go to RTP stream")
            go.setEnabled(position is not None)
            go.triggered.connect(lambda: self.stream_requested.emit(position))
        edit = menu.addAction("Edit first packet" if is_stream else "Edit")
        edit.setIcon(theme.icon("edit"))
        edit.setEnabled(position is not None)
        edit.triggered.connect(lambda: self.packet_requested.emit(position))
        return menu

    def _filter(self) -> None:
        was, now = self._pairs[self.table.currentRow()]
        if now is not None:
            self.filter_requested.emit(now.call_id)

    def refresh_theme(self) -> None:
        self.changes.refresh_theme()
        self.table.viewport().update()
        self._show_call()
