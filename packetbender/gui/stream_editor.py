"""The form that edits a whole RTP stream."""

from __future__ import annotations

import os
import random
from dataclasses import replace

from PyQt6.QtCore import pyqtSignal
from PyQt6.QtWidgets import (
    QFileDialog,
    QGridLayout,
    QHBoxLayout,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QScrollArea,
    QVBoxLayout,
    QWidget,
)

from packetbender.core.calls import STATIC_CODECS, Analysis
from packetbender.core.rtp_tools import (
    SAMPLE_RATE,
    StreamEdit,
    check_address,
    g711_name,
    media_of,
    plan,
    read_wav,
)
from packetbender.core.sdp_sync import plan_sdp, way_back
from packetbender.gui.widgets import CheckBox, ComboBox, label, set_state

KEEP, SILENCE, WAV = "keep", "silence", "wav"


class StreamEditor(QWidget):
    # RtpStream, StreamEdit, whether to update the SDP
    apply_requested = pyqtSignal(object, object, bool)

    def __init__(self) -> None:
        super().__init__()
        self._stream = None
        self._analysis = Analysis([], [], [])
        self._call = None  # the stream's
        self._samples = None
        self._loading = False
        self._originals: dict[QLineEdit, str] = {}

        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 8, 0, 0)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        content = QWidget()
        scroll.setWidget(content)
        outer.addWidget(scroll, 1)
        form = self._form = QGridLayout(content)
        form.setContentsMargins(0, 0, 10, 0)
        form.setHorizontalSpacing(10)
        form.setVerticalSpacing(8)
        form.setColumnStretch(1, 1)
        self._row = 0

        self._heading("IDENTITY")
        self.ssrc = self._edit("SSRC")
        self.random_btn = QPushButton("Random")
        self.random_btn.clicked.connect(
            lambda: self.ssrc.setText(f"0x{random.getrandbits(32):08x}")
        )
        self._add("SSRC", self.ssrc, self.random_btn)
        self.from_type = ComboBox()
        self.from_type.setAccessibleName("Payload type to edit")
        self.from_type.currentIndexChanged.connect(self._on_type)
        self.new_type = self._edit("New payload type")
        self.new_type.setMaximumWidth(80)
        self._add("Payload type", self.from_type, label("to", "muted"), self.new_type)
        self.convert = CheckBox()
        self.convert.toggled.connect(self._refresh)
        self._add("", self.convert)

        self._heading("NUMBERING")
        self.sequence = self._edit("First sequence number")
        self.close_gaps = CheckBox("Close gaps from missing packets")
        self.close_gaps.toggled.connect(self._refresh)
        self._add("Sequence starts at", self.sequence, self.close_gaps)
        self.timestamp = self._edit("First timestamp")
        self._add("Timestamp starts at", self.timestamp)

        self._heading("ADDRESSES")
        self.src, self.sport = self._edit("Source address"), self._edit("Source port")
        self.dst, self.dport = self._edit("Destination address"), self._edit("Destination port")
        for port in (self.sport, self.dport):
            port.setMaximumWidth(80)
        self._add("Source", self.src, self.sport)
        self._add("Destination", self.dst, self.dport)

        self._heading("AUDIO")
        self.audio = ComboBox()
        self.audio.setAccessibleName("Audio")
        self.audio.currentIndexChanged.connect(self._on_audio)
        self.repeat = CheckBox("Repeat to fill the stream")
        self.repeat.toggled.connect(self._refresh)
        self._add("Replace with", self.audio, self.repeat)
        self.audio_note = label(name="muted", wrap=True)
        self._add("", self.audio_note)
        form.setRowStretch(self._row, 1)

        self.update_sdp = CheckBox("Also update the SDP in the call's SIP messages")
        self.update_sdp.setToolTip(
            "SDP tells each side of a call where to send media and what the payload types mean"
        )
        self.update_sdp.toggled.connect(self._refresh)
        outer.addWidget(self.update_sdp)
        self.preview = label(wrap=True)
        self.error = label(name="error", wrap=True)
        outer.addWidget(self.preview)
        outer.addWidget(self.error)
        buttons = QHBoxLayout()
        self.reset_btn = QPushButton("Reset")
        self.reset_btn.clicked.connect(lambda: self.show_stream(self._stream, None))
        self.apply_btn = QPushButton("Apply")
        self.apply_btn.setObjectName("primary")
        self.apply_btn.clicked.connect(self._apply)
        buttons.addStretch()
        buttons.addWidget(self.reset_btn)
        buttons.addWidget(self.apply_btn)
        outer.addLayout(buttons)
        self.show_stream(None, None)

    # Construction ------------------------------------------------------
    def _heading(self, text: str) -> None:
        self._form.addWidget(label(text, "section"), self._row, 0, 1, 2)
        self._row += 1

    def _add(self, title: str, *widgets) -> None:
        row = QHBoxLayout()
        row.setSpacing(8)
        for i, widget in enumerate(widgets):
            row.addWidget(widget, 1 if i == 0 else 0)
        self._form.addWidget(label(title, "muted"), self._row, 0)
        self._form.addLayout(row, self._row, 1)
        self._row += 1

    def _edit(self, name: str) -> QLineEdit:
        edit = QLineEdit()
        edit.setAccessibleName(name)
        edit.textChanged.connect(self._refresh)
        return edit

    # Content -----------------------------------------------------------
    def show_stream(self, stream, analysis) -> None:
        """Start afresh. ``analysis`` is None to keep the current one."""
        if analysis is not None:
            self._analysis = analysis
        self._stream = stream
        self._call = self._analysis.call_of(stream) if stream is not None else None
        self.update_sdp.setVisible(self._call is not None)
        self.setEnabled(stream is not None)
        self._loading = True
        self.from_type.clear()
        self.close_gaps.setChecked(False)
        self.repeat.setChecked(False)
        self._samples = None
        if stream is None:
            for edit in self.findChildren(QLineEdit):
                edit.clear()
            self._originals = {}
        else:
            first = stream.packets[0]
            self._originals = {
                self.ssrc: f"0x{stream.ssrc:08x}", self.sequence: str(first.sequence),
                self.timestamp: str(first.timestamp), self.src: stream.src,
                self.sport: str(stream.sport), self.dst: stream.dst, self.dport: str(stream.dport),
            }
            for edit, text in self._originals.items():
                edit.setText(text)
                edit.setCursorPosition(0)
            for number in stream.payload_types:
                self.from_type.addItem(f"{number}  ({stream.codec(number)})", number)
        self._loading = False
        self._on_type()

    def _on_type(self, *_args) -> None:
        """Another payload type was chosen: offer what suits its codec."""
        if self._loading:
            return
        self._loading = True
        number = self.from_type.currentData()
        self.audio.clear()
        self.audio.addItem("Keep the current audio", KEEP)
        if self._stream is not None:
            self._originals[self.new_type] = str(number)
            self.new_type.setText(str(number))
            if g711_name(self._stream, number):
                self.audio.addItem("Silence", SILENCE)
                self.audio.addItem("A WAV file…", WAV)
            codec = self._stream.codec(number)
            for other in self._analysis.streams:
                for theirs in other.payload_types:
                    if other is not self._stream and other.codec(theirs) == codec:
                        self.audio.addItem(
                            f"Audio from {other.src}:{other.sport}, SSRC 0x{other.ssrc:08x}",
                            (other, theirs),
                        )
            self.audio.setEnabled(self.audio.count() > 1)
            self.audio_note.setText(
                "" if g711_name(self._stream, number) else
                f"{codec.split('/')[0]} can't be encoded here, so only audio from another "
                "stream with the same codec can be used."
            )
        self._loading = False
        self._on_audio()

    def _on_audio(self, *_args) -> None:
        if self._loading:
            return
        if self.audio.currentData() == WAV:
            path, _ = QFileDialog.getOpenFileName(self, "Choose audio", "", "WAV files (*.wav)")
            try:
                self._samples = read_wav(path) if path else None
            except (OSError, ValueError) as exc:
                self._samples = None
                self.audio_note.setText(f"{os.path.basename(path)}: {exc}")
            if self._samples is None:
                self.audio.setCurrentIndex(0)
                return
            self.audio_note.setText(
                f"{os.path.basename(path)}, {len(self._samples) / SAMPLE_RATE:.1f} seconds"
            )
        self._refresh()

    # Reading the form --------------------------------------------------
    def _number(self, edit: QLineEdit, limit: int) -> int | None:
        """The number typed, or None if it's still the stream's own."""
        text = edit.text().strip()
        set_state(edit, "invalid", False)
        set_state(edit, "edited", text != self._originals.get(edit))
        if text == self._originals.get(edit):
            return None
        try:
            value = int(text, 0)
        except ValueError:
            value = -1
        if not 0 <= value <= limit:
            set_state(edit, "invalid", True)
            raise ValueError(f"{edit.accessibleName()}: enter a number from 0 to {limit:,}")
        return value

    def _address(self, edit: QLineEdit) -> str | None:
        text = edit.text().strip()
        set_state(edit, "invalid", False)
        set_state(edit, "edited", text != self._originals.get(edit))
        if text == self._originals.get(edit):
            return None
        try:
            return check_address(text, self._originals[edit])
        except ValueError as exc:
            set_state(edit, "invalid", True)
            raise ValueError(f"{edit.accessibleName()}: {exc}") from None

    def read(self) -> StreamEdit:
        """Raises ValueError if something typed isn't valid."""
        source = self.audio.currentData()
        edit = StreamEdit(
            ssrc=self._number(self.ssrc, 0xFFFFFFFF),
            from_type=self.from_type.currentData(),
            payload_type=self._number(self.new_type, 127),
            sequence_start=self._number(self.sequence, 0xFFFF),
            close_gaps=self.close_gaps.isChecked(),
            timestamp_start=self._number(self.timestamp, 0xFFFFFFFF),
            src=self._address(self.src), sport=self._number(self.sport, 0xFFFF),
            dst=self._address(self.dst), dport=self._number(self.dport, 0xFFFF),
            samples=() if source == SILENCE else self._samples if source == WAV else None,
            copy_from=media_of(self._analysis.records, *source) if isinstance(source, tuple) else (),
            repeat=self.repeat.isChecked(),
        )
        target = self._conversion(edit)
        return replace(edit, convert_to=target) if target and self.convert.isChecked() else edit

    def _conversion(self, edit: StreamEdit) -> str | None:
        """The G.711 codec this payload type change could convert to."""
        if edit.payload_type is None:
            return None
        source = g711_name(self._stream, edit.from_type)
        target = STATIC_CODECS.get(edit.payload_type, "").split("/")[0]
        return target if source and target in ("PCMU", "PCMA") and source != target else None

    def _refresh(self, *_args) -> None:
        if self._loading:
            return
        source = self.audio.currentData()
        self.repeat.setVisible(source == WAV or isinstance(source, tuple))
        self.error.hide()
        self.preview.hide()
        self.apply_btn.setText("Apply")
        self.apply_btn.setEnabled(False)
        self.reset_btn.setEnabled(False)
        if self._stream is None:
            self.convert.hide()
            return
        try:
            edit = self.read()
        except ValueError as exc:
            self.error.setText(str(exc))
            self.error.show()
            self.reset_btn.setEnabled(True)
            return
        target = self._conversion(edit)
        self.convert.setVisible(target is not None)
        if target:
            self.convert.setText(f"Convert the audio to {target} too")
        if edit.is_empty:
            self.preview.setText("Change any value to edit every packet of this stream.")
            self.preview.show()
            return
        self._show_preview(edit)

    def _show_preview(self, edit: StreamEdit) -> None:
        old, new = self._stream.packets, plan(self._stream, edit)
        moved = any(v is not None for v in (edit.src, edit.sport, edit.dst, edit.dport))
        audio = edit.samples is not None or edit.convert_to or edit.copy_from
        count = sum(
            1 for a, b in zip(old, new)
            if moved or a != b or (audio and a.payload_type == edit.from_type)
        )
        lines = []
        for title, name in (("Sequence", "sequence"), ("Timestamp", "timestamp")):
            a, b = [(getattr(p[0], name), getattr(p[-1], name)) for p in (old, new)]
            if a != b:
                lines.append(f"{title}:  {a[0]} – {a[1]}  →  {b[0]} – {b[1]}")
        messages = self._sdp_messages(edit)
        if messages:
            told = f"{messages} SIP message{'' if messages == 1 else 's'}"
            if self.update_sdp.isChecked():
                count += messages
                lines.append(f"SDP:  updated in {told}")
                back = way_back(self._call, self._stream)
                if back is not None and (edit.src is not None or edit.sport is not None):
                    lines.append(f"The stream coming back still goes to {back.dst}:{back.dport}. "
                                 "Edit it too if it should follow.")
            else:
                lines.append(f"SDP:  {told} will still describe the stream as it was")
        self.preview.setText("\n".join(lines))
        self.preview.setVisible(bool(lines))
        self.reset_btn.setEnabled(True)
        self.apply_btn.setEnabled(count > 0)
        self.apply_btn.setText(f"Apply to {count:,} packet{'' if count == 1 else 's'}")

    def _sdp_messages(self, edit: StreamEdit) -> int:
        return len(plan_sdp(self._analysis.records, self._call, self._stream, edit))

    def _apply(self) -> None:
        edit, update = self.read(), self.update_sdp.isChecked()
        messages = 0 if update else self._sdp_messages(edit)
        if messages:
            update = self._ask_about_sdp(messages)
            if update is None:
                return
        self.apply_requested.emit(self._stream, edit, update)

    def _ask_about_sdp(self, messages: int) -> bool | None:
        """Whether to update the SDP; None to cancel."""
        box = QMessageBox(self.window())
        box.setIcon(QMessageBox.Icon.Warning)
        box.setWindowTitle("Update the SDP too?")
        box.setText("The call's SDP will no longer match this stream.")
        box.setInformativeText(
            f"{messages} SIP message{' describes' if messages == 1 else 's describe'} "
            "the address, port or payload type you're changing."
        )
        update = box.addButton("Update SDP too", QMessageBox.ButtonRole.AcceptRole)
        leave = box.addButton("Leave SDP as it is", QMessageBox.ButtonRole.DestructiveRole)
        box.addButton(QMessageBox.StandardButton.Cancel)
        box.setDefaultButton(update)
        box.exec()
        return {update: True, leave: False}.get(box.clickedButton())
