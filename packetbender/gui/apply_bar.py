"""The strip under the editor: what changed, which packets get the
change, and how many that is."""

from __future__ import annotations

from PyQt6.QtCore import pyqtSignal
from PyQt6.QtWidgets import (
    QCheckBox,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from packetbender.core.edits import MATCH_ANY, MATCH_SAME, MATCH_TEXT, ApplyOptions, FieldChange
from packetbender.gui import theme
from packetbender.gui.widgets import ComboBox, label, set_state

SCOPE_THIS = "this"
SCOPE_CONVERSATION = "conversation"
SCOPE_SELECTED = "selected"
SCOPE_FILTERED = "filtered"
SCOPE_ALL = "all"

MAX_LISTED_CHANGES = 3


class ApplyBar(QFrame):
    options_changed = pyqtSignal()
    apply_requested = pyqtSignal()
    discard_requested = pyqtSignal()

    def __init__(self) -> None:
        super().__init__()
        self.setObjectName("applyBar")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(14, 12, 14, 12)
        layout.setSpacing(9)

        self.summary = label(wrap=True)
        self.error = label(name="error", wrap=True)
        layout.addWidget(self.summary)
        layout.addWidget(self.error)

        self.controls = QWidget()
        controls = QVBoxLayout(self.controls)
        controls.setContentsMargins(0, 0, 0, 0)
        controls.setSpacing(9)
        layout.addWidget(self.controls)
        form = QGridLayout()
        form.setHorizontalSpacing(10)
        form.setVerticalSpacing(7)
        form.setColumnStretch(1, 1)
        self.scope_combo = ComboBox()
        self.scope_combo.setAccessibleName("Packets to apply to")
        for scope in (SCOPE_THIS, SCOPE_CONVERSATION, SCOPE_SELECTED, SCOPE_FILTERED, SCOPE_ALL):
            self.scope_combo.addItem("", scope)
        form.addWidget(label("Apply to", "muted"), 0, 0)
        form.addWidget(self.scope_combo, 0, 1)

        self.match_label = label("Only where", "muted")
        self.match_combo = ComboBox()
        self.match_combo.setAccessibleName("Which values to change")
        self.match_combo.addItem("the value is the same as this packet's", MATCH_SAME)
        self.match_combo.addItem("the same text appears in the field", MATCH_TEXT)
        self.match_combo.addItem("the field exists (overwrite any value)", MATCH_ANY)
        form.addWidget(self.match_label, 1, 0)
        form.addWidget(self.match_combo, 1, 1)

        self.both_check = QCheckBox("Also change it on the other side (source ↔ destination)")
        self.both_check.setToolTip(
            "Replies carry the same address or port on the opposite side, so this\n"
            "changes both directions of a conversation at once."
        )
        form.addWidget(self.both_check, 2, 1)
        controls.addLayout(form)

        buttons = QHBoxLayout()
        self.discard_btn = QPushButton("Discard")
        self.discard_btn.setToolTip("Go back to the packet's current values")
        self.apply_btn = QPushButton()
        self.apply_btn.setObjectName("primary")
        self.apply_btn.setToolTip("Ctrl+Enter")
        buttons.addStretch()
        buttons.addWidget(self.discard_btn)
        buttons.addWidget(self.apply_btn)
        controls.addLayout(buttons)

        self.scope_combo.currentIndexChanged.connect(self._on_options)
        self.match_combo.currentIndexChanged.connect(self._on_options)
        self.both_check.toggled.connect(self._on_options)
        self.apply_btn.clicked.connect(self.apply_requested)
        self.discard_btn.clicked.connect(self.discard_requested)

        self._changes: list = []
        self.set_scope_counts(0, None, 0)
        self.show_pending([], 0)

    # State -------------------------------------------------------------
    def scope(self) -> str:
        return self.scope_combo.currentData()

    def set_scope(self, scope: str) -> None:
        self.scope_combo.setCurrentIndex(self.scope_combo.findData(scope))

    def options(self) -> ApplyOptions:
        return ApplyOptions(
            match=self.match_combo.currentData(),
            both_directions=self.both_check.isChecked() and self._both_applies(),
        )

    def set_scope_counts(self, selected: int, filtered: int | None, total: int,
                         conversation: tuple[str, int] = ("", 0)) -> None:
        """``filtered`` is None when no filter is active. ``conversation`` is
        what this packet belongs to ("call" or "stream") and its size."""
        kind, size = conversation
        rows = (
            (SCOPE_THIS, "This packet only", True),
            (SCOPE_CONVERSATION, {
                "call": f"This whole call, with its RTP ({size:,})",
                "stream": f"This whole RTP stream ({size:,})",
            }.get(kind, "This whole call or stream (not in one)"), size > 1),
            (SCOPE_SELECTED, f"Selected packets ({selected:,})", selected > 1),
            (SCOPE_FILTERED, "Filtered packets (no filter set)" if filtered is None
             else f"Filtered packets ({filtered:,})", bool(filtered)),
            (SCOPE_ALL, f"All packets ({total:,})", total > 0),
        )
        for i, (scope, text, enabled) in enumerate(rows):
            self.scope_combo.setItemText(i, text)
            self.scope_combo.model().item(i).setEnabled(enabled)
            if not enabled and self.scope() == scope:
                self.set_scope(SCOPE_THIS)

    # Display -----------------------------------------------------------
    def show_pending(self, changes: list, count: int, error: str = "") -> None:
        self._changes = changes
        pending = bool(changes or error)
        lines = [f"{c.label}:  {c.describe()}" for c in changes[:MAX_LISTED_CHANGES]]
        if len(changes) > MAX_LISTED_CHANGES:
            lines.append(f"and {len(changes) - MAX_LISTED_CHANGES} more")
        self.summary.setText("\n".join(lines) or 
            "Edit any value above, then apply it to this packet, the filtered ones, or all."
        )
        self.summary.setVisible(not error)
        self.error.setText(error)
        self.error.setVisible(bool(error))
        color = theme.current().text if changes else theme.current().muted
        self.summary.setStyleSheet(f"color: {color};")
        set_state(self, "pending", pending)
        self.controls.setVisible(pending)

        if error or not changes:
            self.apply_btn.setText("Apply")
        else:
            self.apply_btn.setText(f"Apply to {count:,} packet{'' if count == 1 else 's'}")
        self.apply_btn.setEnabled(bool(changes) and not error and count > 0)
        self.discard_btn.setEnabled(pending)
        self._show_relevant_options()

    def _both_applies(self) -> bool:
        return self.match_combo.currentData() != MATCH_ANY and any(
            isinstance(c, FieldChange) and c.has_opposite for c in self._changes
        )

    def _show_relevant_options(self) -> None:
        many = self.scope() != SCOPE_THIS
        self.match_label.setVisible(many)
        self.match_combo.setVisible(many)
        self.both_check.setVisible(many and self._both_applies())

    def _on_options(self, *_args) -> None:
        self._show_relevant_options()
        self.options_changed.emit()
