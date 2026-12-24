"""The packet list's columns: standard ones, and any field a filter knows."""

from __future__ import annotations

import json
from dataclasses import dataclass

from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import (
    QCompleter,
    QDialog,
    QDialogButtonBox,
    QFormLayout,
    QLineEdit,
    QVBoxLayout,
)

from packetbender.core.packet_filter import FIELDS, FLAG, Field, find_field
from packetbender.gui.widgets import ComboBox, label

DEFAULT_WIDTH = 130


@dataclass
class Column:
    key: str  # a standard column's, or a field's name
    title: str
    width: int = DEFAULT_WIDTH

    @property
    def field(self) -> Field | None:
        """What to show, unless it's a standard column."""
        return None if self.key in STANDARD else find_field(self.key)


# Key (as in PacketRecord.summary()): (title, width, shown by default,
# the field to filter by).
STANDARD = {
    "index": ("#", 66, True, "frame.number"),
    "time": ("Time", 88, True, ""),
    "src": ("Source", 116, True, "ip.src"),
    "dst": ("Destination", 116, True, "ip.dst"),
    "src_port": ("Src Port", 80, False, "port"),
    "dst_port": ("Dst Port", 80, False, "port"),
    "ttl": ("TTL", 60, False, "ip.ttl"),
    "proto": ("Protocol", 92, True, ""),
    "length": ("Length", 68, True, "frame.len"),
    "info": ("Info", 90, True, ""),
}
_SAME = {"ip.src": "src", "ip.dst": "dst", "ip.ttl": "ttl",
         "frame.number": "index", "frame.len": "length"}


def standard(key: str) -> Column:
    return Column(key, *STANDARD[key][:2])


def default_columns() -> list[Column]:
    return [standard(key) for key, (_t, _w, shown, _f) in STANDARD.items() if shown]


def make_column(name: str, title: str = "") -> Column | None:
    """A column for a standard key or a field, or None if there's no such
    thing."""
    key = _SAME.get(name, name)
    if key in STANDARD:
        column = standard(key)
    else:
        field = find_field(name)
        if field is None or field.kind == FLAG:
            return None
        column = Column(field.name, field.description.removesuffix(" header"))
    if title.strip():
        column.title = title.strip()
    column.width = max(column.width, min(24 + 9 * len(column.title), 220))
    return column


def dump(columns: list[Column]) -> str:
    return json.dumps([[c.key, c.title, c.width] for c in columns])


def load(text) -> list[Column]:
    """Saved columns, skipping any that this version doesn't know."""
    try:
        saved = [(str(key), str(title), int(width)) for key, title, width in json.loads(text)]
    except (TypeError, ValueError):
        return default_columns()
    result = []
    for key, title, width in saved:
        column = make_column(key, title)
        if column is not None and all(c.key != column.key for c in result):
            column.width = min(max(width, 30), 2000)
            result.append(column)
    return result or default_columns()


class ColumnDialog(QDialog):
    """Adds a column, or changes one."""

    def __init__(self, parent, taken: set[str], column: Column | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle("Change column" if column else "Add column")
        self.setMinimumWidth(460)
        self._taken = taken - ({column.key} if column else set())
        self._names: dict[str, str] = {}  # by lower-case text shown
        layout = QVBoxLayout(self)
        layout.setSpacing(12)
        form = QFormLayout()
        form.setHorizontalSpacing(14)
        form.setVerticalSpacing(10)
        self.field = ComboBox()
        self.field.setAccessibleName("What to show")
        self.field.setEditable(True)
        self.field.setInsertPolicy(ComboBox.InsertPolicy.NoInsert)
        options = [(key, title) for key, (title, *_rest) in STANDARD.items()]
        options += [(f.name, f"{f.description}   ({f.name})")
                    for f in sorted(FIELDS.values(), key=lambda f: not f.is_common)
                    if f.kind != FLAG and f.name not in _SAME]
        for name, text in options:
            self.field.addItem(text, name)
            self._names[text.lower()] = name
        completer = QCompleter(self.field.model(), self)
        completer.setCaseSensitivity(Qt.CaseSensitivity.CaseInsensitive)
        completer.setFilterMode(Qt.MatchFlag.MatchContains)
        self.field.setCompleter(completer)
        self.field.lineEdit().setPlaceholderText("Type to search, e.g. checksum or sip.contact")
        self.title = QLineEdit()
        self.title.setAccessibleName("Column title")
        form.addRow(label("Show", "muted"), self.field)
        form.addRow(label("Title", "muted"), self.title)
        layout.addLayout(form)
        self.note = label(name="muted", wrap=True)
        layout.addWidget(self.note)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Cancel)
        self.ok = buttons.addButton("Save" if column else "Add",
                                    QDialogButtonBox.ButtonRole.AcceptRole)
        self.ok.setObjectName("primary")
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

        self.field.setCurrentIndex(-1)
        if column:
            at = self.field.findData(column.key)
            if at >= 0:
                self.field.setCurrentIndex(at)
            else:
                self.field.setEditText(column.key)  # another SIP header
            self.title.setText(column.title)
        self.field.editTextChanged.connect(self._refresh)
        self._refresh()

    def _name(self) -> str:
        text = self.field.currentText().strip().lower()
        return self._names.get(text, text)

    def column(self) -> Column | None:
        return make_column(self._name(), self.title.text())

    def _refresh(self, *_args) -> None:
        plain = make_column(self._name())
        used = plain is not None and plain.key in self._taken
        self.title.setPlaceholderText(plain.title if plain else "")
        self.ok.setEnabled(plain is not None and not used)
        self.note.setText(
            "The list already has this column." if used else
            "Any SIP header can be shown too: type sip. and its name, with _ in place of -."
            if plain is None else "Leave the title empty to use the name shown in it."
        )
