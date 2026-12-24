"""The packet editor panel.

``load`` shows a record; ``write_to`` writes what's on screen into a
record. The panel never modifies the record it was given: the main window
writes into a copy, and compares the two to find out what was edited.

Text widgets can't represent every payload exactly (they drop CRs, for
one), so ``write_to`` only touches what differs from what was loaded.
"""

from __future__ import annotations

from dataclasses import dataclass
from xml.parsers.expat import ExpatError

from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtWidgets import (
    QFormLayout,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QToolButton,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)
from scapy.packet import Raw

from packetbender.core.edits import RTP_FIELDS
from packetbender.core.header_fields import field_name
from packetbender.core.layer_fields import (
    FIELD_TITLES,
    LAYER_TITLES,
    editable_layers,
    field_rows,
    parse_field_text,
)
from packetbender.core.packet_filter import find_field, header_field_name
from packetbender.core.sdp_message import SDP_FIELDS, SdpLine, SdpMessage, looks_like_sdp
from packetbender.core.sip_message import CONTENT_LENGTH_NAMES, SipHeader, SipMessage
from packetbender.core.xml_message import looks_like_xml, pretty_print
from packetbender.gui import theme
from packetbender.gui.apply_bar import ApplyBar
from packetbender.gui.widgets import AUTO_ROLE, ORIGINAL_ROLE, ValueDelegate, label, set_state

RTP_TITLES = {
    "version": "Version", "padding": "Padding", "extension": "Extension",
    "csrc_count": "CSRC count", "marker": "Marker", "payload_type": "Payload type",
    "sequence": "Sequence number", "timestamp": "Timestamp", "ssrc": "SSRC",
}
RTP_BITS = {
    "version": 2, "padding": 1, "extension": 1, "csrc_count": 4, "marker": 1,
    "payload_type": 7, "sequence": 16, "timestamp": 32, "ssrc": 32,
}

_FIELD, _VALUE, _INFO = range(3)
_ROW_ROLE = Qt.ItemDataRole.UserRole + 2


def _is_xml_content_type(content_type: str) -> bool:
    return content_type in ("application/xml", "text/xml") or content_type.endswith("+xml")


def _editor_text(edit: QPlainTextEdit) -> str:
    """Like toPlainText(), which would also turn non-breaking spaces (byte
    0xA0 in a Latin-1 payload) into ordinary ones."""
    return edit.document().toRawText().replace("\u2029", "\n")


def _restore_newlines(text: str, original: str) -> str:
    """Qt text editors only hold bare LFs; put back the CRLFs that SIP and
    SDP use unless the original text was itself LF-only."""
    if "\n" in original and "\r\n" not in original:
        return text
    return text.replace("\n", "\r\n")


@dataclass
class ValueRef:
    """A value that was right-clicked, for filtering and columns."""
    field: str  # its name in filters; "" for text that has none
    title: str
    text: str  # as the packet has it, without edits not applied yet
    selection: str = ""  # just this part of it


class PacketEditor(QFrame):
    edited = pyqtSignal()
    # ValueRef, where, and the menu to add to (or None)
    value_menu_requested = pyqtSignal(object, object, object)
    close_requested = pyqtSignal()
    message_start_requested = pyqtSignal()

    def __init__(self) -> None:
        super().__init__()
        self.setObjectName("card")
        self.setMinimumWidth(400)
        self.layer_rows: list = []
        self._rtp_loaded: dict[str, str] = {}
        # What each payload editor showed right after loading, to tell
        # whether the user changed it (see _is_edited).
        self._loaded_content: dict[QWidget, object] = {}
        self._loading = False

        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 14, 16, 16)
        layout.setSpacing(10)

        top = QHBoxLayout()
        self.title = label("No packet selected", "title")
        self.badge = label(name="badge")
        self.close_btn = QToolButton()
        self.close_btn.setToolTip("Close the editor (double-click a packet to reopen it)")
        self.close_btn.setAccessibleName("Close editor")
        self.close_btn.clicked.connect(self.close_requested)
        top.addWidget(self.title)
        top.addSpacing(6)
        top.addWidget(self.badge, 0, Qt.AlignmentFlag.AlignVCenter)
        top.addStretch()
        top.addWidget(self.close_btn)
        layout.addLayout(top)
        self.route = label(name="muted", wrap=True)
        layout.addWidget(self.route)

        self.tabs = QTabWidget()
        self.tabs.tabBar().setDrawBase(False)
        layout.addWidget(self.tabs, 1)

        self.layers_tab = self._build_layers_tab()
        self.sip_tab = self._build_sip_tab()
        self.body_tab, self.body_edit = self._build_body_tab()
        self.sip_sdp_tab, self.sip_sdp_table = self._build_sdp_editor()
        self.sip_xml_tab, self.sip_xml_edit = self._build_xml_editor()
        self.rtp_tab = self._build_rtp_tab()
        self.sdp_tab, self.sdp_table = self._build_sdp_editor()
        self.xml_tab, self.xml_edit = self._build_xml_editor()
        self.raw_tab, self.raw_edit = self._build_raw_tab()
        self.part_tab = self._build_part_tab()
        # Payload tabs come and go with the packet's contents.
        self.tabs.addTab(self.layers_tab, "Layers")

        self.apply_bar = ApplyBar()
        layout.addWidget(self.apply_bar)

        self.refresh_theme()
        self.setEnabled(False)

    # ------------------------------------------------------------------
    # Construction
    # ------------------------------------------------------------------
    def _tab(self) -> tuple[QWidget, QVBoxLayout]:
        widget = QWidget()
        layout = QVBoxLayout(widget)
        layout.setContentsMargins(0, 8, 0, 0)
        layout.setSpacing(8)
        return widget, layout

    def _build_layers_tab(self) -> QWidget:
        widget, layout = self._tab()
        layout.addWidget(label(
            "Click a boxed value to change it. Right-click to filter by it or add it as a column.",
            "muted", wrap=True,
        ))
        self.layer_tree = QTreeWidget()
        self.layer_tree.setHeaderLabels(["Field", "Value", ""])
        self.layer_tree.setItemDelegate(ValueDelegate(self.layer_tree, (_VALUE,)))
        self._offer_menu(self.layer_tree, self._layer_value)
        self.layer_tree.itemEntered.connect(self._show_tree_cursor)
        self.layer_tree.viewportEntered.connect(self.layer_tree.viewport().unsetCursor)
        self.layer_tree.setIndentation(14)
        self.layer_tree.setUniformRowHeights(True)
        # Only the value column is editable; see _edit_tree_value.
        self.layer_tree.setEditTriggers(QTreeWidget.EditTrigger.NoEditTriggers)
        self.layer_tree.itemClicked.connect(self._edit_tree_value)
        self.layer_tree.itemActivated.connect(self._edit_tree_value)
        self.layer_tree.itemChanged.connect(self._on_tree_item_changed)
        header = self.layer_tree.header()
        header.setStretchLastSection(False)
        header.setSectionResizeMode(_FIELD, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(_VALUE, QHeaderView.ResizeMode.Stretch)
        header.setSectionResizeMode(_INFO, QHeaderView.ResizeMode.ResizeToContents)
        layout.addWidget(self.layer_tree)
        return widget

    def _build_sip_tab(self) -> QWidget:
        widget, layout = self._tab()
        self.start_line_edit = QLineEdit()
        self.start_line_edit.setFont(theme.mono_font())
        self.start_line_edit.setAccessibleName("SIP start line")
        self.start_line_edit.textEdited.connect(self._on_edit)
        self._offer_text_menu(self.start_line_edit, lambda: ValueRef(
            "sip.start_line", "SIP start line", self._loaded_content[self.start_line_edit]))
        layout.addWidget(label("START LINE", "section"))
        layout.addWidget(self.start_line_edit)

        self.header_table = self._table(("Header", "Value"), 130)
        layout.addLayout(self._table_heading("HEADERS", self.header_table, "header"))
        layout.addWidget(self.header_table, 1)
        return widget

    def _build_body_tab(self) -> tuple[QWidget, QPlainTextEdit]:
        widget, layout = self._tab()
        edit = self._text_edit("SIP body")
        layout.addWidget(edit)
        layout.addWidget(label("Content-Length is updated for you.", "muted"))
        return widget, edit

    def _build_sdp_editor(self) -> tuple[QWidget, QTableWidget]:
        widget, layout = self._tab()
        table = self._table(("Type", "Value"), 70)
        layout.addLayout(self._table_heading("SDP LINES", table, "line"))
        layout.addWidget(table)
        return widget, table

    def _build_xml_editor(self) -> tuple[QWidget, QPlainTextEdit]:
        widget, layout = self._tab()
        edit = self._text_edit("XML")
        layout.addWidget(edit)
        row = QHBoxLayout()
        message = label(name="error", wrap=True)
        message.hide()
        pretty_btn = QPushButton("Check and format")
        pretty_btn.clicked.connect(lambda: self._pretty_print_xml(edit, message))
        edit.textChanged.connect(message.hide)
        row.addWidget(message, 1)
        row.addStretch()
        row.addWidget(pretty_btn)
        layout.addLayout(row)
        return widget, edit

    def _build_rtp_tab(self) -> QWidget:
        widget, layout = self._tab()
        form = QFormLayout()
        form.setHorizontalSpacing(16)
        form.setVerticalSpacing(8)
        self.rtp_edits: dict[str, QLineEdit] = {}
        for name in RTP_FIELDS:
            edit = QLineEdit()
            edit.setAccessibleName(RTP_TITLES[name])
            edit.textEdited.connect(self._on_edit)
            self._offer_text_menu(edit, lambda n=name: ValueRef(
                f"rtp.{'seq' if n == 'sequence' else n}", RTP_TITLES[n], self._rtp_loaded[n]))
            self.rtp_edits[name] = edit
            form.addRow(label(RTP_TITLES[name], "muted"), edit)
        layout.addLayout(form)
        self.rtp_media_label = label(name="muted", wrap=True)
        layout.addWidget(self.rtp_media_label)
        layout.addStretch()
        return widget

    def _build_raw_tab(self) -> tuple[QWidget, QPlainTextEdit]:
        widget, layout = self._tab()
        layout.addWidget(label(
            "This payload wasn't recognized, so each byte is shown as one character.",
            "muted", wrap=True,
        ))
        edit = self._text_edit("Raw payload")
        layout.addWidget(edit)
        return widget, edit

    def _build_part_tab(self) -> QWidget:
        widget, layout = self._tab()
        self.part_label = label(wrap=True)
        layout.addWidget(self.part_label)
        button = QPushButton("Go to the start of the message")
        button.clicked.connect(self.message_start_requested)
        layout.addWidget(button, 0, Qt.AlignmentFlag.AlignLeft)
        layout.addStretch()
        return widget

    def _text_edit(self, name: str) -> QPlainTextEdit:
        edit = QPlainTextEdit()
        edit.setFont(theme.mono_font())
        edit.setAccessibleName(name)
        edit.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        edit.textChanged.connect(self._on_edit)
        self._offer_text_menu(edit, lambda: ValueRef("", name, ""))
        return edit

    # Right-clicking a value ---------------------------------------------
    def _offer_menu(self, view, find) -> None:
        """``find`` gives the ValueRef at an index, or None."""
        def show(index, where, menu=None) -> None:
            value = find(index) if index.isValid() else None
            if value is not None:
                self.value_menu_requested.emit(value, where, menu)
            elif menu is not None:
                menu.exec(where)

        view.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        view.customContextMenuRequested.connect(
            lambda pos: show(view.indexAt(pos), view.viewport().mapToGlobal(pos))
        )
        view.itemDelegate().menu_requested.connect(
            lambda box, index, where: show(index, where, box.createStandardContextMenu())
        )

    def _offer_text_menu(self, edit, find) -> None:
        def show(pos) -> None:
            value = find()
            cursor = edit.textCursor() if isinstance(edit, QPlainTextEdit) else None
            value.selection = (cursor or edit).selectedText()
            self.value_menu_requested.emit(
                value, edit.mapToGlobal(pos), edit.createStandardContextMenu()
            )
        edit.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        edit.customContextMenuRequested.connect(show)

    def _layer_value(self, index) -> ValueRef | None:
        nth = index.sibling(index.row(), _FIELD).data(_ROW_ROLE)
        if nth is None:
            return None  # a layer's title
        row = self.layer_rows[nth]
        name = field_name(row.layer_name, row.field_name)
        field = find_field(name)
        return ValueRef(name, field.description if field else row.field_name, row.value)

    def _table_value(self, table: QTableWidget, index) -> ValueRef | None:
        name, value = (index.sibling(index.row(), c).data(ORIGINAL_ROLE) or "" for c in range(2))
        if not name:
            return None  # a row just added
        if table is self.header_table:
            return ValueRef(header_field_name(name), name, value)
        line = SDP_FIELDS.get(name)
        return ValueRef(f"sdp.{line}" if line else "", f"SDP {name}=", value)

    def _table(self, columns: tuple[str, ...], first_width: int) -> QTableWidget:
        table = QTableWidget(0, len(columns))
        table.setHorizontalHeaderLabels(columns)
        table.setItemDelegate(ValueDelegate(table, (0, 1)))
        self._offer_menu(table, lambda index: self._table_value(table, index))
        table.itemEntered.connect(lambda item: self._show_cursor(
            table, bool(item.flags() & Qt.ItemFlag.ItemIsEditable)
        ))
        table.viewportEntered.connect(table.viewport().unsetCursor)
        table.itemClicked.connect(table.editItem)
        table.setShowGrid(False)
        table.setWordWrap(False)
        table.verticalHeader().hide()
        table.verticalHeader().setDefaultSectionSize(ValueDelegate.ROW_HEIGHT)
        header = table.horizontalHeader()
        header.setHighlightSections(False)
        header.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        header.setStretchLastSection(True)
        table.setColumnWidth(0, first_width)
        table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        table.setEditTriggers(
            QTableWidget.EditTrigger.EditKeyPressed
            | QTableWidget.EditTrigger.AnyKeyPressed
        )
        table.itemChanged.connect(self._on_edit)
        return table

    def _table_heading(self, title: str, table: QTableWidget, noun: str) -> QHBoxLayout:
        row = QHBoxLayout()
        add_btn = QToolButton()
        add_btn.setText(f"Add {noun}")
        remove_btn = QToolButton()
        remove_btn.setText("Remove")
        remove_btn.setEnabled(False)
        add_btn.clicked.connect(lambda: self._add_row(table))
        remove_btn.clicked.connect(lambda: self._remove_rows(table))
        table.itemSelectionChanged.connect(
            lambda: remove_btn.setEnabled(bool(table.selectedIndexes()))
        )
        row.addWidget(label(title, "section"))
        row.addStretch()
        row.addWidget(add_btn)
        row.addWidget(remove_btn)
        return row

    def refresh_theme(self) -> None:
        self.close_btn.setIcon(theme.icon("close"))
        color = theme.current().protocol_color(self.badge.text())
        r, g, b = (int(color[i:i + 2], 16) for i in (1, 3, 5))
        self.badge.setStyleSheet(f"color: {color}; background: rgba({r}, {g}, {b}, 38);")
        self._mute_field_names()

    # ------------------------------------------------------------------
    # Loading
    # ------------------------------------------------------------------
    def load(self, record, position: int) -> None:
        """Show a record, staying on the same kind of tab as before."""
        tab = self.tabs.currentWidget()
        self._loading = True
        try:
            summary = record.summary()
            self.title.setText(f"Packet {position + 1:,}")
            self.badge.setText(summary["proto"])
            ends = [
                f"{host}:{port}" if port is not None else host
                for host, port in ((summary["src"], summary["src_port"]),
                                   (summary["dst"], summary["dst_port"]))
            ]
            route = " → ".join(ends) if any(ends) else "No IP addresses"
            self.route.setText(f"{route}   ·   {summary['length']:,} bytes")
            self.refresh_theme()
            self._load_layers(record)
            self._load_payload(record)
        finally:
            self._loading = False
        if self.tabs.indexOf(tab) != -1:
            self.tabs.setCurrentWidget(tab)
        self.setEnabled(True)

    def clear(self) -> None:
        self._loading = True
        self.title.setText("No packet selected")
        self.badge.setText("")
        self.route.setText("Choose a packet from the list to edit it.")
        self.layer_tree.clear()
        self.layer_rows = []
        self._remove_payload_tabs()
        self._loading = False
        self.setEnabled(False)

    def _load_layers(self, record) -> None:
        collapsed = {
            item.text(0) for item in self._layer_items() if not item.isExpanded()
        }
        scroll = self.layer_tree.verticalScrollBar().value()
        self.layer_tree.clear()
        self.layer_rows = field_rows(record.packet)
        groups: dict[int, QTreeWidgetItem] = {}
        for i, row in enumerate(self.layer_rows):
            group = groups.get(row.layer_index)
            if group is None:
                group = QTreeWidgetItem([LAYER_TITLES.get(row.layer_name, row.layer_name)])
                font = group.font(0)
                font.setBold(True)
                group.setFont(0, font)
                group.setFlags(Qt.ItemFlag.ItemIsEnabled)
                self.layer_tree.addTopLevelItem(group)
                group.setExpanded(group.text(0) not in collapsed)
                groups[row.layer_index] = group

            title = FIELD_TITLES.get(row.field_name, row.field_name)
            item = QTreeWidgetItem([title, row.value, row.hint])
            item.setData(_FIELD, _ROW_ROLE, i)
            item.setToolTip(_FIELD, f"{row.layer_name}.{row.field_name}")
            item.setData(_VALUE, ORIGINAL_ROLE, row.value)
            flags = Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsSelectable
            if row.is_editable:
                flags |= Qt.ItemFlag.ItemIsEditable
            else:
                item.setToolTip(_VALUE, "This value can't be edited as text")
            if row.is_computed:
                flags |= Qt.ItemFlag.ItemIsUserCheckable
                pinned = (row.layer_name, row.field_name) in record.manual_fields
                item.setText(_INFO, "Auto")
                item.setData(_VALUE, AUTO_ROLE, not pinned)
                item.setToolTip(_VALUE, "Calculated for you. Type a value to set it yourself.")
                item.setCheckState(
                    _INFO, Qt.CheckState.Unchecked if pinned else Qt.CheckState.Checked
                )
                item.setToolTip(_INFO, "Recalculated when you apply. Untick to set it yourself.")
            item.setFlags(flags)
            group.addChild(item)
        self._mute_field_names()
        self.layer_tree.verticalScrollBar().setValue(scroll)

    def _mute_field_names(self) -> None:
        was_loading, self._loading = self._loading, True
        for group in self._layer_items():
            for i in range(group.childCount()):
                for column in (_FIELD, _INFO):
                    group.child(i).setForeground(column, theme.qcolor("muted"))
        self._loading = was_loading

    def _layer_items(self) -> list[QTreeWidgetItem]:
        return [self.layer_tree.topLevelItem(i)
                for i in range(self.layer_tree.topLevelItemCount())]

    def field_item(self, layer_name: str, field_name: str) -> QTreeWidgetItem:
        """The tree row of a layer's field (its first, if repeated)."""
        for group in self._layer_items():
            for i in range(group.childCount()):
                row = self.layer_rows[group.child(i).data(_FIELD, _ROW_ROLE)]
                if (row.layer_name, row.field_name) == (layer_name, field_name):
                    return group.child(i)
        raise KeyError(f"{layer_name}.{field_name}")

    def set_field(self, layer_name: str, field_name: str, text: str) -> None:
        self.field_item(layer_name, field_name).setText(_VALUE, text)

    def set_auto(self, layer_name: str, field_name: str, auto: bool) -> None:
        self.field_item(layer_name, field_name).setCheckState(
            _INFO, Qt.CheckState.Checked if auto else Qt.CheckState.Unchecked
        )

    def _remove_payload_tabs(self) -> None:
        while self.tabs.count() > 1:
            self.tabs.removeTab(1)

    def _load_payload(self, record) -> None:
        self._remove_payload_tabs()
        if record.is_sip_part:
            self.tabs.addTab(self.part_tab, "SIP")
            self.part_label.setText(
                f"This packet carries a later part of “{record.continues.start_line}”.\n\n"
                "Edit the message in the packet where it starts. It's divided over "
                "these packets again when you apply."
            )
        elif record.has_sip:
            self.tabs.addTab(self.sip_tab, "SIP")
            self.tabs.addTab(self.body_tab, "Body")
            self._load_sip(record.sip)
        elif record.has_rtp:
            self.tabs.addTab(self.rtp_tab, "RTP")
            for name in RTP_FIELDS:
                self._rtp_loaded[name] = self._rtp_text(record.rtp, name)
                self.rtp_edits[name].setText(self._rtp_loaded[name])
                set_state(self.rtp_edits[name], "edited", False)
            self.rtp_media_label.setText(
                f"Followed by {len(record.rtp_media):,} bytes of media, which are kept as is. "
                "RTP has no signature, so other binary data can look like it."
            )
        elif record.has_sdp:
            self.tabs.addTab(self.sdp_tab, "SDP")
            self._load_sdp_table(self.sdp_table, record.sdp)
        elif record.has_xml:
            self.tabs.addTab(self.xml_tab, "XML")
            self._load_text(self.xml_edit, record.xml)
        elif record.packet.haslayer(Raw):
            self.tabs.addTab(self.raw_tab, "Payload")
            self._load_text(self.raw_edit, bytes(record.packet[Raw].load).decode("latin-1"))

    @staticmethod
    def _rtp_text(rtp, name: str) -> str:
        value = getattr(rtp, name)
        return f"0x{value:08x}" if name == "ssrc" else str(value)

    def _load_sip(self, sip: SipMessage) -> None:
        self.start_line_edit.setText(sip.start_line)
        self.start_line_edit.setCursorPosition(0)
        self._loaded_content[self.start_line_edit] = sip.start_line
        set_state(self.start_line_edit, "edited", False)
        self._fill_table(self.header_table, [(h.name, h.value) for h in sip.headers])
        for row, header in enumerate(sip.headers):
            if header.name.lower() in CONTENT_LENGTH_NAMES:
                for item in (self.header_table.item(row, c) for c in range(2)):
                    item.setFlags(item.flags() & ~Qt.ItemFlag.ItemIsEditable)
                    item.setToolTip("Updated for you when the body changes")
        body = sip.body.decode("utf-8", errors="replace")
        self._load_text(self.body_edit, body)

        content_type = sip.content_type()
        if content_type == "application/sdp" or (not content_type and looks_like_sdp(sip.body)):
            self._load_sdp_table(self.sip_sdp_table, SdpMessage.parse(sip.body) or SdpMessage())
            self.tabs.addTab(self.sip_sdp_tab, "SDP")
        elif _is_xml_content_type(content_type) or (not content_type and looks_like_xml(sip.body)):
            self._load_text(self.sip_xml_edit, body)
            self.tabs.addTab(self.sip_xml_tab, "XML")

    def _load_text(self, edit: QPlainTextEdit, text: str) -> None:
        edit.setPlainText(text)
        self._loaded_content[edit] = _editor_text(edit)
        set_state(edit, "edited", False)

    def _load_sdp_table(self, table: QTableWidget, sdp: SdpMessage) -> None:
        self._fill_table(table, [(line.type, line.value) for line in sdp.lines])
        self._loaded_content[table] = self._read_sdp_table(table)

    @staticmethod
    def _fill_table(table: QTableWidget, rows: list[tuple[str, str]]) -> None:
        table.setRowCount(0)
        table.setRowCount(len(rows))
        for r, cells in enumerate(rows):
            for c, text in enumerate(cells):
                item = QTableWidgetItem(text)
                item.setData(ORIGINAL_ROLE, text)
                item.setToolTip(text if len(text) > 40 else "")
                table.setItem(r, c, item)

    # ------------------------------------------------------------------
    # Writing back
    # ------------------------------------------------------------------
    def write_to(self, record) -> None:
        """Write everything edited into ``record`` (a copy of the loaded
        one). Raises ValueError with a readable message if a value is
        invalid."""
        self._write_layers(record)
        if record.is_sip_part:
            return
        if record.has_sip:
            self._write_sip(record)
        elif record.has_rtp:
            for name in RTP_FIELDS:
                self._write_rtp_field(record.rtp, name)
        elif record.has_sdp:
            if self._is_edited(self.sdp_table):
                record.sdp = self._read_sdp_table(self.sdp_table)
        elif record.has_xml:
            if self._is_edited(self.xml_edit):
                record.xml = _restore_newlines(_editor_text(self.xml_edit), record.xml)
        elif record.packet.haslayer(Raw) and self._is_edited(self.raw_edit):
            original = bytes(record.packet[Raw].load).decode("latin-1")
            text = _restore_newlines(_editor_text(self.raw_edit), original)
            try:
                record.packet[Raw].load = text.encode("latin-1")
            except UnicodeEncodeError as exc:
                raise ValueError(
                    f"Payload: “{text[exc.start]}” can't be stored as a single byte"
                ) from None

    def _write_layers(self, record) -> None:
        layers = editable_layers(record.packet)
        for group in self._layer_items():
            for i in range(group.childCount()):
                item = group.child(i)
                row = self.layer_rows[item.data(_FIELD, _ROW_ROLE)]
                key = (row.layer_name, row.field_name)
                if row.is_computed:
                    if item.checkState(_INFO) == Qt.CheckState.Checked:
                        record.manual_fields.discard(key)
                        continue
                    record.manual_fields.add(key)
                elif item.text(_VALUE) == row.value:
                    # Only touch what was edited: re-applying a value that
                    # doesn't survive the trip through text corrupts it.
                    continue
                layer = layers[row.layer_index]
                value = parse_field_text(layer, row.field_name, item.text(_VALUE))
                setattr(layer, row.field_name, value)

    def _write_rtp_field(self, rtp, name: str) -> None:
        text = self.rtp_edits[name].text().strip()
        if text == self._rtp_text(rtp, name):
            return
        limit = (1 << RTP_BITS[name]) - 1
        try:
            value = int(text, 0)
        except ValueError:
            raise ValueError(f"RTP {RTP_TITLES[name]}: “{text}” is not a number") from None
        if not 0 <= value <= limit:
            raise ValueError(f"RTP {RTP_TITLES[name]}: must be between 0 and {limit}")
        setattr(rtp, name, value)

    def _write_sip(self, record) -> None:
        # The body can be edited as plain text or in a structured view. Use
        # the one that was edited, preferring the one being looked at. An
        # unedited body keeps its original bytes, which the editors can't
        # represent exactly (CRLFs, non-UTF-8 content).
        body = record.sip.body
        views = {self.body_tab: self.body_edit}
        if self.tabs.indexOf(self.sip_sdp_tab) != -1:
            views[self.sip_sdp_tab] = self.sip_sdp_table
        if self.tabs.indexOf(self.sip_xml_tab) != -1:
            views[self.sip_xml_tab] = self.sip_xml_edit
        edited = [tab for tab, view in views.items() if self._is_edited(view)]
        if edited:
            tab = self.tabs.currentWidget()
            view = views[tab if tab in edited else edited[0]]
            if view is self.sip_sdp_table:
                body = self._read_sdp_table(view).serialize()
            else:
                original = body.decode("utf-8", errors="replace")
                body = _restore_newlines(_editor_text(view), original).encode("utf-8")

        if not self.start_line_edit.text().strip():
            raise ValueError("SIP start line: a value is required")
        record.sip.start_line = self.start_line_edit.text()
        record.sip.headers = [
            SipHeader(name=name, value=value) for name, value in self._read_table(self.header_table)
        ]
        record.sip.body = body

    @staticmethod
    def _read_table(table: QTableWidget) -> list[tuple[str, str]]:
        """Every row with something in its first column."""
        rows = []
        for r in range(table.rowCount()):
            cells = [table.item(r, c) for c in range(2)]
            name, value = (cell.text().strip() if cell else "" for cell in cells)
            if name:
                rows.append((name, value))
        return rows

    def _read_sdp_table(self, table: QTableWidget) -> SdpMessage:
        return SdpMessage(lines=[SdpLine(type=t, value=v) for t, v in self._read_table(table)])

    def _is_edited(self, editor: QWidget) -> bool:
        if isinstance(editor, QTableWidget):
            current = self._read_sdp_table(editor)
        else:
            current = _editor_text(editor)
        return current != self._loaded_content.get(editor)

    # ------------------------------------------------------------------
    # Editing
    # ------------------------------------------------------------------
    def _on_edit(self, *_args) -> None:
        if self._loading:
            return
        sender = self.sender()
        if isinstance(sender, QPlainTextEdit):
            set_state(sender, "edited", self._is_edited(sender))
        elif sender is self.start_line_edit:
            set_state(sender, "edited", sender.text() != self._loaded_content[sender])
        elif isinstance(sender, QLineEdit):
            set_state(sender, "edited", True)
        self.edited.emit()

    def _edit_tree_value(self, item: QTreeWidgetItem, column: int) -> None:
        # The name works as well as the value; the last column is a checkbox.
        if column != _INFO and item.flags() & Qt.ItemFlag.ItemIsEditable:
            self.layer_tree.editItem(item, _VALUE)

    def _show_tree_cursor(self, item: QTreeWidgetItem, column: int) -> None:
        self._show_cursor(
            self.layer_tree,
            column != _INFO and bool(item.flags() & Qt.ItemFlag.ItemIsEditable),
        )

    @staticmethod
    def _show_cursor(view, editable: bool) -> None:
        if editable:
            view.viewport().setCursor(Qt.CursorShape.IBeamCursor)
        else:
            view.viewport().unsetCursor()

    def _on_tree_item_changed(self, item: QTreeWidgetItem, column: int) -> None:
        if self._loading:
            return
        # Typing a length or checksum by hand means it shouldn't be
        # overwritten by the automatic one.
        if (column == _VALUE and item.text(_VALUE) != item.data(_VALUE, ORIGINAL_ROLE)
                and item.flags() & Qt.ItemFlag.ItemIsUserCheckable):
            self._loading = True
            item.setCheckState(_INFO, Qt.CheckState.Unchecked)
            self._loading = False
        if item.flags() & Qt.ItemFlag.ItemIsUserCheckable:
            self._loading = True
            item.setData(_VALUE, AUTO_ROLE, item.checkState(_INFO) == Qt.CheckState.Checked)
            self._loading = False
        self.edited.emit()

    def _add_row(self, table: QTableWidget) -> None:
        row = table.rowCount()
        self._loading = True
        table.insertRow(row)
        for c in range(2):
            item = QTableWidgetItem("")
            item.setData(ORIGINAL_ROLE, "")
            table.setItem(row, c, item)
        self._loading = False
        table.setCurrentCell(row, 0)
        table.editItem(table.item(row, 0))

    def _remove_rows(self, table: QTableWidget) -> None:
        for row in sorted({i.row() for i in table.selectedIndexes()}, reverse=True):
            table.removeRow(row)
        self.edited.emit()

    def _pretty_print_xml(self, edit: QPlainTextEdit, message) -> None:
        try:
            formatted = pretty_print(edit.toPlainText())
        except ExpatError as exc:
            message.setText(f"Not valid XML: {exc}")
            message.show()
            return
        edit.setPlainText(formatted)
