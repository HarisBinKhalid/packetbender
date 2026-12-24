"""Main window: ties the packet list, the editor and the open file together.

Edits never modify a record in place. Each one builds a new list of
records in which the edited packets are replaced by changed copies, and
the previous list goes on the undo stack. That makes undo, redo and "are
there unsaved changes" simple comparisons between lists, and costs only
the packets that changed.
"""

from __future__ import annotations

import copy
import os
import time
from contextlib import contextmanager

from PyQt6.QtCore import QSettings, QSize, Qt, QTimer
from PyQt6.QtGui import QAction, QIcon, QKeySequence, QShortcut
from PyQt6.QtWidgets import (
    QApplication,
    QButtonGroup,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QMainWindow,
    QMenu,
    QMessageBox,
    QProgressDialog,
    QPushButton,
    QSplitter,
    QStackedWidget,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from packetbender import __version__
from packetbender.core import rtp_tools
from packetbender.core.calls import analyse
from packetbender.core.edits import apply_changes, diff_records, would_change
from packetbender.core.packet_filter import (
    CaptureIndex,
    FilterError,
    parse,
    quote,
    sip_header_names,
)
from packetbender.core.pcap_model import PcapModel, uncollected
from packetbender.core.sdp_sync import apply_sdp, plan_sdp
from packetbender.core.tcp_stream import message_positions, settle
from packetbender.gui import columns, theme
from packetbender.gui.apply_bar import (
    SCOPE_ALL,
    SCOPE_CONVERSATION,
    SCOPE_FILTERED,
    SCOPE_SELECTED,
    SCOPE_THIS,
)
from packetbender.gui.call_view import CallView
from packetbender.gui.filter_bar import FilterBar
from packetbender.gui.info_pages import FeaturesPage, VersionsPage
from packetbender.gui.navigation import Navigation
from packetbender.gui.packet_editor import PacketEditor
from packetbender.gui.packet_table import Cancelled, PacketTable, RecordView
from packetbender.gui.stream_view import StreamView
from packetbender.gui.widgets import label, picture, set_state

APP_NAME = "PacketBender"
BASE_TITLE = "PacketBender — Packet Editor"
PCAP_FILTER = "Packet captures (*.pcap *.pcapng *.cap);;All files (*)"
SAVE_FILTERS = {".pcap": "PCAP files (*.pcap)", ".pcapng": "PCAPNG files (*.pcapng)"}

MAX_UNDO = 100
MAX_RECENT = 6
MAX_CHIPS = 6
PREVIEW_DELAY_MS = 150
PACKETS, CALLS, STREAMS = "packets", "calls", "streams"
FEATURES, VERSIONS = "features", "versions"

# How long checking a filter may take while it's still being typed.
QUICK_CHECK_S = 0.15


def _as_text(text: str) -> str:
    """A filter that searches for text, even if it looks like something else."""
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


class MainWindow(QMainWindow):
    def __init__(self) -> None:
        super().__init__()
        self.settings = QSettings(
            QSettings.Format.IniFormat, QSettings.Scope.UserScope, APP_NAME, APP_NAME
        )
        theme.apply(self.settings.value("theme") or theme.system_theme_name())
        self.setWindowIcon(QIcon(theme.logo(64)))
        self.resize(1360, 820)
        self.setAcceptDrops(True)

        self.model = PcapModel()
        self.current_index: int | None = None
        self.dirty = False  # the editor holds edits not applied yet
        self._undo: list[tuple[str, list]] = []
        self._redo: list[tuple[str, list]] = []
        self._saved_records: list = self.model.records
        self._save_path: str | None = None
        self._filter = None  # the applied packet_filter.Filter
        self._chip = ""  # protocol being shown, "edited", or "" for all
        self._shown_chips: list | None = None
        self._indexed_records: list | None = None
        self._header_names: set[str] = set()
        self._latest_analysis = self._captured_analysis = analyse([])
        self._shown_analysis: dict = {}  # what the calls and streams views last showed

        self._build_ui()
        self._preview_timer = QTimer(self)
        self._preview_timer.setSingleShot(True)
        self._preview_timer.setInterval(PREVIEW_DELAY_MS)
        self._preview_timer.timeout.connect(self._refresh_pending)
        self._refresh_icons()
        self._refresh_recent()
        self._refresh_state()

        geometry = self.settings.value("geometry")
        if geometry is not None:
            self.restoreGeometry(geometry)

    # ------------------------------------------------------------------
    # Construction
    # ------------------------------------------------------------------
    def _build_ui(self) -> None:
        root = QWidget()
        layout = QVBoxLayout(root)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        layout.addWidget(self._build_top_bar())
        self.navigation = Navigation(
            ((PACKETS, "Packets", "packets"), (CALLS, "Calls", "calls"),
             (STREAMS, "RTP streams", "streams")),
            ((FEATURES, "Features", "features"), (VERSIONS, "Versions", "versions")),
            __version__,
        )
        self.navigation.changed.connect(self._show_view)
        self.pages = QStackedWidget()
        self.welcome_page = self._build_welcome()
        self.capture_page = self._build_capture_page()
        self.pages.addWidget(self.welcome_page)
        self.pages.addWidget(self.capture_page)
        self.features_page, self.versions_page = FeaturesPage(), VersionsPage()
        self.pages.addWidget(self.features_page)
        self.pages.addWidget(self.versions_page)
        body = QHBoxLayout()
        body.setSpacing(0)
        body.addWidget(self.navigation)
        body.addWidget(self.pages, 1)
        layout.addLayout(body, 1)
        self.setCentralWidget(root)

        self.status = self.statusBar()
        self.status.setSizeGripEnabled(False)
        self.counts_label = label()
        self.status.addPermanentWidget(self.counts_label)

        for keys, slot in (
            ("Ctrl+F", self._focus_filter),
            ("Ctrl+Return", self._apply_pending),
            ("Ctrl+Enter", self._apply_pending),
            ("Ctrl+1", lambda: self._go_to_view(PACKETS)),
            ("Ctrl+2", lambda: self._go_to_view(CALLS)),
            ("Ctrl+3", lambda: self._go_to_view(STREAMS)),
            ("F1", lambda: self._go_to_view(FEATURES)),
        ):
            QShortcut(QKeySequence(keys), self, slot)

    def _build_top_bar(self) -> QWidget:
        bar = QFrame()
        bar.setObjectName("topBar")
        row = QHBoxLayout(bar)
        row.setContentsMargins(16, 9, 12, 9)
        row.setSpacing(4)
        row.addWidget(picture(theme.logo(26)))
        row.addSpacing(6)
        row.addWidget(label(APP_NAME, "appName"))
        row.addSpacing(18)

        self._tool_buttons: list[tuple[QToolButton, str]] = []

        def add(text, icon, tip, slot, shortcut=None, show_text=True) -> QAction:
            action = QAction(text, self)
            if shortcut is not None:
                action.setShortcut(shortcut)
                tip = f"{tip} ({action.shortcut().toString()})"
            action.setToolTip(tip)
            action.triggered.connect(lambda _checked=False: slot())
            self.addAction(action)
            button = QToolButton()
            button.setDefaultAction(action)
            button.setIconSize(QSize(18, 18))
            button.setAccessibleName(text)
            button.setToolButtonStyle(
                Qt.ToolButtonStyle.ToolButtonTextBesideIcon if show_text
                else Qt.ToolButtonStyle.ToolButtonIconOnly
            )
            row.addWidget(button)
            self._tool_buttons.append((button, icon))
            return action

        std = QKeySequence.StandardKey
        self.open_action = add("Open", "open", "Open a capture", self._open_pcap, std.Open)
        self.save_action = add("Save", "save", "Save your edited copy", self._save,
                               std.Save)
        save_button = self._tool_buttons[-1][0]
        save_menu = QMenu(save_button)
        self.save_as_action = QAction("Save as…", self)
        self.save_as_action.setShortcut(QKeySequence("Ctrl+Shift+S"))
        self.save_as_action.triggered.connect(lambda: self._save_as())
        self.save_filtered_action = QAction("Save only the filtered packets…", self)
        self.save_filtered_action.triggered.connect(self._save_filtered)
        self.addAction(self.save_as_action)
        save_menu.addActions([self.save_as_action, self.save_filtered_action])
        more = QToolButton()
        more.setText("▾")
        more.setToolTip("More ways to save")
        more.setAccessibleName("More ways to save")
        more.setMenu(save_menu)
        more.setPopupMode(QToolButton.ToolButtonPopupMode.InstantPopup)
        row.addWidget(more)
        row.addSpacing(12)
        self.undo_action = add("Undo", "undo", "Undo", self.undo, std.Undo, show_text=False)
        self.redo_action = add("Redo", "redo", "Redo", self.redo, show_text=False)
        # Qt's default differs between Linux and Windows; accept both.
        self.redo_action.setShortcuts([QKeySequence("Ctrl+Shift+Z"), QKeySequence("Ctrl+Y")])
        row.addStretch()
        self.file_label = label(name="muted")
        row.addWidget(self.file_label)
        row.addSpacing(8)
        self.theme_action = add(
            "Switch theme", "sun", "Switch between light and dark", self._toggle_theme,
            show_text=False,
        )
        return bar

    def _build_welcome(self) -> QWidget:
        page = QWidget()
        outer = QVBoxLayout(page)
        self.drop_card = QFrame()
        self.drop_card.setObjectName("card")
        self.drop_card.setFixedWidth(500)
        card = QVBoxLayout(self.drop_card)
        card.setContentsMargins(40, 38, 40, 30)
        card.setSpacing(10)
        card.addWidget(picture(theme.logo(60)))
        card.addSpacing(6)
        card.addWidget(label("Open a capture to start editing", "hero", wrap=True))
        card.addWidget(label(
            "Drop a .pcap or .pcapng file here, or browse for one. "
            "The original stays as it is until you choose to save over it.",
            "muted", wrap=True,
        ))
        card.addSpacing(8)
        browse = QPushButton("Browse files")
        browse.setObjectName("primary")
        browse.clicked.connect(self._open_pcap)
        card.addWidget(browse, 0, Qt.AlignmentFlag.AlignLeft)
        self.recent_box = QWidget()
        self.recent_layout = QVBoxLayout(self.recent_box)
        self.recent_layout.setContentsMargins(0, 14, 0, 0)
        self.recent_layout.setSpacing(2)
        card.addWidget(self.recent_box)
        outer.addStretch(2)
        outer.addWidget(self.drop_card, 0, Qt.AlignmentFlag.AlignHCenter)
        outer.addStretch(3)
        return page

    def _build_capture_page(self) -> QWidget:
        page = QWidget()
        outer = QVBoxLayout(page)
        outer.setContentsMargins(12, 12, 12, 12)

        list_card = QFrame()
        list_card.setObjectName("card")
        list_card.setMinimumWidth(420)
        list_layout = QVBoxLayout(list_card)
        list_layout.setContentsMargins(1, 12, 1, 6)
        list_layout.setSpacing(9)

        self.view_stack = QStackedWidget()
        list_layout.addWidget(self.view_stack, 1)
        packets_page = QWidget()
        self.view_stack.addWidget(packets_page)
        self.call_view = CallView()
        self.call_view.packet_chosen.connect(self._choose_from_view)
        self.call_view.packet_requested.connect(self._open_from_view)
        self.call_view.stream_requested.connect(self._open_stream)
        self.call_view.filter_requested.connect(
            lambda call_id: self._show_in_list(f"sip.call_id == {quote(call_id)}")
        )
        self.view_stack.addWidget(self.call_view)
        self.stream_view = StreamView()
        self.stream_view.packet_requested.connect(self._open_from_view)
        self.stream_view.filter_requested.connect(self._filter_streams)
        self.stream_view.editor.apply_requested.connect(self._edit_stream)
        self.view_stack.addWidget(self.stream_view)
        list_layout = QVBoxLayout(packets_page)
        list_layout.setContentsMargins(0, 0, 0, 0)
        list_layout.setSpacing(9)

        search_row = QHBoxLayout()
        search_row.setContentsMargins(14, 0, 14, 0)
        self.filter_bar = FilterBar(self._has_matches)
        self.filter_edit = self.filter_bar.edit
        self.filter_bar.applied.connect(self._apply_filter)
        self.filter_bar.cleared.connect(self._clear_filter)
        search_row.addWidget(self.filter_bar)
        list_layout.addLayout(search_row)

        self.chip_row = QHBoxLayout()
        self.chip_row.setContentsMargins(14, 0, 14, 0)
        self.chip_row.setSpacing(6)
        self.chip_group = QButtonGroup(self)
        below = QHBoxLayout()
        below.setContentsMargins(0, 0, 14, 0)
        below.addLayout(self.chip_row, 1)
        self.columns_btn = QToolButton()
        self.columns_btn.setText("Columns  ▾")
        self.columns_btn.setToolTip("Add, change or remove columns")
        self.columns_btn.clicked.connect(lambda: self.packet_table.show_column_menu(
            self.columns_btn.mapToGlobal(self.columns_btn.rect().bottomLeft())
        ))
        below.addWidget(self.columns_btn)
        list_layout.addLayout(below)

        self.packet_table = PacketTable()
        self.packet_table.set_columns(columns.load(self.settings.value("columns")))
        self.packet_table.columns_changed.connect(self._remember_columns)
        self.packet_table.proxy.progress = lambda: self._progress(
            "Sorting", "Looked at {:,} packets…"
        )
        self.packet_table.selection_changed.connect(self._on_selection_changed)
        self.packet_table.open_requested.connect(self._open_editor)
        self.packet_table.menu_requested.connect(self._show_packet_menu)
        QShortcut(QKeySequence("Delete"), self.packet_table, self._delete_selected,
                  context=Qt.ShortcutContext.WidgetShortcut)

        empty = QWidget()
        empty_layout = QVBoxLayout(empty)
        empty_layout.addStretch()
        empty_layout.addWidget(
            label("No packets match this filter", "title"), 0, Qt.AlignmentFlag.AlignHCenter
        )
        clear_btn = QPushButton("Show all packets")
        clear_btn.clicked.connect(self._clear_filter)
        empty_layout.addWidget(clear_btn, 0, Qt.AlignmentFlag.AlignHCenter)
        empty_layout.addStretch()
        self.list_stack = QStackedWidget()
        self.list_stack.addWidget(self.packet_table)
        self.list_stack.addWidget(empty)
        list_layout.addWidget(self.list_stack, 1)

        self.editor = PacketEditor()
        self.editor.edited.connect(self._on_edited)
        self.editor.value_menu_requested.connect(self._show_value_menu)
        self.editor.close_requested.connect(self._close_editor)
        self.editor.message_start_requested.connect(self._open_message_start)
        self.apply_bar = self.editor.apply_bar
        self.apply_bar.options_changed.connect(self._refresh_pending)
        self.apply_bar.apply_requested.connect(self._apply_pending)
        self.apply_bar.discard_requested.connect(self._discard_pending)

        self.splitter = QSplitter(Qt.Orientation.Horizontal)
        self.splitter.setHandleWidth(12)
        self.splitter.addWidget(list_card)
        self.splitter.addWidget(self.editor)
        self.splitter.setStretchFactor(0, 3)
        self.splitter.setStretchFactor(1, 2)
        self.splitter.setChildrenCollapsible(False)
        self.editor.clear()
        self.editor.hide()  # opened by double-clicking a packet
        outer.addWidget(self.splitter)
        return page

    # ------------------------------------------------------------------
    # Theme
    # ------------------------------------------------------------------
    def _toggle_theme(self) -> None:
        name = "light" if theme.current().name == "dark" else "dark"
        self.settings.setValue("theme", name)
        theme.apply(name)
        self._refresh_icons()
        self.editor.refresh_theme()
        self._refresh_pending()
        self.packet_table.viewport().update()
        self.call_view.refresh_theme()
        self.stream_view.refresh_theme()

    def _refresh_icons(self) -> None:
        for button, name in self._tool_buttons:
            if button.defaultAction() is self.theme_action:
                name = "sun" if theme.current().name == "dark" else "moon"
            button.defaultAction().setIcon(theme.icon(name))
        self.filter_bar.refresh_theme()
        self.navigation.refresh_theme()
        self.features_page.refresh_theme()

    # ------------------------------------------------------------------
    # Opening
    # ------------------------------------------------------------------
    def _open_pcap(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Open a capture", "", PCAP_FILTER)
        if path:
            self.open_file(path)

    def open_file(self, path: str) -> bool:
        path = os.path.normpath(path)  # Qt uses forward slashes on Windows too
        if not self._confirm_leaving():
            return False

        try:
            with self._progress("Opening capture", "Read {:,} packets…") as on_progress:
                self.model.load(path, on_progress)
        except Cancelled:
            self.status.showMessage("Opening was cancelled")
            return False
        except Exception as exc:  # noqa: BLE001 - surface any parse error to the user
            QMessageBox.critical(
                self, "Can't open this file",
                f"{os.path.basename(path)} couldn't be read as a packet capture.\n\n{exc}",
            )
            return False

        self._undo.clear()
        self._redo.clear()
        self._saved_records = self.model.records
        self._save_path = None
        self._filter = None
        self._chip = ""
        self.filter_bar.set_text("")
        self.current_index = None
        self._set_clean()
        self.editor.clear()
        self.packet_table.set_records(self.model.records, reset=True)
        self._latest_analysis = self._captured_analysis = self._analyse(self.model.captured)
        self._header_names = set().union(*map(sip_header_names, self.model.records))
        self.navigation.set_value(PACKETS)
        self._run_filter()
        self._show_view()
        self._remember_recent(path)
        self._refresh_state()
        self.packet_table.setFocus()

        warning = self.model.unrecognized_linktype_warning
        if warning:
            QMessageBox.warning(self, "Some packets could not be parsed", warning)
        self.status.showMessage(
            warning or "Double-click a packet to edit it. Right-click for more options."
        )
        return True

    @contextmanager
    def _progress(self, title: str, message: str):
        """A dialog that appears only if the work turns out to be slow.
        Yields a function to call with the count so far, which raises
        Cancelled once the user cancels."""
        dialog = QProgressDialog(message.format(0), "Cancel", 0, 0, self)
        dialog.setWindowTitle(title)
        dialog.setWindowModality(Qt.WindowModality.WindowModal)
        dialog.setMinimumWidth(320)
        dialog.reset()  # don't let it show itself before there's a need
        started = time.monotonic()

        def update(count: int) -> None:
            if not dialog.isVisible() and time.monotonic() - started > 0.5:
                dialog.show()
            if dialog.isVisible():
                dialog.setLabelText(message.format(count))
                QApplication.processEvents()
                if dialog.wasCanceled():
                    raise Cancelled

        try:
            yield update
        finally:
            dialog.hide()
            dialog.deleteLater()

    def _recent(self) -> list[str]:
        value = self.settings.value("recent") or []
        return [value] if isinstance(value, str) else list(value)

    def _remember_recent(self, path: str) -> None:
        path = os.path.abspath(path)
        # Windows paths that differ only in case are the same file.
        same = os.path.normcase(path)
        recent = [path] + [p for p in self._recent() if os.path.normcase(p) != same]
        self.settings.setValue("recent", recent[:MAX_RECENT])
        self._refresh_recent()

    def _refresh_recent(self) -> None:
        while self.recent_layout.count():
            self.recent_layout.takeAt(0).widget().deleteLater()
        paths = [p for p in self._recent() if os.path.exists(p)]
        self.recent_box.setVisible(bool(paths))
        if not paths:
            return
        self.recent_layout.addWidget(label("RECENT", "section"))
        for path in paths:
            button = QPushButton()
            button.setObjectName("link")
            button.setFixedHeight(34)
            metrics = button.fontMetrics()
            name = metrics.elidedText(
                os.path.basename(path), Qt.TextElideMode.ElideMiddle, 390
            )
            button.setText(name.replace("&", "&&"))
            button.setToolTip(path)
            button.clicked.connect(lambda _checked, p=path: self.open_file(p))
            self.recent_layout.addWidget(button)
        # Explicit, as the card's wrapped text makes Qt underestimate its height.
        self.recent_box.setFixedHeight(40 + 36 * len(paths))

    def dragEnterEvent(self, event) -> None:  # noqa: N802 - Qt override
        urls = event.mimeData().urls()
        if len(urls) == 1 and urls[0].isLocalFile():
            event.acceptProposedAction()
            set_state(self.drop_card, "dropping", True)

    def dragLeaveEvent(self, _event) -> None:  # noqa: N802 - Qt override
        set_state(self.drop_card, "dropping", False)

    def dropEvent(self, event) -> None:  # noqa: N802 - Qt override
        set_state(self.drop_card, "dropping", False)
        path = event.mimeData().urls()[0].toLocalFile()
        event.acceptProposedAction()
        # Let the drop finish first, as opening may show a dialog.
        QTimer.singleShot(0, lambda: self.open_file(path))

    # ------------------------------------------------------------------
    # Saving
    # ------------------------------------------------------------------
    @property
    def has_unsaved_changes(self) -> bool:
        return self.dirty or self.model.records is not self._saved_records

    def _save(self) -> bool:
        if self._save_path is None:
            return self._save_as()
        return self._settle() and self._write(self._save_path)

    def _save_as(self) -> bool:
        if not self.model.records or not self._settle():
            return False
        path = self._ask_save_path("Save capture as", "edited")
        return bool(path) and self._write(path)

    def _save_filtered(self) -> None:
        if not self._settle():
            return
        path = self._ask_save_path("Save filtered packets as", "filtered")
        if path:
            self._write(path, self.packet_table.proxy.visible)

    def _ask_save_path(self, title: str, suffix: str) -> str:
        stem, _ext = os.path.splitext(self.model.path or "capture")
        # Suggest the format that was opened, as pcap can't hold everything
        # a pcapng file can.
        ext = ".pcapng" if self.model.is_pcapng else ".pcap"
        filters = sorted(SAVE_FILTERS.values(), key=lambda f: f != SAVE_FILTERS[ext])
        path, chosen = QFileDialog.getSaveFileName(
            self, title, self._save_path if suffix == "edited" and self._save_path
            else f"{stem}_{suffix}{ext}", ";;".join([*filters, "All files (*)"]),
        )
        if not path:
            return ""
        if not os.path.splitext(path)[1]:
            path += next((e for e, text in SAVE_FILTERS.items() if text == chosen), ext)
        return os.path.normpath(path)

    def _write(self, path: str, positions: set[int] | None = None) -> bool:
        """Save everything, or a separate copy of just some positions."""
        records = self.model.records
        if positions is not None:
            records = [records[p] for p in sorted(positions)]
        try:
            lost = self.model.save(path, records)
        except Exception as exc:  # noqa: BLE001
            QMessageBox.critical(self, "Couldn't save", f"{path}\n\n{exc}")
            return False
        if positions is None:
            self._save_path = path
            self._saved_records = self.model.records
            self._remember_recent(path)
            self._refresh_state()
        note = f". The pcap format has no room for {lost}; save as .pcapng to keep them" if lost else ""
        self.status.showMessage(f"Saved {_packets(len(records))} to {path}{note}")
        return True

    def _confirm_leaving(self) -> bool:
        """Offer to save before the open capture goes away."""
        if not self.has_unsaved_changes:
            return True
        button = QMessageBox.StandardButton
        answer = QMessageBox.question(
            self, "Save your changes?", "This capture has edits you haven't saved.",
            button.Save | button.Discard | button.Cancel, button.Save,
        )
        if answer == button.Save:
            return self._save()
        return answer == button.Discard

    def closeEvent(self, event) -> None:  # noqa: N802 - Qt override
        if self._confirm_leaving():
            self.settings.setValue("geometry", self.saveGeometry())
            self._remember_columns()  # their widths may have changed
            event.accept()
        else:
            event.ignore()

    # ------------------------------------------------------------------
    # Changing the capture, with undo
    # ------------------------------------------------------------------
    def _commit(self, records: list, description: str, message: str) -> bool:
        """Switch to an edited version of the capture. TCP packets that
        depend on the edited ones are updated along with them. Returns
        False, changing nothing, if that fails or is cancelled."""
        try:
            with self._progress("Updating TCP connections", "Updated {:,} packets…") as progress:
                records, extra = settle(self.model.records, records, progress)
        except Cancelled:
            self.status.showMessage("Cancelled. No packets were changed.")
            return False
        except Exception as exc:  # noqa: BLE001 - scapy raises many types
            self.status.showMessage(f"That edit can't be made: {exc}")
            return False
        self._undo.append((description, self.model.records))
        del self._undo[:-MAX_UNDO]
        self._redo.clear()
        self._show_records(records)
        if extra:
            message += f" TCP numbering was updated in {_packets(extra)} to match."
        self.status.showMessage(message)
        return True

    def undo(self) -> None:
        if self.dirty:
            # The edit in progress is the most recent thing to undo.
            self._discard_pending()
            self.status.showMessage("Discarded the edits you hadn't applied")
            return
        self._step(self._undo, self._redo, "Undid")

    def redo(self) -> None:
        if not self.dirty:
            self._step(self._redo, self._undo, "Redid")

    def _step(self, source: list, target: list, verb: str) -> None:
        if not source:
            return
        description, records = source.pop()
        target.append((description, self.model.records))
        self._show_records(records)
        self.status.showMessage(f"{verb}: {description}")

    def _show_records(self, records: list) -> None:
        """Switch to another version of the capture's records."""
        old = self.model.records
        current = None if self.current_index is None else old[self.current_index]
        resized = len(records) != len(old)
        self.model.records = records
        self.packet_table.set_records(records)
        self._set_clean()

        if resized:
            position = next((i for i, r in enumerate(records) if r is current), None)
            if position is None and current is not None and records:
                position = min(self.current_index, len(records) - 1)
            self.current_index = position
            self._run_filter()
        if self.current_index is None:
            self.editor.clear()
        else:
            self.editor.load(records[self.current_index], self.current_index)
            if resized:
                self.packet_table.highlight([self.current_index])
        self._refresh_state()

    def _target_positions(self, clicked: int | None = None) -> list[int]:
        """The selection, or just the clicked packet if it's outside it."""
        selected = self.packet_table.selected_positions()
        return selected if clicked is None or clicked in selected else [clicked]

    def _delete_selected(self, clicked: int | None = None) -> None:
        gone = set(self._target_positions(clicked))
        if not gone or not self._settle():
            return
        self._commit(
            [r for i, r in enumerate(self.model.records) if i not in gone],
            f"delete {_packets(len(gone))}",
            f"Deleted {_packets(len(gone))}. Ctrl+Z brings them back.",
        )

    def _duplicate_selected(self, clicked: int | None = None) -> None:
        chosen = set(self._target_positions(clicked))
        if not chosen or not self._settle():
            return
        records = []
        for i, record in enumerate(self.model.records):
            records.append(record)
            if i in chosen:
                records.append(copy.deepcopy(record))
        self._commit(records, f"duplicate {_packets(len(chosen))}",
                     f"Duplicated {_packets(len(chosen))}.")

    def _revert_selected(self, clicked: int | None = None) -> None:
        # A SIP message over several TCP packets only makes sense as a whole.
        targets = message_positions(self.model.records, self._target_positions(clicked))
        chosen = [p for p in targets if self.model.records[p].differs]
        if not chosen:
            return
        if self.current_index in chosen:
            self._discard_pending()
        elif not self._settle():
            return
        records = list(self.model.records)
        for p in chosen:
            records[p] = records[p].reverted()
        self._commit(records, f"revert {_packets(len(chosen))}",
                     f"Reverted {_packets(len(chosen))} to what was captured.")

    # ------------------------------------------------------------------
    # The edit in progress
    # ------------------------------------------------------------------
    def _on_edited(self) -> None:
        self.dirty = True
        self._preview_timer.start()

    def _set_clean(self) -> None:
        self.dirty = False
        self._preview_timer.stop()
        self.apply_bar.show_pending([], 0)

    def _edited_record(self):
        """A copy of the current record with the editor's contents, plus
        what changed. Raises an exception if a value is invalid."""
        before = self.model.records[self.current_index]
        after = copy.deepcopy(before)
        self.editor.write_to(after)
        after.apply_edits()
        after.encode()  # some invalid values only fail here
        changes = diff_records(before, after)
        after.release()  # so automatic lengths and checksums are read back
        return after, changes

    def _scope_positions(self) -> list[int]:
        scope = self.apply_bar.scope()
        if scope == SCOPE_ALL:
            return list(range(len(self.model.records)))
        if scope == SCOPE_FILTERED:
            return sorted(self.packet_table.proxy.visible or ())
        if scope == SCOPE_CONVERSATION:
            return self._analysis.around(self.current_index)[1]
        if scope == SCOPE_SELECTED:
            return self.packet_table.selected_positions()
        return [self.current_index]

    def _refresh_pending(self) -> None:
        """Update the preview of what applying would do."""
        self._preview_timer.stop()
        if self.current_index is None or not self.dirty:
            self.apply_bar.show_pending([], 0)
            return
        try:
            _after, changes = self._edited_record()
        except Exception as exc:  # noqa: BLE001 - scapy raises many types
            self.apply_bar.show_pending([], 0, error=str(exc))
            self._refresh_state()
            return
        self.dirty = bool(changes)
        options = self.apply_bar.options()
        count = sum(
            1 for p in self._scope_positions()
            if p == self.current_index or would_change(self.model.records[p], changes, options)
        ) if changes else 0
        self.apply_bar.show_pending(changes, count)
        if self.apply_bar.options() != options:
            # Which options apply depends on the changes just shown.
            self._refresh_pending()
            return
        self._refresh_state()

    def _apply_pending(self, scope: str | None = None) -> bool:
        """Apply the edit to the chosen packets. Returns False, changing
        nothing, if the edit isn't valid."""
        if self.current_index is None:
            return True
        if not self.dirty:
            return True
        self._refresh_pending()  # the preview may lag behind the last keystroke
        if not self.dirty:
            return True
        try:
            after, changes = self._edited_record()
            positions = [self.current_index] if scope == SCOPE_THIS else self._scope_positions()
            options = self.apply_bar.options()
            records = list(self.model.records)
            changed = 0
            with self._progress("Applying your edit", "Checked {:,} packets…") as on_progress:
                for i, p in enumerate(positions):
                    new = after if p == self.current_index else apply_changes(
                        records[p], changes, options
                    )
                    if new is not None:
                        records[p] = new
                        changed += 1
                    if i % 100 == 99:
                        on_progress(i + 1)
        except Cancelled:
            self.status.showMessage("Cancelled. No packets were changed.")
            return False
        except Exception as exc:  # noqa: BLE001 - scapy raises many types
            self.apply_bar.show_pending([], 0, error=str(exc))
            return False

        if not changed:
            return False
        what = changes[0].label if len(changes) == 1 else f"{len(changes)} edits"
        return self._commit(records, f"{what} on {_packets(changed)}",
                            f"Changed {_packets(changed)}. Ctrl+Z to undo.")

    def _settle(self) -> bool:
        """Apply the edit in progress to its own packet before moving on,
        so nothing typed is lost. Returns False if it can't be."""
        if self._apply_pending(SCOPE_THIS):
            return True
        self.editor.show()
        self.status.showMessage("Fix or discard the highlighted edit first")
        return False

    def _discard_pending(self) -> None:
        self._set_clean()
        if self.current_index is not None:
            self.editor.load(self.model.records[self.current_index], self.current_index)
        self._refresh_state()

    # ------------------------------------------------------------------
    # Selection and filtering
    # ------------------------------------------------------------------
    def _on_selection_changed(self) -> None:
        selected = self.packet_table.selected_positions()
        # Extending the selection keeps the editor where it is, so you can
        # pick more packets for the edit you're in the middle of.
        if selected and self.current_index not in selected:
            self._go_to(selected[0])
        self._refresh_scopes()
        if self.dirty:
            self._preview_timer.start()

    def _go_to(self, position: int) -> None:
        if not self._settle():
            self.packet_table.highlight([self.current_index])
            return
        self.current_index = position
        self.editor.load(self.model.records[position], position)
        self.call_view.set_current(position)
        self._refresh_scopes()

    def _open_editor(self, position: int) -> None:
        if self.current_index != position:
            self._go_to(position)
        if not self.editor.isVisible():
            self.editor.show()
            total = self.splitter.width()
            self.splitter.setSizes([int(total * 0.56), int(total * 0.44)])

    # ------------------------------------------------------------------
    # Calls and streams
    # ------------------------------------------------------------------
    @staticmethod
    def _analyse(records: list):
        with uncollected():
            return analyse(records)

    @property
    def _analysis(self):
        """The calls and streams as they are now. Worked out when needed, as
        it takes a moment for a large capture."""
        if self._latest_analysis.records is not self.model.records:
            self._latest_analysis = self._analyse(self.model.records)
            self._show_view_counts()
        return self._latest_analysis

    def _show_view_counts(self) -> None:
        found = self._latest_analysis
        for name, count in ((CALLS, len(found.calls)), (STREAMS, len(found.streams))):
            self.navigation.buttons[name].set_count(count)
            self.navigation.buttons[name].setEnabled(self.model.path is not None)

    def _go_to_view(self, name: str) -> None:
        if self.navigation.buttons[name].isEnabled():
            self.navigation.set_value(name)

    def _show_view(self) -> None:
        name = self.navigation.value()
        about = {FEATURES: self.features_page, VERSIONS: self.versions_page}
        if name in about:
            self.pages.setCurrentWidget(about[name])
            return
        self.pages.setCurrentWidget(
            self.welcome_page if self.model.path is None else self.capture_page
        )
        self.view_stack.setCurrentIndex((PACKETS, CALLS, STREAMS).index(name))
        self._refresh_views()

    def _refresh_views(self) -> None:
        """Bring the calls or streams view up to date, if it's showing."""
        view = self.view_stack.currentWidget()
        if view not in (self.call_view, self.stream_view) or (
            self._shown_analysis.get(view) is self._analysis
        ):
            return
        self._shown_analysis[view] = self._analysis
        modified = {p for p, r in enumerate(self.model.records) if r.differs}
        view.show_analysis(self._captured_analysis, self._analysis, modified)
        if view is self.call_view:
            view.set_current(self.current_index)

    def _choose_from_view(self, position: int) -> None:
        """Make a packet the current one, without opening the editor."""
        if self.current_index != position:
            self._go_to(position)
        if self.current_index == position:
            self.packet_table.highlight([position])
        else:
            self.call_view.set_current(self.current_index)

    def _open_from_view(self, position: int) -> None:
        self._open_editor(position)
        if self.current_index == position:
            self.packet_table.highlight([position])

    def _open_stream(self, position: int) -> None:
        self.navigation.set_value(STREAMS)
        self.stream_view.show_stream_of(position)

    def _open_call(self, position: int) -> None:
        self.navigation.set_value(CALLS)
        self.call_view.show_call_of(self.model.records[position].index)
        self.call_view.set_current(position)

    def _show_in_list(self, text: str) -> None:
        self.navigation.set_value(PACKETS)
        self._filter_by(text)

    def _filter_streams(self, streams: list) -> None:
        each = [
            f"rtp.ssrc == {s.ssrc} and ip.src == {s.src} and udp.srcport == {s.sport} "
            f"and ip.dst == {s.dst} and udp.dstport == {s.dport}" for s in streams
        ]
        self._show_in_list(each[0] if len(each) == 1 else " or ".join(f"({e})" for e in each))

    def _edit_stream(self, stream, edit, update_sdp: bool) -> None:
        before = self.model.records
        if not self._settle():
            return
        if self.model.records is not before:
            # The packet being edited was applied first, which may have
            # changed this very stream.
            stream = next((s for s in self._analysis.streams
                           if s.positions == stream.positions), None)
            if stream is None:
                self.status.showMessage("That edit split the stream. Check it and try again.")
                return
        call = self._analysis.call_of(stream)
        try:
            with self._progress("Editing the stream", "Edited {:,} packets…") as progress:
                records, changed = rtp_tools.apply(self.model.records, stream, edit, progress)
                if update_sdp:
                    bodies = plan_sdp(records, call, stream, edit)
                    records = apply_sdp(records, bodies)
                    changed += len(bodies)
        except Cancelled:
            self.status.showMessage("Cancelled. No packets were changed.")
            return
        except Exception as exc:  # noqa: BLE001 - scapy raises many types
            self.status.showMessage(f"That edit can't be made: {exc}")
            return
        if not changed:
            self.status.showMessage("The stream already has these values")
            return
        if self._commit(records, f"edit an RTP stream of {_packets(changed)}",
                        f"Changed {_packets(changed)}. Ctrl+Z to undo."):
            self.stream_view.tabs.setCurrentIndex(0)  # show what it did

    def _open_message_start(self) -> None:
        self._open_editor(message_positions(self.model.records, [self.current_index])[0])
        self.packet_table.highlight([self.current_index])

    def _close_editor(self) -> None:
        if self._settle():
            self.editor.hide()

    def _focus_filter(self) -> None:
        self.navigation.set_value(PACKETS)
        self.filter_edit.setFocus()
        self.filter_edit.selectAll()

    def _apply_filter(self, found) -> None:
        self._filter = found
        self._run_filter()

    def _clear_filter(self) -> None:
        self.filter_bar.set_text("")
        self._chip = ""
        self._apply_filter(None)

    def _filter_by(self, text: str) -> None:
        self._chip = ""
        self.filter_bar.set_text(text)
        self.filter_bar.submit()

    def _remember_columns(self) -> None:
        self.settings.setValue("columns", columns.dump(self.packet_table.columns()))

    # Filtering by a value ----------------------------------------------
    def _add_value_actions(self, menu: QMenu, position: int, field: str, text: str,
                           how: str = "==") -> None:
        """Ways to filter by something in the packet at ``position``. An
        empty ``field`` searches for the text anywhere."""
        wanted = f"{field} {how} {quote(text)}" if field else _as_text(text)
        view = self.packet_table.source.view(position)
        try:
            found = parse(wanted, self.filter_bar.edit.index)
            works = found is not None and found.matches(view)
        except FilterError:
            works = False
        current = self.filter_bar.text().strip() if self._filter else ""
        if current and not self._filter.is_expression:
            current = _as_text(current)
        shown = menu.fontMetrics().elidedText(
            " ".join(text.split()) or "(empty)", Qt.TextElideMode.ElideMiddle, 240
        ).replace("&", "&&")
        actions = [(f"Show only packets with {shown}", wanted, False),
                   (f"Hide packets with {shown}", f"not {wanted}", False)]
        if current:
            actions += [("Also require it, with the current filter", f"({current}) and {wanted}",
                         True),
                        ("Also hide it, with the current filter",
                         f"({current}) and not {wanted}", True)]
        for title, expression, keep_chip in actions:
            action = menu.addAction(theme.icon("filter"), title)
            action.setEnabled(works)
            action.triggered.connect(
                lambda _on, e=expression, k=keep_chip: self._filter_with(e, k)
            )

    def _filter_with(self, text: str, keep_chip: bool) -> None:
        self.navigation.set_value(PACKETS)
        if not keep_chip:
            self._chip = ""
        self.filter_bar.set_text(text)
        self.filter_bar.submit()

    def _add_column_action(self, menu: QMenu, field: str, title: str) -> None:
        column = columns.make_column(field, title) if field else None
        if column is None:
            return
        table = self.packet_table
        at, name = table.column_index(column.key), title.replace("&", "&&")
        if at < 0:
            action = menu.addAction(theme.icon("plus"), f"Add “{name}” as a column")
            action.triggered.connect(lambda: self._add_column(column))
        else:
            action = menu.addAction(theme.icon("close"), f"Remove the “{name}” column")
            action.setEnabled(len(table.source.columns) > 1)
            action.triggered.connect(lambda: table.remove_column(at))

    def _add_column(self, column) -> None:
        self.navigation.set_value(PACKETS)
        self.packet_table.add_column(column)
        self.status.showMessage(
            f"Added the “{column.title}” column. Right-click its header to change or remove it."
        )

    def _show_value_menu(self, value, where, menu: QMenu | None) -> None:
        self._value_menu(value, menu).exec(where)

    def _value_menu(self, value, menu: QMenu | None = None) -> QMenu:
        """For a value in the editor."""
        if menu is None:
            menu = QMenu(self)
            copy_value = menu.addAction(theme.icon("copy"), "Copy value")
            copy_value.triggered.connect(lambda: QApplication.clipboard().setText(value.text))
        part = value.selection
        if part.strip() and part != value.text and "\u2029" not in part:
            menu.addSeparator()
            # Searching everywhere covers bodies and payloads.
            self._add_value_actions(menu, self.current_index, value.field, part, "contains")
        elif value.field:
            menu.addSeparator()
            self._add_value_actions(menu, self.current_index, value.field, value.text)
        if value.field:
            menu.addSeparator()
            self._add_column_action(menu, value.field, value.title)
        return menu

    def _set_chip(self, chip: str) -> None:
        self._chip = chip
        self._run_filter()

    def _run_filter(self) -> None:
        table = self.packet_table
        visible = None
        if self._filter or self._chip:
            chip_only, passes = self._filter is None, self._filter and self._filter.matches
            visible, source = set(), table.source
            try:
                with self._progress("Filtering", "Checked {:,} packets…") as progress:
                    for p, record in enumerate(self.model.records):
                        if self._chip_matches(record) and (
                            chip_only or passes(RecordView(record, p, source))
                        ):
                            visible.add(p)
                        if p % 5000 == 4999:
                            progress(p + 1)
            except Cancelled:
                self._filter, self._chip, visible = None, "", None
                self.filter_bar.set_text("")
                self.status.showMessage("Filtering was cancelled")
        table.set_visible_positions(visible)
        # The edited packet stays open even if the filter hides it.
        if self.current_index is not None:
            table.highlight([self.current_index])
        self.list_stack.setCurrentIndex(1 if visible is not None and not visible else 0)
        self._refresh_state()
        if self.dirty:
            self._refresh_pending()

    def _has_matches(self, found, thorough: bool = True) -> bool | None:
        """Whether a filter would show anything, with the current chip.
        None if that takes too long to find out while typing."""
        source, started = self.packet_table.source, time.monotonic()
        try:
            with self._progress("Filtering", "Checked {:,} packets…") as progress:
                for p, record in enumerate(self.model.records):
                    if self._chip_matches(record) and found.matches(RecordView(record, p, source)):
                        return True
                    if p % 1000 == 999:
                        if thorough:
                            progress(p + 1)
                        elif time.monotonic() - started > QUICK_CHECK_S:
                            return None
        except Cancelled:
            return None
        return False

    def _chip_matches(self, record) -> bool:
        if not self._chip:
            return True
        if self._chip == "edited":
            return record.differs
        return record.proto.split("/")[0] == self._chip

    def _refresh_chips(self) -> None:
        counts: dict[str, int] = {}
        for proto, n in self.packet_table.source.protocol_counts().items():
            family = proto.split("/")[0]  # SIP and SIP/SDP together
            counts[family] = counts.get(family, 0) + n
        chips = [("", "All", len(self.model.records))]
        chips += [(p, p, n) for p, n in sorted(counts.items(), key=lambda c: -c[1])[:MAX_CHIPS]]
        edited = self.packet_table.source.modified_count
        if edited or self._chip == "edited":
            chips.append(("edited", "Edited", edited))

        if (chips, self._chip) == self._shown_chips:
            return
        self._shown_chips = (chips, self._chip)
        while self.chip_row.count():
            widget = self.chip_row.takeAt(0).widget()
            if widget is not None:
                self.chip_group.removeButton(widget)
                widget.hide()
                widget.deleteLater()
        for key, text, count in chips:
            button = QPushButton(f"{text}  {count:,}")
            button.setObjectName("chip")
            button.setCheckable(True)
            button.setChecked(key == self._chip)
            button.clicked.connect(lambda _checked, k=key: self._set_chip(k))
            self.chip_group.addButton(button)
            self.chip_row.addWidget(button)
        self.chip_row.addStretch()

    def _show_packet_menu(self, position: int, column: int, where) -> None:
        self._packet_menu(position, column).exec(where)

    def _packet_menu(self, position: int, column: int) -> QMenu:
        targets = self._target_positions(position)
        source = self.packet_table.source
        menu = QMenu(self)

        def add(text, slot, icon=None, enabled=True):
            action = menu.addAction(text)
            if icon:
                action.setIcon(theme.icon(icon))
            action.setEnabled(enabled)
            action.triggered.connect(lambda: slot())

        add("Edit", lambda: self._open_editor(position), "edit")
        menu.addSeparator()
        record = self.model.records[position]
        call_id = record.sip.get("Call-ID") or record.sip.get("i") if record.has_sip else None
        if call_id:
            add("Show only this call",
                lambda: self._filter_by(f"sip.call_id == {quote(call_id)}"), "filter")
            add("Open this call as a diagram", lambda: self._open_call(position))
        if self._analysis.around(position)[0] == "stream":
            add("Open this RTP stream", lambda: self._open_stream(position))
        shown = source.columns[column]
        field = columns.STANDARD[shown.key][3] if shown.key in columns.STANDARD else shown.key
        value = source.column_text(position, column).split(",  ")[0]
        if field and value and shown.key != "index":
            if not menu.actions()[-1].isSeparator():
                menu.addSeparator()
            self._add_value_actions(menu, position, field, value)
        if shown.key in ("src", "dst") and value:
            add(f"Show packets to and from {value}",
                lambda: self._filter_by(f"ip.addr == {value}"), "filter")
        if not menu.actions()[-1].isSeparator():
            menu.addSeparator()
        many = f" {len(targets):,} packets" if len(targets) > 1 else ""
        add(f"Duplicate{many}", lambda: self._duplicate_selected(position), "copy")
        add(f"Revert{many} to captured", lambda: self._revert_selected(position), "revert",
            any(self.model.records[p].differs
                for p in message_positions(self.model.records, targets)))
        add(f"Delete{many}", lambda: self._delete_selected(position), "trash")
        return menu

    # ------------------------------------------------------------------
    # Keeping the chrome in sync
    # ------------------------------------------------------------------
    def _refresh_scopes(self) -> None:
        visible = self.packet_table.proxy.visible
        kind, positions = "", ()
        if self.current_index is not None:
            kind, positions = self._analysis.around(self.current_index)
        self.apply_bar.set_scope_counts(
            len(self.packet_table.selected_positions()),
            None if visible is None else len(visible), len(self.model.records),
            (kind, len(positions)),
        )

    def _refresh_state(self) -> None:
        records, table = self.model.records, self.packet_table
        if records is not self._indexed_records:
            if self._indexed_records is not None and len(records) == len(self._indexed_records):
                for old, new in zip(self._indexed_records, records):
                    if old is not new:
                        self._header_names |= sip_header_names(new)
            self._indexed_records = records
            views = (RecordView(r, p, table.source) for p, r in enumerate(records))
            self.filter_bar.set_index(CaptureIndex(views, self._header_names))
            self._show_view_counts()
            self._refresh_views()
        self._refresh_chips()
        self._refresh_scopes()
        self.save_action.setEnabled(bool(records))
        self.save_as_action.setEnabled(bool(records))
        self.save_filtered_action.setEnabled(bool(table.proxy.visible))
        self.undo_action.setEnabled(bool(self._undo) or self.dirty)
        self.redo_action.setEnabled(bool(self._redo) and not self.dirty)
        undo_tip = "discard current edits" if self.dirty else self._undo[-1][0] if self._undo else ""
        self.undo_action.setToolTip(f"Undo {undo_tip}".strip() + " (Ctrl+Z)")
        redo_tip = self._redo[-1][0] if self._redo else ""
        self.redo_action.setToolTip(
            f"Redo {redo_tip}".strip() + f" ({self.redo_action.shortcut().toString()})"
        )

        path = self._save_path or self.model.path
        name = os.path.basename(path) if path else ""
        unsaved = self.has_unsaved_changes
        title = f"{BASE_TITLE} — {name}" if name else BASE_TITLE
        self.setWindowTitle(f"● {title}" if unsaved else title)
        self.file_label.setText(self.file_label.fontMetrics().elidedText(
            f"{name}{' · unsaved changes' if unsaved else ''}",
            Qt.TextElideMode.ElideMiddle, 420,
        ))
        self.file_label.setToolTip(path or "")

        parts = []
        if path:
            shown = table.row_count()
            parts.append(_packets(len(records)))
            if shown != len(records):
                parts.append(f"{shown:,} shown")
            if table.source.modified_count:
                parts.append(f"{table.source.modified_count:,} edited")
        self.counts_label.setText("   ·   ".join(parts))


def _packets(count: int) -> str:
    return f"{count:,} packet{'' if count == 1 else 's'}"
