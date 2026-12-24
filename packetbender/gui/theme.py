"""Colours, stylesheet and icons for the light and dark themes.

Everything visual lives here. Icons are inline SVG so there are no data
files for the packaged executable to miss.
"""

from __future__ import annotations

from dataclasses import dataclass

from PyQt6.QtCore import QByteArray, QRectF, Qt
from PyQt6.QtGui import QColor, QFont, QFontDatabase, QIcon, QPainter, QPalette, QPixmap
from PyQt6.QtSvg import QSvgRenderer
from PyQt6.QtWidgets import QApplication


@dataclass(frozen=True)
class Theme:
    name: str
    window: str  # behind everything
    surface: str  # cards, tables
    raised: str  # inputs, hovered buttons
    border: str
    text: str
    muted: str
    accent: str
    accent_hover: str
    on_accent: str
    selection: str
    edited: str  # values changed but not applied yet
    danger: str
    success: str
    protocols: dict

    def protocol_color(self, proto: str) -> str:
        return self.protocols.get(proto, self.muted)


DARK = Theme(
    name="dark",
    window="#11141a", surface="#181c24", raised="#222834", border="#2c3340",
    text="#e8ebf1", muted="#929bac",
    accent="#5b8cff", accent_hover="#7aa2ff", on_accent="#0b1020",
    selection="#26365c", edited="#f5b84b", danger="#ff7b7b", success="#4fd1a5",
    protocols={
        "SIP": "#6ea8ff", "SIP/SDP": "#a993ff", "RTP": "#4fd1a5", "SDP": "#c792ea",
        "XML": "#f5a05b", "UDP": "#8fb3c9", "TCP": "#e08fb0", "ICMP": "#e5c76b",
        "ARP": "#d5a37c", "DNS": "#62c7d9",
    },
)

LIGHT = Theme(
    name="light",
    window="#f3f5f9", surface="#ffffff", raised="#f0f3f8", border="#dce1ea",
    text="#1a2130", muted="#5f6b80",
    accent="#2f62e0", accent_hover="#2453c8", on_accent="#ffffff",
    selection="#dce7ff", edited="#a85d00", danger="#c62f2f", success="#0b7a57",
    protocols={
        "SIP": "#1f5fd0", "SIP/SDP": "#6a45d1", "RTP": "#0b7a57", "SDP": "#8b36b5",
        "XML": "#ad5207", "UDP": "#45687e", "TCP": "#a83566", "ICMP": "#806100",
        "ARP": "#8a5426", "DNS": "#0a7183",
    },
)

THEMES = {t.name: t for t in (DARK, LIGHT)}

_current = DARK


def current() -> Theme:
    return _current


def qcolor(name: str) -> QColor:
    return QColor(getattr(_current, name))


def system_theme_name() -> str:
    scheme = QApplication.styleHints().colorScheme()
    return "light" if scheme == Qt.ColorScheme.Light else "dark"


def apply(name: str) -> None:
    global _current
    app = QApplication.instance()
    t = THEMES.get(name, DARK)
    if app.property("theme") == t.name:
        return  # restyling every widget is slow
    app.setProperty("theme", t.name)
    _current = t
    app.setStyle("Fusion")

    # Covers what the stylesheet doesn't: checkboxes, menus' arrows, native
    # dialogs, placeholder text.
    palette = QPalette()
    role = QPalette.ColorRole
    for r, color in {
        role.Window: t.window, role.WindowText: t.text,
        role.Base: t.surface, role.AlternateBase: t.raised,
        role.Text: t.text, role.Button: t.raised, role.ButtonText: t.text,
        role.ToolTipBase: t.raised, role.ToolTipText: t.text,
        role.Highlight: t.accent, role.HighlightedText: t.on_accent,
        role.PlaceholderText: t.muted, role.Link: t.accent, role.Accent: t.accent,
    }.items():
        palette.setColor(r, QColor(color))
    for r in (role.WindowText, role.Text, role.ButtonText):
        palette.setColor(QPalette.ColorGroup.Disabled, r, QColor(t.muted))
    app.setPalette(palette)
    app.setStyleSheet(_stylesheet(t))


def mono_font() -> QFont:
    font = QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont)
    # Windows reports Courier New here; prefer its modern fonts if present.
    installed = set(QFontDatabase.families())
    for family in ("Cascadia Mono", "Consolas"):
        if family in installed:
            font = QFont(family)
            break
    font.setPointSizeF(QApplication.font().pointSizeF())
    return font


def _stylesheet(t: Theme) -> str:
    return f"""
    QWidget {{ color: {t.text}; }}
    QMainWindow, QDialog, QMessageBox {{ background: {t.window}; }}
    QToolTip {{
        background: {t.raised}; color: {t.text};
        border: 1px solid {t.border}; padding: 5px 7px;
    }}

    #topBar {{ background: {t.surface}; border-bottom: 1px solid {t.border}; }}
    #appName {{ font-size: 15px; font-weight: 700; }}
    #card {{ background: {t.surface}; border: 1px solid {t.border}; border-radius: 10px; }}
    #card[dropping="true"] {{ border: 2px dashed {t.accent}; }}
    #applyBar {{ background: {t.window}; border: 1px solid {t.border}; border-radius: 10px; }}
    #applyBar[pending="true"] {{ border-color: {t.edited}; }}
    #navigation {{ background: {t.surface}; border-right: 1px solid {t.border}; }}
    QToolButton#nav {{
        color: {t.muted}; font-size: 11px; border-radius: 9px; padding: 6px 2px 5px 2px;
    }}
    QToolButton#nav:hover {{ color: {t.text}; border-color: transparent; }}
    QToolButton#nav:focus {{ border-color: {t.accent}; background: transparent; }}
    QToolButton#nav:checked {{ background: {t.selection}; color: {t.text}; }}
    QToolButton#nav:disabled {{ color: {t.border}; }}
    #strong {{ font-weight: 600; }}
    #current {{
        color: {t.success}; border: 1px solid {t.success}; border-radius: 8px;
        padding: 1px 8px; font-size: 11px; font-weight: 700;
    }}
    #title {{ font-size: 15px; font-weight: 700; }}
    #hero {{ font-size: 24px; font-weight: 700; }}
    #muted {{ color: {t.muted}; }}
    #section {{ color: {t.muted}; font-size: 11px; font-weight: 700; }}
    #error {{ color: {t.danger}; }}
    #badge {{
        font-size: 11px; font-weight: 700; border-radius: 8px; padding: 2px 8px;
    }}

    QPushButton {{
        background: {t.raised}; border: 1px solid {t.border}; border-radius: 7px;
        padding: 6px 13px; font-weight: 600;
    }}
    QPushButton:hover {{ border-color: {t.accent}; }}
    QPushButton:pressed {{ background: {t.selection}; }}
    QPushButton:focus {{ border-color: {t.accent}; }}
    QPushButton:disabled {{ color: {t.muted}; background: transparent; border-color: {t.border}; }}
    QPushButton#primary {{
        background: {t.accent}; color: {t.on_accent}; border-color: {t.accent};
    }}
    QPushButton#primary:hover, QPushButton#primary:focus {{
        background: {t.accent_hover}; border-color: {t.text};
    }}
    QPushButton#primary:disabled {{
        background: {t.raised}; color: {t.muted}; border-color: {t.border};
    }}
    QPushButton#chip {{
        border-radius: 13px; padding: 4px 12px; background: transparent; color: {t.muted};
    }}
    QPushButton#chip:hover {{ color: {t.text}; }}
    QPushButton#chip:checked {{
        background: {t.selection}; color: {t.text}; border-color: {t.accent};
    }}
    QPushButton#link {{
        background: transparent; border: 1px solid transparent; text-align: left; padding: 6px 8px;
    }}
    QPushButton#link:hover, QPushButton#link:focus {{
        background: {t.raised}; border-color: {t.border};
    }}

    QToolButton {{
        background: transparent; border: 1px solid transparent; border-radius: 7px;
        padding: 6px 9px; font-weight: 600;
    }}
    QToolButton:hover, QToolButton:focus {{ background: {t.raised}; border-color: {t.border}; }}
    QToolButton:pressed {{ background: {t.selection}; }}
    QToolButton:disabled {{ color: {t.muted}; }}
    QToolButton::menu-indicator {{ image: none; }}

    QLineEdit, QPlainTextEdit, QComboBox {{
        background: {t.raised}; border: 1px solid {t.border}; border-radius: 7px;
        padding: 6px 9px;
        selection-background-color: {t.accent}; selection-color: {t.on_accent};
    }}
    QLineEdit:focus, QPlainTextEdit:focus, QComboBox:focus {{ border-color: {t.accent}; }}
    QLineEdit[edited="true"], QPlainTextEdit[edited="true"] {{ border-color: {t.edited}; }}
    QLineEdit[valid="true"] {{ border-color: {t.success}; }}
    QLineEdit[unfinished="true"] {{ border-color: {t.edited}; }}
    QLineEdit[invalid="true"] {{
        border: 2px solid {t.danger}; padding: 5px 8px; color: {t.danger};
    }}
    #suggestions {{
        background: {t.surface}; border: 1px solid {t.accent}; border-radius: 7px; padding: 4px;
    }}
    #suggestions::item {{ border: none; border-radius: 4px; padding: 6px 8px; }}
    QComboBox {{ padding-right: 26px; }}
    QComboBox::drop-down {{ border: none; width: 24px; }}
    QComboBox::down-arrow {{ image: none; }}
    QComboBox QAbstractItemView {{
        background: {t.surface}; border: 1px solid {t.border}; padding: 4px;
        selection-background-color: {t.selection}; selection-color: {t.text};
    }}

    QTableView, QTreeView {{
        background: {t.surface}; alternate-background-color: {t.surface};
        border: none; gridline-color: transparent; outline: none;
        selection-background-color: {t.selection}; selection-color: {t.text};
    }}
    QTableView::item, QTreeView::item {{
        padding: 5px 8px; border-bottom: 1px solid {t.raised};
    }}
    QTableView::item:selected, QTreeView::item:selected {{
        background: {t.selection}; color: {t.text};
    }}
    QTableView QLineEdit, QTreeView QLineEdit {{
        border: 1px solid {t.accent}; border-radius: 5px; padding: 0 7px;
    }}
    QTreeView::branch {{ background: {t.surface}; }}
    QHeaderView {{ background: {t.surface}; }}
    QHeaderView::section {{
        background: {t.surface}; color: {t.muted}; font-weight: 600;
        border: none; border-bottom: 1px solid {t.border}; padding: 8px;
    }}
    QHeaderView::section:hover {{ color: {t.text}; }}
    QTableCornerButton::section {{ background: {t.surface}; border: none; }}

    QScrollArea, QScrollArea > QWidget > QWidget {{ background: transparent; border: none; }}

    QCheckBox {{ spacing: 7px; }}
    QCheckBox::indicator {{ width: 18px; height: 18px; }}

    QTabWidget::pane {{ border: none; }}
    QTabWidget::tab-bar {{ left: 0; }}
    QTabBar {{ background: transparent; }}
    QTabBar::tab {{
        background: transparent; color: {t.muted}; font-weight: 600;
        padding: 8px 14px; border: none; border-bottom: 2px solid transparent;
    }}
    QTabBar::tab:hover {{ color: {t.text}; }}
    QTabBar::tab:disabled {{ color: {t.border}; }}
    QTabBar::tab:selected {{ color: {t.text}; border-bottom-color: {t.accent}; }}

    QSplitter::handle {{ background: transparent; }}
    QSplitter::handle:hover {{ background: {t.accent}; }}
    QStatusBar {{ background: {t.surface}; border-top: 1px solid {t.border}; color: {t.muted}; }}
    QStatusBar::item {{ border: none; }}
    QStatusBar QLabel {{ color: {t.muted}; padding: 3px 8px; }}

    QMenu {{ background: {t.surface}; border: 1px solid {t.border}; padding: 5px; }}
    QMenu::item {{ padding: 7px 26px 7px 12px; border-radius: 5px; }}
    QMenu::item:selected {{ background: {t.selection}; }}
    QMenu::item:disabled {{ color: {t.muted}; }}
    QMenu::separator {{ height: 1px; background: {t.border}; margin: 5px 6px; }}

    QScrollBar:vertical {{ background: transparent; width: 11px; margin: 0; }}
    QScrollBar:horizontal {{ background: transparent; height: 11px; margin: 0; }}
    QScrollBar::handle {{ background: {t.border}; border-radius: 4px; margin: 2px; }}
    QScrollBar::handle:vertical {{ min-height: 30px; }}
    QScrollBar::handle:horizontal {{ min-width: 30px; }}
    QScrollBar::handle:hover {{ background: {t.muted}; }}
    QScrollBar::add-line, QScrollBar::sub-line {{ width: 0; height: 0; }}
    QScrollBar::add-page, QScrollBar::sub-page {{ background: transparent; }}
    QAbstractScrollArea::corner {{ background: transparent; border: none; }}

    QProgressBar {{
        background: {t.raised}; border: none; border-radius: 4px; max-height: 8px;
    }}
    QProgressBar::chunk {{ background: {t.accent}; border-radius: 4px; }}
    """


# ----------------------------------------------------------------------
# Icons (24x24, stroked)
# ----------------------------------------------------------------------
_ICONS = {
    "open": '<path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/>',
    "save": '<path d="M12 4v11M7 11l5 5 5-5M5 20h14"/>',
    "undo": '<path d="M9 14 4 9l5-5M4 9h10a6 6 0 0 1 0 12h-3"/>',
    "redo": '<path d="m15 14 5-5-5-5M20 9H10a6 6 0 0 0 0 12h3"/>',
    "search": '<circle cx="11" cy="11" r="6.5"/><path d="m16 16 4.5 4.5"/>',
    "close": '<path d="M6 6l12 12M18 6 6 18"/>',
    "sun": '<circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M2 12h2M20 12h2M5 5l1.4 1.4'
           'M17.6 17.6 19 19M5 19l1.4-1.4M17.6 6.4 19 5"/>',
    "moon": '<path d="M20 14.5A8.5 8.5 0 0 1 9.5 4a8.5 8.5 0 1 0 10.5 10.5z"/>',
    "edit": '<path d="M4 20h4L19 9l-4-4L4 16zM13 7l4 4"/>',
    "plus": '<path d="M12 5v14M5 12h14"/>',
    "trash": '<path d="M4 7h16M9 7V4h6v3M6 7l1 13h10l1-13"/>',
    "copy": '<rect x="8" y="8" width="12" height="12" rx="2"/>'
            '<path d="M16 8V5a1 1 0 0 0-1-1H5a1 1 0 0 0-1 1v10a1 1 0 0 0 1 1h3"/>',
    "revert": '<path d="M4 4v6h6M4.5 10A8 8 0 1 1 4 13"/>',
    "lock": '<rect x="5" y="11" width="14" height="9" rx="2"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/>',
    "packets": '<path d="M4 6h16M4 12h16M4 18h16"/>',
    "calls": '<path d="M21 16.5v3a2 2 0 0 1-2.2 2A17.5 17.5 0 0 1 2.5 5.2 2 2 0 0 1 4.5 3h3a1.5 '
             '1.5 0 0 1 1.5 1.3l.6 3a1.5 1.5 0 0 1-.4 1.4L8 10a13.5 13.5 0 0 0 6 6l1.3-1.200a1.5 '
             '1.5 0 0 1 1.4-.4l3 .6a1.5 1.5 0 0 1 1.3 1.500z"/>',
    "streams": '<path d="M3 10v4M7.5 6v12M12 3v18M16.5 7v10M21 10v4"/>',
    "features": '<path d="M9.5 18h5M10.5 21h3M12 3a6 6 0 0 0-3.5 10.900c.6.5 1 1.2 1 '
                '2V16h5v-.1c0-.8.4-1.5 1-2A6 6 0 0 0 12 3z"/>',
    "versions": '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3.5 2"/>',
    "filter": '<path d="M3 5h18l-7 8.5V20l-4-2v-4.5z"/>',
}

# A packet (header, payload, trailer) bending sideways. Also the app's icon.
LOGO_SVG = (
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 48 48">'
    '<defs><linearGradient id="back" x1="0" y1="0" x2="1" y2="1">'
    '<stop offset="0" stop-color="#4f7dff"/><stop offset="1" stop-color="#7c3aed"/>'
    '</linearGradient><linearGradient id="bend" gradientUnits="userSpaceOnUse" '
    'x1="15" y1="0" x2="33" y2="0"><stop offset="0" stop-color="#fff"/>'
    '<stop offset=".5" stop-color="#9fb0f0"/><stop offset="1" stop-color="#fff"/>'
    '</linearGradient></defs><rect width="48" height="48" rx="11" fill="url(#back)"/>'
    '<g fill="none" stroke-width="15">'
    '<path stroke="url(#bend)" d="M4.5 15.5H15C29 15.5 19 32.5 33 32.5H43.5"/>'
    '<path stroke="#ffb020" d="M4.5 15.5H12.5"/>'
    '<path stroke="#7ee0c0" d="M36.5 32.5H43.5"/></g>'
    '<path stroke="#4a5fe0" stroke-width="1.8" d="M12.5 8v15M36.5 25v15"/></svg>'
)


def _render(svg: str, size: int, scale: int = 3) -> QPixmap:
    # Rendered at 3x by default so it stays sharp on high-DPI screens.
    pixmap = QPixmap(size * scale, size * scale)
    pixmap.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pixmap)
    QSvgRenderer(QByteArray(svg.encode())).render(painter, QRectF(pixmap.rect()))
    painter.end()
    pixmap.setDevicePixelRatio(scale)
    return pixmap


def icon(name: str, color: str | None = None) -> QIcon:
    def svg(stroke: str, opacity: float = 1) -> str:
        return (
            f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" '
            f'stroke="{stroke}" stroke-opacity="{opacity}" stroke-width="2" stroke-linecap="round" '
            f'stroke-linejoin="round">{_ICONS[name]}</svg>'
        )
    result = QIcon(_render(svg(color or _current.text), 18))
    result.addPixmap(_render(svg(_current.muted, 0.45), 18), QIcon.Mode.Disabled)
    return result


def logo(size: int, scale: int = 3) -> QPixmap:
    """Also the executable's icon: see tools/make_icon.py."""
    return _render(LOGO_SVG, size, scale)
