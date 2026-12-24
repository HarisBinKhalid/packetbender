import pytest
from PyQt6 import sip
from PyQt6.QtCore import QSettings
from PyQt6.QtWidgets import QApplication, QMessageBox


@pytest.fixture(scope="session")
def app():
    return QApplication.instance() or QApplication([])


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    """Keep tests away from the user's real settings, and fail instead of
    hanging if a dialog would open unexpectedly."""
    QSettings.setPath(
        QSettings.Format.IniFormat, QSettings.Scope.UserScope, str(tmp_path / "settings")
    )
    for name in ("critical", "warning", "question", "information", "exec"):
        def unexpected(*args, _name=name, **_kwargs):
            raise AssertionError(f"unexpected {_name} dialog: {args[1:]}")
        monkeypatch.setattr(QMessageBox, name, unexpected)
    yield
    # Leftover windows would slow down every later test.
    if QApplication.instance() is not None:
        for widget in QApplication.topLevelWidgets():
            if not sip.isdeleted(widget):  # may have gone with its parent
                sip.delete(widget)
