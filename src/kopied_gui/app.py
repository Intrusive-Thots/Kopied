"""Kopied.exe entry point: main window, instant-lock architecture, tray, single instance."""

from __future__ import annotations

import argparse
import ctypes
import json
import sys
from pathlib import Path
from typing import Optional

from PySide6.QtCore import QEvent, QObject, QTimer, Qt, Signal
from PySide6.QtGui import QAction, QIcon, QKeySequence, QShortcut
from PySide6.QtNetwork import QLocalServer, QLocalSocket
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QFormLayout,
    QFrame,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QMainWindow,
    QMessageBox,
    QPushButton,
    QStackedWidget,
    QSystemTrayIcon,
    QTabWidget,
    QVBoxLayout,
    QWidget,
    QMenu,
)

from kopied_core import winauth
from kopied_core.db import VaultDatabase
from kopied_core.ipc import send_ipc_command
from kopied_core.paths import KopiedPaths, asset_path, current_user_sid_string
from kopied_core.vault import UnlockedVaultSession, vault_is_initialized
from kopied_core.version import GUI_MUTEX_NAME, __version__
from kopied_gui import items as itemlib
from kopied_gui.export_dialog import BulkExportDialog
from kopied_gui.lock_view import LockView
from kopied_gui.management_view import ManagementView
from kopied_gui.setup_wizard import FirstRunSetupDialog
from kopied_gui.theme import apply_kopied_theme
from kopied_gui.vault_view import VaultBrowserView

SETTINGS_KEY = "gui_settings_json"
STARTUP_RUN_SUBKEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
STARTUP_VALUE_NAME = "KopiedTray"
IDLE_CHOICES = [1, 5, 15, 30, 60]
WM_HOTKEY = 0x0312
HOTKEY_ID = 0x4B50
MOD_CONTROL, MOD_ALT, MOD_NOREPEAT = 0x2, 0x1, 0x4000


def _startup_command() -> str:
    if getattr(sys, "frozen", False):
        return f'"{Path(sys.executable).resolve()}" --minimized'
    pyw = Path(sys.executable).with_name("pythonw.exe")
    exe = pyw if pyw.exists() else Path(sys.executable)
    return f'"{exe}" -m kopied_gui.app --minimized'


def is_startup_enabled() -> bool:
    try:
        import winreg

        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, STARTUP_RUN_SUBKEY, 0, winreg.KEY_READ) as key:
            val, _ = winreg.QueryValueEx(key, STARTUP_VALUE_NAME)
            return bool(str(val).strip())
    except OSError:
        return False


def set_startup_enabled(enabled: bool) -> None:
    import winreg

    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, STARTUP_RUN_SUBKEY) as key:
        if enabled:
            winreg.SetValueEx(key, STARTUP_VALUE_NAME, 0, winreg.REG_SZ, _startup_command())
            if getattr(sys, "frozen", False):
                cap_exe = Path(sys.executable).resolve().with_name("KopiedCapture.exe")
                if cap_exe.exists():
                    winreg.SetValueEx(key, "KopiedCapture", 0, winreg.REG_SZ, f'"{cap_exe}"')
        else:
            for name in (STARTUP_VALUE_NAME, "KopiedCapture"):
                try:
                    winreg.DeleteValue(key, name)
                except FileNotFoundError:
                    pass


class _IdleFilter(QObject):
    def __init__(self, on_activity):
        super().__init__()
        self._cb = on_activity

    def eventFilter(self, _obj, ev) -> bool:  # noqa: N802
        if ev.type() in (QEvent.MouseMove, QEvent.MouseButtonPress, QEvent.KeyPress, QEvent.Wheel):
            self._cb()
        return False


class SettingsView(QWidget):
    changed = Signal()

    def __init__(self, window: "KopiedMainWindow"):
        super().__init__()
        self._w = window
        lay = QVBoxLayout(self)
        g = QGroupBox("Startup, privacy & locking")
        f = QFormLayout(g)
        self.chk_startup = QCheckBox("Run Kopied automatically at Windows startup")
        self.chk_capture = QCheckBox("Hide Kopied from screenshots and screen sharing")
        self.cmb_idle = QComboBox()
        for m in IDLE_CHOICES:
            self.cmb_idle.addItem(f"{m} min", m)
        self.chk_html = QCheckBox("Record the source URL of copied web content")
        f.addRow(self.chk_startup)
        f.addRow(self.chk_capture)
        f.addRow("Auto-lock after idle", self.cmb_idle)
        f.addRow(self.chk_html)
        lay.addWidget(g)

        u = QGroupBox("Unlock methods")
        ul = QHBoxLayout(u)
        b1, b2 = QPushButton("Enroll Windows Hello / TPM"), QPushButton("Enroll fast DPAPI unlock")
        b1.clicked.connect(self._enroll_hello)
        b2.clicked.connect(self._enroll_dpapi)
        ul.addWidget(b1)
        ul.addWidget(b2)
        lay.addWidget(u)

        t = QLabel(
            "<b>Honest threat model.</b> Kopied encrypts everything at rest and wipes keys on lock, Win+L, "
            "sleep, and idle. It cannot stop malware already running as you while the vault is unlocked, and "
            "Python/Qt may leave short-lived copies of decrypted text in RAM. Windows Hello/TPM unlock is stronger "
            "than DPAPI unlock. Keep your Recovery Key offline."
        )
        t.setWordWrap(True)
        t.setObjectName("muted")
        lay.addWidget(t)
        c = QLabel("<b>Cloud sync (Phase 2):</b> not enabled. Your vault is local-only today.")
        c.setObjectName("muted")
        lay.addWidget(c)
        lay.addStretch(1)

        for w in (self.chk_capture, self.chk_html):
            w.toggled.connect(self._emit)
        self.chk_startup.toggled.connect(self._toggle_startup)
        self.cmb_idle.currentIndexChanged.connect(self._emit)

    def load(self, s: dict) -> None:
        for w in (self.chk_startup, self.chk_capture, self.chk_html, self.cmb_idle):
            w.blockSignals(True)
        self.chk_startup.setChecked(is_startup_enabled())
        self.chk_capture.setChecked(bool(s.get("capture_exclusion", True)))
        self.chk_html.setChecked(bool(s.get("html_source_url", False)))
        self.cmb_idle.setCurrentIndex(max(0, self.cmb_idle.findData(int(s.get("idle_minutes", 15)))))
        for w in (self.chk_startup, self.chk_capture, self.chk_html, self.cmb_idle):
            w.blockSignals(False)

    def _toggle_startup(self, checked: bool) -> None:
        try:
            set_startup_enabled(checked)
        except Exception as exc:
            QMessageBox.warning(self, "Startup", f"Could not update startup setting: {exc.__class__.__name__}")
            self.chk_startup.blockSignals(True)
            self.chk_startup.setChecked(is_startup_enabled())
            self.chk_startup.blockSignals(False)

    def values(self) -> dict:
        return {
            "capture_exclusion": self.chk_capture.isChecked(),
            "html_source_url": self.chk_html.isChecked(),
            "idle_minutes": int(self.cmb_idle.currentData()),
        }

    def _emit(self, *_a) -> None:
        self.changed.emit()

    def _enroll_hello(self) -> None:
        if self._w._session is None:
            return
        try:
            self._w._session.enroll_hello_slot(self._w.paths, int(self._w.winId()))
            QMessageBox.information(self, "Windows Hello", "Windows Hello / TPM unlock enrolled.")
        except Exception as exc:
            QMessageBox.warning(self, "Windows Hello", f"Could not enroll: {exc.__class__.__name__}")

    def _enroll_dpapi(self) -> None:
        if self._w._session is None:
            return
        if QMessageBox.question(self, "Fast unlock", "DPAPI unlock is convenient but weaker against same-user malware. Enable it?") != QMessageBox.Yes:
            return
        try:
            self._w._session.enroll_dpapi_convenience_slot(self._w.paths)
        except Exception as exc:
            QMessageBox.warning(self, "Fast unlock", f"Could not enroll: {exc.__class__.__name__}")


class KopiedMainWindow(QMainWindow):
    sessionStarted = Signal()

    def __init__(self, paths: KopiedPaths, db: Optional[VaultDatabase] = None, enable_tray: bool = True):
        super().__init__()
        self.paths = paths
        self.db = db or VaultDatabase(paths, node_id="gui")
        self._session: Optional[UnlockedVaultSession] = None
        self._session_epoch = 0
        self._last_lock_reason = ""
        self._known_hwnd = 0
        self._settings = self._load_settings()
        self.setWindowTitle(f"Kopied {__version__}")
        self.resize(1320, 800)
        ico = asset_path("kopied.ico")
        self.setWindowIcon(QIcon(ico))

        self.stack = QStackedWidget()
        self.setCentralWidget(self.stack)
        self.lock_view = LockView(paths, self)
        self.lock_view.unlocked.connect(self.on_unlocked)
        self.stack.addWidget(self.lock_view)

        work = QWidget()
        wl = QVBoxLayout(work)
        wl.setContentsMargins(14, 12, 14, 12)
        wl.setSpacing(10)
        head = QHBoxLayout()
        head.setSpacing(10)
        title = QLabel(f"Kopied {__version__}")
        title.setObjectName("title")
        head.addWidget(title)
        head.addStretch(1)
        self.daemon_pill = QLabel("")
        self.daemon_pill.setMinimumHeight(28)
        head.addWidget(self.daemon_pill)
        self.btn_lock = QPushButton("Lock now (Ctrl+L)")
        self.btn_lock.setObjectName("primary")
        self.btn_lock.setMinimumHeight(32)
        self.btn_lock.clicked.connect(lambda: self.lock_now("manual"))
        head.addWidget(self.btn_lock)
        wl.addLayout(head)
        self.tabs = QTabWidget()
        self.vault_view = VaultBrowserView(paths, self.db, lambda: self._session_epoch, self)
        self.management_view = ManagementView(paths, self.db, self)
        self.settings_view = SettingsView(self)
        self.settings_view.load(self._settings)
        self.settings_view.changed.connect(self._settings_changed)
        self.management_view.dataMutated.connect(self.vault_view.refresh_items)
        self.vault_view.itemsChanged.connect(lambda: None)
        self.tabs.addTab(self.vault_view, "Archive")
        self.tabs.addTab(self.management_view, "Management && AI")
        self.tabs.addTab(self.settings_view, "Settings")
        wl.addWidget(self.tabs)
        self.stack.addWidget(work)
        self.stack.setCurrentIndex(0)

        QShortcut(QKeySequence("Ctrl+L"), self, activated=lambda: self.lock_now("manual"))

        self._idle_timer = QTimer(self)
        self._idle_timer.setSingleShot(True)
        self._idle_timer.timeout.connect(lambda: self.lock_now("idle"))
        self._idle_filter = _IdleFilter(self._reset_idle)
        self._status_timer = QTimer(self)
        self._status_timer.timeout.connect(self._refresh_daemon)
        self._status_timer.start(5000)

        app = QApplication.instance()
        app.installEventFilter(self._idle_filter)
        self._lock_filter = winauth.install_qt_lock_filter(app, self._on_native_lock)
        self._capture_filter = winauth.install_qt_capture_exclusion_filter(
            app, lambda: (not self.is_locked) and bool(self._settings.get("capture_exclusion", True))
        )

        self.tray: Optional[QSystemTrayIcon] = None
        if enable_tray and QSystemTrayIcon.isSystemTrayAvailable():
            self._build_tray(ico)
        self._register_hotkey()

    # -- state ---------------------------------------------------------
    @property
    def session_epoch(self) -> int:
        return self._session_epoch

    @property
    def is_locked(self) -> bool:
        return self._session is None or self._session.is_locked

    @property
    def last_lock_reason(self) -> str:
        return self._last_lock_reason

    # -- settings ------------------------------------------------------
    def _load_settings(self) -> dict:
        raw = self.db.get_local_setting(SETTINGS_KEY)
        try:
            return json.loads(raw.decode("utf-8")) if raw else {}
        except Exception:
            return {}

    def _settings_changed(self) -> None:
        self._settings = self.settings_view.values()
        self.db.set_local_setting(SETTINGS_KEY, json.dumps(self._settings).encode("utf-8"))
        self._capture_filter.refresh_all()
        self._reset_idle()

    # -- unlock / lock -------------------------------------------------
    def on_unlocked(self, session: UnlockedVaultSession) -> None:
        self._session_epoch += 1
        self._session = session
        self.vault_view.load_unlocked_session(session)
        self.management_view.load_unlocked_session(session)
        self.tabs.setCurrentIndex(0)
        self.stack.setCurrentIndex(1)
        self._capture_filter.refresh_all()
        self._reset_idle()
        self._refresh_daemon()
        self.sessionStarted.emit()

    def lock_now(self, reason: str = "manual") -> None:
        self._session_epoch += 1  # invalidate every in-flight worker FIRST
        self._last_lock_reason = reason
        self._idle_timer.stop()
        if self._session is not None:
            try:
                self._session.lock()
            except Exception:
                pass
        self._session = None
        self.vault_view.clear_sensitive_state()
        self.management_view.clear_sensitive_state()
        self.lock_view.clear_inputs()
        self.lock_view.refresh_daemon_status()
        self.stack.setCurrentIndex(0)

    def _on_native_lock(self, reason: str = "native") -> None:
        self.lock_now(reason)

    def _reset_idle(self) -> None:
        if not self.is_locked:
            self._idle_timer.start(int(self._settings.get("idle_minutes", 15)) * 60_000)

    def _refresh_daemon(self) -> None:
        resp = send_ipc_command(self.paths, "ping_status", timeout_ms=400)
        if not resp.get("ok"):
            text, obj = "Daemon offline", "pill_bad"
        elif resp.get("paused"):
            text, obj = f"Capture paused ({resp.get('paused_remaining_s', 0)}s)", "pill_warn"
        else:
            text, obj = "Capture active", "pill_ok"
        self.daemon_pill.setText(text)
        self.daemon_pill.setObjectName(obj)
        self.daemon_pill.style().unpolish(self.daemon_pill)
        self.daemon_pill.style().polish(self.daemon_pill)

    # -- window / tray / hotkey ----------------------------------------
    def showEvent(self, ev) -> None:  # noqa: N802
        super().showEvent(ev)
        hwnd = int(self.winId())
        if hwnd != self._known_hwnd:
            if self._known_hwnd:
                winauth.unregister_wts_session_notification(self._known_hwnd)
            winauth.register_wts_session_notification(hwnd)
            self._known_hwnd = hwnd
            self._register_hotkey()

    def closeEvent(self, ev) -> None:  # noqa: N802
        if self.tray is not None and self.tray.isVisible():
            ev.ignore()
            self.hide()
        else:
            super().closeEvent(ev)

    def _build_tray(self, ico: str) -> None:
        self.tray = QSystemTrayIcon(QIcon(ico), self)
        m = QMenu()
        for label, fn in (
            ("Open Kopied", self.bring_to_front),
            ("Lock vault now", lambda: self.lock_now("tray")),
            ("Pause capture (15 min)", lambda: send_ipc_command(self.paths, "pause_capture", {"seconds": 900})),
            ("Quit Kopied UI", self._quit_ui),
        ):
            a = QAction(label, m)
            a.triggered.connect(fn)
            m.addAction(a)
        self.tray.setContextMenu(m)
        self.tray.activated.connect(lambda r: self.bring_to_front() if r == QSystemTrayIcon.Trigger else None)
        self.tray.setToolTip("Kopied — capture runs in the background")
        self.tray.show()

    def _quit_ui(self) -> None:
        self.lock_now("quit")
        if self.tray is not None:
            self.tray.hide()
        QApplication.instance().quit()

    def bring_to_front(self) -> None:
        self.show()
        self.setWindowState(self.windowState() & ~Qt.WindowMinimized)
        self.raise_()
        self.activateWindow()

    def _register_hotkey(self) -> None:
        try:
            hwnd = int(self.winId())
            ctypes.windll.user32.UnregisterHotKey(hwnd, HOTKEY_ID)
            ctypes.windll.user32.RegisterHotKey(hwnd, HOTKEY_ID, MOD_CONTROL | MOD_ALT | MOD_NOREPEAT, 0x4B)  # Ctrl+Alt+K
        except Exception:
            pass

    def nativeEvent(self, eventType, message):  # noqa: N802
        try:
            if bytes(eventType) in (b"windows_generic_MSG", b"windows_dispatcher_MSG"):
                from ctypes import wintypes

                msg = wintypes.MSG.from_address(int(message))
                if msg.message == WM_HOTKEY and msg.wParam == HOTKEY_ID:
                    self.bring_to_front()
                    return True, 0
        except Exception:
            pass
        return super().nativeEvent(eventType, message)


def _acquire_gui_mutex() -> bool:
    k32 = ctypes.windll.kernel32
    k32.CreateMutexW.restype = ctypes.c_void_p
    handle = k32.CreateMutexW(None, False, GUI_MUTEX_NAME)
    already = ctypes.get_last_error() == 183 or k32.GetLastError() == 183
    main._mutex = handle  # keep alive for process lifetime
    return not already


def _notify_existing_instance() -> None:
    sock = QLocalSocket()
    sock.connectToServer(f"KopiedGUI_{current_user_sid_string()}")
    if sock.waitForConnected(1500):
        sock.write(b"SHOW_WINDOW")
        sock.flush()
        sock.waitForBytesWritten(1000)
        sock.disconnectFromServer()


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="Kopied")
    ap.add_argument("--data-dir", default=None)
    ap.add_argument("--minimized", action="store_true")
    ap.add_argument("--export-backup", action="store_true")
    args, qt_args = ap.parse_known_args(argv)

    app = QApplication([sys.argv[0], *qt_args])
    app.setQuitOnLastWindowClosed(False)
    app.setApplicationName("Kopied")

    if not _acquire_gui_mutex():
        _notify_existing_instance()
        return 0

    apply_kopied_theme(app)
    paths = KopiedPaths.resolve(args.data_dir)
    paths.ensure_base_dirs(restrict_acl=True)
    db = VaultDatabase(paths, node_id="gui")
    win = KopiedMainWindow(paths, db)

    server = QLocalServer()
    QLocalServer.removeServer(f"KopiedGUI_{current_user_sid_string()}")
    server.listen(f"KopiedGUI_{current_user_sid_string()}")

    def _on_conn():
        c = server.nextPendingConnection()
        if c is not None:
            c.readyRead.connect(lambda: (c.readAll(), win.bring_to_front()))

    server.newConnection.connect(_on_conn)
    win._ipc_server_ref = server

    if not vault_is_initialized(paths):
        dlg = FirstRunSetupDialog(paths, db)
        if not dlg.exec() or dlg.unlocked_session is None:
            return 0
        win.on_unlocked(dlg.unlocked_session)

    if args.export_backup:
        def _backup():
            items = itemlib.load_items(win._session, db, paths, scan=False)
            BulkExportDialog(win._session, paths, items, win, preset="kopied_pack").exec()
            app.quit()

        win.sessionStarted.connect(_backup, Qt.QueuedConnection)
        if win._session is not None:
            QTimer.singleShot(0, _backup)
        win.show()
        return app.exec()

    if not args.minimized or win.tray is None:
        win.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
