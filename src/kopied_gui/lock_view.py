"""Lock screen: Windows Hello/TPM, vault passphrase, recovery key. No Windows-password path."""

from __future__ import annotations

from typing import Optional

from PySide6.QtCore import QObject, QRunnable, Qt, QThreadPool, Signal
from PySide6.QtGui import QPixmap
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from kopied_core import vault, winauth
from kopied_core.ipc import send_ipc_command
from kopied_core.paths import KopiedPaths, asset_path


class _Signals(QObject):
    done = Signal(object, str)  # (session | None, error)


class _UnlockJob(QRunnable):
    def __init__(self, fn):
        super().__init__()
        self.fn, self.signals = fn, _Signals()

    def run(self) -> None:
        try:
            self.signals.done.emit(self.fn(), "")
        except Exception as exc:
            self.signals.done.emit(None, exc.__class__.__name__)


class LockView(QWidget):
    unlocked = Signal(object)

    def __init__(self, paths: KopiedPaths, parent=None):
        super().__init__(parent)
        self._paths = paths
        self._jobs: list[_UnlockJob] = []
        outer = QVBoxLayout(self)
        outer.setAlignment(Qt.AlignCenter)
        card = QFrame()
        card.setObjectName("card")
        card.setFixedWidth(430)
        lay = QVBoxLayout(card)
        lay.setContentsMargins(28, 28, 28, 28)
        lay.setSpacing(10)

        icon = QLabel()
        pm = QPixmap(asset_path("kopied-icon-preview.png"))
        if not pm.isNull():
            icon.setPixmap(pm.scaled(72, 72, Qt.KeepAspectRatio, Qt.SmoothTransformation))
        icon.setAlignment(Qt.AlignCenter)
        lay.addWidget(icon)
        title = QLabel("Kopied is locked")
        title.setObjectName("title")
        title.setAlignment(Qt.AlignCenter)
        lay.addWidget(title)
        dom, usr = winauth.get_current_windows_user()
        who = QLabel(f"{dom}\\{usr}")
        who.setObjectName("muted")
        who.setAlignment(Qt.AlignCenter)
        lay.addWidget(who)
        self.status = QLabel("")
        self.status.setAlignment(Qt.AlignCenter)
        lay.addWidget(self.status, alignment=Qt.AlignCenter)

        self.btn_hello = QPushButton("Unlock with Windows Hello / PIN")
        self.btn_hello.setObjectName("primary")
        self.btn_hello.setEnabled(self._paths_has_hello())
        self.btn_hello.clicked.connect(self._hello)
        lay.addWidget(self.btn_hello)

        self.pass_edit = QLineEdit()
        self.pass_edit.setEchoMode(QLineEdit.Password)
        self.pass_edit.setPlaceholderText("Vault passphrase")
        self.pass_edit.returnPressed.connect(self._passphrase)
        lay.addWidget(self.pass_edit)
        self.btn_pass = QPushButton("Unlock with passphrase")
        self.btn_pass.clicked.connect(self._passphrase)
        lay.addWidget(self.btn_pass)

        self.btn_rec_toggle = QPushButton("Use Recovery Key instead")
        self.btn_rec_toggle.setCheckable(True)
        self.btn_rec_toggle.toggled.connect(self._toggle_recovery)
        lay.addWidget(self.btn_rec_toggle)
        self.rec_box = QWidget()
        rl = QVBoxLayout(self.rec_box)
        rl.setContentsMargins(0, 0, 0, 0)
        self.rec_edit = QLineEdit()
        self.rec_edit.setPlaceholderText("XXXX-XXXX-XXXX-…")
        self.new_pass = QLineEdit()
        self.new_pass.setEchoMode(QLineEdit.Password)
        self.new_pass.setPlaceholderText("New passphrase (optional reset)")
        b = QPushButton("Unlock with Recovery Key")
        b.clicked.connect(self._recovery)
        for x in (self.rec_edit, self.new_pass, b):
            rl.addWidget(x)
        self.rec_box.hide()
        lay.addWidget(self.rec_box)

        self.err = QLabel("")
        self.err.setObjectName("pill_bad")
        self.err.setAlignment(Qt.AlignCenter)
        self.err.hide()
        lay.addWidget(self.err)

        cloud = QPushButton("Restore cloud vault… (Phase 2)")
        cloud.setObjectName("ghost")
        cloud.clicked.connect(self._cloud_info)
        lay.addWidget(cloud)
        outer.addWidget(card)
        self.refresh_daemon_status()

    def _paths_has_hello(self) -> bool:
        import os

        return os.path.isfile(self._paths.hello_cng_slot_path)

    # -- status --------------------------------------------------------
    def refresh_daemon_status(self) -> str:
        resp = send_ipc_command(self._paths, "ping_status", timeout_ms=400)
        if not resp.get("ok"):
            text, kind = "Daemon offline", "pill_bad"
        elif resp.get("paused"):
            text, kind = "Capture paused", "pill_warn"
        else:
            text, kind = "Capture active", "pill_ok"
        self.status.setText(text)
        self.status.setObjectName(kind)
        self.status.style().unpolish(self.status)
        self.status.style().polish(self.status)
        return text

    # -- unlock paths --------------------------------------------------
    def _run(self, fn) -> None:
        self.err.hide()
        job = _UnlockJob(fn)
        job.signals.done.connect(self._on_done)
        self._jobs.append(job)
        QThreadPool.globalInstance().start(job)

    def _on_done(self, session, error: str) -> None:
        if session is not None:
            self.clear_inputs()
            self.unlocked.emit(session)
        else:
            self.err.setText("Unlock failed — check your passphrase/key." if error else "Unlock failed.")
            self.err.show()

    def _hello(self) -> None:
        hwnd = int(self.window().winId())
        self._run(lambda: vault.UnlockedVaultSession.unlock_with_hello(self._paths, hwnd))

    def _passphrase(self) -> None:
        pw = self.pass_edit.text()
        if pw:
            self._run(lambda: vault.UnlockedVaultSession.unlock_with_passphrase(self._paths, pw))

    def _recovery(self) -> None:
        key, newp = self.rec_edit.text(), self.new_pass.text() or None
        self._run(lambda: vault.UnlockedVaultSession.unlock_with_recovery_key(self._paths, key, newp))

    def unlock_with_passphrase_direct(self, passphrase: str) -> vault.UnlockedVaultSession:
        session = vault.UnlockedVaultSession.unlock_with_passphrase(self._paths, passphrase)
        self.unlocked.emit(session)
        return session

    def _toggle_recovery(self, on: bool) -> None:
        self.rec_box.setVisible(on)

    def _cloud_info(self) -> None:
        QMessageBox.information(
            self,
            "Cloud sync (Phase 2)",
            "Multi-device sync will attach a zero-knowledge cloud slot to this same vault. "
            "Your passphrase never leaves this PC, and existing items need no re-encryption.",
        )

    def clear_inputs(self) -> None:
        for e in (self.pass_edit, self.rec_edit, self.new_pass):
            e.clear()
        self.err.hide()
        self.btn_hello.setEnabled(self._paths_has_hello())
