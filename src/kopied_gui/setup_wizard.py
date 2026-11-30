"""First-run vault setup: passphrase, Hello/TPM enrolment, recovery key + mandatory quiz."""

from __future__ import annotations

import os
from typing import Optional

from PySide6.QtWidgets import (
    QCheckBox,
    QDialog,
    QFileDialog,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from kopied_core import vault, winauth
from kopied_core.db import VaultDatabase
from kopied_core.paths import LEGACY_V3_DIR, KopiedPaths
from kopied_gui.clipboard_utils import copy_from_vault_safely


class FirstRunSetupDialog(QDialog):
    def __init__(self, paths: KopiedPaths, db: VaultDatabase, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Set up your Kopied vault")
        self.setMinimumWidth(560)
        self._paths, self._db = paths, db
        self._recovery_key = ""
        self._quiz: list[tuple[int, str]] = []
        self._session: Optional[vault.UnlockedVaultSession] = None
        self._passphrase = ""

        root = QVBoxLayout(self)
        self.stack = QStackedWidget()
        root.addWidget(self.stack)
        self.stack.addWidget(self._page_passphrase())
        self.stack.addWidget(self._page_recovery())
        self.stack.addWidget(self._page_import())

    @property
    def unlocked_session(self) -> Optional[vault.UnlockedVaultSession]:
        return self._session

    # -- step 1 --------------------------------------------------------
    def _page_passphrase(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        t = QLabel("Create your vault passphrase")
        t.setObjectName("title")
        lay.addWidget(t)
        lay.addWidget(QLabel("Everything Kopied stores is encrypted. Choose a passphrase you can remember (8+ characters)."))
        self.pw1, self.pw2 = QLineEdit(), QLineEdit()
        for e, ph in ((self.pw1, "Passphrase"), (self.pw2, "Confirm passphrase")):
            e.setEchoMode(QLineEdit.Password)
            e.setPlaceholderText(ph)
            lay.addWidget(e)
        self.chk_hello = QCheckBox("Enable Windows Hello / TPM quick unlock")
        self.chk_hello.setChecked(False)
        self.chk_hello.setEnabled(winauth.check_windows_hello_available())
        self.chk_dpapi = QCheckBox("Enable fast DPAPI unlock (convenient, weaker against same-user malware)")
        lay.addWidget(self.chk_hello)
        lay.addWidget(self.chk_dpapi)
        self.err1 = QLabel("")
        self.err1.setObjectName("pill_bad")
        self.err1.hide()
        lay.addWidget(self.err1)
        b = QPushButton("Create vault")
        b.setObjectName("primary")
        b.clicked.connect(self._create)
        lay.addWidget(b)
        return w

    def _create(self) -> None:
        if len(self.pw1.text()) < 8:
            return self._err("Passphrase must be at least 8 characters.")
        if self.pw1.text() != self.pw2.text():
            return self._err("Passphrases do not match.")
        try:
            hwnd = int(self.winId())
            info = vault.initialize_vault(
                self._paths,
                self.pw1.text(),
                enable_hello_tpm=self.chk_hello.isChecked(),
                enable_dpapi_convenience=self.chk_dpapi.isChecked(),
                hwnd=hwnd,
            )
        except Exception as exc:
            return self._err(f"Vault creation failed: {exc.__class__.__name__}")
        self._passphrase = self.pw1.text()
        self._show_recovery(info["recovery_key"])

    def _err(self, msg: str) -> None:
        self.err1.setText(msg)
        self.err1.show()

    # -- step 2 --------------------------------------------------------
    def _page_recovery(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        t = QLabel("Save your Recovery Key")
        t.setObjectName("title")
        lay.addWidget(t)
        lay.addWidget(QLabel("This is the ONLY way back in if you forget your passphrase. Store it offline. It is shown once."))
        self.key_box = QPlainTextEdit()
        self.key_box.setReadOnly(True)
        self.key_box.setMaximumHeight(90)
        self.key_box.setStyleSheet("font-family: Consolas, monospace; font-size: 15px;")
        lay.addWidget(self.key_box)
        row = QHBoxLayout()
        save = QPushButton("Save rescue kit (.txt)…")
        save.clicked.connect(self._save_kit)
        cp = QPushButton("Copy key (clears in 30s)")
        cp.clicked.connect(lambda: copy_from_vault_safely(text=self._recovery_key, auto_clear_s=30, parent_qobject=self))
        row.addWidget(save)
        row.addWidget(cp)
        lay.addLayout(row)
        self.quiz_label = QLabel("")
        lay.addWidget(self.quiz_label)
        self.quiz_inputs: dict[int, QLineEdit] = {}
        self.quiz_row = QHBoxLayout()
        lay.addLayout(self.quiz_row)
        self.err2 = QLabel("")
        self.err2.setObjectName("pill_bad")
        self.err2.hide()
        lay.addWidget(self.err2)
        self.btn_finish = QPushButton("Finish && unlock vault")
        self.btn_finish.setObjectName("primary")
        self.btn_finish.setEnabled(False)
        self.btn_finish.clicked.connect(self._finish)
        lay.addWidget(self.btn_finish)
        return w

    def _show_recovery(self, key: str) -> None:
        self._recovery_key = key
        self.key_box.setPlainText(key)
        self._quiz = vault.pick_recovery_quiz_groups(key, 2)
        self.quiz_label.setText("Prove you saved it — type these groups from your key:")
        for idx, _expected in self._quiz:
            e = QLineEdit()
            e.setPlaceholderText(f"Group {idx}")
            e.setMaxLength(4)
            e.textChanged.connect(self._check_quiz)
            self.quiz_inputs[idx] = e
            self.quiz_row.addWidget(e)
        self.stack.setCurrentIndex(1)

    def _quiz_answers(self) -> dict[int, str]:
        return {i: e.text() for i, e in self.quiz_inputs.items()}

    def _check_quiz(self) -> None:
        self.btn_finish.setEnabled(vault.verify_recovery_quiz(self._recovery_key, self._quiz_answers()))

    def _save_kit(self) -> None:
        path, _ = QFileDialog.getSaveFileName(self, "Save rescue kit", "Kopied_Rescue_Kit.txt", "Text (*.txt)")
        if path:
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(f"Kopied Vault Recovery Key\n{self._recovery_key}\n\nKeep this offline. Anyone with it can open your vault.\n")

    def _finish(self) -> None:
        if not vault.verify_recovery_quiz(self._recovery_key, self._quiz_answers()):
            self.err2.setText("Those groups don't match your key.")
            self.err2.show()
            return
        try:
            self._session = vault.UnlockedVaultSession.unlock_with_passphrase(self._paths, self._passphrase)
        except Exception as exc:
            self.err2.setText(f"Unlock failed: {exc.__class__.__name__}")
            self.err2.show()
            return
        self._recovery_key = ""
        self.key_box.clear()
        if os.path.isfile(os.path.join(LEGACY_V3_DIR, "index", "seen.sqlite3")):
            self.stack.setCurrentIndex(2)
        else:
            self.accept()

    # -- step 3 (optional v3 import) ----------------------------------
    def _page_import(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        t = QLabel("Import your existing Kopied v3 archive?")
        t.setObjectName("title")
        lay.addWidget(t)
        lay.addWidget(QLabel(f"Found {LEGACY_V3_DIR}. It is read in memory only and left untouched."))
        self.import_msg = QLabel("")
        lay.addWidget(self.import_msg)
        b = QPushButton("Import legacy archive")
        b.setObjectName("primary")
        b.clicked.connect(self._import_v3)
        skip = QPushButton("Skip")
        skip.clicked.connect(self.accept)
        lay.addWidget(b)
        lay.addWidget(skip)
        return w

    def _import_v3(self) -> None:
        try:
            stats = self._db.migrate_from_v3(LEGACY_V3_DIR, self._session, vault.CaptureSealHandle(self._paths))
            self.import_msg.setText(f"Imported: {stats}")
        except Exception as exc:
            QMessageBox.warning(self, "Import failed", f"{exc.__class__.__name__}: {exc}")
            return
        self.accept()

    # -- headless helper for tests ------------------------------------
    def complete_programmatically_for_test(self, passphrase: str) -> vault.UnlockedVaultSession:
        info = vault.initialize_vault(self._paths, passphrase)
        key = info["recovery_key"]
        quiz = vault.pick_recovery_quiz_groups(key, 2)
        groups = key.split("-")
        assert vault.verify_recovery_quiz(key, {i: groups[i - 1] for i, _ in quiz})
        self._session = vault.UnlockedVaultSession.unlock_with_passphrase(self._paths, passphrase)
        return self._session
