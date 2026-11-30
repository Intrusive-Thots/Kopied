"""Management tab: smart views, collections, bulk actions. Delete boxes are ALWAYS unchecked by default."""

from __future__ import annotations

from typing import Any, Optional

from PySide6.QtCore import QSize, Qt, Signal
from PySide6.QtGui import QIcon, QPixmap
from PySide6.QtWidgets import (
    QAbstractItemView,
    QHBoxLayout,
    QHeaderView,
    QInputDialog,
    QLabel,
    QListWidget,
    QListWidgetItem,
    QMenu,
    QMessageBox,
    QPushButton,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from kopied_core.db import VaultDatabase, make_webp_thumbnail
from kopied_core.ipc import send_ipc_command
from kopied_core.paths import KopiedPaths
from kopied_core.vault import KIND_TEXT, UnlockedVaultSession
from kopied_gui import items as itemlib
from kopied_gui.ai_chat_pane import AISmartManagePane
from kopied_gui.export_dialog import BulkExportDialog, ImportPackDialog

SMART_VIEWS = [
    ("all", "All Active Items"),
    ("secrets", "Flagged Secrets & Passwords"),
    ("bip39", "BIP-39 Seed Candidates"),
    ("otp", "One-Time Codes"),
    ("large", "Large Media (> 5 MB)"),
    ("old_90d", "Older Than 90 Days"),
    ("untagged", "Untagged"),
    ("duplicates", "Exact Duplicates"),
    ("trash", "Recently Deleted (30d)"),
]
COLS = ["", "Kind", "Preview", "Flags / Reason", "Collection", "Tags", "Size", "Created (UTC)"]


def _fmt_size(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024.0
    return f"{n} B"


class ManagementView(QWidget):
    dataMutated = Signal()

    def __init__(self, paths: KopiedPaths, db: VaultDatabase, parent=None):
        super().__init__(parent)
        self._paths, self._db = paths, db
        self._session: Optional[UnlockedVaultSession] = None
        self._items: list[dict[str, Any]] = []
        self._thumb_cache: dict[str, QIcon] = {}
        self._view = "all"
        self._collection_id: Optional[str] = None
        self._review_ids: Optional[list[str]] = None
        self._reasons: dict[str, list[str]] = {}
        self._visible: list[dict[str, Any]] = []

        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        split = QSplitter(self)
        lay.addWidget(split)

        side = QWidget()
        side.setMinimumWidth(215)
        side.setMaximumWidth(280)
        sl = QVBoxLayout(side)
        sl.setContentsMargins(10, 10, 8, 10)
        sl.setSpacing(6)
        lbl_sv = QLabel("Smart views")
        lbl_sv.setObjectName("muted")
        sl.addWidget(lbl_sv)
        self.views = QListWidget()
        for key, label in SMART_VIEWS:
            it = QListWidgetItem(label)
            it.setData(Qt.UserRole, ("view", key))
            self.views.addItem(it)
        self.views.setCurrentRow(0)
        self.views.itemClicked.connect(self._on_side)
        sl.addWidget(self.views)
        lbl_col = QLabel("Collections")
        lbl_col.setObjectName("muted")
        sl.addWidget(lbl_col)
        self.cols = QListWidget()
        self.cols.itemClicked.connect(self._on_side)
        sl.addWidget(self.cols)
        row = QHBoxLayout()
        b_new, b_del = QPushButton("+ New"), QPushButton("Delete")
        b_new.clicked.connect(self._new_collection)
        b_del.clicked.connect(self._delete_collection)
        row.addWidget(b_new)
        row.addWidget(b_del)
        sl.addLayout(row)
        split.addWidget(side)

        center = QWidget()
        center.setMinimumWidth(380)
        cl = QVBoxLayout(center)
        cl.setContentsMargins(8, 10, 8, 10)
        cl.setSpacing(8)
        self.review_banner = QLabel("")
        self.review_banner.setObjectName("pill_info")
        self.review_banner.setWordWrap(True)
        self.review_banner.hide()
        cl.addWidget(self.review_banner)
        bar = QHBoxLayout()
        bar.setSpacing(6)
        self.btn_check_all = QPushButton("Select all")
        self.btn_uncheck = QPushButton("Clear")
        self.btn_assign = QPushButton("Assign collection…")
        self.btn_tag = QPushButton("Add tag…")
        self.btn_export = QPushButton("Export checked…")
        self.btn_import = QPushButton("Import pack…")
        self.btn_trash = QPushButton("Move to Trash")
        self.btn_restore = QPushButton("Restore")
        self.btn_shred = QPushButton("Shred")
        self.btn_compact = QPushButton("Compact vault")
        self.btn_trash.setObjectName("danger")
        self.btn_shred.setObjectName("danger")
        self.btn_check_all.clicked.connect(lambda: self._set_all(True))
        self.btn_uncheck.clicked.connect(lambda: self._set_all(False))
        self.btn_assign.clicked.connect(self._assign_collection)
        self.btn_tag.clicked.connect(self._add_tag)
        self.btn_export.clicked.connect(self._export)
        self.btn_import.clicked.connect(self._import)
        self.btn_trash.clicked.connect(self.move_checked_to_trash)
        self.btn_restore.clicked.connect(self.restore_checked_from_trash)
        self.btn_shred.clicked.connect(self._confirm_shred)
        self.btn_compact.clicked.connect(self.compact_vault)

        btn_organize = QPushButton("Organize ▾")
        org_menu = QMenu(btn_organize)
        org_menu.addAction("Assign collection…", self._assign_collection)
        org_menu.addAction("Add tag…", self._add_tag)
        btn_organize.setMenu(org_menu)

        btn_vault_menu = QPushButton("Vault ▾")
        vault_menu = QMenu(btn_vault_menu)
        vault_menu.addAction("Export checked…", self._export)
        vault_menu.addAction("Import pack…", self._import)
        vault_menu.addSeparator()
        vault_menu.addAction("Compact vault", self.compact_vault)
        btn_vault_menu.setMenu(vault_menu)

        for b in (self.btn_check_all, self.btn_uncheck, btn_organize, btn_vault_menu):
            bar.addWidget(b)
        bar.addStretch(1)
        for b in (self.btn_restore, self.btn_shred, self.btn_trash):
            bar.addWidget(b)
        self.btn_restore.hide()
        self.btn_shred.hide()
        cl.addLayout(bar)
        self.table = QTableWidget(0, len(COLS))
        self.table.setHorizontalHeaderLabels(COLS)
        self.table.setShowGrid(False)
        self.table.setIconSize(QSize(56, 40))
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        hdr = self.table.horizontalHeader()
        hdr.setSectionResizeMode(QHeaderView.Interactive)
        hdr.setSectionResizeMode(2, QHeaderView.Stretch)
        self.table.setColumnWidth(0, 34)
        self.table.setColumnWidth(1, 74)
        self.table.setColumnWidth(3, 130)
        self.table.setColumnWidth(4, 100)
        self.table.setColumnWidth(5, 100)
        self.table.setColumnWidth(6, 70)
        self.table.setColumnWidth(7, 135)
        self.table.verticalHeader().setDefaultSectionSize(44)
        self.table.verticalHeader().hide()
        cl.addWidget(self.table, 1)
        self.count_label = QLabel("")
        self.count_label.setObjectName("muted")
        cl.addWidget(self.count_label)
        split.addWidget(center)

        self.ai_pane = AISmartManagePane(paths, db, self)
        self.ai_pane.setMinimumWidth(260)
        self.ai_pane.set_unlocked_items_supplier(self.get_unlocked_items_for_ai)
        self.ai_pane.reviewResultsReady.connect(self.apply_ai_review_result)
        split.addWidget(self.ai_pane)
        split.setStretchFactor(0, 0)
        split.setStretchFactor(1, 1)
        split.setStretchFactor(2, 0)
        split.setSizes([225, 680, 360])

    # -- loading -------------------------------------------------------
    def load_unlocked_session(self, session: UnlockedVaultSession) -> None:
        self._session = session
        self.ai_pane.set_unlocked_items_supplier(self.get_unlocked_items_for_ai)
        self.refresh_data()

    def refresh_data(self) -> None:
        if self._session is None or self._session.is_locked:
            return
        active = itemlib.load_items(self._session, self._db, self._paths)
        trashed = itemlib.load_items(self._session, self._db, self._paths, only_trashed=True)
        self._items = active + trashed
        self.cols.clear()
        for c in self._db.list_collections(self._session):
            it = QListWidgetItem(c["name"])
            it.setData(Qt.UserRole, ("col", c["collection_id"]))
            self.cols.addItem(it)
        self._render()

    # -- navigation ----------------------------------------------------
    def _on_side(self, item: QListWidgetItem) -> None:
        kind, key = item.data(Qt.UserRole)
        if kind == "view":
            self.cols.clearSelection()
            self.select_smart_view(key)
        else:
            self.views.clearSelection()
            self._view, self._collection_id, self._review_ids = "collection", key, None
            self.review_banner.hide()
            self._render()

    def select_smart_view(self, view_key: str) -> None:
        self._view, self._collection_id, self._review_ids = view_key, None, None
        self.review_banner.hide()
        for i in range(self.views.count()):
            if self.views.item(i).data(Qt.UserRole)[1] == view_key:
                self.views.setCurrentRow(i)
        self._render()

    def apply_ai_review_result(self, result) -> None:
        ids = set(result.matched_item_ids)
        self._view, self._collection_id = "review", None
        self._review_ids = list(ids)
        self._reasons = {k: list(v) for k, v in result.match_reasons.items()}
        self.review_banner.setText(
            f"Review {len(ids)} match(es). Default action: Review && Tag. Nothing is selected — "
            "check only the rows you want to remove."
        )
        self.review_banner.show()
        self._render()

    # -- table ---------------------------------------------------------
    def _rows_for_view(self) -> list[dict[str, Any]]:
        if self._view == "review":
            ids = set(self._review_ids or [])
            return [i for i in self._items if i["item_id"] in ids and not i["trashed"]]
        if self._view == "collection":
            return [i for i in self._items if i["collection_id"] == self._collection_id and not i["trashed"]]
        return itemlib.apply_smart_view(self._items, self._view)

    def _render(self) -> None:
        self._visible = self._rows_for_view()
        t = self.table
        t.setRowCount(len(self._visible))
        for r, it in enumerate(self._visible):
            chk = QTableWidgetItem()
            chk.setFlags(Qt.ItemIsUserCheckable | Qt.ItemIsEnabled)
            chk.setCheckState(Qt.Unchecked)  # P0: never pre-checked
            chk.setData(Qt.UserRole, it["item_id"])
            t.setItem(r, 0, chk)
            reason = ", ".join(self._reasons.get(it["item_id"], []) or it["flags"])
            if it.get("dup_count", 0) > 1:
                reason = (reason + " " if reason else "") + f"dup×{it['dup_count']}"
            vals = [it["kind"], it["preview"], reason, it["collection_name"], ", ".join(it["tags"]), _fmt_size(it["bytes_size"]), it["created_at_utc"][:19].replace("T", " ")]
            for c, v in enumerate(vals, start=1):
                cell = QTableWidgetItem(v)
                if c == 2 and it["kind_id"] != KIND_TEXT and self._session is not None and not self._session.is_locked:
                    icon = self._thumb_icon_for(it)
                    if icon is not None:
                        cell.setIcon(icon)
                t.setItem(r, c, cell)
        in_trash = self._view == "trash"
        self.btn_restore.setEnabled(in_trash)
        self.btn_restore.setVisible(in_trash)
        self.btn_shred.setVisible(in_trash)
        self.btn_trash.setEnabled(not in_trash)
        self.btn_trash.setVisible(not in_trash)
        self.count_label.setText(f"{len(self._visible)} item(s) shown")

    def visible_item_ids(self) -> list[str]:
        return [i["item_id"] for i in self._visible]

    def checked_item_ids(self) -> list[str]:
        out = []
        for r in range(self.table.rowCount()):
            c = self.table.item(r, 0)
            if c is not None and c.checkState() == Qt.Checked:
                out.append(c.data(Qt.UserRole))
        return out

    def set_item_checked(self, item_id: str, checked: bool) -> bool:
        for r in range(self.table.rowCount()):
            c = self.table.item(r, 0)
            if c is not None and c.data(Qt.UserRole) == item_id:
                c.setCheckState(Qt.Checked if checked else Qt.Unchecked)
                return True
        return False

    def _set_all(self, on: bool) -> None:
        for r in range(self.table.rowCount()):
            self.table.item(r, 0).setCheckState(Qt.Checked if on else Qt.Unchecked)

    def _checked_items(self) -> list[dict[str, Any]]:
        ids = set(self.checked_item_ids())
        return [i for i in self._visible if i["item_id"] in ids]

    # -- mutations -----------------------------------------------------
    def _mutated(self, n: int) -> int:
        self.refresh_data()
        self.dataMutated.emit()
        return n

    def move_checked_to_trash(self) -> int:
        ids = self.checked_item_ids()
        return self._mutated(self._db.trash_items(ids)) if ids else 0

    def restore_checked_from_trash(self) -> int:
        ids = self.checked_item_ids()
        return self._mutated(self._db.restore_items(ids)) if ids else 0

    def shred_checked_permanently(self) -> int:
        ids = self.checked_item_ids()
        return self._mutated(self._db.shred_items(ids)) if ids else 0

    def _confirm_shred(self) -> None:
        n = len(self.checked_item_ids())
        if n and QMessageBox.question(self, "Shred permanently", f"Permanently destroy {n} item(s)? This cannot be undone.") == QMessageBox.Yes:
            self.shred_checked_permanently()

    def compact_vault(self) -> dict:
        try:
            send_ipc_command(self._paths, "checkpoint_for_vacuum", timeout_ms=1500)
        except Exception:
            pass
        return self._db.compact_all()

    def _assign_collection(self) -> None:
        items = self._checked_items()
        if not items or self._session is None:
            return
        cols = self._db.list_collections(self._session)
        if not cols:
            QMessageBox.information(self, "No collections", "Create a collection first.")
            return
        name, ok = QInputDialog.getItem(self, "Assign collection", "Collection", [c["name"] for c in cols], 0, False)
        if ok:
            cid = next(c["collection_id"] for c in cols if c["name"] == name)
            for it in items:
                self._db.update_item_user_meta(self._session, it["item_id"], {"fav": it["fav"], "tags": it["tags"]}, collection_id=cid)
            self._mutated(len(items))

    def _add_tag(self) -> None:
        items = self._checked_items()
        if not items or self._session is None:
            return
        tag, ok = QInputDialog.getText(self, "Add tag", "Tag")
        if ok and tag.strip():
            for it in items:
                tags = sorted(set(it["tags"]) | {tag.strip()})
                self._db.update_item_user_meta(self._session, it["item_id"], {"fav": it["fav"], "tags": tags})
            self._mutated(len(items))

    def _new_collection(self) -> None:
        if self._session is None:
            return
        name, ok = QInputDialog.getText(self, "New collection", "Name")
        if ok and name.strip():
            self._db.create_collection(self._session, name.strip())
            self._mutated(1)

    def _delete_collection(self) -> None:
        cur = self.cols.currentItem()
        if cur:
            self._db.delete_collection(cur.data(Qt.UserRole)[1])
            self._mutated(1)

    def _export(self) -> None:
        items = self._checked_items()
        if items and self._session is not None:
            BulkExportDialog(self._session, self._paths, items, self).exec()

    def _import(self) -> None:
        if self._session is not None:
            dlg = ImportPackDialog(self._session, self._paths, self._db, self)
            if dlg.exec():
                self._mutated(dlg.imported)

    def _thumb_icon_for(self, it: dict[str, Any]) -> Optional[QIcon]:
        iid = it["item_id"]
        if iid in self._thumb_cache:
            return self._thumb_cache[iid]
        if self._session is None or self._session.is_locked:
            return None
        try:
            row = it["row"]
            blob = self._db.get_thumbnail_blob(iid)
            if blob:
                data = self._session.decrypt_thumbnail(iid, row["key_epoch"], row["enc_dek"], blob["enc_thumb"])
            else:
                raw = self._session.decrypt_item_payload(row, self._paths)
                data, _w, _h = make_webp_thumbnail(raw)
            pm = QPixmap()
            if not pm.loadFromData(data):
                return None
            icon = QIcon(pm.scaled(56, 40, Qt.KeepAspectRatio, Qt.SmoothTransformation))
            if len(self._thumb_cache) < 256:
                self._thumb_cache[iid] = icon
            return icon
        except Exception:
            return None

    # -- AI plumbing / lock --------------------------------------------
    def get_unlocked_items_for_ai(self) -> list[dict]:
        return itemlib.for_ai(self._items)

    def clear_sensitive_state(self) -> None:
        self._session = None
        self._items = []
        self._visible = []
        self._thumb_cache.clear()
        self._review_ids = None
        self._reasons = {}
        self.table.setRowCount(0)
        self.cols.clear()
        self.review_banner.hide()
        self.count_label.setText("")
        self.ai_pane.clear_sensitive_state()
