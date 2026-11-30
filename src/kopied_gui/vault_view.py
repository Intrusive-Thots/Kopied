"""Vault browser: virtualized list, bounded RAM thumbnail cache, epoch-guarded async decrypt."""

from __future__ import annotations

from collections import OrderedDict
from typing import Any, Callable, Optional

from PySide6.QtCore import (
    QAbstractListModel,
    QModelIndex,
    QObject,
    QRect,
    QRunnable,
    QSize,
    Qt,
    QThreadPool,
    QTimer,
    Signal,
)
from PySide6.QtGui import QColor, QFont, QPainter, QPixmap, QShortcut, QKeySequence
from PySide6.QtWidgets import (
    QAbstractItemView,
    QGraphicsPixmapItem,
    QGraphicsScene,
    QGraphicsView,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListView,
    QMenu,
    QPlainTextEdit,
    QPushButton,
    QSplitter,
    QStyle,
    QStyledItemDelegate,
    QVBoxLayout,
    QWidget,
)

from kopied_core.db import VaultDatabase, make_webp_thumbnail
from kopied_core.paths import KopiedPaths
from kopied_core.vault import KIND_TEXT, UnlockedVaultSession
from kopied_gui import items as itemlib
from kopied_gui.clipboard_utils import copy_from_vault_safely
from kopied_gui.export_dialog import export_single_item_dialog

MAX_THUMB_CACHE = 256
ROLE_ITEM = Qt.UserRole + 1
ROW_H = 68
FILTERS = [("All", "all"), ("Text", "text"), ("Images", "image"), ("Screenshots", "screenshot"), ("Favorites", "fav"), ("Duplicates", "dups")]


class _FitGraphicsView(QGraphicsView):
    def fit_preview(self) -> None:
        sc = self.scene()
        if sc is None:
            return
        rect = sc.itemsBoundingRect()
        if not rect.isEmpty():
            self.fitInView(rect, Qt.KeepAspectRatio)

    def resizeEvent(self, event) -> None:
        super().resizeEvent(event)
        self.fit_preview()

    def showEvent(self, event) -> None:
        super().showEvent(event)
        QTimer.singleShot(0, self.fit_preview)


class _ThumbSignals(QObject):
    ready = Signal(int, str, bytes)
    finished = Signal(object)


class _ThumbJob(QRunnable):
    def __init__(self, epoch: int, session: UnlockedVaultSession, db: VaultDatabase, paths: KopiedPaths, item: dict):
        super().__init__()
        self.epoch, self.session, self.db, self.paths, self.item = epoch, session, db, paths, item
        self.signals = _ThumbSignals()

    def run(self) -> None:
        try:
            if self.session.is_locked:
                return
            row = self.item["row"]
            blob = self.db.get_thumbnail_blob(self.item["item_id"])
            if blob:
                data = self.session.decrypt_thumbnail(self.item["item_id"], row["key_epoch"], row["enc_dek"], blob["enc_thumb"])
            else:
                raw = self.session.decrypt_item_payload(row, self.paths)
                data, _w, _h = make_webp_thumbnail(raw)
            self.signals.ready.emit(self.epoch, self.item["item_id"], data)
        except Exception:
            pass
        finally:
            self.signals.finished.emit(self)


class ItemListModel(QAbstractListModel):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.rows: list[dict[str, Any]] = []

    def rowCount(self, parent=QModelIndex()) -> int:
        return 0 if parent.isValid() else len(self.rows)

    def data(self, index, role=Qt.DisplayRole):
        if not index.isValid():
            return None
        it = self.rows[index.row()]
        if role == ROLE_ITEM:
            return it
        if role == Qt.DisplayRole:
            return it["preview"]
        return None

    def set_rows(self, rows: list[dict[str, Any]]) -> None:
        self.beginResetModel()
        self.rows = rows
        self.endResetModel()

    def row_for(self, item_id: str) -> int:
        for i, r in enumerate(self.rows):
            if r["item_id"] == item_id:
                return i
        return -1

    def touch(self, item_id: str) -> None:
        i = self.row_for(item_id)
        if i >= 0:
            ix = self.index(i)
            self.dataChanged.emit(ix, ix)


class ItemDelegate(QStyledItemDelegate):
    def __init__(self, thumbs: "OrderedDict[str, QPixmap]", parent=None):
        super().__init__(parent)
        self._thumbs = thumbs

    def sizeHint(self, option, index) -> QSize:
        return QSize(option.rect.width(), ROW_H)

    def paint(self, p: QPainter, option, index) -> None:
        it = index.data(ROLE_ITEM)
        p.save()
        p.setRenderHint(QPainter.Antialiasing, True)
        r = option.rect.adjusted(6, 3, -6, -3)
        sel = bool(option.state & QStyle.State_Selected)
        p.setPen(QColor("#14b8a6") if sel else QColor("#1e293b"))
        p.setBrush(QColor("#134e4a") if sel else QColor("#11161f"))
        p.drawRoundedRect(r, 10, 10)
        x = r.left() + 8
        th = self._thumbs.get(it["item_id"])
        box = QRect(x, r.top() + 6, 80, r.height() - 12)
        if th is not None:
            s = th.scaled(box.size(), Qt.KeepAspectRatio, Qt.SmoothTransformation)
            p.drawPixmap(box.left() + (box.width() - s.width()) // 2, box.top() + (box.height() - s.height()) // 2, s)
        else:
            badge = {"text": "TXT", "image": "IMG", "screenshot": "SNIP"}.get(it["kind"], "?")
            p.setPen(Qt.NoPen)
            p.setBrush(QColor("#161d29"))
            p.drawRoundedRect(box, 6, 6)
            p.setPen(QColor("#94a3b8"))
            p.drawText(box, Qt.AlignCenter, badge)
        tx = box.right() + 12
        p.setPen(QColor("#f8fafc"))
        f = QFont(option.font)
        f.setPointSize(10)
        p.setFont(f)
        line = ("★ " if it["fav"] else "") + it["preview"]
        p.drawText(QRect(tx, r.top() + 6, r.right() - tx - 8, 24), Qt.AlignVCenter | Qt.TextSingleLine, p.fontMetrics().elidedText(line, Qt.ElideRight, r.right() - tx - 8))
        p.setPen(QColor("#94a3b8"))
        f.setPointSize(8)
        p.setFont(f)
        meta = it["created_at_utc"][:19].replace("T", " ") + " UTC"
        if it["tags"]:
            meta += "   #" + " #".join(it["tags"][:4])
        if it["flags"]:
            meta += "   ⚠ " + ", ".join(it["flags"])
        p.drawText(QRect(tx, r.top() + 34, r.right() - tx - 8, 22), Qt.AlignVCenter | Qt.TextSingleLine, meta)
        p.restore()


class VaultBrowserView(QWidget):
    itemsChanged = Signal()

    def __init__(self, paths: KopiedPaths, db: VaultDatabase, get_epoch_fn: Callable[[], int], parent=None):
        super().__init__(parent)
        self._paths, self._db, self._get_epoch_fn = paths, db, get_epoch_fn
        self._session: Optional[UnlockedVaultSession] = None
        self._all: list[dict[str, Any]] = []
        self._thumbs: "OrderedDict[str, QPixmap]" = OrderedDict()
        self._thumb_jobs: set[_ThumbJob] = set()
        self._filter = "all"
        self._current: Optional[dict] = None

        split = QSplitter(self)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.addWidget(split)

        left = QWidget()
        ll = QVBoxLayout(left)
        ll.setContentsMargins(10, 10, 8, 10)
        ll.setSpacing(8)
        search_row = QHBoxLayout()
        self.search = QLineEdit()
        self.search.setPlaceholderText("Search archived items, #tags, collections (Ctrl+F)…")
        self.search.setClearButtonEnabled(True)
        self.search.textChanged.connect(self._apply_filter)
        self.count_label = QLabel("0 items")
        self.count_label.setObjectName("muted")
        search_row.addWidget(self.search, 1)
        search_row.addWidget(self.count_label)
        ll.addLayout(search_row)
        pills = QHBoxLayout()
        self._pill_btns: dict[str, QPushButton] = {}
        for label, key in FILTERS:
            b = QPushButton(label)
            b.setObjectName("pill")
            b.setCheckable(True)
            b.setChecked(key == "all")
            b.clicked.connect(lambda _c=False, k=key: self._set_filter(k))
            self._pill_btns[key] = b
            pills.addWidget(b)
        ll.addLayout(pills)
        self.model = ItemListModel(self)
        self.list = QListView()
        self.list.setModel(self.model)
        self.list.setItemDelegate(ItemDelegate(self._thumbs, self.list))
        self.list.setUniformItemSizes(True)
        self.list.setSelectionMode(QAbstractItemView.SingleSelection)
        self.list.setContextMenuPolicy(Qt.CustomContextMenu)
        self.list.customContextMenuRequested.connect(self._on_list_context_menu)
        self.list.doubleClicked.connect(lambda _ix: self._copy())
        self.list.selectionModel().currentChanged.connect(self._on_current)
        self.list.verticalScrollBar().valueChanged.connect(self._on_scroll)
        ll.addWidget(self.list)
        split.addWidget(left)

        right = QWidget()
        rl = QVBoxLayout(right)
        rl.setContentsMargins(8, 10, 10, 10)
        rl.setSpacing(8)
        self.title = QLabel("Select an item to preview or copy")
        self.title.setObjectName("muted")
        rl.addWidget(self.title)
        self.text_view = QPlainTextEdit()
        self.text_view.setReadOnly(True)
        self.scene = QGraphicsScene(self)
        self.gview = _FitGraphicsView(self.scene)
        self.gview.setDragMode(QGraphicsView.ScrollHandDrag)
        self.gview.hide()
        rl.addWidget(self.text_view, 1)
        rl.addWidget(self.gview, 1)
        self.tags_edit = QLineEdit()
        self.tags_edit.setPlaceholderText("tags, comma separated")
        self.tags_edit.editingFinished.connect(self._save_tags)
        rl.addWidget(self.tags_edit)
        row = QHBoxLayout()
        self.btn_copy = QPushButton("Copy to Clipboard")
        self.btn_copy.setObjectName("primary")
        self.btn_copy.setToolTip("Copy selected item to clipboard so you can paste it again (Ctrl+C or double-click)")
        self.btn_fav = QPushButton("★ Favorite")
        self.btn_export = QPushButton("Export file…")
        self.btn_trash = QPushButton("Move to Trash")
        self.btn_trash.setObjectName("danger")
        self.btn_copy.clicked.connect(self._copy)
        self.btn_fav.clicked.connect(self._toggle_fav)
        self.btn_export.clicked.connect(self._export)
        self.btn_trash.clicked.connect(self._trash)
        for b in (self.btn_copy, self.btn_fav, self.btn_export, self.btn_trash):
            row.addWidget(b)
        rl.addLayout(row)
        split.addWidget(right)
        split.setSizes([560, 460])
        self._copy_feedback_timer = QTimer(self)
        self._copy_feedback_timer.setSingleShot(True)
        self._copy_feedback_timer.timeout.connect(lambda: self.btn_copy.setText("Copy to Clipboard"))
        QShortcut(QKeySequence("Ctrl+F"), self, activated=self.search.setFocus)
        QShortcut(QKeySequence("Ctrl+C"), self.list, context=Qt.WidgetWithChildrenShortcut, activated=self._copy)
        self._set_actions_enabled(False)

    # -- session lifecycle ---------------------------------------------
    def load_unlocked_session(self, session: UnlockedVaultSession) -> None:
        self._session = session
        self._db.backfill_dedup_hmacs(session, limit=250)
        self.refresh_items()

    def clear_sensitive_state(self) -> None:
        self._session = None
        self._all = []
        self._current = None
        self.model.set_rows([])
        self._thumbs.clear()
        self.text_view.clear()
        self.scene.clear()
        self.tags_edit.clear()
        self.search.clear()
        self.title.setText("Locked")
        self._set_actions_enabled(False)

    # -- data ----------------------------------------------------------
    def refresh_items(self) -> None:
        if self._session is None or self._session.is_locked:
            return
        self._all = itemlib.load_items(self._session, self._db, self._paths)
        self._apply_filter()

    def _set_filter(self, key: str) -> None:
        self._filter = key
        for k, b in self._pill_btns.items():
            b.setChecked(k == key)
        self._apply_filter()

    def _apply_filter(self) -> None:
        q = self.search.text().strip().lower()
        out = []
        for it in self._all:
            f = self._filter
            if f in ("text", "image", "screenshot") and it["kind"] != f:
                continue
            if f == "fav" and not it["fav"]:
                continue
            if f == "dups" and it.get("dup_count", 0) < 2:
                continue
            if q and q not in (it["text"] + " " + " ".join(it["tags"]) + " " + it["collection_name"] + " " + it["preview"]).lower():
                continue
            out.append(it)
        self.model.set_rows(out)
        n = len(out)
        self.count_label.setText(f"{n:,} item" if n == 1 else f"{n:,} items")
        if n == 0 and self._current is None:
            self.title.setText("No matching items — clear search or switch filter")
        self._request_visible_thumbs(out[:60])
        self.itemsChanged.emit()

    def visible_item_count(self) -> int:
        return len(self.model.rows)

    def cached_thumb_count(self) -> int:
        return len(self._thumbs)

    # -- async thumbnails (race guarded) --------------------------------
    def _on_scroll(self) -> None:
        if not self.model.rows:
            return
        top_ix = self.list.indexAt(self.list.viewport().rect().topLeft()).row()
        start = max(0, top_ix - 10)
        self._request_visible_thumbs(self.model.rows[start : start + 80])

    def _request_visible_thumbs(self, rows: list[dict]) -> None:
        if self._session is None:
            return
        epoch = self._get_epoch_fn()
        for it in rows:
            if it["kind_id"] == KIND_TEXT or it["item_id"] in self._thumbs:
                continue
            job = _ThumbJob(epoch, self._session, self._db, self._paths, it)
            self._thumb_jobs.add(job)
            job.signals.ready.connect(self.deliver_async_thumbnail)
            job.signals.finished.connect(self._thumb_jobs.discard)
            QThreadPool.globalInstance().start(job)

    def deliver_async_thumbnail(self, epoch: int, item_id: str, thumb_bytes: bytes) -> bool:
        if self._session is None or self._session.is_locked or epoch != self._get_epoch_fn():
            return False
        pm = QPixmap()
        if not pm.loadFromData(thumb_bytes):
            return False
        self._thumbs[item_id] = pm
        self._thumbs.move_to_end(item_id)
        while len(self._thumbs) > MAX_THUMB_CACHE:
            self._thumbs.popitem(last=False)
        self.model.touch(item_id)
        return True

    # -- inspector -----------------------------------------------------
    def _set_actions_enabled(self, on: bool) -> None:
        for b in (self.btn_copy, self.btn_fav, self.btn_export, self.btn_trash):
            b.setEnabled(on)
        self.tags_edit.setEnabled(on)

    def _on_current(self, cur: QModelIndex, _prev) -> None:
        if not cur.isValid() or self._session is None:
            return
        it = cur.data(ROLE_ITEM)
        self._current = it
        self._set_actions_enabled(True)
        self.title.setText(f"{it['kind']} · {it['created_at_utc'][:19]} UTC")
        self.tags_edit.setText(", ".join(it["tags"]))
        if it["kind_id"] == KIND_TEXT:
            self.gview.hide()
            self.text_view.show()
            self.text_view.setPlainText(it["text"])
        else:
            self.text_view.hide()
            self.gview.show()
            self.scene.clear()
            try:
                raw = self._session.decrypt_item_payload(it["row"], self._paths)
                pm = QPixmap()
                if not pm.loadFromData(raw):
                    import io
                    from PIL import Image

                    with Image.open(io.BytesIO(raw)) as im:
                        buf = io.BytesIO()
                        im.save(buf, format="PNG")
                        pm.loadFromData(buf.getvalue(), "PNG")
                self.scene.addItem(QGraphicsPixmapItem(pm))
                QTimer.singleShot(0, self.gview.fit_preview)
            except Exception:
                self.title.setText("Could not decrypt this item")

    def _payload(self) -> bytes:
        return self._session.decrypt_item_payload(self._current["row"], self._paths)

    def _copy(self) -> None:
        if not self._current or self._session is None:
            return
        if self._current["kind_id"] == KIND_TEXT:
            copy_from_vault_safely(text=self._current["text"], parent_qobject=self)
        else:
            copy_from_vault_safely(png_bytes=self._payload(), parent_qobject=self)
        self.btn_copy.setText("✓ Copied!")
        self._copy_feedback_timer.start(1500)

    def _on_list_context_menu(self, pos) -> None:
        ix = self.list.indexAt(pos)
        if not ix.isValid():
            return
        self.list.setCurrentIndex(ix)
        menu = QMenu(self)
        act_copy = menu.addAction("Copy to Clipboard (Ctrl+C)")
        act_fav = menu.addAction("★ Toggle Favorite")
        act_export = menu.addAction("Export file…")
        menu.addSeparator()
        act_trash = menu.addAction("Move to Trash")
        chosen = menu.exec(self.list.viewport().mapToGlobal(pos))
        if chosen == act_copy:
            self._copy()
        elif chosen == act_fav:
            self._toggle_fav()
        elif chosen == act_export:
            self._export()
        elif chosen == act_trash:
            self._trash()

    def _persist_user_meta(self) -> None:
        it = self._current
        self._db.update_item_user_meta(self._session, it["item_id"], {"fav": it["fav"], "tags": it["tags"]})
        self.model.touch(it["item_id"])

    def _toggle_fav(self) -> None:
        if self._current and self._session:
            self._current["fav"] = not self._current["fav"]
            self._persist_user_meta()

    def _save_tags(self) -> None:
        if self._current and self._session:
            tags = [t.strip() for t in self.tags_edit.text().split(",") if t.strip()]
            if tags != self._current["tags"]:
                self._current["tags"] = tags
                self._persist_user_meta()

    def _export(self) -> None:
        if self._current and self._session:
            export_single_item_dialog(self, self._current, self._payload() if self._current["kind_id"] != KIND_TEXT else self._current["text"].encode("utf-8"))

    def _trash(self) -> None:
        if self._current and self._session:
            self._db.trash_items([self._current["item_id"]])
            self._current = None
            self.refresh_items()
