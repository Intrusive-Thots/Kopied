"""Explicit user-triggered exports/imports. Plaintext formats require acknowledgement."""

from __future__ import annotations

import base64
import csv
import json
import os
from typing import Any, Optional

from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QFormLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QVBoxLayout,
)

from kopied_core.db import VaultDatabase, make_webp_thumbnail
from kopied_core.paths import KopiedPaths
from kopied_core.secret_scanner import sanitize_csv_cell
from kopied_core.vault import (
    KIND_TEXT,
    CaptureSealHandle,
    UnlockedVaultSession,
    create_kopied_pack,
    read_kopied_pack,
)

FORMATS = {
    "Encrypted .kopied-pack (recommended)": ("kopied_pack", ".kopied-pack"),
    "CSV (plaintext, formula-safe)": ("csv", ".csv"),
    "JSON (plaintext)": ("json", ".json"),
    "Individual files (plaintext)": ("files_dir", ""),
}


def decrypt_items_for_export(
    session: UnlockedVaultSession, paths: KopiedPaths, items: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """Decrypt chosen items in RAM into portable records (text or raw image bytes)."""
    records: list[dict[str, Any]] = []
    for it in items:
        raw = session.decrypt_item_payload(it["row"], paths)
        rec = {
            "item_id": it["item_id"],
            "kind": it["kind"],
            "kind_id": it["kind_id"],
            "created_at_utc": it["created_at_utc"],
            "collection": it.get("collection_name", ""),
            "tags": list(it.get("tags") or []),
            "fav": bool(it.get("fav")),
        }
        if it["kind_id"] == KIND_TEXT:
            rec["text"] = raw.decode("utf-8", errors="replace")
        else:
            rec["raw_bytes"] = raw
            rec["w"], rec["h"] = it.get("w"), it.get("h")
        records.append(rec)
    return records


def export_bulk_items(items_decrypted: list[dict], fmt: str, dest_path: str, pack_passphrase: str = "") -> dict:
    if fmt == "kopied_pack":
        with open(dest_path, "wb") as fh:
            fh.write(create_kopied_pack(items_decrypted, pack_passphrase))
    elif fmt == "csv":
        with open(dest_path, "w", encoding="utf-8", newline="") as fh:
            w = csv.writer(fh)
            w.writerow(["item_id", "kind", "created_at_utc", "collection", "tags", "text_preview"])
            for r in items_decrypted:
                w.writerow(
                    [
                        sanitize_csv_cell(str(r.get("item_id", ""))),
                        sanitize_csv_cell(str(r.get("kind", ""))),
                        sanitize_csv_cell(str(r.get("created_at_utc", ""))),
                        sanitize_csv_cell(str(r.get("collection", ""))),
                        sanitize_csv_cell(",".join(r.get("tags") or [])),
                        sanitize_csv_cell(str(r.get("text", ""))),
                    ]
                )
    elif fmt == "json":
        out = []
        for r in items_decrypted:
            d = dict(r)
            if isinstance(d.get("raw_bytes"), (bytes, bytearray)):
                d["raw_bytes"] = base64.b64encode(bytes(d["raw_bytes"])).decode("ascii")
            out.append(d)
        with open(dest_path, "w", encoding="utf-8") as fh:
            json.dump(out, fh, indent=2, ensure_ascii=False)
    elif fmt == "files_dir":
        os.makedirs(dest_path, exist_ok=True)
        for r in items_decrypted:
            stem = str(r["item_id"])
            if "text" in r:
                with open(os.path.join(dest_path, stem + ".txt"), "w", encoding="utf-8") as fh:
                    fh.write(r["text"])
            elif r.get("raw_bytes"):
                with open(os.path.join(dest_path, stem + ".png"), "wb") as fh:
                    fh.write(r["raw_bytes"])
    else:
        raise ValueError(f"Unknown export format: {fmt}")
    return {"count": len(items_decrypted), "format": fmt, "dest_path": dest_path}


def import_pack_records(
    records: list[dict], paths: KopiedPaths, db: VaultDatabase, session: UnlockedVaultSession
) -> int:
    """Re-seal imported records into the live vault (new per-item DEKs, lazy dedup)."""
    sealer = CaptureSealHandle(paths)
    existing = {i["dedup_hmac"] for i in db.list_items(include_trashed=True) if i.get("dedup_hmac")}
    added = 0
    for r in records:
        kind_id = int(r.get("kind_id") or (1 if "text" in r else 2))
        raw = r["text"].encode("utf-8") if "text" in r else bytes(r["raw_bytes"])
        h = session.compute_dedup_hmac(raw)
        if h in existing:
            continue
        thumb, meta = None, {"imported": True}
        if kind_id != KIND_TEXT:
            thumb, w, hh = make_webp_thumbnail(raw)
            meta.update({"w": w, "h": hh, "ext": ".png"})
        else:
            meta["chars"] = len(r["text"])
        sealed = sealer.seal_item(kind_id, raw, meta, thumb_webp=thumb)
        user = {"fav": bool(r.get("fav")), "tags": list(r.get("tags") or [])}
        enc_user = session.encrypt_user_meta(sealed["item_id"], sealed["key_epoch"], user)
        db.insert_sealed_item(
            sealed, created_at_utc=r.get("created_at_utc"), dedup_hmac=h, enc_user_meta=enc_user
        )
        existing.add(h)
        added += 1
    return added


def export_single_item_dialog(parent, item: dict, raw_bytes: bytes) -> Optional[str]:
    if item["kind_id"] == KIND_TEXT:
        path, _ = QFileDialog.getSaveFileName(parent, "Export text", f"{item['item_id'][:8]}.txt", "Text (*.txt)")
    else:
        path, _ = QFileDialog.getSaveFileName(parent, "Export image", f"{item['item_id'][:8]}.png", "PNG (*.png)")
    if not path:
        return None
    with open(path, "wb") as fh:
        fh.write(raw_bytes)
    return path


class BulkExportDialog(QDialog):
    def __init__(self, session, paths, items: list[dict], parent=None, preset: Optional[str] = None):
        super().__init__(parent)
        self.setWindowTitle(f"Export {len(items)} item(s)")
        self._session, self._paths, self._items = session, paths, items
        lay = QVBoxLayout(self)
        form = QFormLayout()
        self.fmt = QComboBox()
        self.fmt.addItems(list(FORMATS))
        if preset:
            for i, (_label, (key, _ext)) in enumerate(FORMATS.items()):
                if key == preset:
                    self.fmt.setCurrentIndex(i)
        self.pw = QLineEdit()
        self.pw.setEchoMode(QLineEdit.Password)
        self.pw.setPlaceholderText("Pack passphrase (8+ chars)")
        form.addRow("Format", self.fmt)
        form.addRow("Passphrase", self.pw)
        lay.addLayout(form)
        self.ack = QCheckBox("I understand plaintext exports are unencrypted outside Kopied")
        lay.addWidget(self.ack)
        self.msg = QLabel("")
        self.msg.setObjectName("muted")
        lay.addWidget(self.msg)
        bb = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        bb.accepted.connect(self._do_export)
        bb.rejected.connect(self.reject)
        lay.addWidget(bb)
        self.fmt.currentIndexChanged.connect(self._sync)
        self._sync()
        self.result_info: Optional[dict] = None

    def _key(self) -> tuple[str, str]:
        return FORMATS[self.fmt.currentText()]

    def _sync(self) -> None:
        packed = self._key()[0] == "kopied_pack"
        self.pw.setEnabled(packed)
        self.ack.setEnabled(not packed)

    def _do_export(self) -> None:
        key, ext = self._key()
        if key != "kopied_pack" and not self.ack.isChecked():
            self.msg.setText("Tick the plaintext acknowledgement first.")
            return
        if key == "kopied_pack" and len(self.pw.text()) < 8:
            self.msg.setText("Pack passphrase must be at least 8 characters.")
            return
        if key == "files_dir":
            dest = QFileDialog.getExistingDirectory(self, "Choose export folder")
        else:
            dest, _ = QFileDialog.getSaveFileName(self, "Export to", "kopied_export" + ext, f"*{ext}")
        if not dest:
            return
        records = decrypt_items_for_export(self._session, self._paths, self._items)
        self.result_info = export_bulk_items(records, key, dest, self.pw.text())
        self.accept()


class ImportPackDialog(QDialog):
    def __init__(self, session, paths, db, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Import .kopied-pack")
        self._session, self._paths, self._db = session, paths, db
        lay = QVBoxLayout(self)
        self.pw = QLineEdit()
        self.pw.setEchoMode(QLineEdit.Password)
        self.pw.setPlaceholderText("Pack passphrase")
        lay.addWidget(self.pw)
        self.msg = QLabel("")
        lay.addWidget(self.msg)
        bb = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        bb.accepted.connect(self._go)
        bb.rejected.connect(self.reject)
        lay.addWidget(bb)
        self.imported = 0

    def _go(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Open pack", "", "Kopied pack (*.kopied-pack)")
        if not path:
            return
        try:
            with open(path, "rb") as fh:
                records = read_kopied_pack(fh.read(), self.pw.text())
            self.imported = import_pack_records(records, self._paths, self._db, self._session)
        except Exception as exc:
            QMessageBox.warning(self, "Import failed", f"{exc.__class__.__name__}: wrong passphrase or damaged pack.")
            return
        self.accept()
