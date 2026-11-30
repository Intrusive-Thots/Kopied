"""Kopied v4.1 SQLite Vault & Thumbnail Databases, HLC, Compaction, and v3 Migrator."""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import sqlite3
import tempfile
import threading
import time
from datetime import datetime, timedelta, timezone
from io import BytesIO
from typing import Any, Optional

from .paths import KopiedPaths, atomic_write_bytes, restrict_path_to_current_user, validate_entity_id
from .vault import (
    KIND_IMAGE,
    KIND_SCREENSHOT,
    KIND_TEXT,
    CaptureSealHandle,
    UnlockedVaultSession,
    _wipe_bytearray,
    decrypt_v3_kenc,
    unwrap_v3_private_key,
    uuid7,
)

_UNSET: Any = object()
_LOCAL_SETTING_ENTROPY = b"KopiedLocalSettingsDPAPI-v4.1"

_VAULT_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS collections (
    collection_id     TEXT PRIMARY KEY,
    key_epoch         INTEGER NOT NULL DEFAULT 1,
    enc_dek           BLOB NOT NULL,
    enc_user_meta     BLOB NOT NULL,
    created_at_utc    TEXT NOT NULL,
    hlc_rev           TEXT NOT NULL,
    deleted_at_utc    TEXT,
    origin_device_id  TEXT NOT NULL,
    origin_sig        BLOB
);

CREATE TABLE IF NOT EXISTS items (
    item_id           TEXT PRIMARY KEY,
    origin_device_id  TEXT NOT NULL,
    collection_id     TEXT REFERENCES collections(collection_id) ON DELETE SET NULL,
    kind              INTEGER NOT NULL,
    key_epoch         INTEGER NOT NULL DEFAULT 1,
    enc_dek           BLOB NOT NULL,
    enc_payload       BLOB,
    has_ext_blob      INTEGER NOT NULL DEFAULT 0,
    enc_capture_meta  BLOB NOT NULL,
    enc_user_meta     BLOB,
    dedup_hmac        TEXT,
    cipher_sha256     TEXT,
    cipher_size       INTEGER NOT NULL DEFAULT 0,
    created_at_utc    TEXT NOT NULL,
    purge_after_utc   TEXT,
    trashed_at_utc    TEXT,
    deleted_at_utc    TEXT,
    hlc_rev           TEXT NOT NULL,
    origin_sig        BLOB
);

CREATE INDEX IF NOT EXISTS idx_items_active
    ON items(deleted_at_utc, trashed_at_utc, created_at_utc DESC);
CREATE INDEX IF NOT EXISTS idx_items_dedup
    ON items(dedup_hmac) WHERE dedup_hmac IS NOT NULL AND deleted_at_utc IS NULL;
CREATE INDEX IF NOT EXISTS idx_items_purge
    ON items(purge_after_utc) WHERE purge_after_utc IS NOT NULL AND deleted_at_utc IS NULL;
CREATE INDEX IF NOT EXISTS idx_items_collection
    ON items(collection_id, deleted_at_utc);

CREATE TABLE IF NOT EXISTS sync_outbox (
    outbox_seq        INTEGER PRIMARY KEY AUTOINCREMENT,
    entity_type       TEXT NOT NULL,
    entity_id         TEXT NOT NULL,
    op                TEXT NOT NULL,
    hlc_rev           TEXT NOT NULL,
    queued_at_utc     TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS devices (
    device_id         TEXT PRIMARY KEY,
    device_name       TEXT NOT NULL,
    platform          TEXT NOT NULL,
    ed25519_pub       BLOB NOT NULL,
    created_at_utc    TEXT NOT NULL,
    last_seen_utc     TEXT NOT NULL,
    revoked_at_utc    TEXT,
    is_current        INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS local_settings_kv (
    key               TEXT PRIMARY KEY,
    value_blob        BLOB NOT NULL
);

CREATE TABLE IF NOT EXISTS sync_state_kv (
    key               TEXT PRIMARY KEY,
    value             TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS path_sig (
    path              TEXT PRIMARY KEY,
    mtime             REAL NOT NULL,
    size              INTEGER NOT NULL,
    hash              TEXT
);
"""

_THUMBS_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS thumbnails (
    item_id           TEXT PRIMARY KEY,
    key_epoch         INTEGER NOT NULL DEFAULT 1,
    enc_thumb         BLOB NOT NULL,
    updated_at_utc    TEXT NOT NULL
);
"""


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _normalize_utc_str(ts: Optional[str]) -> str:
    if not ts:
        return _utc_now_iso()
    s = ts.strip()
    if s.endswith("Z"):
        return s
    try:
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        else:
            dt = dt.astimezone(timezone.utc)
        return dt.isoformat(timespec="milliseconds").replace("+00:00", "Z")
    except ValueError:
        return s


# ---------------------------------------------------------------------------
# SQLite Hardening & Version Guard
# ---------------------------------------------------------------------------
def assert_safe_sqlite_version() -> None:
    """Reject SQLite 3.51.0..3.51.2 due to the WAL-reset corruption bug."""
    ver = tuple(sqlite3.sqlite_version_info[:3])
    if (3, 51, 0) <= ver <= (3, 51, 2):
        raise RuntimeError(
            f"Unsafe SQLite version {sqlite3.sqlite_version} detected (3.51.0-3.51.2 WAL-reset bug)"
        )


def _open_hardened_sqlite(path: str) -> sqlite3.Connection:
    assert_safe_sqlite_version()
    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    is_new = not os.path.exists(path)
    conn = sqlite3.connect(path, check_same_thread=False, timeout=5.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode = WAL;")
    conn.execute("PRAGMA synchronous = NORMAL;")
    conn.execute("PRAGMA busy_timeout = 5000;")
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA trusted_schema = OFF;")
    conn.execute("PRAGMA temp_store = MEMORY;")
    conn.execute("PRAGMA secure_delete = ON;")
    if is_new:
        restrict_path_to_current_user(path)
    return conn


# ---------------------------------------------------------------------------
# Hybrid Logical Clock (Monotonic Revision Ordering)
# ---------------------------------------------------------------------------
class HybridClock:
    """Thread-safe Hybrid Logical Clock formatted as `<13-digit-ms>-<4-hex-counter>-<8-char-node>`."""

    def __init__(self, node_id: str = "local") -> None:
        cleaned = re.sub(r"[^0-9a-zA-Z]", "", node_id or "local").lower()
        self._node = (cleaned or "local000")[:8].ljust(8, "0")
        self._lock = threading.Lock()
        self._last_ms = 0
        self._counter = 0

    @property
    def node_id(self) -> str:
        return self._node

    @staticmethod
    def _parse(hlc_str: str) -> tuple[int, int, str]:
        parts = (hlc_str or "").strip().split("-")
        if len(parts) != 3 or len(parts[0]) != 13 or len(parts[1]) != 4 or len(parts[2]) != 8:
            raise ValueError(f"Invalid HLC string: {hlc_str!r}")
        return int(parts[0], 10), int(parts[1], 16), parts[2]

    def next(self) -> str:
        with self._lock:
            phys_ms = int(time.time() * 1000)
            if phys_ms > self._last_ms:
                self._last_ms = phys_ms
                self._counter = 0
            else:
                self._counter += 1
                if self._counter > 0xFFFF:
                    self._last_ms += 1
                    self._counter = 0
            return f"{self._last_ms:013d}-{self._counter:04x}-{self._node}"

    def receive(self, remote: str) -> str:
        rem_ms, rem_cnt, _ = self._parse(remote)
        with self._lock:
            phys_ms = int(time.time() * 1000)
            max_ms = max(phys_ms, self._last_ms, rem_ms)
            if max_ms == self._last_ms == rem_ms:
                self._counter = max(self._counter, rem_cnt) + 1
            elif max_ms == self._last_ms:
                self._counter += 1
            elif max_ms == rem_ms:
                self._counter = rem_cnt + 1
            else:
                self._counter = 0

            if self._counter > 0xFFFF:
                max_ms += 1
                self._counter = 0
            self._last_ms = max_ms
            return f"{self._last_ms:013d}-{self._counter:04x}-{self._node}"


# ---------------------------------------------------------------------------
# WebP Thumbnail Helper
# ---------------------------------------------------------------------------
def make_webp_thumbnail(image_bytes: bytes, max_px: int = 320, quality: int = 80) -> tuple[bytes, int, int]:
    """Decode `image_bytes`, compute `(orig_w, orig_h)`, and encode a Lanczos WebP thumbnail."""
    from PIL import Image, ImageOps

    with Image.open(BytesIO(image_bytes)) as src:
        img = ImageOps.exif_transpose(src)
        orig_w, orig_h = img.size
        has_alpha = img.mode in ("RGBA", "LA") or (img.mode == "P" and "transparency" in img.info)
        work = img.convert("RGBA" if has_alpha else "RGB")
        work.thumbnail((max_px, max_px), Image.Resampling.LANCZOS)
        out = BytesIO()
        work.save(out, format="WEBP", quality=quality, method=4)
        return out.getvalue(), int(orig_w), int(orig_h)


# ---------------------------------------------------------------------------
# VaultDatabase (vault.db + thumbs.db)
# ---------------------------------------------------------------------------
class VaultDatabase:
    """Thread-safe manager for `vault.db`, `thumbs.db`, and external `.kenc` blobs."""

    def __init__(self, paths: KopiedPaths, node_id: str = "local") -> None:
        self.paths = paths
        self.paths.ensure_base_dirs(restrict_acl=True)
        self.clock = HybridClock(node_id=node_id)
        self._lock = threading.RLock()
        self._conn = _open_hardened_sqlite(self.paths.vault_db_path)
        self._thumbs_conn = _open_hardened_sqlite(self.paths.thumbs_db_path)
        self._init_schemas()

    def _init_schemas(self) -> None:
        with self._lock:
            self._conn.executescript(_VAULT_SCHEMA_SQL)
            # Re-apply connection pragmas after executescript commit boundary
            self._conn.execute("PRAGMA foreign_keys = ON;")
            self._conn.execute("PRAGMA trusted_schema = OFF;")
            self._conn.execute("PRAGMA secure_delete = ON;")
            self._conn.commit()

            self._thumbs_conn.executescript(_THUMBS_SCHEMA_SQL)
            self._thumbs_conn.execute("PRAGMA trusted_schema = OFF;")
            self._thumbs_conn.execute("PRAGMA secure_delete = ON;")
            self._thumbs_conn.commit()

    def close(self) -> None:
        with self._lock:
            for c in (self._thumbs_conn, self._conn):
                if c is not None:
                    try:
                        c.close()
                    except Exception:
                        pass
            self._thumbs_conn = None  # type: ignore[assignment]
            self._conn = None  # type: ignore[assignment]

    def __enter__(self) -> "VaultDatabase":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def _queue_outbox(self, entity_type: str, entity_id: str, op: str, hlc_rev: str, queued_at: str) -> None:
        self._conn.execute(
            """
            INSERT INTO sync_outbox (entity_type, entity_id, op, hlc_rev, queued_at_utc)
            VALUES (?, ?, ?, ?, ?)
            """,
            (entity_type, entity_id, op, hlc_rev, queued_at),
        )

    # ------------------------------------------------------------------
    # Item Insertion & Queries
    # ------------------------------------------------------------------
    def insert_sealed_item(
        self,
        sealed: dict,
        created_at_utc: Optional[str] = None,
        purge_after_utc: Optional[str] = None,
        collection_id: Optional[str] = None,
        dedup_hmac: Optional[str] = None,
        enc_user_meta: Optional[bytes] = None,
    ) -> str:
        item_id = validate_entity_id(sealed["item_id"])
        origin_device_id = validate_entity_id(sealed["origin_device_id"])
        clean_col_id = validate_entity_id(collection_id) if collection_id else None
        kind = int(sealed["kind"])
        key_epoch = int(sealed.get("key_epoch", 1))
        enc_dek = bytes(sealed["enc_dek"])
        enc_capture_meta = bytes(sealed["enc_capture_meta"])
        enc_payload = bytes(sealed["enc_payload"]) if sealed.get("enc_payload") is not None else None
        ext_blob = bytes(sealed["ext_blob"]) if sealed.get("ext_blob") is not None else None
        enc_thumb = bytes(sealed["enc_thumb"]) if sealed.get("enc_thumb") is not None else None

        if ext_blob is not None:
            bpath = self.paths.blob_path(item_id)
            atomic_write_bytes(bpath, ext_blob, restrict_acl=False)
            has_ext_blob = 1
            cipher_sha256 = hashlib.sha256(ext_blob).hexdigest()
            cipher_size = len(ext_blob)
        else:
            has_ext_blob = 0
            cipher_sha256 = None
            cipher_size = len(enc_payload) if enc_payload is not None else 0

        now_iso = _utc_now_iso()
        created_iso = _normalize_utc_str(created_at_utc) if created_at_utc else now_iso
        purge_iso = _normalize_utc_str(purge_after_utc) if purge_after_utc else None

        with self._lock:
            hlc = self.clock.next()
            self._conn.execute(
                """
                INSERT INTO items (
                    item_id, origin_device_id, collection_id, kind, key_epoch,
                    enc_dek, enc_payload, has_ext_blob, enc_capture_meta, enc_user_meta,
                    dedup_hmac, cipher_sha256, cipher_size, created_at_utc, purge_after_utc,
                    trashed_at_utc, deleted_at_utc, hlc_rev, origin_sig
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, ?, ?)
                """,
                (
                    item_id,
                    origin_device_id,
                    clean_col_id,
                    kind,
                    key_epoch,
                    enc_dek,
                    enc_payload,
                    has_ext_blob,
                    enc_capture_meta,
                    enc_user_meta,
                    dedup_hmac,
                    cipher_sha256,
                    cipher_size,
                    created_iso,
                    purge_iso,
                    hlc,
                    sealed.get("origin_sig"),
                ),
            )
            self._queue_outbox("item", item_id, "upsert", hlc, now_iso)
            self._conn.commit()

            if enc_thumb is not None:
                self._thumbs_conn.execute(
                    """
                    INSERT OR REPLACE INTO thumbnails (item_id, key_epoch, enc_thumb, updated_at_utc)
                    VALUES (?, ?, ?, ?)
                    """,
                    (item_id, key_epoch, enc_thumb, now_iso),
                )
                self._thumbs_conn.commit()

        return item_id

    def purge_expired_items(self, now_utc: Optional[str] = None) -> int:
        """Shred items whose `purge_after_utc <= now_utc` without requiring any session keys."""
        cutoff = _normalize_utc_str(now_utc) if now_utc else _utc_now_iso()
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT item_id FROM items
                WHERE purge_after_utc IS NOT NULL
                  AND purge_after_utc <= ?
                  AND deleted_at_utc IS NULL
                """,
                (cutoff,),
            ).fetchall()
            expired_ids = [r["item_id"] for r in rows]
            if not expired_ids:
                return 0
            return self.shred_items(expired_ids)

    def backfill_dedup_hmacs(self, session: UnlockedVaultSession, limit: int = 500) -> int:
        """Lazily compute `dedup_hmac` for active items captured while the vault was locked."""
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT * FROM items
                WHERE deleted_at_utc IS NULL AND dedup_hmac IS NULL
                ORDER BY created_at_utc ASC
                LIMIT ?
                """,
                (int(limit),),
            ).fetchall()

        updated = 0
        for row in rows:
            row_dict = dict(row)
            pt = bytearray(session.decrypt_item_payload(row_dict, self.paths))
            try:
                digest = session.compute_dedup_hmac(bytes(pt))
            finally:
                _wipe_bytearray(pt)
            with self._lock:
                cur = self._conn.execute(
                    "UPDATE items SET dedup_hmac = ? WHERE item_id = ? AND deleted_at_utc IS NULL",
                    (digest, row_dict["item_id"]),
                )
                self._conn.commit()
                if cur.rowcount:
                    updated += 1
        return updated

    def list_items(
        self,
        include_trashed: bool = False,
        only_trashed: bool = False,
        collection_id: Optional[str] = None,
        kind: Optional[int] = None,
        limit: int = 10000,
    ) -> list[dict]:
        clauses = ["deleted_at_utc IS NULL"]
        params: list[Any] = []

        if only_trashed:
            clauses.append("trashed_at_utc IS NOT NULL")
        elif not include_trashed:
            clauses.append("trashed_at_utc IS NULL")

        if collection_id is not None:
            clauses.append("collection_id = ?")
            params.append(validate_entity_id(collection_id))

        if kind is not None:
            clauses.append("kind = ?")
            params.append(int(kind))

        params.append(int(limit))
        sql = f"""
            SELECT * FROM items
            WHERE {' AND '.join(clauses)}
            ORDER BY created_at_utc DESC, item_id DESC
            LIMIT ?
        """
        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
        return [dict(r) for r in rows]

    def get_item(self, item_id: str) -> Optional[dict]:
        clean_id = validate_entity_id(item_id)
        with self._lock:
            row = self._conn.execute("SELECT * FROM items WHERE item_id = ?", (clean_id,)).fetchone()
        return dict(row) if row is not None else None

    def get_thumbnail_blob(self, item_id: str) -> Optional[dict]:
        clean_id = validate_entity_id(item_id)
        with self._lock:
            row = self._thumbs_conn.execute(
                "SELECT item_id, key_epoch, enc_thumb, updated_at_utc FROM thumbnails WHERE item_id = ?",
                (clean_id,),
            ).fetchone()
        return dict(row) if row is not None else None

    def update_item_user_meta(
        self,
        session: UnlockedVaultSession,
        item_id: str,
        user_meta: dict,
        collection_id: Any = _UNSET,
    ) -> None:
        clean_id = validate_entity_id(item_id)
        with self._lock:
            row = self._conn.execute(
                "SELECT key_epoch, collection_id, deleted_at_utc FROM items WHERE item_id = ?",
                (clean_id,),
            ).fetchone()
            if row is None or row["deleted_at_utc"] is not None:
                raise KeyError(f"Active item not found: {clean_id}")

            enc_meta = session.encrypt_user_meta(clean_id, int(row["key_epoch"]), user_meta)
            if collection_id is _UNSET:
                new_col = row["collection_id"]
            elif collection_id is None:
                new_col = None
            else:
                new_col = validate_entity_id(collection_id)

            now_iso = _utc_now_iso()
            hlc = self.clock.next()
            self._conn.execute(
                """
                UPDATE items
                SET enc_user_meta = ?, collection_id = ?, hlc_rev = ?
                WHERE item_id = ?
                """,
                (enc_meta, new_col, hlc, clean_id),
            )
            self._queue_outbox("item", clean_id, "upsert", hlc, now_iso)
            self._conn.commit()

    # ------------------------------------------------------------------
    # Collections CRUD
    # ------------------------------------------------------------------
    def create_collection(
        self,
        session: UnlockedVaultSession,
        name: str,
        color: str = "#60a5fa",
        icon: str = "folder",
        sort_order: int = 0,
    ) -> str:
        if not name or not name.strip():
            raise ValueError("Collection name cannot be empty")
        col_id = uuid7()
        meta = {
            "name": name.strip(),
            "color": color,
            "icon": icon,
            "sort_order": int(sort_order),
        }
        enc_dek, enc_meta = session.seal_collection(col_id, meta)
        now_iso = _utc_now_iso()
        with self._lock:
            hlc = self.clock.next()
            self._conn.execute(
                """
                INSERT INTO collections (
                    collection_id, key_epoch, enc_dek, enc_user_meta,
                    created_at_utc, hlc_rev, deleted_at_utc, origin_device_id, origin_sig
                ) VALUES (?, ?, ?, ?, ?, ?, NULL, ?, NULL)
                """,
                (col_id, session.key_epoch, enc_dek, enc_meta, now_iso, hlc, session.device_id),
            )
            self._queue_outbox("collection", col_id, "upsert", hlc, now_iso)
            self._conn.commit()
        return col_id

    def list_collections(self, session: UnlockedVaultSession) -> list[dict]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM collections WHERE deleted_at_utc IS NULL ORDER BY created_at_utc ASC"
            ).fetchall()
        result: list[dict] = []
        for row in rows:
            rdict = dict(row)
            meta = session.decrypt_collection_meta(rdict)
            result.append(
                {
                    "collection_id": rdict["collection_id"],
                    "name": meta.get("name", ""),
                    "color": meta.get("color", "#60a5fa"),
                    "icon": meta.get("icon", "folder"),
                    "sort_order": int(meta.get("sort_order", 0)),
                    "created_at_utc": rdict["created_at_utc"],
                    "hlc_rev": rdict["hlc_rev"],
                }
            )
        result.sort(key=lambda c: (c["sort_order"], c["name"].lower()))
        return result

    def rename_or_update_collection(
        self,
        session: UnlockedVaultSession,
        collection_id: str,
        name: Optional[str] = None,
        color: Optional[str] = None,
        icon: Optional[str] = None,
        sort_order: Optional[int] = None,
    ) -> None:
        col_id = validate_entity_id(collection_id)
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM collections WHERE collection_id = ? AND deleted_at_utc IS NULL",
                (col_id,),
            ).fetchone()
            if row is None:
                raise KeyError(f"Collection not found: {col_id}")
            rdict = dict(row)
            meta = session.decrypt_collection_meta(rdict)
            if name is not None:
                if not name.strip():
                    raise ValueError("Collection name cannot be empty")
                meta["name"] = name.strip()
            if color is not None:
                meta["color"] = color
            if icon is not None:
                meta["icon"] = icon
            if sort_order is not None:
                meta["sort_order"] = int(sort_order)

            enc_meta = session.reencrypt_collection_meta(
                col_id,
                int(rdict["key_epoch"]),
                bytes(rdict["enc_dek"]),
                meta,
            )
            now_iso = _utc_now_iso()
            hlc = self.clock.next()
            self._conn.execute(
                "UPDATE collections SET enc_user_meta = ?, hlc_rev = ? WHERE collection_id = ?",
                (enc_meta, hlc, col_id),
            )
            self._queue_outbox("collection", col_id, "upsert", hlc, now_iso)
            self._conn.commit()

    def delete_collection(self, collection_id: str) -> bool:
        col_id = validate_entity_id(collection_id)
        now_iso = _utc_now_iso()
        with self._lock:
            row = self._conn.execute(
                "SELECT collection_id FROM collections WHERE collection_id = ? AND deleted_at_utc IS NULL",
                (col_id,),
            ).fetchone()
            if row is None:
                return False
            hlc = self.clock.next()
            self._conn.execute(
                "UPDATE items SET collection_id = NULL WHERE collection_id = ?",
                (col_id,),
            )
            self._conn.execute(
                """
                UPDATE collections
                SET enc_dek = ?, enc_user_meta = ?, deleted_at_utc = ?, hlc_rev = ?
                WHERE collection_id = ?
                """,
                (b"", b"", now_iso, hlc, col_id),
            )
            self._queue_outbox("collection", col_id, "tombstone", hlc, now_iso)
            self._conn.commit()
        return True

    # ------------------------------------------------------------------
    # 30-Day Safety Trash & Permanent Shred
    # ------------------------------------------------------------------
    def trash_items(self, item_ids: list[str]) -> int:
        if not item_ids:
            return 0
        now_iso = _utc_now_iso()
        count = 0
        with self._lock:
            for raw_id in item_ids:
                clean_id = validate_entity_id(raw_id)
                hlc = self.clock.next()
                cur = self._conn.execute(
                    """
                    UPDATE items
                    SET trashed_at_utc = ?, hlc_rev = ?
                    WHERE item_id = ? AND deleted_at_utc IS NULL AND trashed_at_utc IS NULL
                    """,
                    (now_iso, hlc, clean_id),
                )
                if cur.rowcount:
                    self._queue_outbox("item", clean_id, "upsert", hlc, now_iso)
                    count += 1
            self._conn.commit()
        return count

    def restore_items(self, item_ids: list[str]) -> int:
        if not item_ids:
            return 0
        now_iso = _utc_now_iso()
        count = 0
        with self._lock:
            for raw_id in item_ids:
                clean_id = validate_entity_id(raw_id)
                hlc = self.clock.next()
                cur = self._conn.execute(
                    """
                    UPDATE items
                    SET trashed_at_utc = NULL, hlc_rev = ?
                    WHERE item_id = ? AND deleted_at_utc IS NULL AND trashed_at_utc IS NOT NULL
                    """,
                    (hlc, clean_id),
                )
                if cur.rowcount:
                    self._queue_outbox("item", clean_id, "upsert", hlc, now_iso)
                    count += 1
            self._conn.commit()
        return count

    def shred_items(self, item_ids: list[str]) -> int:
        if not item_ids:
            return 0
        now_iso = _utc_now_iso()
        shredded = 0
        with self._lock:
            for raw_id in item_ids:
                clean_id = validate_entity_id(raw_id)
                row = self._conn.execute(
                    "SELECT deleted_at_utc FROM items WHERE item_id = ?",
                    (clean_id,),
                ).fetchone()
                if row is None or row["deleted_at_utc"] is not None:
                    continue

                bpath = self.paths.blob_path(clean_id)
                if os.path.exists(bpath):
                    try:
                        os.remove(bpath)
                    except OSError:
                        pass

                self._thumbs_conn.execute("DELETE FROM thumbnails WHERE item_id = ?", (clean_id,))

                hlc = self.clock.next()
                self._conn.execute(
                    """
                    UPDATE items
                    SET enc_dek = ?,
                        enc_payload = NULL,
                        has_ext_blob = 0,
                        enc_capture_meta = ?,
                        enc_user_meta = NULL,
                        dedup_hmac = NULL,
                        cipher_sha256 = NULL,
                        cipher_size = 0,
                        trashed_at_utc = NULL,
                        deleted_at_utc = ?,
                        hlc_rev = ?
                    WHERE item_id = ?
                    """,
                    (b"", b"", now_iso, hlc, clean_id),
                )
                self._queue_outbox("item", clean_id, "tombstone", hlc, now_iso)
                shredded += 1

            self._thumbs_conn.commit()
            self._conn.commit()
        return shredded

    def purge_old_trash(self, max_age_days: int = 30, now_utc: Optional[str] = None) -> int:
        ref_dt = (
            datetime.fromisoformat(now_utc.replace("Z", "+00:00"))
            if now_utc
            else datetime.now(timezone.utc)
        )
        cutoff = (ref_dt - timedelta(days=max_age_days)).isoformat(timespec="milliseconds").replace("+00:00", "Z")
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT item_id FROM items
                WHERE trashed_at_utc IS NOT NULL
                  AND trashed_at_utc <= ?
                  AND deleted_at_utc IS NULL
                """,
                (cutoff,),
            ).fetchall()
            old_ids = [r["item_id"] for r in rows]
            if not old_ids:
                return 0
            return self.shred_items(old_ids)

    def list_outbox(self, after_seq: int = 0, limit: int = 1000) -> list[dict]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM sync_outbox WHERE outbox_seq > ? ORDER BY outbox_seq ASC LIMIT ?",
                (int(after_seq), int(limit)),
            ).fetchall()
        return [dict(r) for r in rows]

    # ------------------------------------------------------------------
    # Compaction & Orphan Cleanup
    # ------------------------------------------------------------------
    @staticmethod
    def _sqlite_family_bytes(db_path: str) -> int:
        total = 0
        for suffix in ("", "-wal", "-shm"):
            p = db_path + suffix
            if os.path.exists(p):
                try:
                    total += os.path.getsize(p)
                except OSError:
                    pass
        return total

    def compact_all(self) -> dict:
        """Checkpoint WAL, VACUUM `vault.db` and `thumbs.db`, and sweep orphan `.kenc` blobs."""
        with self._lock:
            vault_before = self._sqlite_family_bytes(self.paths.vault_db_path)
            thumbs_before = self._sqlite_family_bytes(self.paths.thumbs_db_path)

            active_rows = self._conn.execute(
                "SELECT item_id FROM items WHERE deleted_at_utc IS NULL AND has_ext_blob = 1"
            ).fetchall()
            expected_paths = {os.path.normcase(os.path.abspath(self.paths.blob_path(r["item_id"]))) for r in active_rows}

            orphan_count = 0
            orphan_bytes = 0
            if os.path.isdir(self.paths.blobs_dir):
                for root, _, files in os.walk(self.paths.blobs_dir):
                    for fn in files:
                        if not fn.lower().endswith(".kenc"):
                            continue
                        full = os.path.abspath(os.path.join(root, fn))
                        if os.path.normcase(full) not in expected_paths:
                            try:
                                sz = os.path.getsize(full)
                                os.remove(full)
                                orphan_count += 1
                                orphan_bytes += sz
                            except OSError:
                                pass

            self._conn.commit()
            self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
            self._conn.execute("VACUUM;")
            self._conn.commit()

            self._thumbs_conn.commit()
            self._thumbs_conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
            self._thumbs_conn.execute("VACUUM;")
            self._thumbs_conn.commit()

            vault_after = self._sqlite_family_bytes(self.paths.vault_db_path)
            thumbs_after = self._sqlite_family_bytes(self.paths.thumbs_db_path)

        db_saved = max(0, (vault_before + thumbs_before) - (vault_after + thumbs_after))
        return {
            "vault_bytes_before": vault_before,
            "vault_bytes_after": vault_after,
            "thumbs_bytes_before": thumbs_before,
            "thumbs_bytes_after": thumbs_after,
            "orphan_blobs_removed": orphan_count,
            "orphan_bytes_reclaimed": orphan_bytes,
            "bytes_reclaimed": db_saved + orphan_bytes,
        }

    # ------------------------------------------------------------------
    # Local Settings KV & Screenshot Path Signatures
    # ------------------------------------------------------------------
    def set_local_setting(self, key: str, value: bytes, dpapi_protect: bool = False) -> None:
        raw = bytes(value)
        if dpapi_protect:
            import win32crypt

            CRYPTPROTECT_UI_FORBIDDEN = 0x01
            raw = win32crypt.CryptProtectData(
                raw,
                f"Kopied Setting:{key}",
                _LOCAL_SETTING_ENTROPY,
                None,
                None,
                CRYPTPROTECT_UI_FORBIDDEN,
            )
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO local_settings_kv (key, value_blob) VALUES (?, ?)",
                (str(key), raw),
            )
            self._conn.commit()

    def get_local_setting(self, key: str, dpapi_unprotect: bool = False) -> Optional[bytes]:
        with self._lock:
            row = self._conn.execute(
                "SELECT value_blob FROM local_settings_kv WHERE key = ?",
                (str(key),),
            ).fetchone()
        if row is None:
            return None
        blob = bytes(row["value_blob"])
        if dpapi_unprotect:
            import win32crypt

            CRYPTPROTECT_UI_FORBIDDEN = 0x01
            _, blob = win32crypt.CryptUnprotectData(
                blob,
                _LOCAL_SETTING_ENTROPY,
                None,
                None,
                CRYPTPROTECT_UI_FORBIDDEN,
            )
        return blob

    def record_path_sig(
        self,
        path: str,
        mtime: float,
        size: int,
        content_hash: Optional[str] = None,
    ) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO path_sig (path, mtime, size, hash) VALUES (?, ?, ?, ?)",
                (str(path), float(mtime), int(size), content_hash),
            )
            self._conn.commit()

    def get_path_sig(self, path: str) -> Optional[dict]:
        with self._lock:
            row = self._conn.execute(
                "SELECT path, mtime, size, hash FROM path_sig WHERE path = ?",
                (str(path),),
            ).fetchone()
        if row is None:
            return None
        return {
            "path": row["path"],
            "mtime": float(row["mtime"]),
            "size": int(row["size"]),
            "hash": row["hash"],
        }

    # ------------------------------------------------------------------
    # Non-Destructive v3 -> v4.1 Migration
    # ------------------------------------------------------------------
    @staticmethod
    def _resolve_v3_media_path(v3_base_dir: str, recorded_path: str, kind_str: str) -> Optional[str]:
        if not recorded_path:
            return None
        if os.path.isfile(recorded_path):
            return recorded_path
        rel = recorded_path.lstrip("\\/")
        cand = os.path.join(v3_base_dir, rel)
        if os.path.isfile(cand):
            return cand
        base_name = os.path.basename(recorded_path)
        sub = "Screenshots" if kind_str == "screenshot" else os.path.join("Clipboard", "Images")
        cand2 = os.path.join(v3_base_dir, sub, base_name)
        if os.path.isfile(cand2):
            return cand2
        if not base_name.endswith(".kenc") and os.path.isfile(cand2 + ".kenc"):
            return cand2 + ".kenc"
        return None

    def migrate_from_v3(
        self,
        v3_base_dir: str,
        session: UnlockedVaultSession,
        sealer: CaptureSealHandle,
        v3_recovery_key: Optional[str] = None,
    ) -> dict:
        """Non-destructively migrate v3 `seen.sqlite3` + `.kenc` media into v4.1 in RAM."""
        v3_db_src = os.path.join(v3_base_dir, "index", "seen.sqlite3")
        if not os.path.isfile(v3_db_src):
            raise FileNotFoundError(f"v3 index database not found: {v3_db_src}")

        v3_priv = bytearray(unwrap_v3_private_key(v3_base_dir, v3_recovery_key=v3_recovery_key))
        migrated_text = 0
        migrated_media = 0
        skipped_duplicates = 0
        errors = 0

        try:
            # Ensure existing v4.1 rows have dedup_hmac populated so migration skips exact duplicates
            self.backfill_dedup_hmacs(session, limit=100000)
            with self._lock:
                existing_rows = self._conn.execute(
                    "SELECT dedup_hmac FROM items WHERE deleted_at_utc IS NULL AND dedup_hmac IS NOT NULL"
                ).fetchall()
            seen_hmacs: set[str] = {r["dedup_hmac"] for r in existing_rows if r["dedup_hmac"]}

            # Copy seen.sqlite3 (+ optional WAL/SHM) to a temp dir so v3_base_dir is 100% untouched
            with tempfile.TemporaryDirectory(prefix="kopied_v3_mig_") as tmp_dir:
                tmp_db = os.path.join(tmp_dir, "seen.sqlite3")
                shutil.copyfile(v3_db_src, tmp_db)
                for suffix in ("-wal", "-shm"):
                    if os.path.isfile(v3_db_src + suffix):
                        shutil.copyfile(v3_db_src + suffix, tmp_db + suffix)

                v3_conn = sqlite3.connect(tmp_db)
                v3_conn.row_factory = sqlite3.Row
                try:
                    tables = {
                        r[0]
                        for r in v3_conn.execute(
                            "SELECT name FROM sqlite_master WHERE type='table'"
                        ).fetchall()
                    }

                    if "clipboard_text_history" in tables:
                        cols = {
                            r[1]
                            for r in v3_conn.execute("PRAGMA table_info(clipboard_text_history)").fetchall()
                        }
                        has_enc = "content_enc" in cols
                        text_rows = v3_conn.execute(
                            "SELECT * FROM clipboard_text_history ORDER BY id ASC"
                        ).fetchall()
                        for trow in text_rows:
                            raw_pt: Optional[bytearray] = None
                            try:
                                if has_enc and trow["content_enc"]:
                                    raw_pt = bytearray(decrypt_v3_kenc(bytes(v3_priv), bytes(trow["content_enc"])))
                                elif trow["content"] and trow["content"] != "[ENCRYPTED]":
                                    raw_pt = bytearray(str(trow["content"]).encode("utf-8"))

                                if not raw_pt:
                                    continue

                                h = session.compute_dedup_hmac(bytes(raw_pt))
                                if h in seen_hmacs:
                                    skipped_duplicates += 1
                                    continue

                                ts_str = str(trow["timestamp"]) if trow["timestamp"] else None
                                sealed = sealer.seal_item(
                                    KIND_TEXT,
                                    bytes(raw_pt),
                                    {"migrated_from": "v3", "v3_timestamp": ts_str or ""},
                                )
                                self.insert_sealed_item(
                                    sealed,
                                    created_at_utc=ts_str,
                                    dedup_hmac=h,
                                )
                                seen_hmacs.add(h)
                                migrated_text += 1
                            except Exception:
                                errors += 1
                            finally:
                                if raw_pt is not None:
                                    _wipe_bytearray(raw_pt)

                    if "seen" in tables:
                        media_rows = v3_conn.execute(
                            "SELECT hash, kind, path, first_seen FROM seen WHERE kind IN ('image', 'screenshot') ORDER BY rowid ASC"
                        ).fetchall()
                        for mrow in media_rows:
                            raw_media: Optional[bytearray] = None
                            try:
                                kind_str = str(mrow["kind"])
                                mpath = self._resolve_v3_media_path(v3_base_dir, str(mrow["path"] or ""), kind_str)
                                if not mpath:
                                    errors += 1
                                    continue
                                with open(mpath, "rb") as mfh:
                                    blob = mfh.read()
                                if len(blob) >= 66 and blob[:4] == b"KENC" and blob[4] == 1:
                                    raw_media = bytearray(decrypt_v3_kenc(bytes(v3_priv), blob))
                                else:
                                    raw_media = bytearray(blob)

                                if not raw_media:
                                    continue

                                h = session.compute_dedup_hmac(bytes(raw_media))
                                if h in seen_hmacs:
                                    skipped_duplicates += 1
                                    continue

                                thumb_webp, orig_w, orig_h = make_webp_thumbnail(bytes(raw_media))
                                kind_code = KIND_SCREENSHOT if kind_str == "screenshot" else KIND_IMAGE
                                first_seen = str(mrow["first_seen"]) if mrow["first_seen"] else None
                                sealed = sealer.seal_item(
                                    kind_code,
                                    bytes(raw_media),
                                    {
                                        "migrated_from": "v3",
                                        "w": orig_w,
                                        "h": orig_h,
                                        "v3_first_seen": first_seen or "",
                                    },
                                    thumb_webp=thumb_webp,
                                )
                                self.insert_sealed_item(
                                    sealed,
                                    created_at_utc=first_seen,
                                    dedup_hmac=h,
                                )
                                seen_hmacs.add(h)
                                migrated_media += 1
                            except Exception:
                                errors += 1
                            finally:
                                if raw_media is not None:
                                    _wipe_bytearray(raw_media)
                finally:
                    v3_conn.close()
        finally:
            _wipe_bytearray(v3_priv)

        return {
            "migrated_text": migrated_text,
            "migrated_media": migrated_media,
            "migrated_total": migrated_text + migrated_media,
            "skipped_duplicates": skipped_duplicates,
            "errors": errors,
        }
