"""
Kopied Vault Migration Script (v3.0)
------------------------------------
Migrates an existing Kopied directory to full at-rest encryption:
  1. Verifies kopied.py is NOT running (kopied.lock not held)
  2. Snapshots index\\seen.sqlite3 to <backup-dir>
  3. Initializes vault keys + writes one-time RECOVERY_KEY.txt into <backup-dir>
  4. Encrypts all clipboard_text_history rows with round-trip SHA-256 verification
  5. Encrypts all Clipboard\\Images, Screenshots, and Clipboard\\Text files to .kenc
     with round-trip SHA-256 verification, registers untracked files, deduplicates
  6. Moves plaintext originals + clipboard_history.csv to ACL-restricted <backup-dir>
  7. Checkpoints + VACUUMs SQLite and verifies zero plaintext remains in <base-dir>
"""

from __future__ import annotations

import argparse
import hashlib
import os
import shutil
import sqlite3
import sys
from datetime import datetime

_BIN_DIR = os.path.dirname(os.path.abspath(__file__))
if _BIN_DIR not in sys.path:
    sys.path.insert(0, _BIN_DIR)

import kopied_vault


def _assert_service_not_locked(base_dir: str) -> None:
    lock_path = os.path.join(base_dir, "kopied.lock")
    if not os.path.exists(lock_path):
        return
    try:
        import msvcrt

        with open(lock_path, "r+", encoding="utf-8") as fh:
            fh.seek(0)
            msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
            fh.seek(0)
            msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
    except OSError as exc:
        raise RuntimeError(
            f"kopied.py appears to be running (lock held on {lock_path}). Stop the service first."
        ) from exc


def _ensure_text_columns(conn: sqlite3.Connection) -> None:
    cols = {
        row[1]
        for row in conn.execute("PRAGMA table_info(clipboard_text_history)").fetchall()
    }
    if "content_enc" not in cols:
        conn.execute("ALTER TABLE clipboard_text_history ADD COLUMN content_enc BLOB")
    if "char_count" not in cols:
        conn.execute("ALTER TABLE clipboard_text_history ADD COLUMN char_count INTEGER DEFAULT 0")
    if "is_encrypted" not in cols:
        conn.execute("ALTER TABLE clipboard_text_history ADD COLUMN is_encrypted INTEGER DEFAULT 0")
    conn.commit()


def _move_to_backup(src_path: str, base_dir: str, backup_dir: str) -> str:
    rel = os.path.relpath(src_path, base_dir)
    dest = os.path.join(backup_dir, rel)
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    if os.path.exists(dest):
        stem, ext = os.path.splitext(dest)
        dest = f"{stem}.dup_{int(datetime.now().timestamp())}{ext}"
    shutil.move(src_path, dest)
    return dest


def migrate(base_dir: str, backup_dir: str) -> dict:
    base_dir = os.path.abspath(base_dir)
    backup_dir = os.path.abspath(backup_dir)

    _assert_service_not_locked(base_dir)

    os.makedirs(backup_dir, exist_ok=True)
    kopied_vault.restrict_path_to_current_user(backup_dir)

    index_db = os.path.join(base_dir, "index", "seen.sqlite3")
    if not os.path.isfile(index_db):
        raise FileNotFoundError(f"Database not found: {index_db}")

    # Snapshot SQLite DB after WAL checkpoint
    conn = sqlite3.connect(index_db, timeout=30)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    conn.close()

    backup_db_dir = os.path.join(backup_dir, "index")
    os.makedirs(backup_db_dir, exist_ok=True)
    backup_db = os.path.join(backup_db_dir, "seen.sqlite3")
    shutil.copy2(index_db, backup_db)
    kopied_vault.restrict_path_to_current_user(backup_db)

    # Initialize vault + save one-time recovery key to backup folder
    recovery_out = os.path.join(backup_dir, "RECOVERY_KEY.txt")
    meta = kopied_vault.init_vault(base_dir, recovery_out_path=recovery_out)

    writer = kopied_vault.VaultWriter(base_dir)
    reader = kopied_vault.VaultReader.unlock_with_dpapi(base_dir)

    stats = {
        "vault_created": bool(meta.get("created")),
        "key_fingerprint": meta.get("key_fingerprint"),
        "text_migrated": 0,
        "media_migrated": 0,
        "media_dedup_skipped": 0,
        "untracked_registered": 0,
        "csv_moved": False,
        "backup_dir": backup_dir,
        "recovery_key_path": recovery_out if os.path.isfile(recovery_out) else None,
    }

    conn = sqlite3.connect(index_db, timeout=30)
    try:
        conn.execute("PRAGMA journal_mode=WAL")
        _ensure_text_columns(conn)

        # 1. Migrate clipboard_text_history rows
        rows = conn.execute(
            "SELECT id, timestamp, hash, content FROM clipboard_text_history "
            "WHERE COALESCE(is_encrypted, 0) = 0"
        ).fetchall()

        for row_id, ts, old_hash, content in rows:
            text = content or ""
            raw_bytes = text.encode("utf-8", errors="surrogatepass")
            orig_sha = hashlib.sha256(raw_bytes).hexdigest()
            new_h = writer.dedup_hash(raw_bytes)
            enc_blob = writer.encrypt_bytes(raw_bytes, kopied_vault.KIND_TEXT)

            # Round-trip verification before erasing plaintext
            dec_bytes = reader.decrypt_bytes(enc_blob, kopied_vault.KIND_TEXT)
            if hashlib.sha256(dec_bytes).hexdigest() != orig_sha:
                raise RuntimeError(f"Round-trip verification failed for text row id={row_id}")

            conn.execute(
                "UPDATE clipboard_text_history "
                "SET content = '', content_enc = ?, char_count = ?, is_encrypted = 1, hash = ?, synced_to_csv = 1 "
                "WHERE id = ?",
                (sqlite3.Binary(enc_blob), len(text), new_h, row_id),
            )

            existing_new = conn.execute(
                "SELECT 1 FROM seen WHERE hash = ? LIMIT 1", (new_h,)
            ).fetchone()
            if not existing_new:
                old_row = conn.execute(
                    "SELECT rowid FROM seen WHERE hash = ? LIMIT 1", (old_hash,)
                ).fetchone()
                if old_row:
                    conn.execute("UPDATE seen SET hash = ? WHERE rowid = ?", (new_h, old_row[0]))
                else:
                    conn.execute(
                        "INSERT INTO seen(hash, kind, path, first_seen) VALUES (?, 'text', 'vault', ?)",
                        (new_h, ts or datetime.now().isoformat(timespec="seconds")),
                    )
            stats["text_migrated"] += 1

        conn.commit()

        # 2. Migrate media & any legacy text files on disk
        media_targets = [
            (os.path.join(base_dir, "Clipboard", "Images"), "image", kopied_vault.KIND_IMAGE),
            (os.path.join(base_dir, "Screenshots"), "screenshot", kopied_vault.KIND_SCREENSHOT),
            (os.path.join(base_dir, "Clipboard", "Text"), "text", kopied_vault.KIND_TEXT),
        ]

        # Build lookup maps from current seen table
        seen_by_path: dict[str, int] = {}
        seen_by_hash: dict[str, int] = {}
        for rowid, h, p in conn.execute("SELECT rowid, hash, path FROM seen").fetchall():
            if p:
                seen_by_path[os.path.normcase(os.path.abspath(p))] = rowid
            if h:
                seen_by_hash[h] = rowid

        # Process tracked paths first so untracked duplicates never steal an existing rowid
        candidates: list[tuple[int, str, str, int]] = []
        for folder, kind_str, kind_code in media_targets:
            if not os.path.isdir(folder):
                continue
            for name in sorted(os.listdir(folder)):
                fp = os.path.join(folder, name)
                if not os.path.isfile(fp):
                    continue
                low = name.lower()
                if low.endswith(".kenc") or ".tmp." in low:
                    continue
                norm_fp = os.path.normcase(os.path.abspath(fp))
                priority = 0 if norm_fp in seen_by_path else 1
                candidates.append((priority, fp, kind_str, kind_code))

        candidates.sort(key=lambda item: (item[0], item[1].lower()))
        migrated_rowids: set[int] = set()

        for _, fp, kind_str, kind_code in candidates:
            with open(fp, "rb") as f:
                data = f.read()
            if kopied_vault.is_encrypted_blob(data):
                continue

            orig_sha = hashlib.sha256(data).hexdigest()
            new_h = writer.dedup_hash(data)
            kenc_path = fp + ".kenc"

            writer.encrypt_to_file(data, kenc_path, kind_code)
            dec_data = reader.decrypt_file(kenc_path, kind_code)
            if hashlib.sha256(dec_data).hexdigest() != orig_sha:
                raise RuntimeError(f"Round-trip verification failed for media file {fp}")

            norm_fp = os.path.normcase(os.path.abspath(fp))
            matched_rowid = seen_by_path.get(norm_fp)
            if matched_rowid is None:
                cand_rowid = seen_by_hash.get(orig_sha)
                if cand_rowid is not None and cand_rowid not in migrated_rowids:
                    matched_rowid = cand_rowid

            dup_row = conn.execute(
                "SELECT rowid, path FROM seen WHERE hash = ? LIMIT 1", (new_h,)
            ).fetchone()

            if dup_row and dup_row[0] != matched_rowid and dup_row[1] and os.path.isfile(dup_row[1]):
                # Identical content already stored at another .kenc file
                try:
                    os.remove(kenc_path)
                except OSError:
                    pass
                if matched_rowid is not None:
                    conn.execute("DELETE FROM seen WHERE rowid = ?", (matched_rowid,))
                _move_to_backup(fp, base_dir, backup_dir)
                stats["media_dedup_skipped"] += 1
                continue

            if matched_rowid is not None:
                conn.execute(
                    "UPDATE seen SET hash = ?, path = ? WHERE rowid = ?",
                    (new_h, kenc_path, matched_rowid),
                )
                migrated_rowids.add(matched_rowid)
            else:
                mtime_iso = datetime.fromtimestamp(os.path.getmtime(fp)).isoformat(timespec="seconds")
                cur = conn.execute(
                    "INSERT INTO seen(hash, kind, path, first_seen) VALUES (?, ?, ?, ?)",
                    (new_h, kind_str, kenc_path, mtime_iso),
                )
                if cur.lastrowid:
                    migrated_rowids.add(cur.lastrowid)
                stats["untracked_registered"] += 1

            _move_to_backup(fp, base_dir, backup_dir)
            stats["media_migrated"] += 1

        conn.commit()

        # Re-write path_sig hashes cleanly or clear stale SHA-256 hashes if needed? Keep path_sig (mtime+size only skips re-reading source).
        # 3. Move plaintext clipboard_history.csv to backup
        csv_path = os.path.join(base_dir, "clipboard_history.csv")
        if os.path.isfile(csv_path):
            _move_to_backup(csv_path, base_dir, backup_dir)
            stats["csv_moved"] = True

        # 4. Scrub free pages containing old plaintext from SQLite
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        conn.execute("VACUUM")
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")

        # 5. Post-migration invariants
        bad_rows = conn.execute(
            "SELECT count(*) FROM clipboard_text_history "
            "WHERE content != '' OR COALESCE(is_encrypted, 0) != 1 OR content_enc IS NULL"
        ).fetchone()[0]
        if bad_rows != 0:
            raise RuntimeError(f"Post-migration invariant failed: {bad_rows} unencrypted text rows remain")

        for folder, _, _ in media_targets:
            if not os.path.isdir(folder):
                continue
            for fn in os.listdir(folder):
                p = os.path.join(folder, fn)
                if os.path.isfile(p) and not fn.lower().endswith(".kenc"):
                    raise RuntimeError(f"Post-migration invariant failed: plaintext file remains at {p}")

        if os.path.exists(csv_path):
            raise RuntimeError(f"Post-migration invariant failed: {csv_path} still exists")
    finally:
        reader.close()
        conn.close()

    return stats


def main() -> int:
    parser = argparse.ArgumentParser(description="Migrate Kopied archive to vault encryption")
    parser.add_argument("--base-dir", default=kopied_vault.TARGET_BASE, help="Kopied root directory")
    parser.add_argument(
        "--backup-dir",
        default=r"C:\Kopied_plaintext_backup_2026-11-25",
        help="Temporary plaintext backup folder",
    )
    args = parser.parse_args()

    stats = migrate(args.base_dir, args.backup_dir)
    print(
        f"Migration complete: text_migrated={stats['text_migrated']} "
        f"media_migrated={stats['media_migrated']} "
        f"untracked_registered={stats['untracked_registered']} "
        f"dedup_skipped={stats['media_dedup_skipped']} "
        f"csv_moved={stats['csv_moved']} "
        f"backup_dir={stats['backup_dir']}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
