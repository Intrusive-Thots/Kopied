"""Health check: encrypted capture active, dedup works, no plaintext CSV, GUI locked (401)."""
from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
import time
import urllib.error
import urllib.request

_BIN_DIR = os.path.dirname(os.path.abspath(__file__))
if _BIN_DIR not in sys.path:
    sys.path.insert(0, _BIN_DIR)

import kopied_vault

BASE_DIR = r"C:\Kopied"
LOG = os.path.join(BASE_DIR, "kopied.log")
DB_PATH = os.path.join(BASE_DIR, "index", "seen.sqlite3")
CSV_PATH = os.path.join(BASE_DIR, "clipboard_history.csv")
GUI_URL = "http://localhost:8765"


def list_service() -> str:
    ps = (
        "Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | "
        "Where-Object { "
        "$_.Name -match 'python' -and $_.CommandLine -and "
        "$_.CommandLine -match '[\\\\/]bin[\\\\/]kopied\\.py' "
        "} | ForEach-Object { '{0} {1}' -f $_.ProcessId, $_.CommandLine }"
    )
    try:
        return subprocess.check_output(
            ["powershell", "-NoProfile", "-Command", ps],
            text=True,
            errors="ignore",
            timeout=15,
        ).strip()
    except (subprocess.SubprocessError, OSError, FileNotFoundError):
        return ""


def set_clip(text: str) -> None:
    import win32clipboard

    win32clipboard.OpenClipboard()
    try:
        win32clipboard.EmptyClipboard()
        win32clipboard.SetClipboardData(win32clipboard.CF_UNICODETEXT, text)
    finally:
        win32clipboard.CloseClipboard()


def check_gui_locked() -> tuple[bool, str]:
    try:
        with urllib.request.urlopen(f"{GUI_URL}/api/auth/status", timeout=5) as resp:
            status_obj = json.loads(resp.read().decode("utf-8"))
        if not status_obj.get("vault_ready"):
            return False, f"vault_ready=False ({status_obj})"
    except Exception as exc:
        return False, f"GET /api/auth/status failed: {exc}"

    try:
        urllib.request.urlopen(f"{GUI_URL}/api/items", timeout=5)
        return False, "GET /api/items succeeded without authentication (expected 401)"
    except urllib.error.HTTPError as exc:
        if exc.code != 401:
            return False, f"GET /api/items returned {exc.code} (expected 401)"
    except Exception as exc:
        return False, f"GET /api/items error: {exc}"

    return True, f"GUI locked check OK (hello_available={status_obj.get('hello_available')}, passkeys={status_obj.get('passkey_count')})"


def main() -> int:
    out = list_service()
    running = bool(out)
    print("--- process ---")
    print(out or "(none)")
    print("running:", running)

    print("--- log tail ---")
    if os.path.exists(LOG):
        with open(LOG, encoding="utf-8", errors="ignore") as f:
            print("".join(f.readlines()[-10:]), end="")

    if os.path.exists(CSV_PATH):
        print(f"VERIFY FAIL: plaintext CSV still exists at {CSV_PATH}")
        return 1
    print("VERIFY OK: no plaintext clipboard_history.csv on disk")

    gui_ok, gui_msg = check_gui_locked()
    print(gui_msg)
    if not gui_ok:
        return 1

    writer = kopied_vault.VaultWriter(BASE_DIR)
    marker = f"KOPIED_VERIFY_UNIQUE_{int(time.time())}"
    expected_hash = writer.dedup_text_hash(marker)

    conn = None
    inserted_id = None
    try:
        set_clip(marker)
        print("--- unique encrypted paste test ---")
        time.sleep(1.5)

        conn = sqlite3.connect(DB_PATH, timeout=10)
        row = conn.execute(
            "SELECT id, content, content_enc, is_encrypted FROM clipboard_text_history WHERE hash = ? ORDER BY id DESC LIMIT 1",
            (expected_hash,),
        ).fetchone()
        if not row:
            print("VERIFY FAIL: unique paste not found in encrypted SQLite history")
            return 1

        inserted_id, content_col, content_enc, is_enc = row
        if content_col != "" or int(is_enc or 0) != 1 or not content_enc:
            print(f"VERIFY FAIL: row id={inserted_id} is not stored as encrypted (is_enc={is_enc}, content_len={len(content_col or '')})")
            return 1
        blob = bytes(content_enc)
        if not kopied_vault.is_encrypted_blob(blob):
            print("VERIFY FAIL: content_enc missing KENC header")
            return 1

        reader = kopied_vault.VaultReader.unlock_with_dpapi(BASE_DIR)
        try:
            decrypted = reader.decrypt_bytes(blob, kopied_vault.KIND_TEXT).decode("utf-8", errors="replace")
        finally:
            reader.close()

        if decrypted != marker:
            print("VERIFY FAIL: decrypted text mismatch")
            return 1
        print("VERIFY OK: captured encrypted KENC blob and verified round-trip decryption")

        before = conn.execute("SELECT COUNT(*) FROM clipboard_text_history").fetchone()[0]
        set_clip(marker)
        time.sleep(1.5)
        after = conn.execute("SELECT COUNT(*) FROM clipboard_text_history").fetchone()[0]
        if after != before:
            print(f"VERIFY FAIL: duplicate paste created extra row ({before} -> {after})")
            return 1
        print("VERIFY OK dedup: duplicate paste did not create extra entry")
    except Exception as e:
        print("clipboard test error:", e)
        return 1
    finally:
        if conn is not None:
            if inserted_id is not None:
                try:
                    conn.execute("DELETE FROM clipboard_text_history WHERE id = ?", (inserted_id,))
                    conn.execute("DELETE FROM seen WHERE hash = ?", (expected_hash,))
                    conn.commit()
                except Exception:
                    pass
            conn.close()

    return 0 if running else 1


if __name__ == "__main__":
    sys.exit(main())
