"""
Kopied GUI Server v3.0
----------------------
Authenticated local HTTP server serving the encrypted Kopied Archive Web GUI.
- Zero plaintext access while locked (401 on all data/media/stats endpoints)
- Unlocks via Windows Hello / PIN, Windows Password, Passkey (WebAuthn), or Recovery Key
- Holds private key in memory ONLY while unlocked (15-min idle timeout + manual lock)
- Binds strictly to 127.0.0.1, enforces localhost Origin + CSRF header, no-store caching
"""

from __future__ import annotations

import csv
import io
import json
import mimetypes
import os
import secrets
import socket
import sqlite3
import sys
import threading
import time
import urllib.parse
import webbrowser
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Optional

_BIN_DIR = os.path.dirname(os.path.abspath(__file__))
if _BIN_DIR not in sys.path:
    sys.path.insert(0, _BIN_DIR)

import kopied_vault
import kopied_webauthn
import kopied_winauth

TARGET_BASE = r"C:\Kopied"
PORT = 8765
DEFAULT_LOCK_TIMEOUT_S = int(os.environ.get("KOPIED_LOCK_TIMEOUT_S", "900"))
MAX_FAIL_ATTEMPTS = 5
FAIL_WINDOW_S = 300.0
COOLDOWN_S = 30.0
SESSION_COOKIE_NAME = "kopied_session"


class KopiedAppState:
    def __init__(
        self,
        base_dir: str = TARGET_BASE,
        port: int = PORT,
        lock_timeout_s: int = DEFAULT_LOCK_TIMEOUT_S,
    ) -> None:
        self.base_dir = os.path.abspath(base_dir)
        self.index_db = os.path.join(self.base_dir, "index", "seen.sqlite3")
        self.gui_dir = os.path.join(self.base_dir, "gui")
        self.index_html = os.path.join(self.gui_dir, "index.html")
        self.images_dir = os.path.realpath(os.path.join(self.base_dir, "Clipboard", "Images"))
        self.screenshots_dir = os.path.realpath(os.path.join(self.base_dir, "Screenshots"))
        self.port = port
        self.lock_timeout_s = max(1, int(lock_timeout_s))

        vpaths = kopied_vault.vault_paths(self.base_dir)
        self.passkeys = kopied_webauthn.PasskeyManager(
            passkeys_path=vpaths["passkeys"],
            rp_id="localhost",
            expected_origin=f"http://localhost:{self.port}",
        )

        self._lock = threading.Lock()
        self._session_token: Optional[str] = None
        self._expires_at: float = 0.0
        self._vault_reader: Optional[kopied_vault.VaultReader] = None

        self._fail_timestamps: list[float] = []
        self._cooldown_until: float = 0.0

    def db_conn(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.index_db, timeout=10)
        conn.execute("PRAGMA journal_mode=WAL")
        return conn

    def _expire_if_needed_locked(self) -> None:
        if self._session_token is not None and time.monotonic() >= self._expires_at:
            self._clear_session_locked()

    def _clear_session_locked(self) -> None:
        if self._vault_reader is not None:
            try:
                self._vault_reader.close()
            except Exception:
                pass
            self._vault_reader = None
        self._session_token = None
        self._expires_at = 0.0

    def unlock_session(self, reader: kopied_vault.VaultReader) -> str:
        with self._lock:
            self._clear_session_locked()
            token = secrets.token_urlsafe(32)
            self._session_token = token
            self._vault_reader = reader
            self._expires_at = time.monotonic() + self.lock_timeout_s
            return token

    def lock_session(self) -> None:
        with self._lock:
            self._clear_session_locked()

    def get_reader(self, token: Optional[str]) -> Optional[kopied_vault.VaultReader]:
        if not token:
            return None
        with self._lock:
            self._expire_if_needed_locked()
            if (
                self._session_token is not None
                and self._vault_reader is not None
                and secrets.compare_digest(token, self._session_token)
            ):
                self._expires_at = time.monotonic() + self.lock_timeout_s
                return self._vault_reader
            return None

    def auth_status(self, token: Optional[str]) -> dict:
        with self._lock:
            self._expire_if_needed_locked()
            unlocked = (
                bool(token)
                and self._session_token is not None
                and self._vault_reader is not None
                and secrets.compare_digest(token, self._session_token)
            )
            remaining = max(0, int(self._expires_at - time.monotonic())) if unlocked else 0

        _, username = kopied_winauth.get_current_windows_user()
        return {
            "locked": not unlocked,
            "username": username,
            "hello_available": kopied_winauth.check_windows_hello_available(),
            "passkey_count": self.passkeys.count(),
            "remaining_seconds": remaining,
            "vault_ready": kopied_vault.vault_is_initialized(self.base_dir),
            "lock_timeout_seconds": self.lock_timeout_s,
        }

    def check_rate_limit(self) -> int:
        now = time.monotonic()
        with self._lock:
            if now < self._cooldown_until:
                return max(1, int(self._cooldown_until - now + 0.999))
            return 0

    def record_auth_failure(self) -> int:
        now = time.monotonic()
        with self._lock:
            self._fail_timestamps = [t for t in self._fail_timestamps if now - t < FAIL_WINDOW_S]
            self._fail_timestamps.append(now)
            if len(self._fail_timestamps) >= MAX_FAIL_ATTEMPTS:
                self._cooldown_until = now + COOLDOWN_S
                self._fail_timestamps.clear()
                return int(COOLDOWN_S)
            return 0

    def reset_rate_limit(self) -> None:
        with self._lock:
            self._fail_timestamps.clear()
            self._cooldown_until = 0.0


def _decrypt_text_row(reader: kopied_vault.VaultReader, content_raw, content_enc, is_enc: int) -> str:
    if is_enc and content_enc:
        pt = reader.decrypt_bytes(bytes(content_enc), kopied_vault.KIND_TEXT)
        return pt.decode("utf-8", errors="replace")
    return content_raw or ""


def get_all_items(app: KopiedAppState, reader: kopied_vault.VaultReader) -> list[dict]:
    items: list[dict] = []
    if not os.path.exists(app.index_db):
        return items

    try:
        conn = app.db_conn()
        cursor = conn.cursor()

        try:
            cols = {r[1] for r in cursor.execute("PRAGMA table_info(clipboard_text_history)").fetchall()}
            has_enc = "content_enc" in cols and "is_encrypted" in cols
            if has_enc:
                rows = cursor.execute(
                    "SELECT id, timestamp, hash, content, content_enc, char_count, is_encrypted "
                    "FROM clipboard_text_history ORDER BY id DESC"
                ).fetchall()
            else:
                rows = [
                    (r[0], r[1], r[2], r[3], None, len(r[3] or ""), 0)
                    for r in cursor.execute(
                        "SELECT id, timestamp, hash, content FROM clipboard_text_history ORDER BY id DESC"
                    ).fetchall()
                ]

            for r in rows:
                db_id, ts, h, c_raw, c_enc, c_cnt, is_enc = r
                try:
                    full_text = _decrypt_text_row(reader, c_raw, c_enc, int(is_enc or 0))
                except Exception:
                    full_text = "[Decryption error]"
                char_count = c_cnt if (c_cnt and c_cnt > 0) else len(full_text)
                preview = full_text[:300] if len(full_text) > 300 else full_text
                items.append({
                    "id": f"text_{db_id}",
                    "db_id": db_id,
                    "kind": "text",
                    "timestamp": ts,
                    "hash": h,
                    "preview": preview,
                    "is_truncated": len(full_text) > 300,
                    "char_count": char_count,
                    "filename": "",
                })
        except sqlite3.Error:
            pass

        try:
            rows = cursor.execute(
                "SELECT rowid, hash, kind, path, first_seen FROM seen "
                "WHERE kind IN ('image', 'screenshot') ORDER BY rowid DESC"
            ).fetchall()
            for r in rows:
                p = r[3] or ""
                fname = os.path.basename(p) if p else ""
                if fname.lower().endswith(".kenc"):
                    fname = fname[:-5]
                raw_ts = r[4] or ""
                clean_ts = raw_ts.replace("T", "_").replace(":", "-")
                if len(clean_ts) > 19:
                    clean_ts = clean_ts[:19]
                items.append({
                    "id": f"{r[2]}_{r[0]}",
                    "db_id": r[0],
                    "kind": r[2],
                    "timestamp": clean_ts,
                    "hash": r[1],
                    "preview": "",
                    "is_truncated": False,
                    "char_count": 0,
                    "filename": fname,
                })
        except sqlite3.Error:
            pass

        conn.close()
    except Exception as e:
        print(f"Error reading database: {e}", file=sys.stderr)

    items.sort(key=lambda x: x["timestamp"] or "", reverse=True)
    return items


def get_text_detail(app: KopiedAppState, reader: kopied_vault.VaultReader, db_id: int) -> str:
    if not os.path.exists(app.index_db):
        return ""
    try:
        conn = app.db_conn()
        cols = {r[1] for r in conn.execute("PRAGMA table_info(clipboard_text_history)").fetchall()}
        if "content_enc" in cols and "is_encrypted" in cols:
            row = conn.execute(
                "SELECT content, content_enc, is_encrypted FROM clipboard_text_history WHERE id = ? LIMIT 1",
                (db_id,),
            ).fetchone()
            conn.close()
            if not row:
                return ""
            return _decrypt_text_row(reader, row[0], row[1], int(row[2] or 0))
        row = conn.execute(
            "SELECT content FROM clipboard_text_history WHERE id = ? LIMIT 1",
            (db_id,),
        ).fetchone()
        conn.close()
        return row[0] if row else ""
    except Exception:
        return ""


def get_stats(app: KopiedAppState) -> dict:
    stats = {
        "total": 0,
        "text_count": 0,
        "image_count": 0,
        "screenshot_count": 0,
        "disk_usage_mb": 0.0,
        "newest": "",
        "oldest": "",
    }
    if not os.path.exists(app.index_db):
        return stats

    try:
        conn = app.db_conn()
        row = conn.execute("SELECT count(*) FROM clipboard_text_history").fetchone()
        stats["text_count"] = row[0] if row else 0
        row = conn.execute("SELECT count(*) FROM seen WHERE kind='image'").fetchone()
        stats["image_count"] = row[0] if row else 0
        row = conn.execute("SELECT count(*) FROM seen WHERE kind='screenshot'").fetchone()
        stats["screenshot_count"] = row[0] if row else 0
        stats["total"] = stats["text_count"] + stats["image_count"] + stats["screenshot_count"]
        row = conn.execute("SELECT max(timestamp), min(timestamp) FROM clipboard_text_history").fetchone()
        if row and row[0]:
            stats["newest"] = row[0]
            stats["oldest"] = row[1]
        conn.close()

        total_bytes = 0
        for sub in ("Clipboard", "Screenshots", "index", "vault"):
            root_sub = os.path.join(app.base_dir, sub)
            if os.path.isdir(root_sub):
                for dirpath, _, filenames in os.walk(root_sub):
                    for fn in filenames:
                        try:
                            total_bytes += os.path.getsize(os.path.join(dirpath, fn))
                        except OSError:
                            pass
        stats["disk_usage_mb"] = round(total_bytes / (1024 * 1024), 1)
    except Exception as e:
        print(f"Error computing stats: {e}", file=sys.stderr)

    return stats


def get_media_bytes(app: KopiedAppState, reader: kopied_vault.VaultReader, item_id: str) -> Optional[tuple[bytes, str]]:
    if not (item_id.startswith("image_") or item_id.startswith("screenshot_")):
        return None
    kind, rowid_str = item_id.split("_", 1)
    if not rowid_str.isdigit():
        return None
    rowid = int(rowid_str)

    if not os.path.exists(app.index_db):
        return None

    conn = app.db_conn()
    try:
        row = conn.execute(
            "SELECT path FROM seen WHERE rowid = ? AND kind = ? LIMIT 1",
            (rowid, kind),
        ).fetchone()
    finally:
        conn.close()

    if not row or not row[0]:
        return None

    resolved = os.path.realpath(row[0])
    allowed_root = app.images_dir if kind == "image" else app.screenshots_dir
    try:
        if os.path.commonpath([resolved, allowed_root]) != allowed_root:
            return None
    except ValueError:
        return None

    if not os.path.isfile(resolved):
        return None

    with open(resolved, "rb") as f:
        raw = f.read()

    is_kenc = resolved.lower().endswith(".kenc")
    logical_name = resolved[:-5] if is_kenc else resolved
    mime, _ = mimetypes.guess_type(logical_name)
    if not mime:
        mime = "image/png"

    if is_kenc or kopied_vault.is_encrypted_blob(raw):
        expected = kopied_vault.KIND_IMAGE if kind == "image" else kopied_vault.KIND_SCREENSHOT
        data = reader.decrypt_bytes(raw, expected_kind=expected)
    else:
        data = raw

    return data, mime


def export_csv_bytes(app: KopiedAppState, reader: kopied_vault.VaultReader) -> bytes:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["Date and Time", "Length", "Content"])

    if os.path.exists(app.index_db):
        conn = app.db_conn()
        try:
            cols = {r[1] for r in conn.execute("PRAGMA table_info(clipboard_text_history)").fetchall()}
            if "content_enc" in cols and "is_encrypted" in cols:
                rows = conn.execute(
                    "SELECT timestamp, content, content_enc, is_encrypted "
                    "FROM clipboard_text_history ORDER BY id ASC"
                ).fetchall()
                for ts, c_raw, c_enc, is_enc in rows:
                    try:
                        text = _decrypt_text_row(reader, c_raw, c_enc, int(is_enc or 0))
                    except Exception:
                        text = "[Decryption error]"
                    writer.writerow([str(ts).replace("_", " "), len(text), text])
            else:
                rows = conn.execute(
                    "SELECT timestamp, content FROM clipboard_text_history ORDER BY id ASC"
                ).fetchall()
                for ts, c_raw in rows:
                    text = c_raw or ""
                    writer.writerow([str(ts).replace("_", " "), len(text), text])
        finally:
            conn.close()

    return buf.getvalue().encode("utf-8-sig")


def delete_item(app: KopiedAppState, item_id: str) -> bool:
    if not os.path.exists(app.index_db):
        return False

    try:
        conn = app.db_conn()
        if item_id.startswith("text_"):
            db_id_s = item_id[5:]
            if not db_id_s.isdigit():
                conn.close()
                return False
            db_id = int(db_id_s)
            cur = conn.execute("DELETE FROM clipboard_text_history WHERE id = ?", (db_id,))
            conn.commit()
            conn.close()
            return cur.rowcount > 0

        if item_id.startswith("image_") or item_id.startswith("screenshot_"):
            kind, rowid_str = item_id.split("_", 1)
            if not rowid_str.isdigit():
                conn.close()
                return False
            rowid = int(rowid_str)
            row = conn.execute(
                "SELECT path FROM seen WHERE rowid = ? AND kind = ?",
                (rowid, kind),
            ).fetchone()
            cur = conn.execute(
                "DELETE FROM seen WHERE rowid = ? AND kind = ?",
                (rowid, kind),
            )
            conn.commit()
            conn.close()
            if row and row[0] and os.path.isfile(row[0]):
                try:
                    os.remove(row[0])
                except OSError:
                    pass
            return cur.rowcount > 0

        conn.close()
    except Exception as e:
        print(f"Error deleting item {item_id}: {e}", file=sys.stderr)
    return False


class KopiedGUIHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    @property
    def app(self) -> KopiedAppState:
        return self.server.app  # type: ignore[attr-defined]

    def log_message(self, format, *args):
        pass

    def _allowed_hosts(self) -> set[str]:
        hosts = {f"localhost:{self.app.port}", f"127.0.0.1:{self.app.port}"}
        if self.app.port == 80:
            hosts.update({"localhost", "127.0.0.1"})
        return hosts

    def _validate_host(self) -> bool:
        host = (self.headers.get("Host") or "").strip().lower()
        if host not in self._allowed_hosts():
            self._send_json({"error": "Forbidden host"}, status=403)
            return False
        return True

    def _validate_mutating_headers(self) -> bool:
        expected_origin = f"http://localhost:{self.app.port}"
        origin = (self.headers.get("Origin") or "").strip()
        if origin != expected_origin:
            self._send_json({"error": "Invalid origin"}, status=403)
            return False
        if self.headers.get("X-Kopied-Request") != "1":
            self._send_json({"error": "Missing CSRF header"}, status=403)
            return False
        return True

    def _get_session_token(self) -> Optional[str]:
        raw_cookie = self.headers.get("Cookie")
        if not raw_cookie:
            return None
        cookie = SimpleCookie()
        try:
            cookie.load(raw_cookie)
        except Exception:
            return None
        morsel = cookie.get(SESSION_COOKIE_NAME)
        return morsel.value if morsel else None

    def _read_json_body(self) -> dict:
        try:
            length = int(self.headers.get("Content-Length") or "0")
        except ValueError:
            return {}
        if length <= 0 or length > 1_048_576:
            return {}
        raw = self.rfile.read(length)
        try:
            obj = json.loads(raw.decode("utf-8"))
            return obj if isinstance(obj, dict) else {}
        except Exception:
            return {}

    def _send_common_security_headers(self) -> None:
        self.send_header("Cache-Control", "no-store, no-cache, must-revalidate, private")
        self.send_header("Pragma", "no-cache")
        self.send_header("X-Content-Type-Options", "nosniff")

    def _send_json(self, data, status=200, extra_headers: Optional[list[tuple[str, str]]] = None):
        body = json.dumps(data).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self._send_common_security_headers()
        if extra_headers:
            for k, v in extra_headers:
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _send_bytes(
        self,
        content: bytes,
        mime: str,
        status: int = 200,
        extra_headers: Optional[list[tuple[str, str]]] = None,
    ):
        self.send_response(status)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(content)))
        self._send_common_security_headers()
        if extra_headers:
            for k, v in extra_headers:
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(content)

    def _send_file(self, filepath: str, mime: Optional[str] = None):
        if not os.path.exists(filepath) or not os.path.isfile(filepath):
            self._send_json({"error": "Not found"}, status=404)
            return
        if not mime:
            mime, _ = mimetypes.guess_type(filepath)
            if not mime:
                mime = "application/octet-stream"
        try:
            with open(filepath, "rb") as f:
                content = f.read()
            self._send_bytes(content, mime)
        except OSError as e:
            self._send_json({"error": f"Error reading file: {e}"}, status=500)

    def _require_reader(self) -> Optional[kopied_vault.VaultReader]:
        reader = self.app.get_reader(self._get_session_token())
        if reader is None:
            self._send_json({"error": "locked"}, status=401)
            return None
        return reader

    def _issue_session_response(self, reader: kopied_vault.VaultReader, extra: Optional[dict] = None):
        token = self.app.unlock_session(reader)
        payload = {"status": "unlocked"}
        if extra:
            payload.update(extra)
        cookie_val = f"{SESSION_COOKIE_NAME}={token}; HttpOnly; SameSite=Strict; Path=/"
        self._send_json(payload, status=200, extra_headers=[("Set-Cookie", cookie_val)])

    def do_OPTIONS(self):
        if not self._validate_host():
            return
        self.send_response(204)
        self.send_header("Content-Length", "0")
        self._send_common_security_headers()
        self.end_headers()

    def do_GET(self):
        if not self._validate_host():
            return

        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        host = (self.headers.get("Host") or "").strip().lower()

        if path in ("/", "/index.html"):
            if host.startswith("127.0.0.1"):
                target = f"http://localhost:{self.app.port}{self.path}"
                self.send_response(302)
                self.send_header("Location", target)
                self.send_header("Content-Length", "0")
                self._send_common_security_headers()
                self.end_headers()
                return
            self._send_file(self.app.index_html, "text/html; charset=utf-8")
            return

        if path == "/api/auth/status":
            self._send_json(self.app.auth_status(self._get_session_token()))
            return

        if path == "/api/auth/passkeys":
            if self._require_reader() is None:
                return
            self._send_json({"passkeys": self.app.passkeys.list_passkeys()})
            return

        if path == "/api/stats":
            if self._require_reader() is None:
                return
            self._send_json(get_stats(self.app))
            return

        if path == "/api/items":
            reader = self._require_reader()
            if reader is None:
                return
            self._send_json(get_all_items(self.app, reader))
            return

        if path == "/api/text_detail":
            reader = self._require_reader()
            if reader is None:
                return
            params = urllib.parse.parse_qs(parsed.query)
            item_id_str = params.get("id", [""])[0]
            if item_id_str.startswith("text_"):
                item_id_str = item_id_str[5:]
            content = ""
            if item_id_str.isdigit():
                content = get_text_detail(self.app, reader, int(item_id_str))
            self._send_json({"id": item_id_str, "content": content})
            return

        if path == "/api/media":
            reader = self._require_reader()
            if reader is None:
                return
            params = urllib.parse.parse_qs(parsed.query)
            item_id = params.get("id", [""])[0]
            res = get_media_bytes(self.app, reader, item_id)
            if res is None:
                self._send_json({"error": "Media not found"}, status=404)
                return
            data, mime = res
            self._send_bytes(data, mime)
            return

        if path == "/api/export/csv":
            reader = self._require_reader()
            if reader is None:
                return
            csv_bytes = export_csv_bytes(self.app, reader)
            self._send_bytes(
                csv_bytes,
                "text/csv; charset=utf-8",
                extra_headers=[
                    ("Content-Disposition", 'attachment; filename="kopied_clipboard_history.csv"')
                ],
            )
            return

        if path.startswith("/static/"):
            rel = path[len("/static/"):]
            safe_path = os.path.realpath(os.path.join(self.app.gui_dir, rel))
            gui_root = os.path.realpath(self.app.gui_dir)
            try:
                if os.path.commonpath([safe_path, gui_root]) == gui_root:
                    self._send_file(safe_path)
                    return
            except ValueError:
                pass

        self._send_json({"error": "Not Found"}, status=404)

    def do_POST(self):
        if not self._validate_host() or not self._validate_mutating_headers():
            return

        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        if path == "/api/auth/lock":
            self.app.lock_session()
            clear_cookie = f"{SESSION_COOKIE_NAME}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"
            self._send_json(
                {"locked": True},
                status=200,
                extra_headers=[("Set-Cookie", clear_cookie)],
            )
            return

        if path == "/api/auth/windows-hello":
            ok, msg = kopied_winauth.verify_windows_hello("Unlock Kopied Archive")
            if not ok:
                self._send_json({"error": msg}, status=401)
                return
            try:
                reader = kopied_vault.VaultReader.unlock_with_dpapi(self.app.base_dir)
            except Exception as exc:
                self._send_json({"error": f"Failed to unwrap DPAPI vault key: {exc}"}, status=500)
                return
            self._issue_session_response(reader, {"method": "windows_hello"})
            return

        if path == "/api/auth/windows-password":
            cooldown = self.app.check_rate_limit()
            if cooldown > 0:
                self._send_json(
                    {"error": f"Too many failed attempts. Try again in {cooldown}s."},
                    status=429,
                    extra_headers=[("Retry-After", str(cooldown))],
                )
                return
            body = self._read_json_body()
            password = body.get("password", "")
            ok, msg = kopied_winauth.verify_windows_password(password)
            if not ok:
                rem = self.app.record_auth_failure()
                if rem > 0:
                    self._send_json(
                        {"error": f"{msg} Rate limit reached ({rem}s cooldown)."},
                        status=429,
                        extra_headers=[("Retry-After", str(rem))],
                    )
                else:
                    self._send_json({"error": msg}, status=401)
                return
            self.app.reset_rate_limit()
            try:
                reader = kopied_vault.VaultReader.unlock_with_dpapi(self.app.base_dir)
            except Exception as exc:
                self._send_json({"error": f"Failed to unwrap DPAPI vault key: {exc}"}, status=500)
                return
            self._issue_session_response(reader, {"method": "windows_password"})
            return

        if path == "/api/auth/recovery-key":
            cooldown = self.app.check_rate_limit()
            if cooldown > 0:
                self._send_json(
                    {"error": f"Too many failed attempts. Try again in {cooldown}s."},
                    status=429,
                    extra_headers=[("Retry-After", str(cooldown))],
                )
                return
            body = self._read_json_body()
            rec_key = body.get("recovery_key", "")
            rewrap = bool(body.get("rewrap_dpapi", False))
            try:
                reader = kopied_vault.VaultReader.unlock_with_recovery_key(
                    self.app.base_dir,
                    rec_key,
                    rewrap_dpapi=rewrap,
                )
            except Exception:
                rem = self.app.record_auth_failure()
                if rem > 0:
                    self._send_json(
                        {"error": f"Invalid recovery key. Rate limit reached ({rem}s cooldown)."},
                        status=429,
                        extra_headers=[("Retry-After", str(rem))],
                    )
                else:
                    self._send_json({"error": "Invalid recovery key"}, status=401)
                return
            self.app.reset_rate_limit()
            self._issue_session_response(reader, {"method": "recovery_key"})
            return

        if path == "/api/auth/passkey/login/options":
            try:
                opts = self.app.passkeys.begin_authentication()
                self._send_json(opts)
            except ValueError as exc:
                self._send_json({"error": str(exc)}, status=400)
            return

        if path == "/api/auth/passkey/login/verify":
            body = self._read_json_body()
            try:
                info = self.app.passkeys.finish_authentication(body)
            except Exception as exc:
                self._send_json({"error": str(exc)}, status=401)
                return
            try:
                reader = kopied_vault.VaultReader.unlock_with_dpapi(self.app.base_dir)
            except Exception as exc:
                self._send_json({"error": f"Failed to unwrap DPAPI vault key: {exc}"}, status=500)
                return
            self._issue_session_response(reader, {"method": "passkey", "passkey": info})
            return

        if path == "/api/auth/passkey/register/options":
            if self._require_reader() is None:
                return
            body = self._read_json_body()
            _, username = kopied_winauth.get_current_windows_user()
            opts = self.app.passkeys.begin_registration(
                username or "user",
                label=str(body.get("label", "Passkey")),
            )
            self._send_json(opts)
            return

        if path == "/api/auth/passkey/register/verify":
            if self._require_reader() is None:
                return
            body = self._read_json_body()
            try:
                rec = self.app.passkeys.finish_registration(body)
                self._send_json({"status": "registered", "passkey": rec})
            except Exception as exc:
                self._send_json({"error": str(exc)}, status=400)
            return

        self._send_json({"error": "Not Found"}, status=404)

    def do_DELETE(self):
        if not self._validate_host() or not self._validate_mutating_headers():
            return
        if self._require_reader() is None:
            return

        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        if path.startswith("/api/auth/passkeys/"):
            cred_id = urllib.parse.unquote(path[len("/api/auth/passkeys/"):])
            if self.app.passkeys.delete_passkey(cred_id):
                self._send_json({"status": "deleted", "id": cred_id})
            else:
                self._send_json({"error": "Passkey not found"}, status=404)
            return

        if path.startswith("/api/items/"):
            item_id = urllib.parse.unquote(path[len("/api/items/"):])
            if delete_item(self.app, item_id):
                self._send_json({"status": "deleted", "id": item_id})
            else:
                self._send_json({"status": "error", "message": "Item not found"}, status=404)
            return

        self._send_json({"error": "Not Found"}, status=404)


def _port_is_listening(host: str, port: int) -> bool:
    try:
        with socket.create_connection((host, port), timeout=0.4):
            return True
    except OSError:
        return False


class KopiedHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def create_server(
    base_dir: str = TARGET_BASE,
    port: int = PORT,
    lock_timeout_s: int = DEFAULT_LOCK_TIMEOUT_S,
) -> ThreadingHTTPServer:
    httpd = KopiedHTTPServer(("127.0.0.1", port), KopiedGUIHandler)
    actual_port = httpd.server_address[1]
    httpd.app = KopiedAppState(  # type: ignore[attr-defined]
        base_dir=base_dir,
        port=actual_port,
        lock_timeout_s=lock_timeout_s,
    )
    return httpd


def run_server(open_browser: bool = True, port: int = PORT):
    url = f"http://localhost:{port}"
    if _port_is_listening("127.0.0.1", port):
        print(f"Kopied GUI Server already running at {url}")
        if open_browser:
            try:
                webbrowser.open(url)
            except Exception:
                pass
        return

    httpd = create_server(base_dir=TARGET_BASE, port=port)
    print(f"Kopied GUI Server v3.0 (Vault Protected) running at {url}")

    if open_browser:
        try:
            webbrowser.open(url)
        except Exception:
            pass

    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down Kopied GUI Server.")
    finally:
        httpd.app.lock_session()  # type: ignore[attr-defined]
        httpd.server_close()


if __name__ == "__main__":
    no_browser = "--no-browser" in sys.argv or "--test" in sys.argv
    run_server(open_browser=not no_browser)
