"""Kopied Desktop Edition (v4.1) — Write-Only Capture Daemon & Watchdog (`KopiedCapture.exe`).

Runs completely free of Qt/PySide6 (~15-20 MB RAM). Holds ONLY `CaptureSealHandle`
(`vault.pub` + `vault.meta.json`) — zero decryption, metadata, or HMAC keys.
"""

from __future__ import annotations

import argparse
import collections
import ctypes
import hashlib
import inspect
import json
import logging
import os
import signal
import subprocess
import sys
import threading
import time
from ctypes import wintypes
from datetime import datetime, timedelta, timezone
from io import BytesIO
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any, Callable, Optional

# Ensure `src/` is importable when executed directly as a script
if __package__ in (None, ""):
    _SRC_DIR = str(Path(__file__).resolve().parents[1])
    if _SRC_DIR not in sys.path:
        sys.path.insert(0, _SRC_DIR)

from kopied_core.db import VaultDatabase, make_webp_thumbnail
from kopied_core.ipc import CaptureIPCServer, send_ipc_command
from kopied_core.paths import KopiedPaths, atomic_write_bytes, current_user_sid_string
from kopied_core.vault import (
    KIND_IMAGE,
    KIND_SCREENSHOT,
    KIND_TEXT,
    CaptureSealHandle,
    vault_is_initialized,
)
from kopied_core.version import (
    CAPTURE_EXE_NAME,
    CAPTURE_MUTEX_NAME,
    CLIP_CAN_CLOUD,
    CLIP_CAN_HISTORY,
    CLIP_EXCL_MONITOR,
    CLIP_KOPIED_INTERNAL,
    __version__,
)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------
MAX_TEXT_CHARS = 5_000_000
MAX_PAUSE_SECONDS = 86_400
VACUUM_PAUSE_SECONDS = 3
LOG_MAX_BYTES = 2 * 1024 * 1024
LOG_BACKUP_COUNT = 1

ERROR_ALREADY_EXISTS = 183
ERROR_CLASS_ALREADY_EXISTS = 1410

CF_DIB = 8
CF_UNICODETEXT = 13
CF_HDROP = 15
CF_DIBV5 = 17

WM_DESTROY = 0x0002
WM_QUIT = 0x0012
WM_CLIPBOARDUPDATE = 0x031D

PM_REMOVE = 0x0001
QS_ALLINPUT = 0x04FF
INFINITE = 0xFFFFFFFF

PROCESS_TERMINATE = 0x0001
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000

_SCREENSHOT_EXTENSIONS = (".png", ".jpg", ".jpeg", ".webp", ".bmp")
_IMAGE_GRAB_FORMATS = (CF_DIB, CF_DIBV5)


def default_screenshot_dirs() -> list[str]:
    """Return standard Windows screenshot directories."""
    return [
        os.path.expandvars(
            r"%LOCALAPPDATA%\Packages\MicrosoftWindows.Client.Core_cw5n1h2txyewy\TempState\ScreenClip"
        ),
        os.path.expandvars(
            r"%LOCALAPPDATA%\Packages\Microsoft.ScreenSketch_8wekyb3d8bbwe\TempState"
        ),
        os.path.expandvars(r"%USERPROFILE%\Pictures\Screenshots"),
    ]


# ---------------------------------------------------------------------------
# Sanitized Operational Logging (Never logs clipboard content, paths, or keys)
# ---------------------------------------------------------------------------
class _SanitizedLogger:
    """Thread-safe rotating 2 MB operational logger with explicit close() for clean teardown."""

    def __init__(self, log_path: str) -> None:
        self.log_path = log_path
        parent = os.path.dirname(os.path.abspath(log_path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        self._logger = logging.getLogger(f"kopied_capture.{id(self)}")
        self._logger.setLevel(logging.INFO)
        self._logger.propagate = False
        self._handler = RotatingFileHandler(
            log_path,
            maxBytes=LOG_MAX_BYTES,
            backupCount=LOG_BACKUP_COUNT,
            encoding="utf-8",
            delay=True,
        )
        self._handler.setFormatter(
            logging.Formatter("[%(asctime)s] %(levelname)s %(message)s", "%Y-%m-%d %H:%M:%S")
        )
        self._logger.addHandler(self._handler)

    def info(self, msg: str, *args: Any) -> None:
        try:
            self._logger.info(msg, *args)
        except OSError:
            pass

    def warning(self, msg: str, *args: Any) -> None:
        try:
            self._logger.warning(msg, *args)
        except OSError:
            pass

    def error(self, msg: str, *args: Any) -> None:
        try:
            self._logger.error(msg, *args)
        except OSError:
            pass

    def close(self) -> None:
        for h in list(self._logger.handlers):
            try:
                self._logger.removeHandler(h)
                h.flush()
                h.close()
            except Exception:
                pass


# ---------------------------------------------------------------------------
# Session-Scoped Single Instance Mutex
# ---------------------------------------------------------------------------
def acquire_capture_mutex(mutex_name: str = CAPTURE_MUTEX_NAME) -> Optional[int]:
    """Acquire session-scoped Win32 mutex; return handle or None if already running."""
    if os.name != "nt":  # pragma: no cover
        return -1
    kernel32 = ctypes.windll.kernel32
    handle = kernel32.CreateMutexW(None, False, mutex_name)
    last_err = kernel32.GetLastError()
    if last_err == ERROR_ALREADY_EXISTS:
        if handle:
            kernel32.CloseHandle(handle)
        return None
    if not handle:
        return None
    return int(handle)


def release_capture_mutex(handle: Optional[int]) -> None:
    """Release and close a previously acquired Win32 mutex handle."""
    if os.name != "nt" or not handle or handle < 0:
        return
    try:
        ctypes.windll.kernel32.CloseHandle(wintypes.HANDLE(handle))
    except Exception:
        pass


# ---------------------------------------------------------------------------
# Clipboard Privacy Exclusions & Format Registration
# ---------------------------------------------------------------------------
def register_clipboard_formats() -> dict[str, int]:
    """Register/lookup privacy & image clipboard format IDs via RegisterClipboardFormatW."""
    names = (
        CLIP_EXCL_MONITOR,
        CLIP_KOPIED_INTERNAL,
        CLIP_CAN_HISTORY,
        CLIP_CAN_CLOUD,
        "PNG",
        "HTML Format",
    )
    ids: dict[str, int] = {}
    if os.name != "nt":  # pragma: no cover
        return ids
    user32 = ctypes.windll.user32
    user32.RegisterClipboardFormatW.argtypes = [wintypes.LPCWSTR]
    user32.RegisterClipboardFormatW.restype = wintypes.UINT
    for name in names:
        fmt_id = int(user32.RegisterClipboardFormatW(name))
        if fmt_id:
            ids[name] = fmt_id
    return ids


def should_skip_clipboard_formats(
    present_formats: set[int],
    format_Ids: dict[str, int],
    read_dword_fn: Callable[[int], Optional[int]],
) -> tuple[bool, str]:
    """Pure decision check for Windows clipboard privacy & internal-copy exclusion markers."""
    excl_id = format_Ids.get(CLIP_EXCL_MONITOR)
    if excl_id and excl_id in present_formats:
        return True, "excluded_monitor_processing"

    internal_id = format_Ids.get(CLIP_KOPIED_INTERNAL)
    if internal_id and internal_id in present_formats:
        return True, "kopied_internal_copy"

    hist_id = format_Ids.get(CLIP_CAN_HISTORY)
    if hist_id and hist_id in present_formats:
        if read_dword_fn(hist_id) == 0:
            return True, "excluded_clipboard_history"

    cloud_id = format_Ids.get(CLIP_CAN_CLOUD)
    if cloud_id and cloud_id in present_formats:
        if read_dword_fn(cloud_id) == 0:
            return True, "excluded_cloud_clipboard"

    return False, ""


# ---------------------------------------------------------------------------
# Early-Logon Clipboard Readiness & Process Helpers
# ---------------------------------------------------------------------------
def wait_for_interactive_clipboard(max_wait_s: float = 45.0) -> bool:
    """Retry OpenClipboard with exponential backoff (0.25s -> 2.0s) for AtLogOn races."""
    if os.name != "nt":  # pragma: no cover
        return True
    import win32clipboard

    deadline = time.monotonic() + max(0.0, float(max_wait_s))
    delay = 0.25
    while True:
        opened = False
        try:
            win32clipboard.OpenClipboard(None)
            opened = True
            return True
        except Exception:
            pass
        finally:
            if opened:
                try:
                    win32clipboard.CloseClipboard()
                except Exception:
                    pass

        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return False
        time.sleep(min(delay, remaining))
        delay = min(2.0, delay * 2.0)


def _get_foreground_app_name() -> str:
    """Best-effort executable basename of the foreground window (never logged)."""
    if os.name != "nt":  # pragma: no cover
        return ""
    user32 = ctypes.windll.user32
    kernel32 = ctypes.windll.kernel32
    hwnd = user32.GetForegroundWindow()
    if not hwnd:
        return ""
    pid = wintypes.DWORD(0)
    user32.GetWindowThreadProcessId(wintypes.HWND(hwnd), ctypes.byref(pid))
    if not pid.value:
        return ""
    h_proc = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid.value)
    if not h_proc:
        return ""
    try:
        buf = ctypes.create_unicode_buffer(512)
        size = wintypes.DWORD(len(buf))
        if kernel32.QueryFullProcessImageNameW(h_proc, 0, buf, ctypes.byref(size)):
            return os.path.basename(buf.value)
    except Exception:
        pass
    finally:
        kernel32.CloseHandle(h_proc)
    return ""


def _read_clipboard_dword(fmt_id: int) -> Optional[int]:
    import win32clipboard

    try:
        raw = win32clipboard.GetClipboardData(fmt_id)
    except Exception:
        return None
    if isinstance(raw, int):
        return raw
    if isinstance(raw, (bytes, bytearray)) and len(raw) >= 4:
        return int.from_bytes(raw[:4], "little")
    return None


def _enum_clipboard_formats() -> set[int]:
    import win32clipboard

    present: set[int] = set()
    fmt = 0
    while True:
        fmt = win32clipboard.EnumClipboardFormats(fmt)
        if not fmt:
            break
        present.add(int(fmt))
    return present


# ---------------------------------------------------------------------------
# Write-Only Capture Engine
# ---------------------------------------------------------------------------
class CaptureService:
    """Write-only clipboard + screenshot capture service with IPC, heartbeat, and TTL purge."""

    def __init__(
        self,
        paths: KopiedPaths,
        poll_interval_s: float = 2.5,
        screenshot_interval_s: float = 5.0,
        heartbeat_interval_s: float = 15.0,
        ttl_interval_s: float = 60.0,
        init_poll_interval_s: float = 3.0,
        screenshot_dirs: Optional[list[str]] = None,
    ) -> None:
        self.paths = paths
        self.paths.ensure_base_dirs(restrict_acl=True)
        self._poll_interval_s = float(poll_interval_s)
        self._screenshot_interval_s = float(screenshot_interval_s)
        self._heartbeat_interval_s = float(heartbeat_interval_s)
        self._ttl_interval_s = float(ttl_interval_s)
        self._init_poll_interval_s = float(init_poll_interval_s)
        self._screenshot_dirs = (
            list(screenshot_dirs) if screenshot_dirs is not None else default_screenshot_dirs()
        )

        self._log = _SanitizedLogger(self.paths.log_path)
        self._write_lock = threading.RLock()
        self._clipboard_lock = threading.Lock()
        self._recent_hashes: collections.deque[bytes] = collections.deque(maxlen=8)
        self._paused_until_monotonic: float = 0.0
        self._captured_count: int = 0
        self._state: str = "waiting_for_vault_init"

        self._db: Optional[VaultDatabase] = None
        self._sealer: Optional[CaptureSealHandle] = None
        self._format_ids: dict[str, int] = register_clipboard_formats()
        self._folder_mtimes: dict[str, float] = {}

        self._stop_event = threading.Event()
        self._ipc_server: Optional[CaptureIPCServer] = None
        self._hb_thread: Optional[threading.Thread] = None
        self._screen_thread: Optional[threading.Thread] = None
        self._clip_thread: Optional[threading.Thread] = None
        self._clip_stop_win_event: Optional[int] = None
        self._last_seq_num: int = -1

    # ------------------------------------------------------------------
    # State & Lazy Handles
    # ------------------------------------------------------------------
    def _ensure_db(self) -> VaultDatabase:
        with self._write_lock:
            if self._db is None:
                self._db = VaultDatabase(self.paths, node_id="capture")
            return self._db

    def _try_load_sealer(self) -> Optional[CaptureSealHandle]:
        with self._write_lock:
            if self._sealer is not None:
                return self._sealer
            if not vault_is_initialized(self.paths):
                self._state = "waiting_for_vault_init"
                return None
            try:
                self._sealer = CaptureSealHandle(self.paths)
                self._state = "running"
                self._log.info("Loaded CaptureSealHandle (write-only)")
                return self._sealer
            except Exception as exc:
                self._log.warning("Failed to load CaptureSealHandle: %s", exc.__class__.__name__)
                return None

    def is_paused(self) -> bool:
        with self._write_lock:
            return time.monotonic() < self._paused_until_monotonic

    def paused_remaining_s(self) -> int:
        with self._write_lock:
            rem = self._paused_until_monotonic - time.monotonic()
            return max(0, int(rem + 0.999)) if rem > 0 else 0

    def _current_state(self) -> str:
        with self._write_lock:
            if self._sealer is None and not vault_is_initialized(self.paths):
                return "waiting_for_vault_init"
            if time.monotonic() < self._paused_until_monotonic:
                return "paused"
            return "running" if self._sealer is not None else self._state

    @staticmethod
    def _ttl_to_utc_iso(ttl_seconds: Optional[int]) -> Optional[str]:
        if ttl_seconds is None:
            return None
        dt = datetime.now(timezone.utc) + timedelta(seconds=int(ttl_seconds))
        return dt.isoformat(timespec="milliseconds").replace("+00:00", "Z")

    # ------------------------------------------------------------------
    # Write-Only Capture Methods
    # ------------------------------------------------------------------
    def capture_text_payload(
        self,
        text: str,
        source_app: str = "",
        ttl_seconds: Optional[int] = None,
    ) -> Optional[str]:
        """Seal and persist UTF-8 clipboard text; returns item_id or None if skipped."""
        if not isinstance(text, str) or not text.strip():
            return None
        if len(text) > MAX_TEXT_CHARS:
            self._log.info("Skipped oversized text payload (chars=%d)", len(text))
            return None

        raw_bytes = text.encode("utf-8", errors="replace")
        digest = hashlib.sha256(raw_bytes).digest()

        with self._write_lock:
            if self.is_paused():
                return None
            sealer = self._try_load_sealer()
            if sealer is None:
                return None
            if digest in self._recent_hashes:
                return None

            db = self._ensure_db()
            sealed = sealer.seal_item(
                KIND_TEXT,
                raw_bytes,
                capture_meta={"chars": len(text), "app": str(source_app or "")},
            )
            purge_after = self._ttl_to_utc_iso(ttl_seconds)
            item_id = db.insert_sealed_item(sealed, purge_after_utc=purge_after)
            self._recent_hashes.append(digest)
            self._captured_count += 1
            self._log.info("Captured item kind=%d bytes=%d chars=%d", KIND_TEXT, len(raw_bytes), len(text))
            return item_id

    def capture_image_bytes(
        self,
        png_bytes: bytes,
        kind: int = KIND_IMAGE,
        source_app: str = "",
        ttl_seconds: Optional[int] = None,
    ) -> Optional[str]:
        """Generate 320px WebP thumbnail, seal image/screenshot, and persist."""
        if not isinstance(png_bytes, (bytes, bytearray)) or not png_bytes:
            return None
        raw = bytes(png_bytes)
        digest = hashlib.sha256(raw).digest()

        with self._write_lock:
            if self.is_paused():
                return None
            sealer = self._try_load_sealer()
            if sealer is None:
                return None
            if digest in self._recent_hashes:
                return None

            thumb_bytes, w, h = make_webp_thumbnail(raw)
            db = self._ensure_db()
            sealed = sealer.seal_item(
                int(kind),
                raw,
                capture_meta={"w": int(w), "h": int(h), "ext": ".png", "app": str(source_app or "")},
                thumb_webp=thumb_bytes,
            )
            purge_after = self._ttl_to_utc_iso(ttl_seconds)
            item_id = db.insert_sealed_item(sealed, purge_after_utc=purge_after)
            self._recent_hashes.append(digest)
            self._captured_count += 1
            self._log.info(
                "Captured item kind=%d bytes=%d thumb_bytes=%d",
                int(kind),
                len(raw),
                len(thumb_bytes),
            )
            return item_id

    # ------------------------------------------------------------------
    # Clipboard Reading (Privacy Exclusions + CF_HDROP Guard)
    # ------------------------------------------------------------------
    def capture_clipboard_once(self) -> Optional[str]:
        """Read current Windows clipboard honoring P0 privacy exclusions and CF_HDROP guard."""
        if os.name != "nt":  # pragma: no cover
            return None
        if self.is_paused() or self._try_load_sealer() is None:
            return None
        if not self._clipboard_lock.acquire(blocking=False):
            return None

        import win32clipboard

        text_val: Optional[str] = None
        png_bytes: Optional[bytes] = None
        need_imagegrab = False

        try:
            opened = False
            try:
                win32clipboard.OpenClipboard(None)
                opened = True
                present = _enum_clipboard_formats()
                skip, reason = should_skip_clipboard_formats(present, self._format_ids, _read_clipboard_dword)
                if skip:
                    self._log.info("Skipped clipboard update reason=%s", reason)
                    return None

                if CF_UNICODETEXT in present:
                    try:
                        val = win32clipboard.GetClipboardData(CF_UNICODETEXT)
                        if isinstance(val, str):
                            text_val = val
                    except Exception:
                        text_val = None

                png_fmt = self._format_ids.get("PNG")
                if png_fmt and png_fmt in present:
                    try:
                        raw = win32clipboard.GetClipboardData(png_fmt)
                        if isinstance(raw, (bytes, bytearray)) and raw:
                            png_bytes = bytes(raw)
                    except Exception:
                        png_bytes = None
                elif any(fmt in present for fmt in _IMAGE_GRAB_FORMATS):
                    # Never treat CF_HDROP (15) as an image or text item
                    need_imagegrab = True
            except Exception:
                return None
            finally:
                if opened:
                    try:
                        win32clipboard.CloseClipboard()
                    except Exception:
                        pass

            source_app = _get_foreground_app_name()
            last_id: Optional[str] = None
            if text_val is not None:
                cid = self.capture_text_payload(text_val, source_app=source_app)
                if cid:
                    last_id = cid

            if png_bytes is not None:
                cid = self.capture_image_bytes(png_bytes, kind=KIND_IMAGE, source_app=source_app)
                if cid:
                    last_id = cid
            elif need_imagegrab:
                try:
                    from PIL import Image, ImageGrab

                    grabbed = ImageGrab.grabclipboard()
                    # Explicit guard: ImageGrab returns list[str] for CF_HDROP; require Image.Image
                    if isinstance(grabbed, Image.Image):
                        buf = BytesIO()
                        img = grabbed if grabbed.mode in ("RGB", "RGBA") else grabbed.convert("RGBA")
                        img.save(buf, format="PNG", compress_level=1)
                        cid = self.capture_image_bytes(buf.getvalue(), kind=KIND_IMAGE, source_app=source_app)
                        if cid:
                            last_id = cid
                except Exception as exc:
                    self._log.warning("Clipboard image read failed: %s", exc.__class__.__name__)
            return last_id
        finally:
            self._clipboard_lock.release()

    # ------------------------------------------------------------------
    # Screenshot Folder Watcher (Baseline Seeding + Mtime/Size Polling)
    # ------------------------------------------------------------------
    def scan_screenshots_once(self) -> int:
        """Scan screenshot folders; seed baseline on first scan so pre-install files aren't imported."""
        db = self._ensure_db()
        baseline_done = db.get_local_setting("screenshot_baseline_seeded") is not None

        if not baseline_done:
            seeded = 0
            for folder in self._screenshot_dirs:
                if not os.path.isdir(folder):
                    continue
                try:
                    f_stat = os.stat(folder)
                    names = os.listdir(folder)
                    self._folder_mtimes[folder] = f_stat.st_mtime
                except OSError:
                    continue
                for name in names:
                    if not name.lower().endswith(_SCREENSHOT_EXTENSIONS):
                        continue
                    src = os.path.join(folder, name)
                    try:
                        st = os.stat(src)
                        if os.path.isfile(src):
                            db.record_path_sig(src, st.st_mtime, st.st_size, None)
                            seeded += 1
                    except OSError:
                        continue
            db.set_local_setting("screenshot_baseline_seeded", b"1")
            if seeded:
                self._log.info("Seeded screenshot baseline count=%d", seeded)
            return 0

        if self.is_paused() or self._try_load_sealer() is None:
            return 0

        captured = 0
        for folder in self._screenshot_dirs:
            if not os.path.isdir(folder):
                continue
            try:
                folder_mtime = os.stat(folder).st_mtime
            except OSError:
                continue

            if self._folder_mtimes.get(folder) == folder_mtime:
                continue

            try:
                names = os.listdir(folder)
                self._folder_mtimes[folder] = folder_mtime
            except OSError:
                continue

            for name in names:
                if not name.lower().endswith(_SCREENSHOT_EXTENSIONS):
                    continue
                src = os.path.join(folder, name)
                try:
                    st = os.stat(src)
                except OSError:
                    continue
                if not os.path.isfile(src):
                    continue
                prev = db.get_path_sig(src)
                if prev is not None and prev["mtime"] == st.st_mtime and prev["size"] == st.st_size:
                    continue

                if (time.time() - st.st_mtime) < 1.5:
                    time.sleep(0.2)
                    try:
                        st = os.stat(src)
                    except OSError:
                        continue

                try:
                    with open(src, "rb") as fh:
                        raw_data = fh.read()
                except OSError:
                    continue

                if not raw_data:
                    db.record_path_sig(src, st.st_mtime, st.st_size, None)
                    continue

                content_sha = hashlib.sha256(raw_data).hexdigest()
                db.record_path_sig(src, st.st_mtime, st.st_size, content_sha)

                try:
                    if name.lower().endswith(".png"):
                        png_bytes = raw_data
                    else:
                        from PIL import Image

                        with Image.open(BytesIO(raw_data)) as img:
                            work = img if img.mode in ("RGB", "RGBA") else img.convert("RGBA")
                            out = BytesIO()
                            work.save(out, format="PNG", compress_level=1)
                            png_bytes = out.getvalue()
                    if self.capture_image_bytes(png_bytes, kind=KIND_SCREENSHOT):
                        captured += 1
                except Exception as exc:
                    self._log.warning("Screenshot decode failed: %s", exc.__class__.__name__)
        return captured

    # ------------------------------------------------------------------
    # IPC Handlers
    # ------------------------------------------------------------------
    def handle_ping_status(self, payload: Optional[dict] = None) -> dict:
        return {
            "vault_initialized": vault_is_initialized(self.paths),
            "paused": self.is_paused(),
            "paused_remaining_s": self.paused_remaining_s(),
            "captured_count": self._captured_count,
            "state": self._current_state(),
            "pid": os.getpid(),
        }

    def handle_pause_capture(self, payload: Optional[dict] = None) -> dict:
        secs_raw = (payload or {}).get("seconds", 0)
        secs = min(max(int(secs_raw), 0), MAX_PAUSE_SECONDS)
        with self._write_lock:
            self._paused_until_monotonic = time.monotonic() + secs if secs > 0 else 0.0
        self._log.info("Capture pause updated seconds=%d", secs)
        return {
            "paused": self.is_paused(),
            "paused_remaining_s": self.paused_remaining_s(),
        }

    def handle_checkpoint_for_vacuum(self, payload: Optional[dict] = None) -> dict:
        with self._write_lock:
            self._paused_until_monotonic = max(
                self._paused_until_monotonic,
                time.monotonic() + VACUUM_PAUSE_SECONDS,
            )
            db = self._ensure_db()
            with db._lock:
                db._conn.commit()
                db._conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
                db._thumbs_conn.commit()
                db._thumbs_conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
        self._log.info("WAL checkpointed for vacuum")
        return {"checkpointed": True}

    # ------------------------------------------------------------------
    # Heartbeat, TTL Purge & Message Loop
    # ------------------------------------------------------------------
    def write_heartbeat(self) -> None:
        doc = {
            "pid": os.getpid(),
            "epoch_s": time.time(),
            "state": self._current_state(),
        }
        atomic_write_bytes(
            self.paths.heartbeat_path,
            json.dumps(doc, separators=(",", ":")).encode("utf-8"),
            restrict_acl=True,
        )

    def run_ttl_purge_once(self) -> tuple[int, int]:
        db = self._ensure_db()
        with self._write_lock:
            exp = db.purge_expired_items()
            old_trash = db.purge_old_trash(30)
        if exp or old_trash:
            self._log.info("Purged expired=%d trashed=%d", exp, old_trash)
        return exp, old_trash

    def _heartbeat_ttl_loop(self) -> None:
        last_hb = 0.0
        last_ttl = 0.0
        last_init_poll = 0.0
        while not self._stop_event.is_set():
            now = time.monotonic()
            if self._sealer is None and (now - last_init_poll) >= self._init_poll_interval_s:
                last_init_poll = now
                self._try_load_sealer()
            if (now - last_hb) >= self._heartbeat_interval_s:
                last_hb = now
                try:
                    self.write_heartbeat()
                except Exception as exc:
                    self._log.warning("Heartbeat write failed: %s", exc.__class__.__name__)
            if (now - last_ttl) >= self._ttl_interval_s:
                last_ttl = now
                try:
                    self.run_ttl_purge_once()
                except Exception as exc:
                    self._log.warning("TTL purge failed: %s", exc.__class__.__name__)
            self._stop_event.wait(0.5)

    def _screenshot_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                self.scan_screenshots_once()
            except Exception as exc:
                self._log.warning("Screenshot watcher error: %s", exc.__class__.__name__)
            self._stop_event.wait(self._screenshot_interval_s)

    def _clipboard_listener_loop(self) -> None:
        if os.name != "nt":  # pragma: no cover
            self._stop_event.wait()
            return

        wait_for_interactive_clipboard(45.0)
        if self._stop_event.is_set():
            return

        if not self._run_hwnd_clipboard_loop():
            self._log.info("Clipboard listener using sequence-number polling fallback")
            self._run_seq_poll_loop()

    def _run_seq_poll_loop(self) -> None:
        import win32clipboard

        while not self._stop_event.is_set():
            try:
                seq = int(win32clipboard.GetClipboardSequenceNumber())
                if seq != self._last_seq_num:
                    self._last_seq_num = seq
                    self.capture_clipboard_once()
            except Exception:
                pass
            self._stop_event.wait(self._poll_interval_s)

    def _run_hwnd_clipboard_loop(self) -> bool:
        import win32clipboard

        user32 = ctypes.windll.user32
        kernel32 = ctypes.windll.kernel32
        HWND_MESSAGE = wintypes.HWND(-3)

        try:
            user32.AddClipboardFormatListener.argtypes = [wintypes.HWND]
            user32.AddClipboardFormatListener.restype = wintypes.BOOL
            user32.RemoveClipboardFormatListener.argtypes = [wintypes.HWND]
            user32.RemoveClipboardFormatListener.restype = wintypes.BOOL
            user32.DefWindowProcW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
            user32.DefWindowProcW.restype = wintypes.LPARAM
        except AttributeError:
            return False

        WNDPROC = ctypes.WINFUNCTYPE(
            ctypes.c_long, wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM
        )

        def _wndproc(hwnd, msg, wparam, lparam):
            if msg == WM_CLIPBOARDUPDATE:
                try:
                    self._last_seq_num = int(win32clipboard.GetClipboardSequenceNumber())
                except Exception:
                    pass
                try:
                    self.capture_clipboard_once()
                except Exception as exc:
                    self._log.warning("Clipboard update handler failed: %s", exc.__class__.__name__)
                return 0
            if msg == WM_DESTROY:
                user32.PostQuitMessage(0)
                return 0
            return user32.DefWindowProcW(hwnd, msg, wparam, lparam)

        wndproc = WNDPROC(_wndproc)

        class WNDCLASSW(ctypes.Structure):
            _fields_ = [
                ("style", ctypes.c_uint),
                ("lpfnWndProc", WNDPROC),
                ("cbClsExtra", ctypes.c_int),
                ("cbWndExtra", ctypes.c_int),
                ("hInstance", wintypes.HINSTANCE),
                ("hIcon", wintypes.HANDLE),
                ("hCursor", wintypes.HANDLE),
                ("hbrBackground", wintypes.HANDLE),
                ("lpszMenuName", wintypes.LPCWSTR),
                ("lpszClassName", wintypes.LPCWSTR),
            ]

        hinst = kernel32.GetModuleHandleW(None)
        class_name = "KopiedCaptureClipboardSink"
        wc = WNDCLASSW()
        wc.lpfnWndProc = wndproc
        wc.hInstance = hinst
        wc.lpszClassName = class_name

        atom = user32.RegisterClassW(ctypes.byref(wc))
        if not atom and kernel32.GetLastError() != ERROR_CLASS_ALREADY_EXISTS:
            return False

        hwnd = user32.CreateWindowExW(
            0, class_name, "KopiedCapture", 0, 0, 0, 0, 0, HWND_MESSAGE, None, hinst, None
        )
        if not hwnd:
            return False

        if not user32.AddClipboardFormatListener(hwnd):
            user32.DestroyWindow(hwnd)
            return False

        self._clip_stop_win_event = int(kernel32.CreateEventW(None, True, False, None))
        try:
            self._last_seq_num = int(win32clipboard.GetClipboardSequenceNumber())
            self.capture_clipboard_once()
        except Exception:
            pass

        msg = wintypes.MSG()
        handles = (wintypes.HANDLE * 1)(wintypes.HANDLE(self._clip_stop_win_event))
        timeout_ms = max(250, int(self._poll_interval_s * 1000))

        while not self._stop_event.is_set():
            rc = user32.MsgWaitForMultipleObjects(1, handles, False, timeout_ms, QS_ALLINPUT)
            if rc == 0:
                break

            while user32.PeekMessageW(ctypes.byref(msg), None, 0, 0, PM_REMOVE):
                if msg.message == WM_QUIT:
                    self._stop_event.set()
                    break
                user32.TranslateMessage(ctypes.byref(msg))
                user32.DispatchMessageW(ctypes.byref(msg))

            # 2.5s GetClipboardSequenceNumber fallback check
            try:
                seq = int(win32clipboard.GetClipboardSequenceNumber())
                if seq != self._last_seq_num:
                    self._last_seq_num = seq
                    self.capture_clipboard_once()
            except Exception:
                pass

        try:
            user32.RemoveClipboardFormatListener(hwnd)
        except Exception:
            pass
        user32.DestroyWindow(hwnd)
        if self._clip_stop_win_event:
            try:
                kernel32.CloseHandle(wintypes.HANDLE(self._clip_stop_win_event))
            except Exception:
                pass
            self._clip_stop_win_event = None
        return True

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------
    def start(self, enable_clipboard_listener: bool = True, enable_screenshot_watcher: bool = True) -> None:
        self._stop_event.clear()
        self._ensure_db()
        self._try_load_sealer()
        self.write_heartbeat()

        handlers = {
            "ping_status": self.handle_ping_status,
            "pause_capture": self.handle_pause_capture,
            "checkpoint_for_vacuum": self.handle_checkpoint_for_vacuum,
        }
        self._ipc_server = CaptureIPCServer(self.paths, handlers=handlers)
        self._ipc_server.start()

        self._hb_thread = threading.Thread(
            target=self._heartbeat_ttl_loop, name="KopiedHeartbeatTTL", daemon=True
        )
        self._hb_thread.start()

        if enable_screenshot_watcher:
            self._screen_thread = threading.Thread(
                target=self._screenshot_loop, name="KopiedScreenshotWatch", daemon=True
            )
            self._screen_thread.start()

        if enable_clipboard_listener:
            self._clip_thread = threading.Thread(
                target=self._clipboard_listener_loop, name="KopiedClipboardLoop", daemon=True
            )
            self._clip_thread.start()

        self._log.info("CaptureService started version=%s state=%s", __version__, self._current_state())

    def stop(self) -> None:
        self._stop_event.set()
        if os.name == "nt" and self._clip_stop_win_event:
            try:
                ctypes.windll.kernel32.SetEvent(wintypes.HANDLE(self._clip_stop_win_event))
            except Exception:
                pass

        if self._ipc_server is not None:
            self._ipc_server.stop()
            self._ipc_server = None

        for t in (self._clip_thread, self._screen_thread, self._hb_thread):
            if t is not None and t.is_alive():
                t.join(timeout=3.0)
        self._clip_thread = None
        self._screen_thread = None
        self._hb_thread = None

        with self._write_lock:
            if self._db is not None:
                self._db.close()
                self._db = None
        self._log.info("CaptureService stopped")
        self._log.close()

    def run_once(self) -> None:
        """Execute one synchronous capture/heartbeat/TTL pass and exit cleanly."""
        self._ensure_db()
        self._try_load_sealer()
        self.write_heartbeat()
        self.capture_clipboard_once()
        self.scan_screenshots_once()
        self.run_ttl_purge_once()
        self.stop()

    def run_forever(self) -> None:
        self.start()
        try:
            while not self._stop_event.is_set():
                self._stop_event.wait(1.0)
        except KeyboardInterrupt:
            pass
        finally:
            self.stop()


# ---------------------------------------------------------------------------
# Hung-Daemon Watchdog Mode (`--watchdog-check`)
# ---------------------------------------------------------------------------
def _is_owned_kopied_process(pid: int) -> bool:
    """Verify `pid` is a running KopiedCapture/python process owned by current user."""
    if os.name != "nt" or pid <= 0 or pid == os.getpid():
        return False
    kernel32 = ctypes.windll.kernel32
    h_proc = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
    if not h_proc:
        return False
    try:
        buf = ctypes.create_unicode_buffer(512)
        size = wintypes.DWORD(len(buf))
        if not kernel32.QueryFullProcessImageNameW(h_proc, 0, buf, ctypes.byref(size)):
            return False
        exe_name = os.path.basename(buf.value).lower()
        if exe_name not in ("kopiedcapture.exe", "python.exe", "pythonw.exe"):
            return False

        import win32api
        import win32security

        tok = win32security.OpenProcessToken(h_proc, win32security.TOKEN_QUERY)
        try:
            user_sid, _ = win32security.GetTokenInformation(tok, win32security.TokenUser)
            proc_sid_str = win32security.ConvertSidToStringSid(user_sid)
        finally:
            win32api.CloseHandle(tok)
        return proc_sid_str == current_user_sid_string()
    except Exception:
        return False
    finally:
        kernel32.CloseHandle(h_proc)


def _terminate_pid_safely(pid: int) -> bool:
    if not _is_owned_kopied_process(pid):
        return False
    kernel32 = ctypes.windll.kernel32
    h_proc = kernel32.OpenProcess(PROCESS_TERMINATE | 0x00100000, False, int(pid))  # SYNCHRONIZE=0x100000
    if not h_proc:
        return False
    try:
        if kernel32.TerminateProcess(h_proc, 1):
            kernel32.WaitForSingleObject(h_proc, 3000)
            return True
        return False
    finally:
        kernel32.CloseHandle(h_proc)


def _default_spawn_capture(paths: KopiedPaths) -> None:
    if getattr(sys, "frozen", False):
        exe = os.path.join(os.path.dirname(os.path.abspath(sys.executable)), CAPTURE_EXE_NAME)
        if not os.path.isfile(exe):
            exe = sys.executable
        cmd = [exe, "--data-dir", paths.data_dir]
    else:
        cmd = [sys.executable, os.path.abspath(__file__), "--data-dir", paths.data_dir]
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0) | getattr(subprocess, "DETACHED_PROCESS", 0)
    subprocess.Popen(cmd, creationflags=flags, close_fds=True)


def _invoke_spawner(spawner_fn: Callable, paths: KopiedPaths) -> Any:
    sig = inspect.signature(spawner_fn)
    pos_params = [
        p
        for p in sig.parameters.values()
        if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
    ]
    has_varargs = any(p.kind == inspect.Parameter.VAR_POSITIONAL for p in sig.parameters.values())
    return spawner_fn(paths) if (has_varargs or len(pos_params) >= 1) else spawner_fn()


def run_watchdog_check(
    paths: KopiedPaths,
    stale_threshold_s: float = 90.0,
    spawner_fn: Optional[Callable] = None,
) -> dict:
    """Check heartbeat freshness + IPC ping_status; restart hung daemon if stale/unresponsive."""
    hb: Optional[dict] = None
    hb_stale = False
    stale_reason = ""
    stale_pid: Optional[int] = None

    try:
        with open(paths.heartbeat_path, "r", encoding="utf-8") as fh:
            hb = json.load(fh)
        if not isinstance(hb, dict) or "epoch_s" not in hb:
            hb_stale = True
            stale_reason = "heartbeat_malformed"
        else:
            raw_pid = hb.get("pid")
            stale_pid = int(raw_pid) if raw_pid is not None else None
            age_s = time.time() - float(hb["epoch_s"])
            if age_s > float(stale_threshold_s):
                hb_stale = True
                stale_reason = "heartbeat_stale"
    except OSError:
        hb_stale = True
        stale_reason = "heartbeat_missing"
    except Exception:
        hb_stale = True
        stale_reason = "heartbeat_invalid"

    ipc_ok = False
    if not hb_stale:
        for _ in range(2):
            resp = send_ipc_command(paths, "ping_status", timeout_ms=1500)
            if resp.get("ok"):
                ipc_ok = True
                break
        if not ipc_ok:
            stale_reason = "ipc_unresponsive"

    if not hb_stale and ipc_ok:
        return {"healthy": True, "action": "noop", "pid": stale_pid}

    terminated = False
    if stale_pid is not None and stale_pid > 0:
        terminated = _terminate_pid_safely(stale_pid)

    if spawner_fn is not None:
        _invoke_spawner(spawner_fn, paths)
    else:
        _default_spawn_capture(paths)

    return {
        "healthy": False,
        "action": "restarted",
        "reason": stale_reason,
        "stale_pid": stale_pid,
        "terminated": terminated,
    }


# ---------------------------------------------------------------------------
# CLI Entry Point
# ---------------------------------------------------------------------------
def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="KopiedCapture", description="Kopied v4.1 Write-Only Capture Daemon")
    parser.add_argument("--data-dir", default=None, help="Override Kopied data directory")
    parser.add_argument("--watchdog-check", action="store_true", help="Verify daemon health and restart if hung")
    parser.add_argument("--once", action="store_true", help="Run one capture/heartbeat/TTL cycle and exit")
    args = parser.parse_args(argv)

    paths = KopiedPaths.resolve(args.data_dir)
    if args.watchdog_check:
        res = run_watchdog_check(paths)
        return 0 if res.get("action") in ("noop", "restarted") else 1

    mutex = acquire_capture_mutex(CAPTURE_MUTEX_NAME)
    if mutex is None:
        return 0

    svc = CaptureService(paths)

    def _handle_signal(_signum, _frame) -> None:
        svc._stop_event.set()

    for sig_name in ("SIGINT", "SIGTERM"):
        sig_val = getattr(signal, sig_name, None)
        if sig_val is not None:
            try:
                signal.signal(sig_val, _handle_signal)
            except Exception:
                pass

    try:
        if args.once:
            svc.run_once()
        else:
            svc.run_forever()
    finally:
        release_capture_mutex(mutex)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
