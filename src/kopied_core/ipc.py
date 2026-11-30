"""Authenticated User-SID Win32 Named Pipe IPC for Kopied v4.1 (`KopiedCapture.exe`).

Allows ONLY `ping_status`, `pause_capture`, and `checkpoint_for_vacuum` after
constant-time verification of `ipc.nonce`. Zero decrypt, export, or key-access
commands exist on this pipe.
"""

from __future__ import annotations

import hmac
import inspect
import json
import os
import secrets
import threading
import time
from typing import Any, Callable, Optional

import ntsecuritycon
import pywintypes
import win32api
import win32event
import win32file
import win32pipe
import win32security

from .paths import KopiedPaths, atomic_write_bytes

ALLOWED_IPC_ACTIONS = frozenset({"ping_status", "pause_capture", "checkpoint_for_vacuum"})

_MAX_IPC_BYTES = 65536
_ERROR_FILE_NOT_FOUND = 2
_ERROR_PIPE_CONNECTED = 535
_ERROR_IO_PENDING = 997
_ERROR_MORE_DATA = 234
_ERROR_PIPE_BUSY = 231
_ERROR_BROKEN_PIPE = 109


def _build_current_user_security_attributes() -> win32security.SECURITY_ATTRIBUTES:
    """Create a SECURITY_ATTRIBUTES whose DACL grants access ONLY to the current TokenUser SID."""
    tok = win32security.OpenProcessToken(win32api.GetCurrentProcess(), win32security.TOKEN_QUERY)
    try:
        user_sid, _ = win32security.GetTokenInformation(tok, win32security.TokenUser)
    finally:
        win32api.CloseHandle(tok)

    sd = win32security.SECURITY_DESCRIPTOR()
    sd.Initialize()

    dacl = win32security.ACL()
    dacl.Initialize()
    access_mask = (
        ntsecuritycon.FILE_ALL_ACCESS
        | ntsecuritycon.GENERIC_READ
        | ntsecuritycon.GENERIC_WRITE
    )
    dacl.AddAccessAllowedAce(win32security.ACL_REVISION, access_mask, user_sid)
    sd.SetSecurityDescriptorDacl(1, dacl, 0)

    sa = win32security.SECURITY_ATTRIBUTES()
    sa.SECURITY_DESCRIPTOR = sd
    sa.bInheritHandle = False
    return sa


def _read_overlapped_message(pipe_handle, stop_win_event=None, timeout_ms: int = 2000) -> bytes:
    """Read one newline/message-framed payload (up to 64 KiB) using overlapped Win32 I/O."""
    ov = pywintypes.OVERLAPPED()
    ov.hEvent = win32event.CreateEvent(None, True, False, None)
    chunks: list[bytes] = []
    total = 0
    try:
        while True:
            win32event.ResetEvent(ov.hEvent)
            buf = win32file.AllocateReadBuffer(4096)
            try:
                hr, _ = win32file.ReadFile(pipe_handle, buf, ov)
            except pywintypes.error as exc:
                if exc.winerror == _ERROR_BROKEN_PIPE:
                    break
                raise

            if hr == _ERROR_IO_PENDING:
                wait_handles = [ov.hEvent] if stop_win_event is None else [stop_win_event, ov.hEvent]
                rc = win32event.WaitForMultipleObjects(wait_handles, False, timeout_ms)
                if stop_win_event is not None and rc == win32event.WAIT_OBJECT_0:
                    win32file.CancelIo(pipe_handle)
                    return b""
                if rc == win32event.WAIT_TIMEOUT:
                    win32file.CancelIo(pipe_handle)
                    raise TimeoutError("IPC pipe read timed out")

            try:
                n_read = win32file.GetOverlappedResult(pipe_handle, ov, False)
                more_data = False
            except pywintypes.error as exc:
                if exc.winerror == _ERROR_MORE_DATA:
                    n_read = len(buf)
                    more_data = True
                elif exc.winerror == _ERROR_BROKEN_PIPE:
                    break
                else:
                    raise

            if n_read > 0:
                piece = bytes(buf[:n_read])
                total += len(piece)
                if total > _MAX_IPC_BYTES:
                    raise ValueError("IPC message exceeds maximum frame size")
                chunks.append(piece)
                if b"\n" in piece and not more_data:
                    break
            if not more_data:
                break
        return b"".join(chunks)
    finally:
        win32api.CloseHandle(ov.hEvent)


def _write_overlapped_message(pipe_handle, data: bytes, timeout_ms: int = 2000) -> None:
    ov = pywintypes.OVERLAPPED()
    ov.hEvent = win32event.CreateEvent(None, True, False, None)
    try:
        hr, _ = win32file.WriteFile(pipe_handle, data, ov)
        if hr == _ERROR_IO_PENDING:
            rc = win32event.WaitForSingleObject(ov.hEvent, timeout_ms)
            if rc == win32event.WAIT_TIMEOUT:
                win32file.CancelIo(pipe_handle)
                raise TimeoutError("IPC pipe write timed out")
        win32file.GetOverlappedResult(pipe_handle, ov, False)
    finally:
        win32api.CloseHandle(ov.hEvent)


class CaptureIPCServer:
    """Background daemon Named Pipe server restricted to the current Windows user SID + nonce."""

    def __init__(self, paths: KopiedPaths, handlers: Optional[dict[str, Callable]] = None) -> None:
        self.paths = paths
        self._handlers: dict[str, Callable] = dict(handlers or {})
        self._nonce: str = ""
        self._thread: Optional[threading.Thread] = None
        self._ready = threading.Event()
        self._stop_flag = threading.Event()
        self._stop_win_event = None
        self._sa = None

    @property
    def nonce(self) -> str:
        return self._nonce

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self.paths.ensure_base_dirs(restrict_acl=True)
        self._nonce = secrets.token_hex(32)
        atomic_write_bytes(self.paths.ipc_nonce_path, self._nonce.encode("ascii"), restrict_acl=True)
        self._sa = _build_current_user_security_attributes()
        self._stop_flag.clear()
        self._ready.clear()
        self._stop_win_event = win32event.CreateEvent(None, True, False, None)
        self._thread = threading.Thread(target=self._serve_loop, name="KopiedCaptureIPC", daemon=True)
        self._thread.start()
        self._ready.wait(timeout=5.0)

    def stop(self) -> None:
        self._stop_flag.set()
        if self._stop_win_event is not None:
            try:
                win32event.SetEvent(self._stop_win_event)
            except Exception:
                pass
        if self._thread is not None:
            self._thread.join(timeout=3.0)
            self._thread = None
        if self._stop_win_event is not None:
            try:
                win32api.CloseHandle(self._stop_win_event)
            except Exception:
                pass
            self._stop_win_event = None

    def _create_pipe_instance(self, first_instance: bool = False):
        open_mode = win32pipe.PIPE_ACCESS_DUPLEX | win32file.FILE_FLAG_OVERLAPPED
        if first_instance:
            open_mode |= getattr(win32pipe, "FILE_FLAG_FIRST_PIPE_INSTANCE", 0)
        pipe_mode = (
            win32pipe.PIPE_TYPE_MESSAGE
            | win32pipe.PIPE_READMODE_MESSAGE
            | win32pipe.PIPE_WAIT
            | getattr(win32pipe, "PIPE_REJECT_REMOTE_CLIENTS", 0x00000008)
        )
        return win32pipe.CreateNamedPipe(
            self.paths.pipe_name,
            open_mode,
            pipe_mode,
            win32pipe.PIPE_UNLIMITED_INSTANCES,
            _MAX_IPC_BYTES,
            _MAX_IPC_BYTES,
            500,
            self._sa,
        )

    def _dispatch(self, raw_bytes: bytes) -> dict[str, Any]:
        line = raw_bytes.strip()
        if not line:
            return {"ok": False, "error": "ERR_BAD_REQUEST"}
        try:
            req = json.loads(line.decode("utf-8"))
        except Exception:
            return {"ok": False, "error": "ERR_BAD_JSON"}
        if not isinstance(req, dict):
            return {"ok": False, "error": "ERR_BAD_REQUEST"}

        got_nonce = req.get("nonce")
        if not isinstance(got_nonce, str) or not self._nonce or not hmac.compare_digest(got_nonce, self._nonce):
            return {"ok": False, "error": "ERR_UNAUTHORIZED"}

        action = req.get("action")
        if not isinstance(action, str) or action not in ALLOWED_IPC_ACTIONS:
            return {"ok": False, "error": "ERR_FORBIDDEN_COMMAND"}

        payload = req.get("payload")
        if payload is None:
            payload = {}
        if not isinstance(payload, dict):
            return {"ok": False, "error": "ERR_BAD_PAYLOAD"}

        if action == "pause_capture":
            try:
                secs = int(payload.get("seconds", 0))
            except (TypeError, ValueError):
                return {"ok": False, "error": "ERR_BAD_PAYLOAD"}
            payload = dict(payload)
            payload["seconds"] = max(0, min(secs, 86400))

        handler = self._handlers.get(action)
        if handler is None:
            if action == "ping_status":
                return {"ok": True, "status": "running", "pid": os.getpid()}
            return {"ok": True, "action": action}

        try:
            sig = inspect.signature(handler)
            pos_params = [
                p
                for p in sig.parameters.values()
                if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
            ]
            has_varargs = any(p.kind == inspect.Parameter.VAR_POSITIONAL for p in sig.parameters.values())
            res = handler(payload) if (has_varargs or len(pos_params) >= 1) else handler()
        except Exception as exc:
            return {"ok": False, "error": f"ERR_HANDLER: {exc.__class__.__name__}"}

        if isinstance(res, dict):
            merged = dict(res)
            merged.setdefault("ok", True)
            return merged
        return {"ok": True, "result": res}

    def _serve_loop(self) -> None:
        next_pipe = None
        try:
            next_pipe = self._create_pipe_instance(first_instance=True)
        except Exception:
            self._ready.set()
            return
        self._ready.set()

        try:
            while not self._stop_flag.is_set():
                pipe = next_pipe
                next_pipe = None
                conn_ov = pywintypes.OVERLAPPED()
                conn_ov.hEvent = win32event.CreateEvent(None, True, False, None)
                try:
                    if pipe is None:
                        pipe = self._create_pipe_instance(first_instance=False)

                    try:
                        hr = win32pipe.ConnectNamedPipe(pipe, conn_ov)
                    except pywintypes.error as exc:
                        if exc.winerror == _ERROR_PIPE_CONNECTED:
                            hr = 0
                        else:
                            raise

                    if hr == _ERROR_IO_PENDING:
                        rc = win32event.WaitForMultipleObjects(
                            [self._stop_win_event, conn_ov.hEvent],
                            False,
                            win32event.INFINITE,
                        )
                        if rc == win32event.WAIT_OBJECT_0 or self._stop_flag.is_set():
                            win32file.CancelIo(pipe)
                            break

                    # Pre-create the next pipe instance immediately so NPFS never has a 0-instance gap
                    if not self._stop_flag.is_set():
                        try:
                            next_pipe = self._create_pipe_instance(first_instance=False)
                        except Exception:
                            next_pipe = None

                    raw_req = _read_overlapped_message(pipe, stop_win_event=self._stop_win_event, timeout_ms=2000)
                    if raw_req and not self._stop_flag.is_set():
                        resp = self._dispatch(raw_req)
                        resp_bytes = json.dumps(resp, separators=(",", ":")).encode("utf-8") + b"\n"
                        _write_overlapped_message(pipe, resp_bytes, timeout_ms=2000)
                        try:
                            win32file.FlushFileBuffers(pipe)
                        except pywintypes.error:
                            pass
                except Exception:
                    if self._stop_flag.is_set():
                        break
                    time.sleep(0.02)
                finally:
                    win32api.CloseHandle(conn_ov.hEvent)
                    if pipe is not None:
                        try:
                            win32pipe.DisconnectNamedPipe(pipe)
                        except pywintypes.error:
                            pass
                        try:
                            win32file.CloseHandle(pipe)
                        except pywintypes.error:
                            pass
        finally:
            if next_pipe is not None:
                try:
                    win32file.CloseHandle(next_pipe)
                except pywintypes.error:
                    pass


def send_ipc_command(
    paths: KopiedPaths,
    action: str,
    payload: Optional[dict] = None,
    timeout_ms: int = 2000,
    nonce: Optional[str] = None,
) -> dict:
    """Send an authenticated JSON command to `CaptureIPCServer` over the user-SID Named Pipe."""
    if nonce is None:
        try:
            with open(paths.ipc_nonce_path, "rb") as fh:
                nonce_str = fh.read().decode("ascii", errors="ignore").strip()
        except OSError:
            nonce_str = ""
    else:
        nonce_str = str(nonce)

    req_doc = {
        "nonce": nonce_str,
        "action": action,
        "payload": payload or {},
    }
    req_bytes = json.dumps(req_doc, separators=(",", ":")).encode("utf-8") + b"\n"

    deadline = time.monotonic() + max(0.05, timeout_ms / 1000.0)
    handle = None
    while True:
        try:
            handle = win32file.CreateFile(
                paths.pipe_name,
                win32file.GENERIC_READ | win32file.GENERIC_WRITE,
                0,
                None,
                win32file.OPEN_EXISTING,
                win32file.FILE_FLAG_OVERLAPPED,
                None,
            )
            break
        except pywintypes.error as exc:
            remaining_ms = int((deadline - time.monotonic()) * 1000)
            if exc.winerror == _ERROR_PIPE_BUSY and remaining_ms > 0:
                try:
                    win32pipe.WaitNamedPipe(paths.pipe_name, min(remaining_ms, 250))
                except pywintypes.error:
                    time.sleep(0.02)
                continue
            if exc.winerror == _ERROR_FILE_NOT_FOUND and remaining_ms > 0 and os.path.isfile(paths.ipc_nonce_path):
                time.sleep(0.01)
                continue
            return {"ok": False, "error": f"ERR_CONNECT:{exc.winerror}"}

    try:
        rem_ms = max(100, int((deadline - time.monotonic()) * 1000))
        _write_overlapped_message(handle, req_bytes, timeout_ms=rem_ms)
        rem_ms = max(100, int((deadline - time.monotonic()) * 1000))
        resp_raw = _read_overlapped_message(handle, stop_win_event=None, timeout_ms=rem_ms)
        if not resp_raw:
            return {"ok": False, "error": "ERR_EMPTY_RESPONSE"}
        return json.loads(resp_raw.decode("utf-8").strip())
    except TimeoutError:
        return {"ok": False, "error": "ERR_TIMEOUT"}
    except Exception as exc:
        return {"ok": False, "error": f"ERR_IPC:{exc}"}
    finally:
        if handle is not None:
            try:
                win32file.CloseHandle(handle)
            except pywintypes.error:
                pass
