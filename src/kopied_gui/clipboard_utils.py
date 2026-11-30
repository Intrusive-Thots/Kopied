"""Safe copy-out of vault items: stamps privacy markers so Kopied never re-captures itself
and Windows clipboard history / cloud clipboard skip the content. Auto-clears after N seconds
only if the clipboard has not changed since."""

from __future__ import annotations

import ctypes
import io
import struct
from typing import Optional

from kopied_core.version import (
    CLIP_CAN_CLOUD,
    CLIP_CAN_HISTORY,
    CLIP_EXCL_MONITOR,
    CLIP_KOPIED_INTERNAL,
)

CF_UNICODETEXT = 13
CF_DIB = 8
GMEM_MOVEABLE = 0x0002

_k32 = ctypes.windll.kernel32
_u32 = ctypes.windll.user32
_k32.GlobalAlloc.argtypes = [ctypes.c_uint, ctypes.c_size_t]
_k32.GlobalAlloc.restype = ctypes.c_void_p
_k32.GlobalLock.argtypes = [ctypes.c_void_p]
_k32.GlobalLock.restype = ctypes.c_void_p
_k32.GlobalUnlock.argtypes = [ctypes.c_void_p]
_k32.GlobalFree.argtypes = [ctypes.c_void_p]
_u32.SetClipboardData.argtypes = [ctypes.c_uint, ctypes.c_void_p]
_u32.SetClipboardData.restype = ctypes.c_void_p


def _set_clipboard_bytes(fmt: int, data: bytes) -> None:
    """Write a binary clipboard format with an explicit HGLOBAL.

    pywin32's SetClipboardData corrupts the heap for tiny buffers (e.g. 1-byte privacy markers),
    so every binary format goes through this helper. Clipboard must already be open.
    """
    size = max(len(data), 1)
    h = _k32.GlobalAlloc(GMEM_MOVEABLE, size)
    if not h:
        raise OSError("GlobalAlloc failed")
    ptr = _k32.GlobalLock(h)
    if not ptr:
        _k32.GlobalFree(h)
        raise OSError("GlobalLock failed")
    try:
        ctypes.memset(ptr, 0, size)
        if data:
            ctypes.memmove(ptr, data, len(data))
    finally:
        _k32.GlobalUnlock(h)
    if not _u32.SetClipboardData(fmt, h):
        _k32.GlobalFree(h)  # ownership only transfers on success
        raise OSError(f"SetClipboardData failed for format {fmt}")


def get_privacy_format_ids() -> dict[str, int]:
    import win32clipboard

    ids: dict[str, int] = {}
    for name in (CLIP_EXCL_MONITOR, CLIP_KOPIED_INTERNAL, CLIP_CAN_HISTORY, CLIP_CAN_CLOUD, "PNG"):
        ids[name] = int(win32clipboard.RegisterClipboardFormat(name))
    return ids


def _png_to_dib(png_bytes: bytes) -> bytes:
    from PIL import Image

    with Image.open(io.BytesIO(png_bytes)) as im:
        out = io.BytesIO()
        im.convert("RGB").save(out, format="BMP")
    return out.getvalue()[14:]  # strip BITMAPFILEHEADER


def clear_clipboard_if_unchanged(seq: int) -> bool:
    import win32clipboard

    if ctypes.windll.user32.GetClipboardSequenceNumber() != seq:
        return False
    try:
        win32clipboard.OpenClipboard()
        try:
            win32clipboard.EmptyClipboard()
        finally:
            win32clipboard.CloseClipboard()
        return True
    except Exception:
        return False


def copy_from_vault_safely(
    text: Optional[str] = None,
    png_bytes: Optional[bytes] = None,
    auto_clear_s: int = 30,
    parent_qobject=None,
) -> int:
    import win32clipboard

    if text is None and png_bytes is None:
        raise ValueError("Nothing to copy")
    ids = get_privacy_format_ids()
    win32clipboard.OpenClipboard()
    try:
        win32clipboard.EmptyClipboard()
        if text is not None:
            win32clipboard.SetClipboardData(CF_UNICODETEXT, text)
        else:
            _set_clipboard_bytes(CF_DIB, _png_to_dib(png_bytes))
            _set_clipboard_bytes(ids["PNG"], png_bytes)
        _set_clipboard_bytes(ids[CLIP_EXCL_MONITOR], b"\x00")
        _set_clipboard_bytes(ids[CLIP_KOPIED_INTERNAL], b"1")
        _set_clipboard_bytes(ids[CLIP_CAN_HISTORY], struct.pack("<I", 0))
        _set_clipboard_bytes(ids[CLIP_CAN_CLOUD], struct.pack("<I", 0))
    finally:
        win32clipboard.CloseClipboard()

    seq = int(ctypes.windll.user32.GetClipboardSequenceNumber())
    if auto_clear_s and auto_clear_s > 0:
        from PySide6.QtCore import QTimer

        QTimer.singleShot(int(auto_clear_s * 1000), lambda: clear_clipboard_if_unchanged(seq))
    return seq
