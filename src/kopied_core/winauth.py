"""Windows Hello, TPM/CNG Key Wrapping, Session Lock, and Screen-Share Helpers (v4.1).

Strictly avoids Windows account password checks; uses Windows Hello user consent
verification, CNG hardware TPM key sealing (ncrypt.dll), WTS/Power lock hooks,
and recursive SetWindowDisplayAffinity screen-capture exclusion.
"""

from __future__ import annotations

import ctypes
import inspect
import os
import struct
import subprocess
import threading
import time
from ctypes import wintypes
from typing import Callable, Optional

# ---------------------------------------------------------------------------
# Session Lock & Display Affinity Constants
# ---------------------------------------------------------------------------
WM_WTSSESSION_CHANGE = 0x02B1
WTS_CONSOLE_DISCONNECT = 0x2
WTS_REMOTE_DISCONNECT = 0x4
WTS_SESSION_LOCK = 0x7

WM_POWERBROADCAST = 0x0218
PBT_APMSUSPEND = 0x0004

WDA_NONE = 0x0
WDA_EXCLUDEFROMCAPTURE = 0x00000011

NOTIFY_FOR_THIS_SESSION = 0

# ---------------------------------------------------------------------------
# CNG / TPM Constants
# ---------------------------------------------------------------------------
TPM_PROVIDER_NAME = "Microsoft Platform Crypto Provider"
SW_PROVIDER_NAME = "Microsoft Software Key Storage Provider"
ALLOWED_CNG_PROVIDERS = frozenset({TPM_PROVIDER_NAME, SW_PROVIDER_NAME})

NCRYPT_PAD_PKCS1_FLAG = 0x00000002
NCRYPT_OVERWRITE_KEY_FLAG = 0x00000080
NCRYPT_SILENT_FLAG = 0x00000040

# Win32 / HRESULT error codes indicating missing or unready TPM (e.g. VM without vTPM)
NTE_BAD_KEYSET = 0x80090016
NTE_NOT_SUPPORTED = 0x80090029
NTE_NO_MORE_ITEMS = 0x8009002A
NTE_DEVICE_NOT_READY = 0x80090030
_TPM_FALLBACK_CODES = frozenset(
    {
        NTE_DEVICE_NOT_READY,
        NTE_NOT_SUPPORTED,
        NTE_NO_MORE_ITEMS,
    }
)

_KTPM_MAGIC = b"KTPM\x01"

_hello_cache_lock = threading.Lock()
_hello_cache_val: Optional[bool] = None
_hello_cache_ts: float = 0.0
_HELLO_CACHE_TTL_S = 60.0

# ---------------------------------------------------------------------------
# Win32 DLL bindings (loaded lazily / safely on Windows)
# ---------------------------------------------------------------------------
if os.name == "nt":
    _user32 = ctypes.WinDLL("user32", use_last_error=True)
    _wtsapi32 = ctypes.WinDLL("wtsapi32", use_last_error=True)
    _ncrypt = ctypes.WinDLL("ncrypt")

    _user32.GetForegroundWindow.argtypes = []
    _user32.GetForegroundWindow.restype = wintypes.HWND

    _user32.SetWindowDisplayAffinity.argtypes = [wintypes.HWND, wintypes.DWORD]
    _user32.SetWindowDisplayAffinity.restype = wintypes.BOOL

    _wtsapi32.WTSRegisterSessionNotification.argtypes = [wintypes.HWND, wintypes.DWORD]
    _wtsapi32.WTSRegisterSessionNotification.restype = wintypes.BOOL

    _wtsapi32.WTSUnRegisterSessionNotification.argtypes = [wintypes.HWND]
    _wtsapi32.WTSUnRegisterSessionNotification.restype = wintypes.BOOL

    _NCRYPT_HANDLE = ctypes.c_size_t
    _SECURITY_STATUS = ctypes.c_long

    _ncrypt.NCryptOpenStorageProvider.argtypes = [
        ctypes.POINTER(_NCRYPT_HANDLE),
        wintypes.LPCWSTR,
        wintypes.DWORD,
    ]
    _ncrypt.NCryptOpenStorageProvider.restype = _SECURITY_STATUS

    _ncrypt.NCryptOpenKey.argtypes = [
        _NCRYPT_HANDLE,
        ctypes.POINTER(_NCRYPT_HANDLE),
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
    ]
    _ncrypt.NCryptOpenKey.restype = _SECURITY_STATUS

    _ncrypt.NCryptCreatePersistedKey.argtypes = [
        _NCRYPT_HANDLE,
        ctypes.POINTER(_NCRYPT_HANDLE),
        wintypes.LPCWSTR,
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
    ]
    _ncrypt.NCryptCreatePersistedKey.restype = _SECURITY_STATUS

    _ncrypt.NCryptSetProperty.argtypes = [
        _NCRYPT_HANDLE,
        wintypes.LPCWSTR,
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD,
    ]
    _ncrypt.NCryptSetProperty.restype = _SECURITY_STATUS

    _ncrypt.NCryptFinalizeKey.argtypes = [_NCRYPT_HANDLE, wintypes.DWORD]
    _ncrypt.NCryptFinalizeKey.restype = _SECURITY_STATUS

    _ncrypt.NCryptEncrypt.argtypes = [
        _NCRYPT_HANDLE,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        wintypes.DWORD,
    ]
    _ncrypt.NCryptEncrypt.restype = _SECURITY_STATUS

    _ncrypt.NCryptDecrypt.argtypes = [
        _NCRYPT_HANDLE,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        wintypes.DWORD,
    ]
    _ncrypt.NCryptDecrypt.restype = _SECURITY_STATUS

    _ncrypt.NCryptDeleteKey.argtypes = [_NCRYPT_HANDLE, wintypes.DWORD]
    _ncrypt.NCryptDeleteKey.restype = _SECURITY_STATUS

    _ncrypt.NCryptFreeObject.argtypes = [_NCRYPT_HANDLE]
    _ncrypt.NCryptFreeObject.restype = _SECURITY_STATUS
else:  # pragma: no cover
    _user32 = None
    _wtsapi32 = None
    _ncrypt = None


# ---------------------------------------------------------------------------
# Windows User & Windows Hello Verification
# ---------------------------------------------------------------------------
_INTEROP_CS = r"""
using System;
using System.Runtime.InteropServices;

public static class KopiedHelloInteropV41 {
    [ComImport]
    [Guid("39E050C3-4E74-441A-8DC0-B81104DF949C")]
    [InterfaceType(ComInterfaceType.InterfaceIsIInspectable)]
    public interface IUserConsentVerifierInterop {
        [PreserveSig]
        int RequestVerificationForWindowAsync(
            IntPtr appWindow,
            [MarshalAs(UnmanagedType.HString)] string message,
            ref Guid riid,
            [MarshalAs(UnmanagedType.IInspectable)] out object asyncOperation);
    }

    [DllImport("combase.dll", PreserveSig = true)]
    private static extern int RoGetActivationFactory(
        [MarshalAs(UnmanagedType.HString)] string activatableClassId,
        ref Guid iid,
        [MarshalAs(UnmanagedType.IInspectable)] out object factory);

    [DllImport("user32.dll")]
    public static extern IntPtr GetForegroundWindow();

    public static object RequestForWindow(IntPtr hwnd, string message, Guid asyncOpIid) {
        Guid iid = new Guid("39E050C3-4E74-441A-8DC0-B81104DF949C");
        object factoryObj;
        int hr = RoGetActivationFactory("Windows.Security.Credentials.UI.UserConsentVerifier", ref iid, out factoryObj);
        if (hr != 0) Marshal.ThrowExceptionForHR(hr);
        IUserConsentVerifierInterop interop = (IUserConsentVerifierInterop)factoryObj;
        object asyncOp;
        Guid riid = asyncOpIid;
        hr = interop.RequestVerificationForWindowAsync(hwnd, message, ref riid, out asyncOp);
        if (hr != 0) Marshal.ThrowExceptionForHR(hr);
        return asyncOp;
    }
}
"""

_HELLO_CHECK_PS = (
    "$ErrorActionPreference = 'Stop'\n"
    "Add-Type -AssemblyName System.Runtime.WindowsRuntime\n"
    "[Windows.Security.Credentials.UI.UserConsentVerifier,Windows.Security.Credentials.UI,ContentType=WindowsRuntime] | Out-Null\n"
    "$asTaskGeneric = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object { $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1' })[0]\n"
    "$op = [Windows.Security.Credentials.UI.UserConsentVerifier]::CheckAvailabilityAsync()\n"
    "$netTask = $asTaskGeneric.MakeGenericMethod([Windows.Security.Credentials.UI.UserConsentVerifierAvailability]).Invoke($null, @($op))\n"
    "$netTask.Wait() | Out-Null\n"
    "Write-Output $netTask.Result.ToString()\n"
)

_HELLO_PROMPT_PS = (
    "param([string]$Message, [long]$TargetHwnd = 0)\n"
    "$ErrorActionPreference = 'Stop'\n"
    "Add-Type -AssemblyName System.Runtime.WindowsRuntime\n"
    "Add-Type -AssemblyName System.Windows.Forms\n"
    "Add-Type -AssemblyName System.Drawing\n"
    "$cs = @'\n"
    + _INTEROP_CS
    + "\n'@\n"
    "Add-Type -TypeDefinition $cs -Language CSharp\n"
    "[Windows.Security.Credentials.UI.UserConsentVerifier,Windows.Security.Credentials.UI,ContentType=WindowsRuntime] | Out-Null\n"
    "$m = [Windows.Security.Credentials.UI.UserConsentVerifier].GetMethod('RequestVerificationAsync')\n"
    "$opIid = $m.ReturnType.GUID\n"
    "$helperForm = $null\n"
    "$hwnd = [IntPtr]::Zero\n"
    "if ($TargetHwnd -ne 0) {\n"
    "    $hwnd = [IntPtr]$TargetHwnd\n"
    "} else {\n"
    "    $hwnd = [KopiedHelloInteropV41]::GetForegroundWindow()\n"
    "}\n"
    "if ($hwnd -eq [IntPtr]::Zero) {\n"
    "    $helperForm = New-Object System.Windows.Forms.Form\n"
    "    $helperForm.FormBorderStyle = 'None'\n"
    "    $helperForm.ShowInTaskbar = $false\n"
    "    $helperForm.TopMost = $true\n"
    "    $helperForm.StartPosition = 'CenterScreen'\n"
    "    $helperForm.Size = New-Object System.Drawing.Size(1, 1)\n"
    "    $helperForm.Opacity = 0.0\n"
    "    $helperForm.Show()\n"
    "    $helperForm.Activate()\n"
    "    $hwnd = $helperForm.Handle\n"
    "}\n"
    "try {\n"
    "    $asyncOp = [KopiedHelloInteropV41]::RequestForWindow($hwnd, $Message, $opIid)\n"
    "    $asTaskG = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object { $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1' })[0]\n"
    "    $resType = [Windows.Security.Credentials.UI.UserConsentVerificationResult]\n"
    "    $netTask = $asTaskG.MakeGenericMethod($resType).Invoke($null, @($asyncOp))\n"
    "    while (-not $netTask.IsCompleted) {\n"
    "        if ($helperForm -ne $null) { [System.Windows.Forms.Application]::DoEvents() }\n"
    "        Start-Sleep -Milliseconds 30\n"
    "    }\n"
    "    Write-Output $netTask.Result.ToString()\n"
    "} finally {\n"
    "    if ($helperForm -ne $null) { $helperForm.Close(); $helperForm.Dispose() }\n"
    "}\n"
)


def _ps_no_window_kwargs() -> dict:
    if os.name == "nt" and hasattr(subprocess, "CREATE_NO_WINDOW"):
        return {"creationflags": subprocess.CREATE_NO_WINDOW}
    return {}


def get_current_windows_user() -> tuple[str, str]:
    """Return (domain, username) for the currently signed-in Windows user."""
    if os.name == "nt":
        try:
            import win32api

            sam = win32api.GetUserNameEx(2)
            if "\\" in sam:
                dom, usr = sam.split("\\", 1)
                return dom, usr
            if sam:
                return ".", sam
        except Exception:
            pass
    return os.environ.get("USERDOMAIN", "."), os.environ.get("USERNAME", "")


def check_windows_hello_available(force_refresh: bool = False) -> bool:
    """Return True if Windows Hello UserConsentVerifier is Available for the current user."""
    global _hello_cache_val, _hello_cache_ts
    if os.name != "nt":
        return False
    now = time.monotonic()
    with _hello_cache_lock:
        if not force_refresh and _hello_cache_val is not None and (now - _hello_cache_ts) < _HELLO_CACHE_TTL_S:
            return _hello_cache_val

    available = False
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", _HELLO_CHECK_PS],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
            **_ps_no_window_kwargs(),
        )
        out = proc.stdout.strip()
        available = proc.returncode == 0 and out == "Available"
    except Exception:
        available = False

    with _hello_cache_lock:
        _hello_cache_val = available
        _hello_cache_ts = time.monotonic()
    return available


def verify_windows_hello_for_hwnd(
    hwnd: int = 0,
    prompt_message: str = "Unlock Kopied Vault",
    timeout_s: int = 90,
) -> tuple[bool, str]:
    """Prompt Windows Hello attached to `hwnd` (falling back to GetForegroundWindow if 0)."""
    if os.name != "nt":
        return False, "Windows Hello requires Windows"
    target_hwnd = int(hwnd or 0)
    if target_hwnd == 0 and _user32 is not None:
        fg = _user32.GetForegroundWindow()
        target_hwnd = int(fg or 0)

    safe_msg = (prompt_message or "Unlock Kopied Vault").replace("'", "''")
    cmd = f"& {{ {_HELLO_PROMPT_PS} }} -Message '{safe_msg}' -TargetHwnd {target_hwnd}"
    try:
        proc = subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-STA",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                cmd,
            ],
            capture_output=True,
            text=True,
            timeout=timeout_s,
            check=False,
            **_ps_no_window_kwargs(),
        )
    except subprocess.TimeoutExpired:
        return False, "Windows Hello prompt timed out"
    except Exception as exc:
        return False, f"Windows Hello error: {exc}"

    out = proc.stdout.strip()
    if proc.returncode != 0:
        err = proc.stderr.strip() or out or f"exit {proc.returncode}"
        return False, f"Windows Hello failed: {err}"

    if out == "Verified":
        return True, "Verified"
    if out == "Canceled":
        return False, "Windows Hello prompt was canceled"
    if out == "RetriesExhausted":
        return False, "Too many failed Windows Hello attempts"
    if out in ("DeviceNotPresent", "NotConfiguredForUser", "DisabledByPolicy", "DeviceBusy"):
        return False, f"Windows Hello unavailable ({out})"
    return False, f"Windows Hello rejected ({out or 'unknown'})"


# ---------------------------------------------------------------------------
# Hardware TPM CNG Key Wrapping (ncrypt.dll)
# ---------------------------------------------------------------------------
def _u32(status: int) -> int:
    return status & 0xFFFFFFFF


def _is_tpm_unavailable_status(status: int) -> bool:
    code = _u32(status)
    if code in _TPM_FALLBACK_CODES:
        return True
    # 0x8028xxxx = TPM_E_* family when vTPM is absent or disabled in firmware/VM
    return (code & 0xFFFF0000) == 0x80280000


def _open_or_create_cng_rsa_key(provider_name: str, key_name: str, overwrite: bool = False) -> tuple[int, int]:
    """Return (prov_handle, key_handle). Raises OSError/RuntimeError with `.winerror` on failure."""
    prov = _NCRYPT_HANDLE(0)
    st = _ncrypt.NCryptOpenStorageProvider(ctypes.byref(prov), provider_name, 0)
    if st != 0:
        err = OSError(f"NCryptOpenStorageProvider({provider_name!r}) failed: 0x{_u32(st):08X}")
        err.winerror = _u32(st)
        raise err

    key = _NCRYPT_HANDLE(0)
    try:
        if not overwrite:
            st_open = _ncrypt.NCryptOpenKey(prov, ctypes.byref(key), key_name, 0, 0)
            if st_open == 0 and key.value:
                return prov.value, key.value

        flags = NCRYPT_OVERWRITE_KEY_FLAG
        st_create = _ncrypt.NCryptCreatePersistedKey(
            prov,
            ctypes.byref(key),
            "RSA",
            key_name,
            0,
            flags,
        )
        if st_create != 0:
            err = OSError(f"NCryptCreatePersistedKey({provider_name!r}) failed: 0x{_u32(st_create):08X}")
            err.winerror = _u32(st_create)
            raise err

        bits = wintypes.DWORD(2048)
        st_prop = _ncrypt.NCryptSetProperty(
            key,
            "Length",
            ctypes.byref(bits),
            ctypes.sizeof(bits),
            0,
        )
        if st_prop != 0:
            _ncrypt.NCryptFreeObject(key)
            key = _NCRYPT_HANDLE(0)
            err = OSError(f"NCryptSetProperty(Length=2048) failed: 0x{_u32(st_prop):08X}")
            err.winerror = _u32(st_prop)
            raise err

        st_fin = _ncrypt.NCryptFinalizeKey(key, 0)
        if st_fin != 0:
            _ncrypt.NCryptFreeObject(key)
            key = _NCRYPT_HANDLE(0)
            err = OSError(f"NCryptFinalizeKey({provider_name!r}) failed: 0x{_u32(st_fin):08X}")
            err.winerror = _u32(st_fin)
            raise err

        return prov.value, key.value
    except Exception:
        if prov.value:
            _ncrypt.NCryptFreeObject(_NCRYPT_HANDLE(prov.value))
        raise


def _cng_rsa_encrypt_with_provider(provider_name: str, key_name: str, secret: bytes) -> bytes:
    prov_h, key_h = _open_or_create_cng_rsa_key(provider_name, key_name, overwrite=False)
    in_buf = (ctypes.c_ubyte * len(secret)).from_buffer_copy(secret)
    try:
        cb_out = wintypes.DWORD(0)
        st = _ncrypt.NCryptEncrypt(
            _NCRYPT_HANDLE(key_h),
            in_buf,
            len(secret),
            None,
            None,
            0,
            ctypes.byref(cb_out),
            NCRYPT_PAD_PKCS1_FLAG,
        )
        if st != 0 or cb_out.value == 0:
            err = OSError(f"NCryptEncrypt size query failed: 0x{_u32(st):08X}")
            err.winerror = _u32(st)
            raise err

        out_buf = (ctypes.c_ubyte * cb_out.value)()
        st2 = _ncrypt.NCryptEncrypt(
            _NCRYPT_HANDLE(key_h),
            in_buf,
            len(secret),
            None,
            out_buf,
            cb_out.value,
            ctypes.byref(cb_out),
            NCRYPT_PAD_PKCS1_FLAG,
        )
        if st2 != 0:
            err = OSError(f"NCryptEncrypt failed: 0x{_u32(st2):08X}")
            err.winerror = _u32(st2)
            raise err
        return bytes(out_buf[: cb_out.value])
    finally:
        ctypes.memset(ctypes.byref(in_buf), 0, len(secret))
        _ncrypt.NCryptFreeObject(_NCRYPT_HANDLE(key_h))
        _ncrypt.NCryptFreeObject(_NCRYPT_HANDLE(prov_h))


def cng_tpm_wrap_secret(secret: bytes, key_name: str = "Kopied_Vault_TPM_v41") -> bytes:
    """Seal `secret` (e.g. 32B wrap key) with a persisted 2048-bit RSA key in TPM CNG.

    Prefers `Microsoft Platform Crypto Provider` and falls back to
    `Microsoft Software Key Storage Provider` only when the TPM device is unavailable.
    """
    if os.name != "nt" or _ncrypt is None:
        raise RuntimeError("CNG TPM wrapping requires Windows")
    if not isinstance(secret, (bytes, bytearray)) or not (1 <= len(secret) <= 190):
        raise ValueError("CNG PKCS1 secret must be 1..190 bytes")

    raw_secret = bytes(secret)
    provider_used = TPM_PROVIDER_NAME
    try:
        ct = _cng_rsa_encrypt_with_provider(TPM_PROVIDER_NAME, key_name, raw_secret)
    except OSError as exc:
        code = getattr(exc, "winerror", 0) or 0
        if not _is_tpm_unavailable_status(code):
            raise
        provider_used = SW_PROVIDER_NAME
        ct = _cng_rsa_encrypt_with_provider(SW_PROVIDER_NAME, key_name, raw_secret)

    prov_bytes = provider_used.encode("utf-8")
    return _KTPM_MAGIC + struct.pack(">H", len(prov_bytes)) + prov_bytes + ct


def cng_tpm_unwrap_secret(ciphertext: bytes, key_name: str = "Kopied_Vault_TPM_v41") -> bytes:
    """Unwrap a secret previously sealed by `cng_tpm_wrap_secret`."""
    if os.name != "nt" or _ncrypt is None:
        raise RuntimeError("CNG TPM unwrapping requires Windows")
    if not isinstance(ciphertext, (bytes, bytearray)) or len(ciphertext) < len(_KTPM_MAGIC) + 2 + 32:
        raise ValueError("Invalid CNG TPM ciphertext header")
    if ciphertext[: len(_KTPM_MAGIC)] != _KTPM_MAGIC:
        raise ValueError("Invalid CNG TPM magic")

    prov_len = struct.unpack(">H", ciphertext[5:7])[0]
    end_prov = 7 + prov_len
    if prov_len == 0 or end_prov >= len(ciphertext):
        raise ValueError("Malformed CNG provider header")
    provider_name = bytes(ciphertext[7:end_prov]).decode("utf-8", errors="strict")
    if provider_name not in ALLOWED_CNG_PROVIDERS:
        raise ValueError(f"Disallowed CNG storage provider: {provider_name!r}")
    raw_ct = bytes(ciphertext[end_prov:])

    prov = _NCRYPT_HANDLE(0)
    st = _ncrypt.NCryptOpenStorageProvider(ctypes.byref(prov), provider_name, 0)
    if st != 0:
        raise RuntimeError(f"NCryptOpenStorageProvider({provider_name!r}) failed: 0x{_u32(st):08X}")

    key = _NCRYPT_HANDLE(0)
    pt_buf = None
    pt_alloc_len = 0
    try:
        st_open = _ncrypt.NCryptOpenKey(prov, ctypes.byref(key), key_name, 0, 0)
        if st_open != 0:
            raise RuntimeError(f"NCryptOpenKey({key_name!r}) failed: 0x{_u32(st_open):08X}")

        ct_buf = (ctypes.c_ubyte * len(raw_ct)).from_buffer_copy(raw_ct)
        cb_pt = wintypes.DWORD(0)
        st_sz = _ncrypt.NCryptDecrypt(
            key,
            ct_buf,
            len(raw_ct),
            None,
            None,
            0,
            ctypes.byref(cb_pt),
            NCRYPT_PAD_PKCS1_FLAG,
        )
        if st_sz != 0 or cb_pt.value == 0:
            raise RuntimeError(f"NCryptDecrypt size query failed: 0x{_u32(st_sz):08X}")

        pt_alloc_len = int(cb_pt.value)
        pt_buf = (ctypes.c_ubyte * pt_alloc_len)()
        st_dec = _ncrypt.NCryptDecrypt(
            key,
            ct_buf,
            len(raw_ct),
            None,
            pt_buf,
            pt_alloc_len,
            ctypes.byref(cb_pt),
            NCRYPT_PAD_PKCS1_FLAG,
        )
        if st_dec != 0:
            raise RuntimeError(f"NCryptDecrypt failed: 0x{_u32(st_dec):08X}")
        return bytes(pt_buf[: cb_pt.value])
    finally:
        if pt_buf is not None and pt_alloc_len > 0:
            ctypes.memset(ctypes.byref(pt_buf), 0, pt_alloc_len)
        if key.value:
            _ncrypt.NCryptFreeObject(key)
        if prov.value:
            _ncrypt.NCryptFreeObject(prov)


def cng_tpm_delete_key(key_name: str = "Kopied_Vault_TPM_v41") -> bool:
    """Delete persisted CNG key `key_name` from TPM and/or software provider if present."""
    if os.name != "nt" or _ncrypt is None:
        return False
    deleted_any = False
    for provider_name in (TPM_PROVIDER_NAME, SW_PROVIDER_NAME):
        prov = _NCRYPT_HANDLE(0)
        if _ncrypt.NCryptOpenStorageProvider(ctypes.byref(prov), provider_name, 0) != 0:
            continue
        try:
            key = _NCRYPT_HANDLE(0)
            if _ncrypt.NCryptOpenKey(prov, ctypes.byref(key), key_name, 0, 0) == 0 and key.value:
                st_del = _ncrypt.NCryptDeleteKey(key, 0)
                if st_del == 0:
                    # NCryptDeleteKey frees the key handle on success
                    deleted_any = True
                else:
                    _ncrypt.NCryptFreeObject(key)
        finally:
            if prov.value:
                _ncrypt.NCryptFreeObject(prov)
    return deleted_any


# ---------------------------------------------------------------------------
# Session Lock & Screen-Share Helpers
# ---------------------------------------------------------------------------
def register_wts_session_notification(hwnd: int) -> bool:
    if os.name != "nt" or _wtsapi32 is None or not hwnd:
        return False
    return bool(_wtsapi32.WTSRegisterSessionNotification(wintypes.HWND(int(hwnd)), NOTIFY_FOR_THIS_SESSION))


def unregister_wts_session_notification(hwnd: int) -> bool:
    if os.name != "nt" or _wtsapi32 is None or not hwnd:
        return False
    return bool(_wtsapi32.WTSUnRegisterSessionNotification(wintypes.HWND(int(hwnd))))


def parse_lock_native_message(msg_bytes_or_ptr) -> Optional[str]:
    """Parse a Win32 `MSG` from bytes, ctypes MSG/pointer, VoidPtr, or int address."""
    if msg_bytes_or_ptr is None:
        return None

    msg_size = ctypes.sizeof(wintypes.MSG)
    msg_obj: Optional[wintypes.MSG] = None

    if isinstance(msg_bytes_or_ptr, wintypes.MSG):
        msg_obj = msg_bytes_or_ptr
    elif isinstance(msg_bytes_or_ptr, (bytes, bytearray, memoryview)):
        raw = bytes(msg_bytes_or_ptr)
        if len(raw) < msg_size:
            return None
        msg_obj = wintypes.MSG.from_buffer_copy(raw[:msg_size])
    elif isinstance(msg_bytes_or_ptr, ctypes.c_void_p):
        if not msg_bytes_or_ptr.value:
            return None
        msg_obj = wintypes.MSG.from_address(int(msg_bytes_or_ptr.value))
    else:
        try:
            addr = int(msg_bytes_or_ptr)
        except (TypeError, ValueError):
            return None
        if addr <= 0:
            return None
        msg_obj = wintypes.MSG.from_address(addr)

    message_id = int(msg_obj.message) & 0xFFFFFFFF
    wparam = int(msg_obj.wParam)

    if message_id == WM_WTSSESSION_CHANGE:
        if wparam == WTS_SESSION_LOCK:
            return "session_lock"
        if wparam == WTS_CONSOLE_DISCONNECT:
            return "console_disconnect"
        if wparam == WTS_REMOTE_DISCONNECT:
            return "remote_disconnect"
        return None

    if message_id == WM_POWERBROADCAST:
        if wparam == PBT_APMSUSPEND:
            return "system_suspend"
        return None

    return None


def _invoke_lock_callback(cb: Callable, reason: str) -> None:
    try:
        sig = inspect.signature(cb)
        params = [
            p
            for p in sig.parameters.values()
            if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
        ]
        has_varargs = any(p.kind == inspect.Parameter.VAR_POSITIONAL for p in sig.parameters.values())
        if has_varargs or len(params) >= 1:
            cb(reason)
        else:
            cb()
    except ValueError:
        cb(reason)


def install_qt_lock_filter(app, on_lock_callback: Callable):
    """Install a `QAbstractNativeEventFilter` on `app` for WTS lock & power suspend events."""
    from PySide6.QtCore import QAbstractNativeEventFilter

    class _KopiedLockNativeFilter(QAbstractNativeEventFilter):
        def __init__(self, callback: Callable) -> None:
            super().__init__()
            self._callback = callback

        def nativeEventFilter(self, eventType, message):
            try:
                ev_bytes = bytes(eventType)
            except Exception:
                ev_bytes = str(eventType).encode("utf-8", errors="ignore")
            if ev_bytes in (b"windows_generic_MSG", b"windows_dispatcher_MSG"):
                reason = parse_lock_native_message(message)
                if reason is not None:
                    _invoke_lock_callback(self._callback, reason)
            return False, 0

    flt = _KopiedLockNativeFilter(on_lock_callback)
    app.installNativeEventFilter(flt)
    existing = getattr(app, "_kopied_lock_filters", None)
    if existing is None:
        existing = []
        setattr(app, "_kopied_lock_filters", existing)
    existing.append(flt)
    return flt


def set_hwnd_capture_exclusion(hwnd: int, enabled: bool) -> bool:
    """Apply `WDA_EXCLUDEFROMCAPTURE` or `WDA_NONE` to a Win32 HWND."""
    if os.name != "nt" or _user32 is None or not hwnd:
        return False
    affinity = WDA_EXCLUDEFROMCAPTURE if enabled else WDA_NONE
    return bool(_user32.SetWindowDisplayAffinity(wintypes.HWND(int(hwnd)), affinity))


def install_qt_capture_exclusion_filter(app, enabled_getter: Callable[[], bool]):
    """Install a `QObject` event filter applying `WDA_EXCLUDEFROMCAPTURE` to all top-level windows/popups."""
    from PySide6.QtCore import QEvent, QObject, Qt
    from PySide6.QtWidgets import QWidget

    class _KopiedCaptureExclusionFilter(QObject):
        def __init__(self, getter: Callable[[], bool]) -> None:
            super().__init__(app)
            self._enabled_getter = getter

        def _apply_to_widget(self, widget: QWidget) -> None:
            if not widget.isWindow():
                return
            hwnd = int(widget.internalWinId() or 0)
            if hwnd == 0 and widget.testAttribute(Qt.WidgetAttribute.WA_WState_Created):
                hwnd = int(widget.winId() or 0)
            if hwnd == 0 and widget.isVisible():
                hwnd = int(widget.winId() or 0)
            if hwnd:
                set_hwnd_capture_exclusion(hwnd, bool(self._enabled_getter()))

        def refresh_all(self) -> None:
            for top in app.topLevelWidgets():
                self._apply_to_widget(top)

        def eventFilter(self, watched, event) -> bool:
            ev_type = event.type()
            if ev_type in (QEvent.Type.Show, QEvent.Type.WinIdChange) and isinstance(watched, QWidget):
                self._apply_to_widget(watched)
            return False

    flt = _KopiedCaptureExclusionFilter(enabled_getter)
    app.installEventFilter(flt)
    setattr(app, "_kopied_capture_exclusion_filter", flt)
    flt.refresh_all()
    return flt
