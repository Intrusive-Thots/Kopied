"""
Kopied Windows Authentication Helpers
-------------------------------------
Provides native Windows Hello / PIN (UserConsentVerifierInterop) and
Windows Password (Win32 LogonUser) verification for the currently signed-in
Windows user account ONLY. Never persists or logs credentials.
"""

from __future__ import annotations

import os
import subprocess
import sys
import threading
import time

_hello_cache_lock = threading.Lock()
_hello_cache_val: bool | None = None
_hello_cache_ts: float = 0.0
_HELLO_CACHE_TTL_S = 60.0

_INTEROP_CS = r"""
using System;
using System.Runtime.InteropServices;

public static class KopiedHelloInterop {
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

    public static bool CheckFactory() {
        Guid iid = new Guid("39E050C3-4E74-441A-8DC0-B81104DF949C");
        object factoryObj;
        int hr = RoGetActivationFactory("Windows.Security.Credentials.UI.UserConsentVerifier", ref iid, out factoryObj);
        if (hr != 0) Marshal.ThrowExceptionForHR(hr);
        return factoryObj != null;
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
    "param([string]$Message, [int]$CheckOnly = 0)\n"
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
    "if ($CheckOnly -eq 1) {\n"
    "    $ok = [KopiedHelloInterop]::CheckFactory()\n"
    "    $asTaskG = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object { $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1' })[0]\n"
    "    $availOp = [Windows.Security.Credentials.UI.UserConsentVerifier]::CheckAvailabilityAsync()\n"
    "    $availTask = $asTaskG.MakeGenericMethod([Windows.Security.Credentials.UI.UserConsentVerifierAvailability]).Invoke($null, @($availOp))\n"
    "    $availTask.Wait() | Out-Null\n"
    "    Write-Output ('CHECK_OK|' + $ok + '|' + $availTask.Result.ToString() + '|' + $opIid.ToString())\n"
    "    exit 0\n"
    "}\n"
    "$helperForm = New-Object System.Windows.Forms.Form\n"
    "$helperForm.FormBorderStyle = 'None'\n"
    "$helperForm.ShowInTaskbar = $false\n"
    "$helperForm.TopMost = $true\n"
    "$helperForm.StartPosition = 'CenterScreen'\n"
    "$helperForm.Size = New-Object System.Drawing.Size(1, 1)\n"
    "$helperForm.Opacity = 0.0\n"
    "$helperForm.Show()\n"
    "$helperForm.Activate()\n"
    "$hwnd = $helperForm.Handle\n"
    "if ($hwnd -eq [IntPtr]::Zero) {\n"
    "    $hwnd = [KopiedHelloInterop]::GetForegroundWindow()\n"
    "}\n"
    "try {\n"
    "    $asyncOp = [KopiedHelloInterop]::RequestForWindow($hwnd, $Message, $opIid)\n"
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
    kw: dict = {}
    if os.name == "nt" and hasattr(subprocess, "CREATE_NO_WINDOW"):
        kw["creationflags"] = subprocess.CREATE_NO_WINDOW
    return kw


def get_current_windows_user() -> tuple[str, str]:
    """Return (domain, username) for the currently logged-in Windows user."""
    try:
        import win32api

        sam = win32api.GetUserNameEx(2)  # NameSamCompatible
        if "\\" in sam:
            dom, usr = sam.split("\\", 1)
            return dom, usr
        if sam:
            return ".", sam
    except Exception:
        pass
    return os.environ.get("USERDOMAIN", "."), os.environ.get("USERNAME", "")


def check_windows_hello_available(force_refresh: bool = False) -> bool:
    global _hello_cache_val, _hello_cache_ts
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


def check_windows_hello_interop_compiles() -> tuple[bool, str]:
    """Compile the C# IUserConsentVerifierInterop bridge and check availability without prompting."""
    try:
        proc = subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-STA",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                f"& {{ {_HELLO_PROMPT_PS} }} -Message 'Check' -CheckOnly 1",
            ],
            capture_output=True,
            text=True,
            timeout=20,
            **_ps_no_window_kwargs(),
        )
        out = proc.stdout.strip()
        if proc.returncode == 0 and out.startswith("CHECK_OK|True|"):
            return True, out
        return False, (proc.stderr.strip() or out or f"rc={proc.returncode}")
    except Exception as exc:
        return False, str(exc)


def verify_windows_hello(prompt_message: str = "Unlock Kopied Archive", timeout_s: int = 90) -> tuple[bool, str]:
    """Prompt the user with Windows Hello / PIN and return (True, 'Verified') only on Verified."""
    safe_msg = (prompt_message or "Unlock Kopied Archive").replace("'", "''")
    try:
        proc = subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-STA",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                f"& {{ {_HELLO_PROMPT_PS} }} -Message '{safe_msg}' -CheckOnly 0",
            ],
            capture_output=True,
            text=True,
            timeout=timeout_s,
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


def verify_windows_password(password: str) -> tuple[bool, str]:
    """Verify the current Windows user's password via Win32 LogonUser."""
    if not isinstance(password, str) or not password:
        return False, "Password is required"

    import pywintypes
    import win32api
    import win32security

    domain, username = get_current_windows_user()
    if not username:
        return False, "Could not resolve current Windows username"

    attempts = [
        (domain, win32security.LOGON32_LOGON_UNLOCK),
        (".", win32security.LOGON32_LOGON_UNLOCK),
        (domain, win32security.LOGON32_LOGON_INTERACTIVE),
        (".", win32security.LOGON32_LOGON_INTERACTIVE),
    ]

    last_err_code = 0
    for dom, logon_type in attempts:
        handle = None
        try:
            handle = win32security.LogonUser(
                username,
                dom,
                password,
                logon_type,
                win32security.LOGON32_PROVIDER_DEFAULT,
            )
            return True, "Verified"
        except pywintypes.error as exc:
            last_err_code = exc.winerror
        finally:
            if handle:
                try:
                    win32api.CloseHandle(handle)
                except Exception:
                    pass

    # 1326 = ERROR_LOGON_FAILURE, 1327 = ERROR_ACCOUNT_RESTRICTION (e.g. passwordless MSA)
    if last_err_code == 1327:
        return False, "Account does not allow password logon; use Windows Hello / PIN or a Passkey"
    if last_err_code == 1326:
        return (
            False,
            "Invalid Windows password (if this Microsoft account uses passwordless sign-in, use Windows Hello / PIN or a Passkey)",
        )
    return False, f"Windows logon verification failed (error {last_err_code})"


if __name__ == "__main__":
    if "--check-only" in sys.argv:
        ok, msg = check_windows_hello_interop_compiles()
        print(msg)
        sys.exit(0 if ok else 1)
    dom, usr = get_current_windows_user()
    print(f"User={dom}\\{usr} | HelloAvailable={check_windows_hello_available(force_refresh=True)}")
