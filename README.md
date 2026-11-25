# 📋 Kopied

**Encrypted permanent clipboard & screenshot archive for Windows.** Every unique thing you copy is encrypted at rest and saved forever. Duplicates are never stored twice. Unlock and browse everything in a local web UI using Windows Hello / PIN, your Windows password, or a Passkey.

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Platform: Windows](https://img.shields.io/badge/Platform-Windows%2010%2F11-0078d4.svg)]()
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776ab.svg)](https://python.org)

---

## ✨ Features

- **🔒 Encrypted at rest (`KENC` v1)** — All text, images, and screenshots are sealed with `X25519 + HKDF-SHA256 + AES-256-GCM`; the background capture service only holds the public key
- **🪪 Windows & Passkey Unlock** — View items at `http://localhost:8765` only after authenticating with **Windows Hello / PIN**, **Windows Password**, a registered **Passkey (WebAuthn)**, or a **Recovery Key**
- **📝 Text capture** — Every unique text you copy is encrypted into SQLite (no plaintext `clipboard_history.csv` on disk; use **Export CSV** inside the unlocked viewer)
- **🖼️ Image capture** — Clipboard images (Ctrl+C from anywhere) are encrypted as `.png.kenc`
- **📸 Screenshot capture** — Win+Shift+S snips and Win+PrtScn screenshots are auto-archived as `.kenc`
- **🔍 Keyed content dedup** — Keyed HMAC-SHA256 hashing prevents duplicate storage without leaking plaintext hashes
- **⚡ Near-zero idle load** — Event-driven clipboard listener, no busy loops
- **🔄 Auto-start** — The clipboard engine runs as a per-user Scheduled Task at logon (`pythonw`, no console)
- **💾 Crash recovery** — The task restarts the engine on failure (up to 999 times, 1 minute apart) and re-checks every 10 minutes if it is not running

## 📦 Quick Install

```bat
git clone https://github.com/Intrusive-Thots/Kopied.git
cd Kopied
install.bat
```

The installer will:
1. Copy files to `C:\Kopied\`
2. Install Python dependencies (`pywin32`, `Pillow`, `cryptography`)
3. Register the per-user `Kopied` Scheduled Task (engine auto-start at logon)
4. Create a Desktop shortcut (`Kopied.lnk`) for the viewer, with `assets\kopied.ico`
5. Start the engine and open the GUI at `http://localhost:8765`

If you already have Kopied at `C:\Kopied` and only need to refresh startup and the shortcut:

```bat
powershell -NoProfile -ExecutionPolicy Bypass -File C:\Kopied\bin\install_scheduled_task.ps1
```

## 🖥️ GUI Viewer

Open **[http://localhost:8765](http://localhost:8765)** or double-click the **Kopied** Desktop shortcut (`127.0.0.1:8765` redirects automatically to `localhost:8765` for WebAuthn passkeys).

- **Unlock** via Passkey, Windows Hello / PIN, Windows Password, or Recovery Key (auto-locks after 15 minutes idle or via **Lock**)
- **Manage Passkeys** — Register or remove Windows Hello / hardware security key passkeys inside the viewer
- **Export CSV** — Decrypt and download `kopied_clipboard_history.csv` on demand
- **Filter** by text, images, screenshots, or favorites
- **Search** across all decrypted content, filenames, and dates
- **Copy / Download / Delete** any item cleanly
- **Keyboard shortcuts**: `/` to search, `Esc` to close, `←`/`→` to navigate

## 🏗️ Architecture

```
C:\Kopied\
├── bin\
│   ├── kopied.py                    # Write-only encrypted clipboard service (v3.0)
│   ├── kopied_gui.py                # Authenticated GUI server (localhost:8765)
│   ├── kopied_vault.py              # X25519 + AES-256-GCM + DPAPI/Recovery crypto
│   ├── kopied_webauthn.py           # WebAuthn ES256/RS256 Passkey verifier
│   ├── kopied_winauth.py            # Windows Hello + Win32 LogonUser verification
│   ├── migrate_to_vault.py          # Plaintext-to-vault migration + verification
│   ├── install_scheduled_task.ps1   # Register logon task + Desktop shortcut
│   ├── launch_kopied.vbs            # Optional silent launcher with restart loop
│   ├── launch_gui_silent.vbs        # Optional GUI launcher with restart loop
│   ├── install_startup.vbs          # Legacy Startup-folder registration
│   ├── stop_kopied.bat              # Stop all services
│   └── verify_kopied.py             # Health check
├── vault\
│   ├── vault.pub                    # X25519 public key (used by writer)
│   ├── dedup.key                    # HMAC-SHA256 dedup key
│   ├── vault.key.dpapi              # DPAPI-wrapped private key (user-bound)
│   ├── vault.key.recovery           # Scrypt + AES-GCM recovery-wrapped private key
│   ├── vault.meta.json              # Key metadata
│   └── passkeys.json                # Registered WebAuthn public keys
├── assets\
│   ├── kopied.ico                   # Multi-size app icon (16–256)
│   ├── kopied-icon-preview.png      # 256px PNG preview
│   └── make_icon.py                 # Regenerates the icon (needs Pillow)
├── gui\
│   └── index.html                   # Web UI (single-page app + lock screen)
├── Clipboard\
│   └── Images\                      # Encrypted clipboard images (*.png.kenc)
├── Screenshots\                     # Encrypted screenshots (*.kenc)
├── index\
│   └── seen.sqlite3                 # HMAC dedup + encrypted text archive (SQLite WAL)
└── kopied.log                       # Activity log
```

| Source | Saved to | Dedup |
|--------|----------|-------|
| Clipboard text | `index\seen.sqlite3` (`KENC` BLOB) | Keyed HMAC-SHA256 |
| Clipboard images | `Clipboard\Images\*.png.kenc` | Keyed HMAC-SHA256 |
| Win+Shift+S / Snip / Win+PrtScn | `Screenshots\*.kenc` | Keyed HMAC-SHA256 |

## ⌨️ Commands

```bat
:: Register / refresh the logon task and Desktop shortcut
powershell -NoProfile -ExecutionPolicy Bypass -File C:\Kopied\bin\install_scheduled_task.ps1

:: Start the engine now (after the task is registered)
schtasks /Run /TN Kopied

:: Optional: start the GUI viewer server (silent, auto-restarts on crash)
wscript C:\Kopied\bin\launch_gui_silent.vbs

:: Debug (console output)
py -3 C:\Kopied\bin\kopied.py
py -3 C:\Kopied\bin\kopied_gui.py

:: Health check
py -3 C:\Kopied\bin\verify_kopied.py

:: Stop all
C:\Kopied\bin\stop_kopied.bat
```

## 📋 Dependencies

- **Python 3.10+** with:
  - `pywin32` — Windows clipboard API & DPAPI/LogonUser access
  - `Pillow` — Image processing
  - `cryptography` — X25519, HKDF-SHA256, AES-256-GCM, Scrypt, and WebAuthn signatures

```bat
py -3 -m pip install pywin32 Pillow cryptography
```

## 🚀 Install / startup (Windows)

The clipboard engine should stay running in the background after you log on. Use a **per-user Scheduled Task** (no admin). Do not also put a Startup-folder shortcut to the engine — that would be a duplicate starter. The engine already refuses a second instance via `kopied.lock` and a global mutex.

1. Keep the app at `C:\Kopied` (adjust paths in `bin\install_scheduled_task.ps1` if you install elsewhere).
2. Dependencies: `py -3 -m pip install pywin32 Pillow cryptography`
3. Register or refresh the task and the desktop GUI shortcut:

   ```bat
   powershell -NoProfile -ExecutionPolicy Bypass -File C:\Kopied\bin\install_scheduled_task.ps1
   ```

   The `Kopied` task starts `pythonw.exe` on `bin\kopied.py` at logon (15s delay), restarts on failure up to 999 times one minute apart, has no execution time limit, and runs on battery. A 10-minute repetition trigger starts it again only if it is not already running (`MultipleInstances: IgnoreNew`).

4. The desktop shortcut `Kopied.lnk` opens the web GUI with `pythonw` (no console window) and uses `assets\kopied.ico`. Regenerate the icon with `py -3 C:\Kopied\assets\make_icon.py` if you edit it.

5. Optional: a Startup-folder `Kopied GUI.lnk` can keep the archive viewer server (`bin\kopied_gui.py --no-browser`) listening at logon. That is separate from the engine task.

## 🗑️ Uninstall

```bat
powershell -ExecutionPolicy Bypass -File installer\uninstall.ps1
```

## ⚠️ Privacy Notice

**Kopied stores everything you copy** encrypted at rest under `C:\Kopied`. Keep your `RECOVERY_KEY.txt` private and offline, and lock the viewer when stepping away.

## 📄 License

[MIT](LICENSE) — Free to use, modify, and distribute.
