# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller --onedir multi-executable spec for Kopied Desktop Edition v4.1.

Produces dist\\Kopied\\KopiedCapture.exe and dist\\Kopied\\Kopied.exe sharing
dist\\Kopied\\_internal\\ via a single COLLECT() call without MERGE().
"""

capture_a = Analysis(
    ["../src/kopied_capture/main.py"],
    pathex=["../src"],
    binaries=[],
    datas=[],
    hiddenimports=[],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["PySide6", "shiboken6", "tkinter", "unittest", "test"],
    noarchive=False,
    optimize=0,
)

gui_a = Analysis(
    ["../src/kopied_gui/app.py"],
    pathex=["../src"],
    binaries=[],
    datas=[
        ("../assets/kopied.ico", "assets"),
        ("../assets/kopied-icon-preview.png", "assets"),
    ],
    hiddenimports=[],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["tkinter", "unittest", "test"],
    noarchive=False,
    optimize=0,
)

capture_pyz = PYZ(capture_a.pure)
gui_pyz = PYZ(gui_a.pure)

capture_exe = EXE(
    capture_pyz,
    capture_a.scripts,
    [],
    exclude_binaries=True,
    name="KopiedCapture",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon="../assets/kopied.ico",
    version="version_info.txt",
)

gui_exe = EXE(
    gui_pyz,
    gui_a.scripts,
    [],
    exclude_binaries=True,
    name="Kopied",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon="../assets/kopied.ico",
    version="version_info.txt",
)

coll = COLLECT(
    capture_exe,
    capture_a.binaries,
    capture_a.datas,
    gui_exe,
    gui_a.binaries,
    gui_a.datas,
    strip=False,
    upx=False,
    upx_exclude=[],
    name="Kopied",
)
