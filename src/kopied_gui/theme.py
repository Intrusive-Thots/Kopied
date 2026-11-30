"""Dark slate theme for Kopied."""

from __future__ import annotations

DARK_QSS = """
* { font-family: "Segoe UI", sans-serif; font-size: 13px; color: #f1f5f9; }
QMainWindow, QDialog, QWidget#root { background: #0a0e14; }
QWidget { background: transparent; }
QFrame#card, QGroupBox { background: #11161f; border: 1px solid #1e293b; border-radius: 12px; }
QGroupBox { margin-top: 16px; padding: 14px; font-weight: 600; }
QGroupBox::title { subcontrol-origin: margin; left: 14px; padding: 0 6px; color: #94a3b8; }
QLabel#title { font-size: 20px; font-weight: 600; color: #f8fafc; }
QLabel#muted { color: #94a3b8; }
QLabel#pill_ok { background: #064e3b; color: #6ee7b7; border: 1px solid #047857; border-radius: 10px; padding: 3px 10px; font-weight: 500; }
QLabel#pill_warn { background: #78350f; color: #fcd34d; border: 1px solid #b45309; border-radius: 10px; padding: 3px 10px; font-weight: 500; }
QLabel#pill_info { background: #134e4a; color: #5eead4; border: 1px solid #0f766e; border-radius: 10px; padding: 3px 10px; font-weight: 500; }
QLabel#pill_bad { background: #7f1d1d; color: #fca5a5; border: 1px solid #b91c1c; border-radius: 10px; padding: 3px 10px; font-weight: 500; }
QPushButton { background: #161d29; border: 1px solid #263042; border-radius: 8px; padding: 7px 14px; font-weight: 500; }
QPushButton:hover { background: #1e293b; border-color: #334155; }
QPushButton:pressed { background: #0f172a; }
QPushButton:disabled { color: #475569; background: #11161f; border-color: #1e293b; }
QPushButton#primary { background: #0d9488; border: 1px solid #14b8a6; color: #ffffff; font-weight: 600; }
QPushButton#primary:hover { background: #0f766e; border-color: #2dd4bf; }
QPushButton#primary:pressed { background: #115e59; }
QPushButton#primary:disabled { color: #64748b; background: #161d29; border-color: #1e293b; }
QPushButton#danger { background: #2a1215; border: 1px solid #7f1d1d; color: #fca5a5; }
QPushButton#danger:hover { background: #7f1d1d; border-color: #ef4444; color: #ffffff; }
QPushButton#danger:disabled { background: #161d29; border-color: #1e293b; color: #475569; }
QPushButton#ghost { background: transparent; border: 1px solid transparent; color: #94a3b8; }
QPushButton#ghost:hover { background: #161d29; color: #f1f5f9; }
QPushButton#pill { border-radius: 14px; padding: 4px 12px; background: #11161f; border: 1px solid #1e293b; color: #cbd5e1; }
QPushButton#pill:hover { background: #161d29; border-color: #334155; }
QPushButton#pill:checked { background: #0d9488; border-color: #14b8a6; color: #ffffff; font-weight: 600; }
QLineEdit, QPlainTextEdit, QTextEdit, QTextBrowser, QComboBox, QSpinBox {
    background: #0d121a; border: 1px solid #1e293b; border-radius: 8px; padding: 7px 10px;
    selection-background-color: #0d9488; selection-color: #ffffff; }
QComboBox::drop-down { border: none; width: 24px; }
QLineEdit:focus, QPlainTextEdit:focus, QTextEdit:focus, QComboBox:focus, QSpinBox:focus { border-color: #14b8a6; }
QListView, QListWidget, QTableView, QTableWidget, QTreeView {
    background: #0d121a; border: 1px solid #1e293b; border-radius: 10px; alternate-background-color: #11161f;
    gridline-color: transparent; outline: none; }
QTableView::item, QTableWidget::item { padding: 4px 8px; border-bottom: 1px solid #151c27; }
QListView::item { padding: 6px 10px; border-radius: 6px; }
QListView::item:selected, QListWidget::item:selected, QTableView::item:selected, QTableWidget::item:selected {
    background: #134e4a; color: #f8fafc; }
QHeaderView::section { background: #11161f; color: #94a3b8; border: none; border-bottom: 1px solid #1e293b; padding: 7px 8px; font-weight: 600; }
QTabWidget::pane { border: 1px solid #1e293b; border-radius: 10px; top: -1px; background: #0d121a; padding: 6px; }
QTabBar::tab { background: #11161f; border: 1px solid #1e293b; color: #94a3b8; padding: 8px 20px; margin-right: 4px;
    border-top-left-radius: 8px; border-top-right-radius: 8px; font-weight: 500; }
QTabBar::tab:hover { color: #f1f5f9; background: #161d29; }
QTabBar::tab:selected { background: #0d9488; border-color: #14b8a6; color: #ffffff; font-weight: 600; }
QMenu { background: #161d29; border: 1px solid #263042; border-radius: 8px; padding: 4px; }
QMenu::item { padding: 6px 18px; border-radius: 6px; color: #f1f5f9; }
QMenu::item:selected { background: #0d9488; color: #ffffff; }
QMenu::separator { height: 1px; background: #1e293b; margin: 4px 8px; }
QScrollBar:vertical { background: transparent; width: 8px; margin: 2px; }
QScrollBar::handle:vertical { background: #334155; border-radius: 4px; min-height: 28px; }
QScrollBar::handle:vertical:hover { background: #475569; }
QScrollBar:horizontal { background: transparent; height: 8px; margin: 2px; }
QScrollBar::handle:horizontal { background: #334155; border-radius: 4px; min-width: 28px; }
QScrollBar::handle:horizontal:hover { background: #475569; }
QScrollBar::add-line, QScrollBar::sub-line { height: 0; width: 0; }
QCheckBox::indicator { width: 16px; height: 16px; border: 1px solid #475569; border-radius: 4px; background: #0d121a; }
QCheckBox::indicator:checked { background: #0d9488; border-color: #14b8a6; }
QSplitter::handle { background: #1e293b; width: 2px; height: 2px; }
QSplitter::handle:hover { background: #14b8a6; }
QToolTip { background: #161d29; border: 1px solid #334155; color: #f1f5f9; padding: 4px 8px; border-radius: 6px; }
"""


def _enable_dark_titlebar(hwnd: int) -> None:
    import ctypes
    import sys

    if sys.platform != "win32" or not hwnd:
        return
    try:
        dwm = ctypes.windll.dwmapi
        val = ctypes.c_int(1)
        for attr in (20, 19):  # DWMWA_USE_IMMERSIVE_DARK_MODE (Win11 / Win10)
            if dwm.DwmSetWindowAttribute(ctypes.c_void_p(hwnd), attr, ctypes.byref(val), ctypes.sizeof(val)) == 0:
                break
    except Exception:
        pass


def apply_kopied_theme(app) -> None:
    from PySide6.QtCore import QEvent, QObject
    from PySide6.QtGui import QColor, QPalette
    from PySide6.QtWidgets import QStyleFactory, QWidget

    app.setStyle(QStyleFactory.create("Fusion"))
    pal = QPalette()
    pal.setColor(QPalette.Window, QColor("#0a0e14"))
    pal.setColor(QPalette.WindowText, QColor("#f1f5f9"))
    pal.setColor(QPalette.Base, QColor("#0d121a"))
    pal.setColor(QPalette.AlternateBase, QColor("#11161f"))
    pal.setColor(QPalette.Text, QColor("#f1f5f9"))
    pal.setColor(QPalette.Button, QColor("#161d29"))
    pal.setColor(QPalette.ButtonText, QColor("#f1f5f9"))
    pal.setColor(QPalette.Highlight, QColor("#0d9488"))
    pal.setColor(QPalette.HighlightedText, QColor("#ffffff"))
    pal.setColor(QPalette.ToolTipBase, QColor("#161d29"))
    pal.setColor(QPalette.ToolTipText, QColor("#f1f5f9"))
    app.setPalette(pal)
    app.setStyleSheet(DARK_QSS)

    class _DarkTitleBarFilter(QObject):
        def eventFilter(self, obj, ev):  # noqa: N802
            if ev.type() == QEvent.Show and isinstance(obj, QWidget) and obj.isWindow():
                _enable_dark_titlebar(int(obj.winId()))
            return False

    if not hasattr(app, "_kopied_dark_titlebar_filter"):
        f = _DarkTitleBarFilter(app)
        app._kopied_dark_titlebar_filter = f
        app.installEventFilter(f)
