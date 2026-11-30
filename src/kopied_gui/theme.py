"""Dark slate theme for Kopied."""

from __future__ import annotations

DARK_QSS = """
* { font-family: "Segoe UI", sans-serif; font-size: 13px; color: #f3f4f6; }
QMainWindow, QDialog, QWidget#root { background: #0b0f17; }
QWidget { background: transparent; }
QFrame#card, QGroupBox { background: #111827; border: 1px solid #1f2937; border-radius: 10px; }
QGroupBox { margin-top: 14px; padding: 12px; }
QGroupBox::title { subcontrol-origin: margin; left: 12px; padding: 0 6px; color: #9ca3af; }
QLabel#title { font-size: 22px; font-weight: 600; }
QLabel#muted { color: #9ca3af; }
QLabel#pill_ok { background: #064e3b; color: #6ee7b7; border-radius: 9px; padding: 2px 10px; }
QLabel#pill_warn { background: #78350f; color: #fcd34d; border-radius: 9px; padding: 2px 10px; }
QLabel#pill_info { background: #1e3a8a; color: #93c5fd; border-radius: 9px; padding: 2px 10px; }
QLabel#pill_bad { background: #7f1d1d; color: #fca5a5; border-radius: 9px; padding: 2px 10px; }
QPushButton { background: #1f2937; border: 1px solid #374151; border-radius: 8px; padding: 6px 14px; }
QPushButton:hover { background: #273449; }
QPushButton:disabled { color: #6b7280; background: #151c29; }
QPushButton#primary { background: #3b82f6; border-color: #3b82f6; color: white; }
QPushButton#primary:hover { background: #2563eb; }
QPushButton#danger { background: #7f1d1d; border-color: #ef4444; }
QPushButton#danger:hover { background: #991b1b; }
QPushButton#pill { border-radius: 14px; padding: 4px 12px; }
QPushButton#pill:checked { background: #3b82f6; border-color: #3b82f6; }
QLineEdit, QPlainTextEdit, QTextEdit, QTextBrowser, QComboBox, QSpinBox {
    background: #0f172a; border: 1px solid #1f2937; border-radius: 8px; padding: 6px; selection-background-color: #3b82f6; }
QLineEdit:focus, QPlainTextEdit:focus, QComboBox:focus { border-color: #3b82f6; }
QListView, QListWidget, QTableView, QTableWidget, QTreeView {
    background: #0f172a; border: 1px solid #1f2937; border-radius: 8px; alternate-background-color: #111827;
    gridline-color: #1f2937; }
QListView::item:selected, QListWidget::item:selected, QTableView::item:selected {
    background: #1d4ed8; color: white; }
QHeaderView::section { background: #111827; color: #9ca3af; border: none; border-bottom: 1px solid #1f2937; padding: 6px; }
QTabWidget::pane { border: 1px solid #1f2937; border-radius: 8px; top: -1px; }
QTabBar::tab { background: #111827; border: 1px solid #1f2937; padding: 8px 18px; margin-right: 2px;
    border-top-left-radius: 8px; border-top-right-radius: 8px; }
QTabBar::tab:selected { background: #1d4ed8; }
QScrollBar:vertical { background: #0b0f17; width: 10px; }
QScrollBar::handle:vertical { background: #374151; border-radius: 5px; min-height: 24px; }
QScrollBar::add-line, QScrollBar::sub-line { height: 0; width: 0; }
QCheckBox::indicator { width: 16px; height: 16px; border: 1px solid #4b5563; border-radius: 4px; background: #0f172a; }
QCheckBox::indicator:checked { background: #3b82f6; border-color: #3b82f6; }
QSplitter::handle { background: #1f2937; }
QToolTip { background: #111827; border: 1px solid #374151; color: #f3f4f6; }
"""


def apply_kopied_theme(app) -> None:
    from PySide6.QtGui import QColor, QPalette
    from PySide6.QtWidgets import QStyleFactory

    app.setStyle(QStyleFactory.create("Fusion"))
    pal = QPalette()
    pal.setColor(QPalette.Window, QColor("#0b0f17"))
    pal.setColor(QPalette.WindowText, QColor("#f3f4f6"))
    pal.setColor(QPalette.Base, QColor("#0f172a"))
    pal.setColor(QPalette.AlternateBase, QColor("#111827"))
    pal.setColor(QPalette.Text, QColor("#f3f4f6"))
    pal.setColor(QPalette.Button, QColor("#1f2937"))
    pal.setColor(QPalette.ButtonText, QColor("#f3f4f6"))
    pal.setColor(QPalette.Highlight, QColor("#3b82f6"))
    pal.setColor(QPalette.HighlightedText, QColor("#ffffff"))
    pal.setColor(QPalette.ToolTipBase, QColor("#111827"))
    pal.setColor(QPalette.ToolTipText, QColor("#f3f4f6"))
    app.setPalette(pal)
    app.setStyleSheet(DARK_QSS)
