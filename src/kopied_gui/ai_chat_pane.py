"""AI Smart-Manage chat. Models only get read-only tools; results come back as a local review list."""

from __future__ import annotations

import html
import json
from typing import Any, Callable, Optional

from PySide6.QtCore import QObject, QRunnable, Qt, QThreadPool, QUrl, Signal
from PySide6.QtWidgets import (
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFormLayout,
    QCheckBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QTextBrowser,
    QVBoxLayout,
    QWidget,
)

from kopied_core.ai_providers import (
    AIProviderClient,
    AIProviderConfig,
    dpapi_decrypt_api_key,
    dpapi_encrypt_api_key,
)
from kopied_core.ai_tools import SmartManageOrchestrator, SmartManageTurnResult, sanitize_assistant_markdown
from kopied_core.db import VaultDatabase
from kopied_core.paths import KopiedPaths

CFG_KEY = "ai_provider_json"
API_KEY = "ai_provider_api_key"
PROVIDERS = ["offline", "ollama", "lm_studio", "gemini", "openai", "anthropic", "custom_openai"]
DEFAULT_URLS = {
    "ollama": "http://127.0.0.1:11434",
    "lm_studio": "http://127.0.0.1:1234",
    "gemini": "https://generativelanguage.googleapis.com",
    "openai": "https://api.openai.com",
    "anthropic": "https://api.anthropic.com",
    "custom_openai": "https://openrouter.ai/api",
}
CHIPS = [
    ("Find passwords & keys", "search for all possible passwords that are saved here"),
    ("Clutter & duplicates", "find clutter and duplicate items"),
    ("Large unpinned images", "find large images that are not favorited"),
]
_BLOCKED_SCHEMES = {"http", "https", "ftp", "file", "qrc"}


class SafeMarkdownBrowser(QTextBrowser):
    """No external resource ever loads, so a Markdown image beacon cannot exfiltrate anything."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setOpenExternalLinks(False)
        self.setOpenLinks(False)

    def loadResource(self, type_, url: QUrl):  # noqa: N802
        if url.scheme().lower() in _BLOCKED_SCHEMES or url.isRemote():
            return None
        return None


class _Sig(QObject):
    done = Signal(object, str)


class _QueryJob(QRunnable):
    def __init__(self, fn):
        super().__init__()
        self.fn, self.sig = fn, _Sig()

    def run(self) -> None:
        try:
            self.sig.done.emit(self.fn(), "")
        except Exception as exc:
            self.sig.done.emit(None, exc.__class__.__name__)


class ProviderDialog(QDialog):
    def __init__(self, cfg: Optional[AIProviderConfig], parent=None):
        super().__init__(parent)
        self.setWindowTitle("Configure AI provider")
        self.setMinimumWidth(440)
        form = QFormLayout(self)
        form.setContentsMargins(20, 18, 20, 18)
        form.setSpacing(10)
        self.ptype = QComboBox()
        self.ptype.addItems(PROVIDERS)
        self.url = QLineEdit()
        self.model = QLineEdit()
        self.key = QLineEdit()
        self.key.setEchoMode(QLineEdit.Password)
        self.local_full = QCheckBox("Allow full local context (loopback Ollama/LM Studio only)")
        form.addRow("Provider", self.ptype)
        form.addRow("Base URL", self.url)
        form.addRow("Model", self.model)
        form.addRow("API key", self.key)
        form.addRow("", self.local_full)
        note = QLabel("Cloud providers only ever receive anonymous category counts. Secrets never leave this PC.")
        note.setObjectName("muted")
        note.setWordWrap(True)
        form.addRow(note)
        bb = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        bb.accepted.connect(self.accept)
        bb.rejected.connect(self.reject)
        form.addRow(bb)
        self.ptype.currentTextChanged.connect(lambda t: self.url.setText(DEFAULT_URLS.get(t, "")) if not self.url.text() else None)
        if cfg:
            self.ptype.setCurrentText(cfg.provider_type)
            self.url.setText(cfg.base_url)
            self.model.setText(cfg.model)
            self.key.setText(cfg.api_key)
            self.local_full.setChecked(cfg.allow_local_full_context)

    def config(self) -> AIProviderConfig:
        t = self.ptype.currentText()
        return AIProviderConfig(
            provider_type=t,
            base_url=self.url.text().strip() or DEFAULT_URLS.get(t, ""),
            model=self.model.text().strip(),
            api_key=self.key.text(),
            allow_local_full_context=self.local_full.isChecked(),
        )


class AISmartManagePane(QWidget):
    reviewResultsReady = Signal(object)

    def __init__(self, paths: KopiedPaths, db: VaultDatabase, parent=None):
        super().__init__(parent)
        self._paths, self._db = paths, db
        self._supplier: Callable[[], list[dict[str, Any]]] = lambda: []
        self._jobs: list[_QueryJob] = []
        self.config: Optional[AIProviderConfig] = self._load_config()

        lay = QVBoxLayout(self)
        lay.setContentsMargins(10, 10, 10, 10)
        lay.setSpacing(8)
        head = QHBoxLayout()
        t = QLabel("Smart-Manage")
        t.setStyleSheet("font-size: 16px; font-weight: 600; color: #f8fafc;")
        head.addWidget(t)
        head.addStretch(1)
        cfg_btn = QPushButton("Configure AI…")
        cfg_btn.clicked.connect(self.open_config)
        head.addWidget(cfg_btn)
        lay.addLayout(head)

        badge_row = QHBoxLayout()
        self.badge = QLabel("")
        badge_row.addWidget(self.badge)
        badge_row.addStretch(1)
        lay.addLayout(badge_row)

        chips = QVBoxLayout()
        chips.setSpacing(5)
        for label, q in CHIPS:
            b = QPushButton(label)
            b.setObjectName("pill")
            b.clicked.connect(lambda _c=False, query=q: self.submit(query))
            chips.addWidget(b)
        lay.addLayout(chips)
        self.transcript = SafeMarkdownBrowser()
        lay.addWidget(self.transcript, 1)
        row = QHBoxLayout()
        self.input = QLineEdit()
        self.input.setPlaceholderText("Ask Kopied to find or organize items…")
        self.input.returnPressed.connect(lambda: self.submit(self.input.text()))
        send = QPushButton("Send")
        send.setObjectName("primary")
        send.clicked.connect(lambda: self.submit(self.input.text()))
        row.addWidget(self.input)
        row.addWidget(send)
        lay.addLayout(row)
        self._refresh_badge()

    # -- config --------------------------------------------------------
    def _load_config(self) -> Optional[AIProviderConfig]:
        raw = self._db.get_local_setting(CFG_KEY)
        if not raw:
            return None
        try:
            d = json.loads(raw.decode("utf-8"))
            key_blob = self._db.get_local_setting(API_KEY)
            d["api_key"] = dpapi_decrypt_api_key(key_blob) if key_blob else ""
            return AIProviderConfig(**d)
        except Exception:
            return None

    def save_config(self, cfg: AIProviderConfig) -> None:
        d = {k: getattr(cfg, k) for k in ("provider_type", "base_url", "model", "allow_local_full_context")}
        self._db.set_local_setting(CFG_KEY, json.dumps(d).encode("utf-8"))
        self._db.set_local_setting(API_KEY, dpapi_encrypt_api_key(cfg.api_key) if cfg.api_key else b"")
        self.config = cfg
        self._refresh_badge()

    def open_config(self) -> None:
        dlg = ProviderDialog(self.config, self)
        if dlg.exec():
            self.save_config(dlg.config())

    def privacy_mode(self) -> str:
        c = self.config
        if c is None or c.provider_type == "offline" or not c.model:
            return "offline"
        return c.effective_privacy_mode

    def _refresh_badge(self) -> None:
        mode = self.privacy_mode()
        text, obj = {
            "offline": ("Offline Local Scanner", "pill_info"),
            "local_context": ("Local Loopback", "pill_ok"),
            "cloud_redacted": ("Cloud (Redacted)", "pill_warn"),
        }[mode]
        self.badge.setText(text)
        self.badge.setObjectName(obj)
        self.badge.style().unpolish(self.badge)
        self.badge.style().polish(self.badge)

    # -- querying ------------------------------------------------------
    def set_unlocked_items_supplier(self, supplier_fn) -> None:
        self._supplier = supplier_fn

    def _orchestrator(self) -> SmartManageOrchestrator:
        if self.privacy_mode() == "offline":
            return SmartManageOrchestrator(None)
        return SmartManageOrchestrator(AIProviderClient(self.config))

    def execute_query(self, query: str, transport_fn=None) -> SmartManageTurnResult:
        items = self._supplier()
        result = self._orchestrator().run_user_query(query, items, transport_fn=transport_fn)
        self._show(query, result)
        return result

    def _show(self, query: str, result: SmartManageTurnResult) -> None:
        safe = sanitize_assistant_markdown(result.assistant_reply_markdown_safe)
        self.transcript.append(
            f"<p><b>You:</b> {html.escape(query)}</p>"
            f"<p><b>Kopied:</b> {html.escape(safe)}</p><hr>"
        )
        self.reviewResultsReady.emit(result)

    def submit(self, query: str) -> None:
        query = (query or "").strip()
        if not query:
            return
        self.input.clear()
        items = self._supplier()
        orch = self._orchestrator()
        job = _QueryJob(lambda: orch.run_user_query(query, items))
        job.sig.done.connect(lambda res, err, q=query: self._on_job(q, res, err))
        self._jobs.append(job)
        QThreadPool.globalInstance().start(job)

    def _on_job(self, query: str, result, err: str) -> None:
        if result is None:
            self.transcript.append(f"**Kopied:** The AI request failed ({err}). Nothing was changed.\n\n---")
            return
        self._show(query, result)

    def clear_sensitive_state(self) -> None:
        self.transcript.clear()
        self.input.clear()
        self._supplier = lambda: []
