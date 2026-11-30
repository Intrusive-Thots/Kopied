"""Filesystem layout and deterministic path resolution for Kopied v4.1."""

from __future__ import annotations

import os
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

LEGACY_V3_DIR = r"C:\Kopied"
_ITEM_ID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")


def default_data_dir() -> str:
    override = os.environ.get("KOPIED_DATA_DIR", "").strip()
    if override:
        return os.path.abspath(override)
    local_app = os.environ.get("LOCALAPPDATA") or os.path.expanduser(r"~\AppData\Local")
    return os.path.join(local_app, "Kopied")


def default_install_dir() -> str:
    if getattr(sys, "frozen", False):
        return os.path.dirname(os.path.abspath(sys.executable))
    local_app = os.environ.get("LOCALAPPDATA") or os.path.expanduser(r"~\AppData\Local")
    return os.path.join(local_app, "Programs", "Kopied")


def asset_path(name: str) -> str:
    if getattr(sys, "frozen", False):
        base = getattr(sys, "_MEIPASS", os.path.join(os.path.dirname(sys.executable), "_internal"))
        cand = os.path.join(base, "assets", name)
        if os.path.exists(cand):
            return cand
        return os.path.join(os.path.dirname(sys.executable), "assets", name)
    repo_root = Path(__file__).resolve().parents[2]
    return str(repo_root / "assets" / name)


def validate_entity_id(entity_id: str) -> str:
    """Validate UUID format strictly to prevent any path traversal."""
    cleaned = (entity_id or "").strip().lower()
    if not _ITEM_ID_RE.match(cleaned):
        raise ValueError(f"Invalid UUID entity_id: {entity_id!r}")
    return cleaned


def current_user_sid_string() -> str:
    if os.name != "nt":
        return "localuser"
    try:
        import win32api
        import win32security

        tok = win32security.OpenProcessToken(win32api.GetCurrentProcess(), win32security.TOKEN_QUERY)
        try:
            user_sid, _ = win32security.GetTokenInformation(tok, win32security.TokenUser)
            return win32security.ConvertSidToStringSid(user_sid)
        finally:
            win32api.CloseHandle(tok)
    except Exception:
        return os.environ.get("USERNAME", "localuser")


def current_user_principal() -> str:
    if os.name == "nt":
        try:
            import win32api

            sam = win32api.GetUserNameEx(2)
            if sam:
                return sam
        except Exception:
            pass
    domain = os.environ.get("USERDOMAIN", "")
    user = os.environ.get("USERNAME", "")
    return f"{domain}\\{user}" if domain and user else (user or "localuser")


def restrict_path_to_current_user(path: str) -> None:
    if os.name != "nt" or not os.path.exists(path):
        return
    principal = current_user_principal()
    if not principal:
        return
    is_dir = os.path.isdir(path)
    perm = f"{principal}:(OI)(CI)F" if is_dir else f"{principal}:(F)"
    kw = {"creationflags": subprocess.CREATE_NO_WINDOW} if hasattr(subprocess, "CREATE_NO_WINDOW") else {}
    try:
        subprocess.run(
            ["icacls", path, "/inheritance:r", "/grant:r", perm],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
            **kw,
        )
    except OSError:
        pass


def atomic_write_bytes(path: str, data: bytes, restrict_acl: bool = False) -> None:
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    tmp = f"{path}.tmp.{os.getpid()}.{os.urandom(4).hex()}"
    try:
        with open(tmp, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
        if restrict_acl:
            restrict_path_to_current_user(path)
    finally:
        if os.path.exists(tmp):
            try:
                os.remove(tmp)
            except OSError:
                pass


@dataclass(frozen=True)
class KopiedPaths:
    data_dir: str

    @classmethod
    def resolve(cls, data_dir: Optional[str] = None) -> "KopiedPaths":
        return cls(os.path.abspath(data_dir or default_data_dir()))

    @property
    def vault_dir(self) -> str:
        return os.path.join(self.data_dir, "vault")

    @property
    def slots_dir(self) -> str:
        return os.path.join(self.vault_dir, "slots")

    @property
    def pub_key_path(self) -> str:
        return os.path.join(self.vault_dir, "vault.pub")

    @property
    def vault_meta_path(self) -> str:
        return os.path.join(self.vault_dir, "vault.meta.json")

    @property
    def passphrase_slot_path(self) -> str:
        return os.path.join(self.slots_dir, "passphrase.slot")

    @property
    def recovery_slot_path(self) -> str:
        return os.path.join(self.slots_dir, "recovery.slot")

    @property
    def hello_cng_slot_path(self) -> str:
        return os.path.join(self.slots_dir, "hello_cng.slot")

    @property
    def dpapi_slot_path(self) -> str:
        return os.path.join(self.slots_dir, "dpapi_convenience.slot")

    @property
    def cloud_slot_path(self) -> str:
        return os.path.join(self.slots_dir, "cloud.slot")

    @property
    def vault_db_path(self) -> str:
        return os.path.join(self.data_dir, "vault.db")

    @property
    def thumbs_db_path(self) -> str:
        return os.path.join(self.data_dir, "thumbs.db")

    @property
    def blobs_dir(self) -> str:
        return os.path.join(self.data_dir, "blobs")

    @property
    def heartbeat_path(self) -> str:
        return os.path.join(self.data_dir, "daemon.heartbeat")

    @property
    def ipc_nonce_path(self) -> str:
        return os.path.join(self.data_dir, "ipc.nonce")

    @property
    def log_path(self) -> str:
        return os.path.join(self.data_dir, "kopied.log")

    @property
    def pipe_name(self) -> str:
        return rf"\\.\pipe\KopiedCapture_{current_user_sid_string()}"

    def blob_path(self, item_id: str) -> str:
        """Deterministic local blob path derived strictly from validated UUID item_id."""
        clean = validate_entity_id(item_id)
        prefix = clean.replace("-", "")[:2]
        return os.path.join(self.blobs_dir, prefix, f"{clean}.kenc")

    def ensure_base_dirs(self, restrict_acl: bool = True) -> None:
        os.makedirs(self.data_dir, exist_ok=True)
        if restrict_acl:
            restrict_path_to_current_user(self.data_dir)
        for sub in (self.vault_dir, self.slots_dir, self.blobs_dir):
            os.makedirs(sub, exist_ok=True)
