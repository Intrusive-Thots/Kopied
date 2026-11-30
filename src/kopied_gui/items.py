"""Shared in-RAM item loader used by the Vault browser, Management tab, and AI pane.

Decrypts only what a list view needs (capture/user metadata + text). Image payloads are never
decrypted here. Everything returned lives in RAM and is dropped on lock."""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
from typing import Any, Optional

from kopied_core.db import VaultDatabase
from kopied_core.paths import KopiedPaths
from kopied_core.secret_scanner import scan_text_for_secrets
from kopied_core.vault import KIND_IMAGE, KIND_SCREENSHOT, KIND_TEXT, UnlockedVaultSession

KIND_LABELS = {KIND_TEXT: "text", KIND_IMAGE: "image", KIND_SCREENSHOT: "screenshot"}
LARGE_MEDIA_BYTES = 5 * 1024 * 1024
MAX_TEXT_FOR_LIST = 200_000


def _parse_utc(s: str) -> Optional[datetime]:
    try:
        return datetime.fromisoformat((s or "").replace("Z", "+00:00"))
    except ValueError:
        return None


def age_days(created_at_utc: str, now: Optional[datetime] = None) -> float:
    dt = _parse_utc(created_at_utc)
    if dt is None:
        return 0.0
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return ((now or datetime.now(timezone.utc)) - dt).total_seconds() / 86400.0


def make_preview(text: str, limit: int = 140) -> str:
    one = " ".join((text or "").split())
    return one if len(one) <= limit else one[: limit - 1] + "…"


def load_items(
    session: UnlockedVaultSession,
    db: VaultDatabase,
    paths: KopiedPaths,
    *,
    only_trashed: bool = False,
    limit: int = 10_000,
    scan: bool = True,
) -> list[dict[str, Any]]:
    cols = {c["collection_id"]: c.get("name", "") for c in db.list_collections(session)}
    rows = db.list_items(only_trashed=only_trashed, limit=limit)
    out: list[dict[str, Any]] = []
    for row in rows:
        try:
            cap = session.decrypt_capture_meta(row)
        except Exception:
            cap = {}
        try:
            user = session.decrypt_user_meta(row) if row.get("enc_user_meta") else {}
        except Exception:
            user = {}
        kind = int(row["kind"])
        text = ""
        if kind == KIND_TEXT:
            try:
                text = session.decrypt_item_payload(row, paths).decode("utf-8", errors="replace")[:MAX_TEXT_FOR_LIST]
            except Exception:
                text = ""
        flags: list[str] = []
        if scan and text:
            flags = sorted({m.category for m in scan_text_for_secrets(text)})
        out.append(
            {
                "item_id": row["item_id"],
                "kind": KIND_LABELS.get(kind, "text"),
                "kind_id": kind,
                "text": text,
                "preview": make_preview(text) if kind == KIND_TEXT else f"[{KIND_LABELS.get(kind, 'image')}] {cap.get('w', '?')}×{cap.get('h', '?')}",
                "bytes_size": int(cap.get("bytes") or len(text.encode("utf-8"))),
                "created_at_utc": row["created_at_utc"],
                "fav": bool(user.get("fav", False)),
                "tags": list(user.get("tags") or []),
                "collection_id": row.get("collection_id"),
                "collection_name": cols.get(row.get("collection_id"), ""),
                "dedup_hmac": row.get("dedup_hmac"),
                "flags": flags,
                "trashed": bool(row.get("trashed_at_utc")),
                "w": cap.get("w"),
                "h": cap.get("h"),
                "app": cap.get("app", ""),
                "row": row,
            }
        )
    mark_duplicates(out)
    return out


def mark_duplicates(items: list[dict[str, Any]]) -> None:
    counts = Counter(i["dedup_hmac"] for i in items if i.get("dedup_hmac") and not i.get("trashed"))
    for i in items:
        i["dup_count"] = counts.get(i.get("dedup_hmac"), 0) if i.get("dedup_hmac") else 0


def for_ai(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Strip to the contract SmartManageOrchestrator expects (no raw DB rows)."""
    keys = ("item_id", "kind", "text", "bytes_size", "created_at_utc", "fav", "tags", "collection_name", "dedup_hmac")
    return [{k: i.get(k) for k in keys} for i in items if not i.get("trashed")]


def apply_smart_view(items: list[dict[str, Any]], view: str) -> list[dict[str, Any]]:
    if view == "trash":
        return [i for i in items if i["trashed"]]
    active = [i for i in items if not i["trashed"]]
    if view == "all":
        return active
    if view == "secrets":
        return [i for i in active if set(i["flags"]) & {"api_key", "token", "password"}]
    if view == "bip39":
        return [i for i in active if "bip39_seed" in i["flags"]]
    if view == "otp":
        return [i for i in active if "otp" in i["flags"]]
    if view == "large":
        return [i for i in active if i["kind_id"] != KIND_TEXT and i["bytes_size"] > LARGE_MEDIA_BYTES]
    if view == "old_90d":
        return [i for i in active if age_days(i["created_at_utc"]) > 90]
    if view == "untagged":
        return [i for i in active if not i["tags"]]
    if view == "duplicates":
        return [i for i in active if i.get("dup_count", 0) > 1]
    return active
