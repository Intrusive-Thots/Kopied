"""Phase 1B tests: write-only capture daemon, clipboard privacy filter, IPC, watchdog."""

from __future__ import annotations

import io
import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

SRC = str(Path(__file__).resolve().parents[1] / "src")
if SRC not in sys.path:
    sys.path.insert(0, SRC)

from PIL import Image  # noqa: E402

from kopied_capture import main as cap  # noqa: E402
from kopied_core import vault  # noqa: E402
from kopied_core.db import VaultDatabase  # noqa: E402
from kopied_core.ipc import send_ipc_command  # noqa: E402
from kopied_core.paths import KopiedPaths  # noqa: E402
from kopied_core.version import (  # noqa: E402
    CLIP_CAN_CLOUD,
    CLIP_CAN_HISTORY,
    CLIP_EXCL_MONITOR,
    CLIP_KOPIED_INTERNAL,
)

PASSPHRASE = "Capture-Test-Passphrase-41!"
SECRET_TEXT = "ghp_CaptureTestSecretToken1234567890ABCDEF"


def _png(w: int = 480, h: int = 300, color=(20, 140, 220)) -> bytes:
    buf = io.BytesIO()
    Image.new("RGB", (w, h), color).save(buf, format="PNG")
    return buf.getvalue()


class TestClipboardPrivacyFilter(unittest.TestCase):
    IDS = {
        CLIP_EXCL_MONITOR: 100,
        CLIP_KOPIED_INTERNAL: 101,
        CLIP_CAN_HISTORY: 102,
        CLIP_CAN_CLOUD: 103,
    }

    def test_exclusion_markers_skip(self):
        self.assertEqual(
            cap.should_skip_clipboard_formats({100, 1}, self.IDS, lambda _f: None),
            (True, "excluded_monitor_processing"),
        )
        self.assertEqual(
            cap.should_skip_clipboard_formats({101, 13}, self.IDS, lambda _f: None),
            (True, "kopied_internal_copy"),
        )

    def test_dword_zero_skips_but_nonzero_allows(self):
        self.assertEqual(
            cap.should_skip_clipboard_formats({102, 13}, self.IDS, lambda _f: 0),
            (True, "excluded_clipboard_history"),
        )
        self.assertEqual(
            cap.should_skip_clipboard_formats({103, 13}, self.IDS, lambda _f: 0),
            (True, "excluded_cloud_clipboard"),
        )
        self.assertEqual(
            cap.should_skip_clipboard_formats({102, 103, 13}, self.IDS, lambda _f: 1),
            (False, ""),
        )

    def test_plain_text_and_image_formats_allowed(self):
        self.assertEqual(cap.should_skip_clipboard_formats({13, 1, 8}, self.IDS, lambda _f: None), (False, ""))


class _VaultCase(unittest.TestCase):
    """Initialise one vault per class (Argon2id is intentionally slow)."""

    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory(prefix="kopied_p1b_")
        cls.paths = KopiedPaths.resolve(cls._tmp.name)
        vault.initialize_vault(cls.paths, passphrase=PASSPHRASE)
        cls.session = vault.UnlockedVaultSession.unlock_with_passphrase(cls.paths, PASSPHRASE)

    @classmethod
    def tearDownClass(cls):
        cls.session.lock()
        cls._tmp.cleanup()

    def setUp(self):
        self.svc = cap.CaptureService(self.paths, screenshot_dirs=[])

    def tearDown(self):
        self.svc.stop()

    def _row(self, item_id):
        db = VaultDatabase(self.paths, node_id="reader")
        try:
            return db.get_item(item_id)
        finally:
            db.close()


class TestCaptureService(_VaultCase):
    def test_inline_text_roundtrip_and_no_plaintext_on_disk(self):
        item_id = self.svc.capture_text_payload(SECRET_TEXT, source_app="unit.exe")
        self.assertIsNotNone(item_id)
        row = self._row(item_id)
        self.assertEqual(self.session.decrypt_item_payload(row, self.paths), SECRET_TEXT.encode())
        self.assertFalse(row["has_ext_blob"])
        self.svc.stop()
        for root, _dirs, files in os.walk(self.paths.data_dir):
            for name in files:
                full = os.path.join(root, name)
                with open(full, "rb") as fh:
                    self.assertNotIn(SECRET_TEXT.encode(), fh.read(), msg=name)

    def test_large_text_spills_to_external_kenc(self):
        big = ("kopied-large-" * 1000)[:12000]
        item_id = self.svc.capture_text_payload(big)
        row = self._row(item_id)
        self.assertTrue(row["has_ext_blob"])
        self.assertTrue(os.path.isfile(self.paths.blob_path(item_id)))
        self.assertEqual(self.session.decrypt_item_payload(row, self.paths), big.encode())

    def test_image_capture_creates_thumbnail_and_roundtrips(self):
        png = _png(700, 420, (200, 40, 90))
        item_id = self.svc.capture_image_bytes(png, kind=vault.KIND_SCREENSHOT)
        self.assertIsNotNone(item_id)
        row = self._row(item_id)
        self.assertEqual(self.session.decrypt_item_payload(row, self.paths), png)
        meta = self.session.decrypt_capture_meta(row)
        self.assertEqual((meta["w"], meta["h"]), (700, 420))
        db = VaultDatabase(self.paths, node_id="reader")
        try:
            th = db.get_thumbnail_blob(item_id)
        finally:
            db.close()
        thumb = self.session.decrypt_thumbnail(item_id, row["key_epoch"], row["enc_dek"], th["enc_thumb"])
        with Image.open(io.BytesIO(thumb)) as im:
            self.assertEqual(im.format, "WEBP")
            self.assertLessEqual(max(im.size), 320)

    def test_burst_duplicate_notifications_debounced(self):
        first = self.svc.capture_text_payload("debounce me once")
        self.assertIsNotNone(first)
        self.assertIsNone(self.svc.capture_text_payload("debounce me once"))

    def test_empty_and_whitespace_skipped(self):
        self.assertIsNone(self.svc.capture_text_payload(""))
        self.assertIsNone(self.svc.capture_text_payload("   \n\t "))

    def test_log_never_contains_clipboard_content(self):
        self.svc.capture_text_payload(SECRET_TEXT + "-log")
        self.svc.stop()
        with open(self.paths.log_path, "r", encoding="utf-8", errors="replace") as fh:
            log = fh.read()
        self.assertNotIn("ghp_", log)
        self.assertIn("Captured item", log)

    def test_daemon_holds_no_private_keys(self):
        self.svc.capture_text_payload("sealer load trigger")
        sealer = self.svc._sealer
        self.assertIsNotNone(sealer)
        for attr in ("mvk_priv", "_mvk_priv", "meta_key", "_meta_key", "dedup_key", "_dedup_key", "sign_priv"):
            self.assertFalse(hasattr(sealer, attr), attr)


class TestWaitingForVault(unittest.TestCase):
    def test_uninitialised_vault_waits_and_skips(self):
        with tempfile.TemporaryDirectory(prefix="kopied_p1b_empty_") as tmp:
            svc = cap.CaptureService(KopiedPaths.resolve(tmp), screenshot_dirs=[])
            try:
                self.assertIsNone(svc.capture_text_payload("nothing to seal with"))
                self.assertEqual(svc.handle_ping_status()["state"], "waiting_for_vault_init")
                self.assertFalse(svc.handle_ping_status()["vault_initialized"])
            finally:
                svc.stop()


class TestIPCAndTTL(_VaultCase):
    def test_ping_pause_checkpoint_over_live_pipe(self):
        self.svc.start(enable_clipboard_listener=False, enable_screenshot_watcher=False)
        ping = send_ipc_command(self.paths, "ping_status")
        self.assertTrue(ping["ok"], ping)

        paused = send_ipc_command(self.paths, "pause_capture", {"seconds": 30})
        self.assertTrue(paused["ok"], paused)
        self.assertIsNone(self.svc.capture_text_payload("captured while paused"))

        resumed = send_ipc_command(self.paths, "pause_capture", {"seconds": 0})
        self.assertTrue(resumed["ok"], resumed)
        self.assertIsNotNone(self.svc.capture_text_payload("captured after resume"))

        cp = send_ipc_command(self.paths, "checkpoint_for_vacuum")
        self.assertTrue(cp["ok"], cp)

    def test_forbidden_command_rejected(self):
        self.svc.start(enable_clipboard_listener=False, enable_screenshot_watcher=False)
        resp = send_ipc_command(self.paths, "decrypt", {"item_id": "x"})
        self.assertFalse(resp["ok"])
        self.assertEqual(resp["error"], "ERR_FORBIDDEN_COMMAND")

    def test_pause_is_clamped_to_24h(self):
        out = self.svc.handle_pause_capture({"seconds": 10**9})
        self.assertLessEqual(out["paused_remaining_s"], cap.MAX_PAUSE_SECONDS)
        self.svc.handle_pause_capture({"seconds": 0})

    def test_ttl_purge_runs_without_session_keys(self):
        item_id = self.svc.capture_text_payload("short lived scratch value", ttl_seconds=-5)
        self.assertIsNotNone(item_id)
        expired, _trash = self.svc.run_ttl_purge_once()
        self.assertGreaterEqual(expired, 1)
        row = self._row(item_id)
        self.assertIsNotNone(row["deleted_at_utc"])
        self.assertIsNone(row["enc_payload"])


class TestWatchdog(_VaultCase):
    def _write_hb(self, age_s: float, pid: int = 0):
        doc = {"pid": pid, "epoch_s": time.time() - age_s, "state": "running"}
        with open(self.paths.heartbeat_path, "w", encoding="utf-8") as fh:
            json.dump(doc, fh)

    def test_healthy_daemon_is_noop(self):
        self.svc.start(enable_clipboard_listener=False, enable_screenshot_watcher=False)
        self.svc.write_heartbeat()
        spawned = []
        res = cap.run_watchdog_check(self.paths, spawner_fn=lambda *_a, **_k: spawned.append(1))
        self.assertEqual(res["action"], "noop")
        self.assertTrue(res["healthy"])
        self.assertEqual(spawned, [])

    def test_stale_heartbeat_triggers_restart(self):
        self._write_hb(age_s=300)
        spawned = []
        res = cap.run_watchdog_check(self.paths, spawner_fn=lambda *_a, **_k: spawned.append(1))
        self.assertEqual(res["action"], "restarted")
        self.assertEqual(res["reason"], "heartbeat_stale")
        self.assertEqual(len(spawned), 1)

    def test_missing_heartbeat_triggers_restart(self):
        if os.path.exists(self.paths.heartbeat_path):
            os.remove(self.paths.heartbeat_path)
        spawned = []
        res = cap.run_watchdog_check(self.paths, spawner_fn=lambda *_a, **_k: spawned.append(1))
        self.assertEqual(res["action"], "restarted")
        self.assertEqual(len(spawned), 1)

    def test_fresh_heartbeat_but_dead_ipc_triggers_restart(self):
        self._write_hb(age_s=1)  # fresh file, but no pipe server is running
        spawned = []
        res = cap.run_watchdog_check(self.paths, spawner_fn=lambda *_a, **_k: spawned.append(1))
        self.assertEqual(res["action"], "restarted")
        self.assertEqual(res["reason"], "ipc_unresponsive")


class TestDaemonStaysQtFree(unittest.TestCase):
    def test_no_pyside6_in_capture_module(self):
        src = Path(cap.__file__).read_text(encoding="utf-8")
        for line in src.splitlines():
            stripped = line.strip()
            if stripped.startswith(("import ", "from ")):
                self.assertNotIn("PySide6", stripped)
                self.assertNotIn("shiboken6", stripped)


if __name__ == "__main__":
    unittest.main()
