"""Comprehensive Phase 1A unit tests for `kopied_core` (Vault, DB, IPC, WinAuth)."""

from __future__ import annotations

import ctypes
import hashlib
import importlib.util
import os
import sqlite3
import struct
import sys
import tempfile
import unittest
from ctypes import wintypes
from datetime import datetime, timedelta, timezone
from io import BytesIO
from pathlib import Path
from unittest import mock

_REPO_ROOT = Path(__file__).resolve().parents[1]
_SRC_DIR = str(_REPO_ROOT / "src")
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

from cryptography.hazmat.primitives.asymmetric import ed25519
from PIL import Image

from kopied_core import db, ipc, vault, winauth
from kopied_core.paths import KopiedPaths, atomic_write_bytes


def _make_test_png(width: int = 640, height: int = 400, color: tuple[int, int, int] = (30, 144, 255)) -> bytes:
    img = Image.new("RGB", (width, height), color=color)
    buf = BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def _load_legacy_v3_module():
    v3_path = _REPO_ROOT / "bin" / "kopied_vault.py"
    spec = importlib.util.spec_from_file_location("kopied_vault_v3_legacy", str(v3_path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _tpm_key_exists(key_name: str) -> bool:
    if os.name != "nt" or winauth._ncrypt is None:
        return False
    for prov_name in (winauth.TPM_PROVIDER_NAME, winauth.SW_PROVIDER_NAME):
        prov = winauth._NCRYPT_HANDLE(0)
        if winauth._ncrypt.NCryptOpenStorageProvider(ctypes.byref(prov), prov_name, 0) != 0:
            continue
        try:
            key = winauth._NCRYPT_HANDLE(0)
            if winauth._ncrypt.NCryptOpenKey(prov, ctypes.byref(key), key_name, 0, 0) == 0 and key.value:
                winauth._ncrypt.NCryptFreeObject(key)
                return True
        finally:
            if prov.value:
                winauth._ncrypt.NCryptFreeObject(prov)
    return False


_DEFAULT_TPM_KEY_PREEXISTED = False


def setUpModule() -> None:
    global _DEFAULT_TPM_KEY_PREEXISTED
    _DEFAULT_TPM_KEY_PREEXISTED = _tpm_key_exists("Kopied_Vault_TPM_v41")


def tearDownModule() -> None:
    winauth.cng_tpm_delete_key("Kopied_UnitTest_TPM_v41")
    if not _DEFAULT_TPM_KEY_PREEXISTED:
        winauth.cng_tpm_delete_key("Kopied_Vault_TPM_v41")


class TestRecoveryKeyAndUUIDv7(unittest.TestCase):
    def test_uuid7_rfc9562_format_and_monotonicity(self) -> None:
        ids = [vault.uuid7() for _ in range(50)]
        self.assertEqual(len(set(ids)), 50)
        for u in ids:
            self.assertEqual(len(u), 36)
            self.assertEqual(u, u.lower())
            self.assertEqual(u[14], "7")
            self.assertIn(u[19], ("8", "9", "a", "b"))
        self.assertEqual(ids, sorted(ids))

    def test_recovery_key_generation_typo_normalization_and_checksum(self) -> None:
        rk = vault.generate_recovery_key()
        groups = rk.split("-")
        self.assertEqual(len(groups), 10)
        self.assertTrue(all(len(g) == 4 for g in groups))

        raw24 = vault.validate_recovery_key(rk)
        self.assertEqual(len(raw24), 24)

        # Typo normalization: lowercase, spaces, O->0, I/L->1
        typo_rk = "  " + rk.lower().replace("0", "o").replace("1", "i").replace("-", " ") + "  "
        self.assertEqual(vault.validate_recovery_key(typo_rk), raw24)

        typo_rk_l = rk.replace("1", "L")
        self.assertEqual(vault.validate_recovery_key(typo_rk_l), raw24)

        # Flip checksum character -> must raise ValueError
        bad_last = "A" if rk[-1] != "A" else "B"
        with self.assertRaises(ValueError):
            vault.validate_recovery_key(rk[:-1] + bad_last)

        # Wrong length -> must raise ValueError
        with self.assertRaises(ValueError):
            vault.validate_recovery_key(rk[:-2])

    def test_recovery_quiz_pick_and_verify(self) -> None:
        rk = vault.generate_recovery_key()
        quiz = vault.pick_recovery_quiz_groups(rk, count=2)
        self.assertEqual(len(quiz), 2)
        self.assertNotEqual(quiz[0][0], quiz[1][0])
        for idx, grp in quiz:
            self.assertTrue(1 <= idx <= 10)
            self.assertEqual(len(grp), 4)

        # Exact + typo-normalized answers succeed
        answers = {idx: grp.lower().replace("0", "o").replace("1", "l") for idx, grp in quiz}
        self.assertTrue(vault.verify_recovery_quiz(rk, answers))

        # Wrong group answer fails
        bad_answers = dict(answers)
        first_idx = quiz[0][0]
        bad_answers[first_idx] = "ZZZZ" if quiz[0][1] != "ZZZZ" else "YYYY"
        self.assertFalse(vault.verify_recovery_quiz(rk, bad_answers))
        self.assertFalse(vault.verify_recovery_quiz(rk, {}))


class TestVaultSlotsSecureBufferAndTamper(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="kopied_p1a_vault_")
        self.paths = KopiedPaths.resolve(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_cng_tpm_wrap_unwrap_and_delete(self) -> None:
        key_name = "Kopied_UnitTest_TPM_v41"
        self.addCleanup(winauth.cng_tpm_delete_key, key_name)
        secret = os.urandom(32)
        wrapped = winauth.cng_tpm_wrap_secret(secret, key_name=key_name)
        self.assertTrue(wrapped.startswith(b"KTPM\x01"))
        unwrapped = winauth.cng_tpm_unwrap_secret(wrapped, key_name=key_name)
        self.assertEqual(unwrapped, secret)
        self.assertTrue(winauth.cng_tpm_delete_key(key_name))

    def test_vault_lifecycle_all_slots_lock_wipe_and_pub_tamper(self) -> None:
        self.assertFalse(vault.vault_is_initialized(self.paths))
        with self.assertRaises(ValueError):
            vault.initialize_vault(self.paths, passphrase="short")

        init_info = vault.initialize_vault(
            self.paths,
            passphrase="Correct-Horse-Battery-41!",
            enable_hello_tpm=True,
            enable_dpapi_convenience=True,
        )
        self.assertTrue(vault.vault_is_initialized(self.paths))
        recovery_key = init_info["recovery_key"]
        ed_pub = init_info["ed25519_pub"]
        self.assertEqual(len(ed_pub), 32)

        # 1. Passphrase unlock + Ed25519 signature verification
        s_pass = vault.UnlockedVaultSession.unlock_with_passphrase(self.paths, "Correct-Horse-Battery-41!")
        sig = s_pass.sign_canonical(b"canonical-envelope-v4.1")
        ed25519.Ed25519PublicKey.from_public_bytes(ed_pub).verify(sig, b"canonical-envelope-v4.1")

        # Wrong passphrase rejected
        with self.assertRaises(Exception):
            vault.UnlockedVaultSession.unlock_with_passphrase(self.paths, "Wrong-Passphrase-999!")

        # 2. Windows Hello + TPM CNG unlock with mock verify_fn
        seen_hwnds: list[int] = []

        def mock_hello_ok(hwnd: int) -> tuple[bool, str]:
            seen_hwnds.append(hwnd)
            return True, "Verified"

        s_hello = vault.UnlockedVaultSession.unlock_with_hello(
            self.paths,
            hwnd=123456,
            verify_fn=mock_hello_ok,
        )
        self.assertEqual(seen_hwnds, [123456])
        self.assertEqual(
            s_hello.compute_dedup_hmac(b"probe"),
            s_pass.compute_dedup_hmac(b"probe"),
        )
        s_hello.lock()

        # Canceled Hello prompt must reject before unwrapping
        with self.assertRaises(PermissionError):
            vault.UnlockedVaultSession.unlock_with_hello(
                self.paths,
                hwnd=123456,
                verify_fn=lambda _h: (False, "Canceled"),
            )

        # 3. DPAPI convenience unlock
        s_dpapi = vault.UnlockedVaultSession.unlock_with_dpapi_convenience(self.paths)
        self.assertEqual(
            s_dpapi.compute_dedup_hmac(b"probe"),
            s_pass.compute_dedup_hmac(b"probe"),
        )
        s_dpapi.lock()

        # 4. Recovery key unlock + passphrase rotation
        s_rec = vault.UnlockedVaultSession.unlock_with_recovery_key(
            self.paths,
            recovery_key,
            new_passphrase="Rotated-Passphrase-2026!",
        )
        self.assertEqual(
            s_rec.compute_dedup_hmac(b"probe"),
            s_pass.compute_dedup_hmac(b"probe"),
        )
        s_rec.lock()

        s_rot = vault.UnlockedVaultSession.unlock_with_passphrase(self.paths, "Rotated-Passphrase-2026!")
        s_rot.lock()

        # 5. SecureBuffer deterministic wipe on .lock()
        s_pass.lock()
        self.assertTrue(s_pass.is_locked)
        self.assertTrue(s_pass._mvk_priv.is_wiped)
        self.assertTrue(s_pass._meta_key.is_wiped)
        self.assertTrue(s_pass._dedup_key.is_wiped)
        self.assertTrue(s_pass._sign_priv.is_wiped)
        self.assertEqual(bytes(s_pass._mvk_priv._buf), b"\x00" * 32)
        with self.assertRaises(RuntimeError):
            s_pass.compute_dedup_hmac(b"after-lock")
        with self.assertRaises(RuntimeError):
            s_pass._mvk_priv.to_bytes()

        # 6. Tampering with vault.pub on disk MUST raise RuntimeError("vault.pub integrity mismatch")
        atomic_write_bytes(self.paths.pub_key_path, os.urandom(32))
        with self.assertRaisesRegex(RuntimeError, "vault.pub integrity mismatch"):
            vault.UnlockedVaultSession.unlock_with_passphrase(self.paths, "Rotated-Passphrase-2026!")
        with self.assertRaisesRegex(RuntimeError, "vault.pub integrity mismatch"):
            vault.CaptureSealHandle(self.paths)

    def test_post_init_enroll_hello_and_dpapi_slots(self) -> None:
        vault.initialize_vault(
            self.paths,
            passphrase="Post-Enroll-Passphrase-41!",
            enable_hello_tpm=False,
            enable_dpapi_convenience=False,
        )
        self.assertFalse(os.path.exists(self.paths.hello_cng_slot_path))
        self.assertFalse(os.path.exists(self.paths.dpapi_slot_path))

        sess = vault.UnlockedVaultSession.unlock_with_passphrase(self.paths, "Post-Enroll-Passphrase-41!")
        sess.enroll_hello_slot(self.paths, hwnd=999, verify_fn=lambda _h: (True, "Verified"))
        sess.enroll_dpapi_convenience_slot(self.paths)
        expected_hmac = sess.compute_dedup_hmac(b"enrolled-check")
        sess.lock()

        s_h = vault.UnlockedVaultSession.unlock_with_hello(
            self.paths,
            hwnd=999,
            verify_fn=lambda _h: (True, "Verified"),
        )
        self.assertEqual(s_h.compute_dedup_hmac(b"enrolled-check"), expected_hmac)
        s_h.lock()

        s_d = vault.UnlockedVaultSession.unlock_with_dpapi_convenience(self.paths)
        self.assertEqual(s_d.compute_dedup_hmac(b"enrolled-check"), expected_hmac)
        s_d.lock()


class TestCaptureSealHandleAADAndChunking(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="kopied_p1a_seal_")
        self.paths = KopiedPaths.resolve(self._tmp.name)
        vault.initialize_vault(self.paths, passphrase="Capture-Seal-Passphrase-41!")
        self.sealer = vault.CaptureSealHandle(self.paths)
        self.session = vault.UnlockedVaultSession.unlock_with_passphrase(
            self.paths,
            "Capture-Seal-Passphrase-41!",
        )

    def tearDown(self) -> None:
        self.session.lock()
        self._tmp.cleanup()

    def test_write_only_invariant_zero_secret_attributes(self) -> None:
        forbidden_tokens = ("priv", "meta_key", "dedup", "hmac", "sign", "secret")
        all_attrs = set(dir(self.sealer))
        for attr in all_attrs:
            if attr.startswith("__") and attr.endswith("__"):
                continue
            lower = attr.lower()
            for tok in forbidden_tokens:
                self.assertNotIn(tok, lower, f"Forbidden key attribute {attr!r} on CaptureSealHandle")
        self.assertFalse(hasattr(self.sealer, "__dict__"))

        # Confirm raw secret bytes from session do not appear in any attribute of CaptureSealHandle
        secret_vals = (
            self.session._mvk_priv.to_bytes(),
            self.session._meta_key.to_bytes(),
            self.session._dedup_key.to_bytes(),
            self.session._sign_priv.to_bytes(),
        )
        for slot_name in vault.CaptureSealHandle.__slots__:
            val = getattr(self.sealer, slot_name)
            for sv in secret_vals:
                self.assertNotEqual(val, sv)

    def test_inline_vs_chunked_blobs_aad_swap_and_truncation(self) -> None:
        # 1. Inline text <= 4096 bytes
        short_text = b"Hello Kopied v4.1 inline encrypted clipboard!"
        s1 = self.sealer.seal_item(vault.KIND_TEXT, short_text, {"app": "notepad.exe"})
        self.assertIsNotNone(s1["enc_payload"])
        self.assertIsNone(s1["ext_blob"])
        self.assertEqual(self.session.decrypt_item_payload(s1, self.paths), short_text)
        cmeta1 = self.session.decrypt_capture_meta(s1)
        self.assertEqual(cmeta1["app"], "notepad.exe")
        self.assertEqual(cmeta1["bytes"], len(short_text))
        self.assertEqual(cmeta1["sha256"], hashlib.sha256(short_text).hexdigest())
        self.assertEqual(len(cmeta1["cloud_blob_id"]), 32)

        # 2. Multi-chunk external payload (> 150 KiB -> 3+ chunks of 64 KiB) + thumbnail
        large_payload = os.urandom(185_000)
        thumb_bytes = b"RIFF-fake-webp-thumb-1"
        s2 = self.sealer.seal_item(
            vault.KIND_IMAGE,
            large_payload,
            {"w": 1920, "h": 1080},
            thumb_webp=thumb_bytes,
        )
        self.assertIsNone(s2["enc_payload"])
        self.assertIsNotNone(s2["ext_blob"])
        self.assertIsNotNone(s2["enc_thumb"])
        self.assertEqual(self.session.decrypt_item_payload(s2, self.paths), large_payload)
        self.assertEqual(
            self.session.decrypt_thumbnail(s2["item_id"], s2["key_epoch"], s2["enc_dek"], s2["enc_thumb"]),
            thumb_bytes,
        )

        # 3. Empty data still writes 1 final authenticated empty chunk
        dek_empty = os.urandom(32)
        empty_id = vault.uuid7()
        empty_blob = vault.encrypt_blob_chunks(dek_empty, b"", self.session.vault_id, empty_id, 1)
        self.assertEqual(
            vault.decrypt_blob_chunks(dek_empty, empty_blob, self.session.vault_id, empty_id, 1),
            b"",
        )

        # 4. Second inline + thumb item to test strict cross-item AAD rejection
        s3 = self.sealer.seal_item(
            vault.KIND_TEXT,
            b"Second distinct inline item",
            {"app": "code.exe"},
            thumb_webp=b"RIFF-fake-webp-thumb-2",
        )

        # Swap enc_payload between s1 and s3 -> AAD mismatch MUST raise
        tampered_payload = dict(s1, enc_payload=s3["enc_payload"])
        with self.assertRaises(Exception):
            self.session.decrypt_item_payload(tampered_payload, self.paths)

        # Swap enc_dek between s1 and s3 -> AAD mismatch MUST raise
        tampered_dek = dict(s1, enc_dek=s3["enc_dek"])
        with self.assertRaises(Exception):
            self.session.decrypt_item_payload(tampered_dek, self.paths)

        # Swap enc_thumb between s2 and s3 -> AAD mismatch MUST raise
        with self.assertRaises(Exception):
            self.session.decrypt_thumbnail(s2["item_id"], s2["key_epoch"], s2["enc_dek"], s3["enc_thumb"])

        # 5. Chunk truncation detection:
        # 5a) Truncate mid-chunk
        with self.assertRaises(Exception):
            tampered_mid = dict(s2, ext_blob=s2["ext_blob"][:-25])
            self.session.decrypt_item_payload(tampered_mid, self.paths)

        # 5b) Truncate right on the boundary before the final chunk (leaving valid non-final chunks)
        blob = s2["ext_blob"]
        off = 9
        first_chunk_end = None
        while off < len(blob):
            _, ct_len, is_final = struct.unpack(">12sIB", blob[off : off + 17])
            off += 17 + ct_len
            if first_chunk_end is None:
                first_chunk_end = off
            if is_final == 1:
                break
        assert first_chunk_end is not None and first_chunk_end < len(blob)
        with self.assertRaisesRegex(ValueError, "missing final chunk"):
            tampered_drop_last = dict(s2, ext_blob=blob[:first_chunk_end])
            self.session.decrypt_item_payload(tampered_drop_last, self.paths)


class TestVaultDatabasePackAndV3Migration(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="kopied_p1a_db_")
        self.paths = KopiedPaths.resolve(os.path.join(self._tmp.name, "v41_data"))
        vault.initialize_vault(self.paths, passphrase="DB-Vault-Passphrase-41!")
        self.sealer = vault.CaptureSealHandle(self.paths)
        self.session = vault.UnlockedVaultSession.unlock_with_passphrase(
            self.paths,
            "DB-Vault-Passphrase-41!",
        )
        self.vdb = db.VaultDatabase(self.paths, node_id="devnode1")

    def tearDown(self) -> None:
        self.vdb.close()
        self.session.lock()
        self._tmp.cleanup()

    def test_sqlite_version_guard_and_hlc_monotonicity(self) -> None:
        db.assert_safe_sqlite_version()
        with mock.patch.object(sqlite3, "sqlite_version_info", (3, 51, 1)):
            with self.assertRaises(RuntimeError):
                db.assert_safe_sqlite_version()

        hlc = db.HybridClock("nodeA")
        t1 = hlc.next()
        t2 = hlc.next()
        future_ms = int((datetime.now(timezone.utc) + timedelta(minutes=5)).timestamp() * 1000)
        remote = f"{future_ms:013d}-000a-remoten0"
        t3 = hlc.receive(remote)
        t4 = hlc.next()
        self.assertLess(t1, t2)
        self.assertLess(remote, t3)
        self.assertLess(t3, t4)

    def test_collections_lazy_dedup_ttl_trash_shred_compact_and_pack(self) -> None:
        # 1. Collections CRUD
        col_id = self.vdb.create_collection(self.session, "Work Secrets", color="#ef4444", icon="lock")
        cols = self.vdb.list_collections(self.session)
        self.assertEqual(len(cols), 1)
        self.assertEqual(cols[0]["name"], "Work Secrets")

        self.vdb.rename_or_update_collection(self.session, col_id, name="Engineering")
        self.assertEqual(self.vdb.list_collections(self.session)[0]["name"], "Engineering")

        # 2. Insert duplicate text items + external media item with WebP thumbnail
        dup_s1 = self.sealer.seal_item(vault.KIND_TEXT, b"api_key=sk_live_12345", {"app": "wt.exe"})
        dup_s2 = self.sealer.seal_item(vault.KIND_TEXT, b"api_key=sk_live_12345", {"app": "wt.exe"})
        png_bytes = _make_test_png(800, 500, (20, 180, 90))
        thumb_webp, w, h = db.make_webp_thumbnail(png_bytes)
        self.assertEqual((w, h), (800, 500))
        media_s = self.sealer.seal_item(
            vault.KIND_SCREENSHOT,
            png_bytes,
            {"w": w, "h": h},
            thumb_webp=thumb_webp,
        )

        id1 = self.vdb.insert_sealed_item(dup_s1, collection_id=col_id)
        id2 = self.vdb.insert_sealed_item(dup_s2)
        id_media = self.vdb.insert_sealed_item(media_s)

        # User metadata update + collection filter
        self.vdb.update_item_user_meta(self.session, id1, {"fav": True, "tags": ["secret"]})
        r1 = self.vdb.get_item(id1)
        assert r1 is not None
        self.assertEqual(self.session.decrypt_user_meta(r1), {"fav": True, "tags": ["secret"]})
        self.assertEqual(len(self.vdb.list_items(collection_id=col_id)), 1)

        # 3. Lazy dedup_hmac backfill
        updated_hmacs = self.vdb.backfill_dedup_hmacs(self.session)
        self.assertEqual(updated_hmacs, 3)
        row_a = self.vdb.get_item(id1)
        row_b = self.vdb.get_item(id2)
        assert row_a is not None and row_b is not None
        self.assertIsNotNone(row_a["dedup_hmac"])
        self.assertEqual(row_a["dedup_hmac"], row_b["dedup_hmac"])

        # 4. Daemon TTL cleanup (`purge_after_utc`) WITHOUT session keys
        ttl_s = self.sealer.seal_item(vault.KIND_TEXT, b"ephemeral-otp-654321", {"app": "chrome.exe"})
        past_utc = (datetime.now(timezone.utc) - timedelta(minutes=10)).isoformat().replace("+00:00", "Z")
        id_ttl = self.vdb.insert_sealed_item(ttl_s, purge_after_utc=past_utc)
        purged = self.vdb.purge_expired_items()
        self.assertEqual(purged, 1)
        ttl_row = self.vdb.get_item(id_ttl)
        assert ttl_row is not None
        self.assertIsNotNone(ttl_row["deleted_at_utc"])
        self.assertIsNone(ttl_row["enc_payload"])

        # 5. Trash -> Restore -> Trash -> Purge/Shred -> Outbox Tombstone
        self.assertTrue(os.path.isfile(self.paths.blob_path(id_media)))
        self.assertIsNotNone(self.vdb.get_thumbnail_blob(id_media))

        self.assertEqual(self.vdb.trash_items([id_media]), 1)
        self.assertEqual(len(self.vdb.list_items(only_trashed=True)), 1)
        self.assertEqual(self.vdb.restore_items([id_media]), 1)
        self.assertEqual(len(self.vdb.list_items(only_trashed=True)), 0)

        self.assertEqual(self.vdb.trash_items([id_media]), 1)
        future_31d = (datetime.now(timezone.utc) + timedelta(days=31)).isoformat().replace("+00:00", "Z")
        self.assertEqual(self.vdb.purge_old_trash(max_age_days=30, now_utc=future_31d), 1)

        self.assertFalse(os.path.exists(self.paths.blob_path(id_media)))
        self.assertIsNone(self.vdb.get_thumbnail_blob(id_media))
        shred_row = self.vdb.get_item(id_media)
        assert shred_row is not None
        self.assertIsNotNone(shred_row["deleted_at_utc"])
        self.assertIsNone(shred_row["enc_payload"])
        self.assertIsNone(shred_row["enc_user_meta"])

        outbox = self.vdb.list_outbox()
        self.assertTrue(any(o["entity_id"] == id_media and o["op"] == "tombstone" for o in outbox))

        # Delete collection -> unassigns items & writes tombstone
        self.assertTrue(self.vdb.delete_collection(col_id))
        self.assertEqual(self.vdb.list_collections(self.session), [])
        r1_after = self.vdb.get_item(id1)
        assert r1_after is not None
        self.assertIsNone(r1_after["collection_id"])

        # 6. Orphan .kenc sweep + VACUUM compaction
        orphan_id = vault.uuid7()
        orphan_path = self.paths.blob_path(orphan_id)
        atomic_write_bytes(orphan_path, b"orphan-ciphertext-bytes")
        self.assertTrue(os.path.isfile(orphan_path))
        comp = self.vdb.compact_all()
        self.assertEqual(comp["orphan_blobs_removed"], 1)
        self.assertFalse(os.path.exists(orphan_path))

        # 7. DPAPI local settings + path_sig
        self.vdb.set_local_setting("ai_api_key", b"sk-secret-provider-token", dpapi_protect=True)
        self.assertEqual(
            self.vdb.get_local_setting("ai_api_key", dpapi_unprotect=True),
            b"sk-secret-provider-token",
        )
        self.vdb.record_path_sig(r"C:\Screenshots\snip1.png", 1700000000.5, 4096, "abc123")
        psig = self.vdb.get_path_sig(r"C:\Screenshots\snip1.png")
        assert psig is not None
        self.assertEqual(psig["size"], 4096)

        # 8. Portable .kopied-pack round-trip
        records = [
            {"item_id": id1, "kind": vault.KIND_TEXT, "payload": b"portable-bytes-\x00\xff", "tags": ["a", "b"]}
        ]
        pack_blob = vault.create_kopied_pack(records, "Pack-Passphrase-2026!")
        self.assertTrue(pack_blob.startswith(b"KPK1"))
        unpacked = vault.read_kopied_pack(pack_blob, "Pack-Passphrase-2026!")
        self.assertEqual(unpacked, records)
        with self.assertRaises(Exception):
            vault.read_kopied_pack(pack_blob, "Wrong-Pack-Passphrase!")

    def test_non_destructive_v3_to_v41_migration(self) -> None:
        v3_mod = _load_legacy_v3_module()
        v3_dir = os.path.join(self._tmp.name, "legacy_v3")
        rec_file = os.path.join(self._tmp.name, "v3_recovery.txt")
        v3_mod.init_vault(base_dir=v3_dir, recovery_out_path=rec_file)
        v3_writer = v3_mod.VaultWriter(base_dir=v3_dir)

        os.makedirs(os.path.join(v3_dir, "index"), exist_ok=True)
        os.makedirs(os.path.join(v3_dir, "Clipboard", "Images"), exist_ok=True)
        os.makedirs(os.path.join(v3_dir, "Screenshots"), exist_ok=True)

        img_raw = _make_test_png(512, 384, (220, 60, 60))
        ss_raw = _make_test_png(1280, 720, (40, 90, 210))
        img_kenc_path = os.path.join(v3_dir, "Clipboard", "Images", "img_001.png.kenc")
        ss_kenc_path = os.path.join(v3_dir, "Screenshots", "ss_001.png.kenc")
        v3_writer.encrypt_to_file(img_raw, img_kenc_path, kind=v3_mod.KIND_IMAGE)
        v3_writer.encrypt_to_file(ss_raw, ss_kenc_path, kind=v3_mod.KIND_SCREENSHOT)

        enc_text_1 = v3_writer.encrypt_bytes(b"Legacy v3 secret note #1", kind=v3_mod.KIND_TEXT)
        enc_text_dup = v3_writer.encrypt_bytes(b"Legacy v3 secret note #1", kind=v3_mod.KIND_TEXT)
        enc_text_2 = v3_writer.encrypt_bytes(b"Legacy v3 command snippet #2", kind=v3_mod.KIND_TEXT)

        seen_db_path = os.path.join(v3_dir, "index", "seen.sqlite3")
        conn = sqlite3.connect(seen_db_path)
        conn.execute(
            "CREATE TABLE seen (hash TEXT PRIMARY KEY, kind TEXT NOT NULL, path TEXT, first_seen TEXT NOT NULL)"
        )
        conn.execute(
            """
            CREATE TABLE clipboard_text_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                hash TEXT NOT NULL,
                content TEXT NOT NULL,
                synced_to_csv INTEGER DEFAULT 1,
                content_enc BLOB,
                char_count INTEGER DEFAULT 0,
                is_encrypted INTEGER DEFAULT 0
            )
            """
        )
        conn.execute(
            "INSERT INTO clipboard_text_history (timestamp, hash, content, content_enc, is_encrypted) VALUES (?, ?, '[ENCRYPTED]', ?, 1)",
            ("2026-05-01T10:00:00", "h1", enc_text_1),
        )
        conn.execute(
            "INSERT INTO clipboard_text_history (timestamp, hash, content, content_enc, is_encrypted) VALUES (?, ?, '[ENCRYPTED]', ?, 1)",
            ("2026-05-01T10:01:00", "h1_dup", enc_text_dup),
        )
        conn.execute(
            "INSERT INTO clipboard_text_history (timestamp, hash, content, content_enc, is_encrypted) VALUES (?, ?, '[ENCRYPTED]', ?, 1)",
            ("2026-05-01T10:02:00", "h2", enc_text_2),
        )
        conn.execute(
            "INSERT INTO seen (hash, kind, path, first_seen) VALUES (?, 'image', ?, ?)",
            (v3_writer.dedup_hash(img_raw), img_kenc_path, "2026-05-01T11:00:00"),
        )
        conn.execute(
            "INSERT INTO seen (hash, kind, path, first_seen) VALUES (?, 'screenshot', ?, ?)",
            (v3_writer.dedup_hash(ss_raw), ss_kenc_path, "2026-05-01T11:05:00"),
        )
        conn.commit()
        conn.close()

        # Snapshot v3_dir files + hashes before migration
        def snapshot_tree(root_dir: str) -> dict[str, str]:
            snap: dict[str, str] = {}
            for r, _, files in os.walk(root_dir):
                for fn in files:
                    full = os.path.join(r, fn)
                    rel = os.path.relpath(full, root_dir)
                    with open(full, "rb") as fh:
                        snap[rel] = hashlib.sha256(fh.read()).hexdigest()
            return snap

        before_snap = snapshot_tree(v3_dir)
        stats = self.vdb.migrate_from_v3(v3_dir, self.session, self.sealer)
        after_snap = snapshot_tree(v3_dir)

        # Verify v3_dir was left 100% untouched
        self.assertEqual(before_snap, after_snap)
        self.assertEqual(stats["migrated_text"], 2)
        self.assertEqual(stats["migrated_media"], 2)
        self.assertEqual(stats["migrated_total"], 4)
        self.assertEqual(stats["skipped_duplicates"], 1)
        self.assertEqual(stats["errors"], 0)

        items = self.vdb.list_items()
        self.assertEqual(len(items), 4)
        decrypted_payloads = {self.session.decrypt_item_payload(it, self.paths) for it in items}
        self.assertIn(b"Legacy v3 secret note #1", decrypted_payloads)
        self.assertIn(b"Legacy v3 command snippet #2", decrypted_payloads)
        self.assertIn(img_raw, decrypted_payloads)
        self.assertIn(ss_raw, decrypted_payloads)

        for it in items:
            if it["kind"] in (vault.KIND_IMAGE, vault.KIND_SCREENSHOT):
                tblob = self.vdb.get_thumbnail_blob(it["item_id"])
                self.assertIsNotNone(tblob)
                assert tblob is not None
                webp = self.session.decrypt_thumbnail(
                    it["item_id"],
                    it["key_epoch"],
                    it["enc_dek"],
                    tblob["enc_thumb"],
                )
                self.assertTrue(webp.startswith(b"RIFF"))

        # Re-running migration skips all 4 already-migrated items via dedup_hmac
        stats_second = self.vdb.migrate_from_v3(v3_dir, self.session, self.sealer)
        self.assertEqual(stats_second["migrated_total"], 0)
        self.assertEqual(stats_second["skipped_duplicates"], 5)

        # Also verify v3_recovery_key unwrapping path (Scrypt + KENC v1) into a fresh DB
        rec_lines = [ln.strip() for ln in Path(rec_file).read_text(encoding="utf-8").splitlines() if "-" in ln]
        v3_rk = rec_lines[-1]
        paths2 = KopiedPaths.resolve(os.path.join(self._tmp.name, "v41_rec_mig"))
        vault.initialize_vault(paths2, passphrase="DB-Rec-Passphrase-41!")
        sealer2 = vault.CaptureSealHandle(paths2)
        sess2 = vault.UnlockedVaultSession.unlock_with_passphrase(paths2, "DB-Rec-Passphrase-41!")
        try:
            with db.VaultDatabase(paths2) as vdb2:
                stats_rk = vdb2.migrate_from_v3(v3_dir, sess2, sealer2, v3_recovery_key=v3_rk)
                self.assertEqual(stats_rk["migrated_total"], 4)
                self.assertEqual(stats_rk["errors"], 0)
        finally:
            sess2.lock()


class TestNamedPipeIPCAndWinAuthLockMessages(unittest.TestCase):
    def test_named_pipe_ipc_allowlist_and_nonce_auth(self) -> None:
        with tempfile.TemporaryDirectory(prefix="kopied_p1a_ipc_") as tmp:
            paths = KopiedPaths.resolve(tmp)
            state = {"paused_for": 0, "checkpointed": False}

            def on_ping() -> dict:
                return {"status": "capturing", "queue": 0}

            def on_pause(payload: dict) -> dict:
                state["paused_for"] = payload["seconds"]
                return {"paused_seconds": payload["seconds"]}

            def on_checkpoint() -> dict:
                state["checkpointed"] = True
                return {"checkpoint": "done"}

            srv = ipc.CaptureIPCServer(
                paths,
                handlers={
                    "ping_status": on_ping,
                    "pause_capture": on_pause,
                    "checkpoint_for_vacuum": on_checkpoint,
                },
            )
            srv.start()
            try:
                r_ping = ipc.send_ipc_command(paths, "ping_status")
                self.assertTrue(r_ping["ok"])
                self.assertEqual(r_ping["status"], "capturing")

                r_pause = ipc.send_ipc_command(paths, "pause_capture", {"seconds": 45})
                self.assertTrue(r_pause["ok"])
                self.assertEqual(state["paused_for"], 45)

                r_chk = ipc.send_ipc_command(paths, "checkpoint_for_vacuum")
                self.assertTrue(r_chk["ok"])
                self.assertTrue(state["checkpointed"])

                # Bad / missing nonce -> ERR_UNAUTHORIZED
                r_bad_nonce = ipc.send_ipc_command(paths, "ping_status", nonce="00" * 32)
                self.assertEqual(r_bad_nonce, {"ok": False, "error": "ERR_UNAUTHORIZED"})

                r_empty_nonce = ipc.send_ipc_command(paths, "ping_status", nonce="")
                self.assertEqual(r_empty_nonce, {"ok": False, "error": "ERR_UNAUTHORIZED"})

                # Forbidden commands -> ERR_FORBIDDEN_COMMAND
                for forbidden in ("decrypt", "export", "dump_keys", "get_private_key"):
                    r_forb = ipc.send_ipc_command(paths, forbidden)
                    self.assertEqual(r_forb, {"ok": False, "error": "ERR_FORBIDDEN_COMMAND"})
            finally:
                srv.stop()

    def test_winauth_parse_lock_native_message_and_no_password_api(self) -> None:
        def make_msg(message: int, wparam: int) -> wintypes.MSG:
            m = wintypes.MSG()
            m.hWnd = 0x10010
            m.message = message
            m.wParam = wparam
            m.lParam = 0
            m.time = 12345
            return m

        m_lock = make_msg(winauth.WM_WTSSESSION_CHANGE, winauth.WTS_SESSION_LOCK)
        self.assertEqual(winauth.parse_lock_native_message(bytes(m_lock)), "session_lock")
        self.assertEqual(winauth.parse_lock_native_message(ctypes.addressof(m_lock)), "session_lock")

        m_con = make_msg(winauth.WM_WTSSESSION_CHANGE, winauth.WTS_CONSOLE_DISCONNECT)
        self.assertEqual(winauth.parse_lock_native_message(bytes(m_con)), "console_disconnect")

        m_rem = make_msg(winauth.WM_WTSSESSION_CHANGE, winauth.WTS_REMOTE_DISCONNECT)
        self.assertEqual(winauth.parse_lock_native_message(bytes(m_rem)), "remote_disconnect")

        m_susp = make_msg(winauth.WM_POWERBROADCAST, winauth.PBT_APMSUSPEND)
        self.assertEqual(winauth.parse_lock_native_message(bytes(m_susp)), "system_suspend")

        m_other = make_msg(0x000F, 0)  # WM_PAINT
        self.assertIsNone(winauth.parse_lock_native_message(bytes(m_other)))
        self.assertIsNone(winauth.parse_lock_native_message(b"short"))

        dom, usr = winauth.get_current_windows_user()
        self.assertTrue(isinstance(dom, str) and isinstance(usr, str) and len(usr) > 0)

        # Ensure winauth.py contains zero Windows password / LogonUser references
        winauth_src = (_REPO_ROOT / "src" / "kopied_core" / "winauth.py").read_text(encoding="utf-8")
        self.assertNotIn("LogonUser", winauth_src)

    def test_qt_lock_filter_synthetic_dispatch(self) -> None:
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from PySide6.QtWidgets import QApplication

        app = QApplication.instance() or QApplication([])
        reasons: list[str] = []
        flt = winauth.install_qt_lock_filter(app, lambda r: reasons.append(r))
        try:
            m = wintypes.MSG()
            m.hWnd = 0x20020
            m.message = winauth.WM_WTSSESSION_CHANGE
            m.wParam = winauth.WTS_SESSION_LOCK
            flt.nativeEventFilter(b"windows_generic_MSG", ctypes.addressof(m))
            m.message = winauth.WM_POWERBROADCAST
            m.wParam = winauth.PBT_APMSUSPEND
            flt.nativeEventFilter(b"windows_dispatcher_MSG", ctypes.addressof(m))
            self.assertEqual(reasons, ["session_lock", "system_suspend"])
        finally:
            app.removeNativeEventFilter(flt)


if __name__ == "__main__":
    unittest.main()
