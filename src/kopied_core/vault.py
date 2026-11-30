"""Kopied Vault Cryptography v4.1 (KENC v2, Strict AAD, Multi-Slot Unlock, SecureBuffer)."""

from __future__ import annotations

import base64
import ctypes
import hashlib
import hmac
import inspect
import json
import os
import secrets
import struct
import threading
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Callable, Optional

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from . import winauth
from .paths import KopiedPaths, atomic_write_bytes, validate_entity_id

# ---------------------------------------------------------------------------
# Public Constants
# ---------------------------------------------------------------------------
KIND_TEXT = 1
KIND_IMAGE = 2
KIND_SCREENSHOT = 3

INLINE_TEXT_MAX_BYTES = 4096
CHUNK_SIZE = 65536

CROCKFORD_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
CROCKFORD_MAP = {ch: idx for idx, ch in enumerate(CROCKFORD_ALPHABET)}

_WRAP_MAGIC = b"KWK2\x02"
_SEAL_MAGIC = b"KSL2\x02"
_CHUNK_MAGIC = b"KNC2\x02"
_PACK_MAGIC = b"KPK1"

_DPAPI_SLOT_ENTROPY = b"KopiedVaultDPAPI-v4.1"
_V3_DPAPI_ENTROPY = b"KopiedVaultDPAPI-v1"
_V3_RECOVERY_AAD = b"kopied-recovery-v1"
_V3_HEADER_FMT = ">4sBB32s12s"
_V3_HEADER_SIZE = struct.calcsize(_V3_HEADER_FMT)  # 50 bytes

_ARGON2_ITERATIONS = 3
_ARGON2_LANES = 4
_ARGON2_MEMORY_KIB = 65536

# ---------------------------------------------------------------------------
# Win32 Memory Locking Bindings
# ---------------------------------------------------------------------------
if os.name == "nt":
    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _kernel32.VirtualLock.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
    _kernel32.VirtualLock.restype = ctypes.c_int
    _kernel32.VirtualUnlock.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
    _kernel32.VirtualUnlock.restype = ctypes.c_int
    try:
        _wer_exclude_fn = _kernel32.WerRegisterExcludedMemoryBlock
        _wer_exclude_fn.argtypes = [ctypes.c_void_p, ctypes.c_ulong]
        _wer_exclude_fn.restype = ctypes.c_long
    except AttributeError:  # pragma: no cover
        _wer_exclude_fn = None
else:  # pragma: no cover
    _kernel32 = None
    _wer_exclude_fn = None

# ---------------------------------------------------------------------------
# Monotonic RFC 9562 UUIDv7 Generator
# ---------------------------------------------------------------------------
_uuid7_lock = threading.Lock()
_uuid7_last_ms = 0
_uuid7_seq = 0


def uuid7() -> str:
    """Generate a monotonic RFC 9562 UUIDv7 lowercase hyphenated string."""
    global _uuid7_last_ms, _uuid7_seq
    rand_tail = os.urandom(10)
    with _uuid7_lock:
        now_ms = int(time.time() * 1000) & 0xFFFFFFFFFFFF
        if now_ms > _uuid7_last_ms:
            _uuid7_last_ms = now_ms
            _uuid7_seq = int.from_bytes(rand_tail[:2], "big") & 0x0FFF
        else:
            _uuid7_seq = (_uuid7_seq + 1) & 0x0FFF
            if _uuid7_seq == 0:
                _uuid7_last_ms = (_uuid7_last_ms + 1) & 0xFFFFFFFFFFFF
        ts_ms = _uuid7_last_ms
        rand_a = _uuid7_seq

    rand_b = int.from_bytes(rand_tail[2:], "big") & ((1 << 62) - 1)
    int_val = (ts_ms << 80) | (0x7 << 76) | (rand_a << 64) | (0b10 << 62) | rand_b
    return str(uuid.UUID(int=int_val))


# ---------------------------------------------------------------------------
# 192-bit Checksummed Crockford Base32 Recovery Key + Quiz
# ---------------------------------------------------------------------------
def _crockford_encode_24(raw24: bytes) -> str:
    if len(raw24) != 24:
        raise ValueError("Expected exactly 24 bytes for recovery key")
    acc = 0
    bits = 0
    chars: list[str] = []
    for b in raw24:
        acc = (acc << 8) | b
        bits += 8
        while bits >= 5:
            bits -= 5
            chars.append(CROCKFORD_ALPHABET[(acc >> bits) & 0x1F])
    if bits > 0:
        chars.append(CROCKFORD_ALPHABET[(acc << (5 - bits)) & 0x1F])
    assert len(chars) == 39
    chk_char = CROCKFORD_ALPHABET[hashlib.sha256(raw24).digest()[0] & 0x1F]
    full40 = "".join(chars) + chk_char
    return "-".join(full40[i : i + 4] for i in range(0, 40, 4))


def _normalize_crockford_chars(text: str) -> str:
    cleaned = "".join((text or "").upper().split()).replace("-", "")
    return cleaned.replace("O", "0").replace("I", "1").replace("L", "1")


def generate_recovery_key() -> str:
    """Generate a 192-bit Crockford Base32 recovery key with 1 SHA-256 checksum char (10x4 groups)."""
    return _crockford_encode_24(os.urandom(24))


def validate_recovery_key(key: str) -> bytes:
    """Normalize and validate a 40-char recovery key, returning the raw 24 secret bytes."""
    norm = _normalize_crockford_chars(key)
    if len(norm) != 40:
        raise ValueError(f"Recovery key must have 40 characters (got {len(norm)})")
    for ch in norm:
        if ch not in CROCKFORD_MAP:
            raise ValueError(f"Invalid recovery key character: {ch!r}")

    body39 = norm[:39]
    chk_got = norm[39]

    acc = 0
    bits = 0
    out = bytearray()
    for ch in body39:
        acc = (acc << 5) | CROCKFORD_MAP[ch]
        bits += 5
        while bits >= 8 and len(out) < 24:
            bits -= 8
            out.append((acc >> bits) & 0xFF)

    # 39 * 5 = 195 bits => 24 bytes (192 bits) + 3 zero padding bits
    if len(out) != 24 or (acc & ((1 << bits) - 1)) != 0:
        raise ValueError("Invalid recovery key encoding bits")

    raw24 = bytes(out)
    chk_expected = CROCKFORD_ALPHABET[hashlib.sha256(raw24).digest()[0] & 0x1F]
    if not hmac.compare_digest(chk_got, chk_expected):
        raise ValueError("Recovery key checksum mismatch")
    return raw24


def pick_recovery_quiz_groups(recovery_key: str, count: int = 2) -> list[tuple[int, str]]:
    """Select `count` distinct 1-based `(group_index, expected_4_chars)` pairs for setup verification."""
    validate_recovery_key(recovery_key)
    norm = _normalize_crockford_chars(recovery_key)
    groups = [norm[i : i + 4] for i in range(0, 40, 4)]
    if not (1 <= count <= len(groups)):
        raise ValueError("Quiz count must be between 1 and 10")
    chosen = sorted(secrets.SystemRandom().sample(range(1, 11), count))
    return [(idx, groups[idx - 1]) for idx in chosen]


def verify_recovery_quiz(recovery_key: str, answers: dict[int, str]) -> bool:
    """Verify user-typed 1-based recovery key group answers (with Crockford typo normalization)."""
    if not answers:
        return False
    try:
        validate_recovery_key(recovery_key)
    except ValueError:
        return False
    norm = _normalize_crockford_chars(recovery_key)
    groups = [norm[i : i + 4] for i in range(0, 40, 4)]
    for idx, ans in answers.items():
        try:
            g_idx = int(idx)
        except (TypeError, ValueError):
            return False
        if not (1 <= g_idx <= 10):
            return False
        norm_ans = _normalize_crockford_chars(str(ans))
        if len(norm_ans) != 4 or not hmac.compare_digest(norm_ans, groups[g_idx - 1]):
            return False
    return True


# ---------------------------------------------------------------------------
# SecureBuffer (VirtualLock + Crash-Dump Exclusion + Deterministic Zeroing)
# ---------------------------------------------------------------------------
class SecureBuffer:
    """Mutable ctypes byte buffer locked in physical RAM best-effort and zeroed on `.wipe()`."""

    def __init__(self, secret_bytes: bytes | bytearray) -> None:
        raw = bytes(secret_bytes)
        self._len = len(raw)
        self._wiped = False
        self._locked = False
        self._buf = (ctypes.c_ubyte * max(1, self._len))()
        if self._len > 0:
            ctypes.memmove(ctypes.byref(self._buf), raw, self._len)
            if _kernel32 is not None:
                try:
                    if _kernel32.VirtualLock(ctypes.byref(self._buf), ctypes.c_size_t(self._len)):
                        self._locked = True
                except Exception:
                    self._locked = False
            if _wer_exclude_fn is not None:
                try:
                    _wer_exclude_fn(ctypes.byref(self._buf), ctypes.c_ulong(self._len))
                except Exception:
                    pass

    def __len__(self) -> int:
        return self._len

    @property
    def is_wiped(self) -> bool:
        return self._wiped

    def to_bytes(self) -> bytes:
        if self._wiped:
            raise RuntimeError("SecureBuffer has been wiped")
        if self._len == 0:
            return b""
        return ctypes.string_at(ctypes.byref(self._buf), self._len)

    def wipe(self) -> None:
        if self._buf is not None:
            ctypes.memset(ctypes.byref(self._buf), 0, max(1, self._len))
            if self._locked and _kernel32 is not None and self._len > 0:
                try:
                    _kernel32.VirtualUnlock(ctypes.byref(self._buf), ctypes.c_size_t(self._len))
                except Exception:
                    pass
            self._locked = False
        self._wiped = True

    def __enter__(self) -> "SecureBuffer":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.wipe()

    def __del__(self) -> None:
        try:
            self.wipe()
        except Exception:
            pass


def _wipe_bytearray(buf: bytearray) -> None:
    for i in range(len(buf)):
        buf[i] = 0


# ---------------------------------------------------------------------------
# KENC v2 Strict AAD & Chunked AEAD Primitives
# ---------------------------------------------------------------------------
def build_aad(
    vault_id: str,
    entity_id: str,
    field_kind: str,
    key_epoch: int,
    chunk_idx: int = 0,
    is_final: int = 1,
) -> bytes:
    """Canonical KENC v2 AAD binding vault, entity, field purpose, epoch, and chunk finality."""
    return f"kopied-v4.1|{vault_id}|{entity_id}|{field_kind}|{int(key_epoch)}|{int(chunk_idx)}|{int(is_final)}".encode(
        "utf-8"
    )


def encrypt_with_key(key: bytes, plaintext: bytes, aad: bytes) -> bytes:
    if len(key) != 32:
        raise ValueError("AES-256-GCM key must be 32 bytes")
    nonce = os.urandom(12)
    return nonce + AESGCM(key).encrypt(nonce, plaintext, aad)


def decrypt_with_key(key: bytes, blob: bytes, aad: bytes) -> bytes:
    if len(key) != 32:
        raise ValueError("AES-256-GCM key must be 32 bytes")
    if len(blob) < 28:
        raise ValueError("Ciphertext too short")
    return AESGCM(key).decrypt(blob[:12], blob[12:], aad)


def wrap_dek_to_pub(
    pub_bytes: bytes,
    dek: bytes,
    vault_id: str,
    entity_id: str,
    field_kind: str = "item_dek",
    key_epoch: int = 1,
) -> bytes:
    """Wrap a 32-byte DEK to `pub_bytes` via ephemeral X25519 + HKDF-SHA256 + AES-256-GCM."""
    if len(pub_bytes) != 32:
        raise ValueError("Invalid X25519 public key length")
    if len(dek) != 32:
        raise ValueError("DEK must be 32 bytes")

    pub_key = x25519.X25519PublicKey.from_public_bytes(pub_bytes)
    eph_priv = x25519.X25519PrivateKey.generate()
    eph_pub_raw = eph_priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    shared = bytearray(eph_priv.exchange(pub_key))
    del eph_priv

    aad_tail = build_aad(vault_id, entity_id, field_kind, key_epoch)
    try:
        sym_key = bytearray(
            HKDF(
                algorithm=hashes.SHA256(),
                length=32,
                salt=eph_pub_raw,
                info=b"kopied-v4.1-wrap|" + aad_tail,
            ).derive(bytes(shared))
        )
    finally:
        _wipe_bytearray(shared)

    nonce = os.urandom(12)
    header = _WRAP_MAGIC + eph_pub_raw + nonce
    try:
        ct = AESGCM(bytes(sym_key)).encrypt(nonce, dek, header + aad_tail)
    finally:
        _wipe_bytearray(sym_key)
    return header + ct


def unwrap_dek_with_priv(
    priv_bytes: bytes,
    enc_dek: bytes,
    vault_id: str,
    entity_id: str,
    field_kind: str = "item_dek",
    key_epoch: int = 1,
) -> bytes:
    """Unwrap a 32-byte DEK sealed by `wrap_dek_to_pub`."""
    if len(priv_bytes) != 32:
        raise ValueError("Invalid X25519 private key length")
    header_len = len(_WRAP_MAGIC) + 32 + 12  # 49 bytes
    if len(enc_dek) < header_len + 16 or enc_dek[:5] != _WRAP_MAGIC:
        raise ValueError("Invalid wrapped DEK header")

    header = enc_dek[:header_len]
    eph_pub_raw = enc_dek[5:37]
    nonce = enc_dek[37:49]
    ct = enc_dek[header_len:]

    priv_key = x25519.X25519PrivateKey.from_private_bytes(priv_bytes)
    eph_pub = x25519.X25519PublicKey.from_public_bytes(eph_pub_raw)
    shared = bytearray(priv_key.exchange(eph_pub))
    del priv_key

    aad_tail = build_aad(vault_id, entity_id, field_kind, key_epoch)
    try:
        sym_key = bytearray(
            HKDF(
                algorithm=hashes.SHA256(),
                length=32,
                salt=eph_pub_raw,
                info=b"kopied-v4.1-wrap|" + aad_tail,
            ).derive(bytes(shared))
        )
    finally:
        _wipe_bytearray(shared)

    try:
        dek = AESGCM(bytes(sym_key)).decrypt(nonce, ct, header + aad_tail)
    finally:
        _wipe_bytearray(sym_key)
    if len(dek) != 32:
        raise ValueError("Unwrapped DEK length mismatch")
    return dek


def seal_to_pub(pub_bytes: bytes, plaintext: bytes, aad: bytes) -> bytes:
    """Asymmetrically seal arbitrary bytes (e.g. `enc_capture_meta`) to `pub_bytes`."""
    if len(pub_bytes) != 32:
        raise ValueError("Invalid X25519 public key length")
    pub_key = x25519.X25519PublicKey.from_public_bytes(pub_bytes)
    eph_priv = x25519.X25519PrivateKey.generate()
    eph_pub_raw = eph_priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    shared = bytearray(eph_priv.exchange(pub_key))
    del eph_priv

    try:
        sym_key = bytearray(
            HKDF(
                algorithm=hashes.SHA256(),
                length=32,
                salt=eph_pub_raw,
                info=b"kopied-v4.1-seal|" + aad,
            ).derive(bytes(shared))
        )
    finally:
        _wipe_bytearray(shared)

    nonce = os.urandom(12)
    header = _SEAL_MAGIC + eph_pub_raw + nonce
    try:
        ct = AESGCM(bytes(sym_key)).encrypt(nonce, plaintext, header + aad)
    finally:
        _wipe_bytearray(sym_key)
    return header + ct


def unseal_with_priv(priv_bytes: bytes, blob: bytes, aad: bytes) -> bytes:
    """Unseal ciphertext produced by `seal_to_pub`."""
    if len(priv_bytes) != 32:
        raise ValueError("Invalid X25519 private key length")
    header_len = len(_SEAL_MAGIC) + 32 + 12  # 49 bytes
    if len(blob) < header_len + 16 or blob[:5] != _SEAL_MAGIC:
        raise ValueError("Invalid sealed blob header")

    header = blob[:header_len]
    eph_pub_raw = blob[5:37]
    nonce = blob[37:49]
    ct = blob[header_len:]

    priv_key = x25519.X25519PrivateKey.from_private_bytes(priv_bytes)
    eph_pub = x25519.X25519PublicKey.from_public_bytes(eph_pub_raw)
    shared = bytearray(priv_key.exchange(eph_pub))
    del priv_key

    try:
        sym_key = bytearray(
            HKDF(
                algorithm=hashes.SHA256(),
                length=32,
                salt=eph_pub_raw,
                info=b"kopied-v4.1-seal|" + aad,
            ).derive(bytes(shared))
        )
    finally:
        _wipe_bytearray(shared)

    try:
        return AESGCM(bytes(sym_key)).decrypt(nonce, ct, header + aad)
    finally:
        _wipe_bytearray(sym_key)


def encrypt_blob_chunks(
    dek: bytes,
    data: bytes,
    vault_id: str,
    item_id: str,
    key_epoch: int = 1,
) -> bytes:
    """Encrypt external payload in 64 KiB AEAD chunks with per-chunk index and finality AAD."""
    if len(dek) != 32:
        raise ValueError("DEK must be 32 bytes")
    aes = AESGCM(dek)
    parts: list[bytes] = [_CHUNK_MAGIC, struct.pack(">I", CHUNK_SIZE)]

    if len(data) == 0:
        slices = [b""]
    else:
        slices = [data[i : i + CHUNK_SIZE] for i in range(0, len(data), CHUNK_SIZE)]

    last_idx = len(slices) - 1
    for idx, chunk in enumerate(slices):
        is_final = 1 if idx == last_idx else 0
        nonce = os.urandom(12)
        aad = build_aad(vault_id, item_id, "blob_chunk", key_epoch, chunk_idx=idx, is_final=is_final)
        ct = aes.encrypt(nonce, chunk, aad)
        parts.append(struct.pack(">12sIB", nonce, len(ct), is_final))
        parts.append(ct)

    return b"".join(parts)


def decrypt_blob_chunks(
    dek: bytes,
    blob: bytes,
    vault_id: str,
    item_id: str,
    key_epoch: int = 1,
) -> bytes:
    """Decrypt and authenticate a chunked KENC v2 blob; rejects truncation, swap, or trailing bytes."""
    if len(dek) != 32:
        raise ValueError("DEK must be 32 bytes")
    if len(blob) <= 9 or blob[:5] != _CHUNK_MAGIC:
        raise ValueError("Invalid KENC v2 chunked blob header")

    chunk_size = struct.unpack(">I", blob[5:9])[0]
    if chunk_size < 1024 or chunk_size > 16 * 1024 * 1024:
        raise ValueError(f"Invalid chunk size in header: {chunk_size}")

    aes = AESGCM(dek)
    offset = 9
    chunk_idx = 0
    out_parts: list[bytes] = []
    saw_final = False

    while offset < len(blob):
        if offset + 17 > len(blob):
            raise ValueError("Truncated chunk frame header")
        nonce, ct_len, is_final = struct.unpack(">12sIB", blob[offset : offset + 17])
        offset += 17
        if is_final not in (0, 1):
            raise ValueError("Invalid chunk finality flag")
        if ct_len < 16 or ct_len > chunk_size + 16 or (offset + ct_len) > len(blob):
            raise ValueError("Truncated or oversized chunk ciphertext")

        ct = blob[offset : offset + ct_len]
        offset += ct_len
        aad = build_aad(vault_id, item_id, "blob_chunk", key_epoch, chunk_idx=chunk_idx, is_final=is_final)
        pt = aes.decrypt(nonce, ct, aad)

        if is_final == 0 and len(pt) != chunk_size:
            raise ValueError("Non-final chunk shorter than declared chunk_size")

        out_parts.append(pt)
        chunk_idx += 1

        if is_final == 1:
            if offset != len(blob):
                raise ValueError("Trailing unauthenticated bytes after final chunk")
            saw_final = True
            break

    if not saw_final:
        raise ValueError("Truncated blob: missing final chunk")

    return b"".join(out_parts)


# ---------------------------------------------------------------------------
# Slot Serialization & Unwrapping Helpers
# ---------------------------------------------------------------------------
def _slot_aad(vault_id: str, pub_sha256: str, slot_type: str) -> bytes:
    return f"kopied-v4.1-slot|{vault_id}|{pub_sha256}|{slot_type}".encode("utf-8")


def _derive_argon2_key(
    passphrase: str,
    salt: bytes,
    iterations: int = _ARGON2_ITERATIONS,
    lanes: int = _ARGON2_LANES,
    memory_cost: int = _ARGON2_MEMORY_KIB,
) -> bytes:
    kdf = Argon2id(
        salt=salt,
        length=32,
        iterations=iterations,
        lanes=lanes,
        memory_cost=memory_cost,
    )
    return kdf.derive(passphrase.encode("utf-8"))


def _derive_recovery_slot_key(raw24: bytes, salt: bytes) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=b"kopied-v4.1-recovery",
    ).derive(raw24)


def _write_passphrase_slot(paths: KopiedPaths, bundle_json: bytes, vault_id: str, pub_sha256: str, passphrase: str) -> None:
    if not isinstance(passphrase, str) or len(passphrase) < 8:
        raise ValueError("Vault passphrase must be at least 8 characters")
    salt = os.urandom(16)
    nonce = os.urandom(12)
    sym_key = bytearray(_derive_argon2_key(passphrase, salt))
    aad = _slot_aad(vault_id, pub_sha256, "passphrase")
    try:
        ct = AESGCM(bytes(sym_key)).encrypt(nonce, bundle_json, aad)
    finally:
        _wipe_bytearray(sym_key)
    doc = {
        "version": 2,
        "slot_type": "passphrase",
        "vault_id": vault_id,
        "pub_sha256": pub_sha256,
        "kdf": "argon2id",
        "iterations": _ARGON2_ITERATIONS,
        "lanes": _ARGON2_LANES,
        "memory_cost": _ARGON2_MEMORY_KIB,
        "salt": base64.b64encode(salt).decode("ascii"),
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "ct": base64.b64encode(ct).decode("ascii"),
    }
    atomic_write_bytes(paths.passphrase_slot_path, json.dumps(doc, indent=2).encode("utf-8"), restrict_acl=True)


def _write_recovery_slot(paths: KopiedPaths, bundle_json: bytes, vault_id: str, pub_sha256: str, recovery_key: str) -> None:
    raw24 = validate_recovery_key(recovery_key)
    salt = os.urandom(16)
    nonce = os.urandom(12)
    sym_key = bytearray(_derive_recovery_slot_key(raw24, salt))
    aad = _slot_aad(vault_id, pub_sha256, "recovery")
    try:
        ct = AESGCM(bytes(sym_key)).encrypt(nonce, bundle_json, aad)
    finally:
        _wipe_bytearray(sym_key)
    doc = {
        "version": 2,
        "slot_type": "recovery",
        "vault_id": vault_id,
        "pub_sha256": pub_sha256,
        "kdf": "hkdf-sha256",
        "salt": base64.b64encode(salt).decode("ascii"),
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "ct": base64.b64encode(ct).decode("ascii"),
    }
    atomic_write_bytes(paths.recovery_slot_path, json.dumps(doc, indent=2).encode("utf-8"), restrict_acl=True)


def _write_hello_slot(paths: KopiedPaths, bundle_json: bytes, vault_id: str, pub_sha256: str) -> None:
    wrap_key = bytearray(os.urandom(32))
    nonce = os.urandom(12)
    aad = _slot_aad(vault_id, pub_sha256, "hello_cng")
    try:
        wrapped_key = winauth.cng_tpm_wrap_secret(bytes(wrap_key))
        ct = AESGCM(bytes(wrap_key)).encrypt(nonce, bundle_json, aad)
    finally:
        _wipe_bytearray(wrap_key)
    doc = {
        "version": 2,
        "slot_type": "hello_cng",
        "vault_id": vault_id,
        "pub_sha256": pub_sha256,
        "wrapped_key": base64.b64encode(wrapped_key).decode("ascii"),
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "ct": base64.b64encode(ct).decode("ascii"),
    }
    atomic_write_bytes(paths.hello_cng_slot_path, json.dumps(doc, indent=2).encode("utf-8"), restrict_acl=True)


def _dpapi_protect_v41(data: bytes) -> bytes:
    import win32crypt

    CRYPTPROTECT_UI_FORBIDDEN = 0x01
    return win32crypt.CryptProtectData(
        data,
        "Kopied Vault v4.1 Convenience Slot",
        _DPAPI_SLOT_ENTROPY,
        None,
        None,
        CRYPTPROTECT_UI_FORBIDDEN,
    )


def _dpapi_unprotect_v41(blob: bytes) -> bytes:
    import win32crypt

    CRYPTPROTECT_UI_FORBIDDEN = 0x01
    _, pt = win32crypt.CryptUnprotectData(
        blob,
        _DPAPI_SLOT_ENTROPY,
        None,
        None,
        CRYPTPROTECT_UI_FORBIDDEN,
    )
    return pt


def _write_dpapi_slot(paths: KopiedPaths, bundle_json: bytes, vault_id: str, pub_sha256: str) -> None:
    wrap_key = bytearray(os.urandom(32))
    nonce = os.urandom(12)
    aad = _slot_aad(vault_id, pub_sha256, "dpapi_convenience")
    try:
        dpapi_wrapped_key = _dpapi_protect_v41(bytes(wrap_key))
        ct = AESGCM(bytes(wrap_key)).encrypt(nonce, bundle_json, aad)
    finally:
        _wipe_bytearray(wrap_key)
    doc = {
        "version": 2,
        "slot_type": "dpapi_convenience",
        "vault_id": vault_id,
        "pub_sha256": pub_sha256,
        "dpapi_key": base64.b64encode(dpapi_wrapped_key).decode("ascii"),
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "ct": base64.b64encode(ct).decode("ascii"),
    }
    atomic_write_bytes(paths.dpapi_slot_path, json.dumps(doc, indent=2).encode("utf-8"), restrict_acl=True)


def _run_hello_verifier(hwnd: int, verify_fn: Optional[Callable]) -> None:
    if verify_fn is None:
        ok, msg = winauth.verify_windows_hello_for_hwnd(hwnd=hwnd)
    else:
        sig = inspect.signature(verify_fn)
        pos_params = [
            p
            for p in sig.parameters.values()
            if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
        ]
        has_varargs = any(p.kind == inspect.Parameter.VAR_POSITIONAL for p in sig.parameters.values())
        res = verify_fn(hwnd) if (has_varargs or len(pos_params) >= 1) else verify_fn()
        if isinstance(res, tuple):
            ok, msg = bool(res[0]), str(res[1]) if len(res) > 1 else ""
        else:
            ok, msg = bool(res), "Windows Hello verification rejected"
    if not ok:
        raise PermissionError(msg or "Windows Hello verification failed")


# ---------------------------------------------------------------------------
# Vault Lifecycle
# ---------------------------------------------------------------------------
def vault_is_initialized(paths: KopiedPaths) -> bool:
    """Return True if `vault.pub`, `vault.meta.json`, and at least one primary unlock slot exist."""
    return (
        os.path.isfile(paths.pub_key_path)
        and os.path.isfile(paths.vault_meta_path)
        and (os.path.isfile(paths.passphrase_slot_path) or os.path.isfile(paths.recovery_slot_path))
    )


def initialize_vault(
    paths: KopiedPaths,
    passphrase: str,
    enable_hello_tpm: bool = False,
    enable_dpapi_convenience: bool = False,
    hwnd: int = 0,
) -> dict:
    """Initialize a brand-new v4.1 vault and write pinned unlock slots."""
    if not isinstance(passphrase, str) or len(passphrase) < 8:
        raise ValueError("Passphrase must be at least 8 characters")

    paths.ensure_base_dirs(restrict_acl=True)

    vault_id = uuid7()
    device_id = uuid7()
    key_epoch = 1

    mvk_obj = x25519.X25519PrivateKey.generate()
    mvk_priv = bytearray(
        mvk_obj.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    mvk_pub = mvk_obj.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    del mvk_obj

    sign_obj = ed25519.Ed25519PrivateKey.generate()
    sign_priv = bytearray(
        sign_obj.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    sign_pub = sign_obj.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    del sign_obj

    meta_key = bytearray(os.urandom(32))
    dedup_key = bytearray(os.urandom(32))
    recovery_key = generate_recovery_key()
    pub_sha256 = hashlib.sha256(mvk_pub).hexdigest()
    created_at_utc = datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")

    try:
        bundle = {
            "vault_id": vault_id,
            "device_id": device_id,
            "key_epoch": key_epoch,
            "pub_sha256": pub_sha256,
            "mvk_priv": base64.b64encode(bytes(mvk_priv)).decode("ascii"),
            "meta_key": base64.b64encode(bytes(meta_key)).decode("ascii"),
            "dedup_key": base64.b64encode(bytes(dedup_key)).decode("ascii"),
            "sign_priv": base64.b64encode(bytes(sign_priv)).decode("ascii"),
        }
        bundle_bytes = bytearray(json.dumps(bundle, separators=(",", ":"), sort_keys=True).encode("utf-8"))
        try:
            meta_doc = {
                "version": 2,
                "vault_id": vault_id,
                "device_id": device_id,
                "key_epoch": key_epoch,
                "pub_sha256": pub_sha256,
                "ed25519_pub_b64": base64.b64encode(sign_pub).decode("ascii"),
                "created_at_utc": created_at_utc,
            }
            atomic_write_bytes(paths.pub_key_path, mvk_pub, restrict_acl=True)
            atomic_write_bytes(paths.vault_meta_path, json.dumps(meta_doc, indent=2).encode("utf-8"), restrict_acl=True)

            _write_passphrase_slot(paths, bytes(bundle_bytes), vault_id, pub_sha256, passphrase)
            _write_recovery_slot(paths, bytes(bundle_bytes), vault_id, pub_sha256, recovery_key)
            if enable_hello_tpm:
                _write_hello_slot(paths, bytes(bundle_bytes), vault_id, pub_sha256)
            if enable_dpapi_convenience:
                _write_dpapi_slot(paths, bytes(bundle_bytes), vault_id, pub_sha256)
        finally:
            _wipe_bytearray(bundle_bytes)
    finally:
        _wipe_bytearray(mvk_priv)
        _wipe_bytearray(meta_key)
        _wipe_bytearray(dedup_key)
        _wipe_bytearray(sign_priv)

    paths.ensure_base_dirs(restrict_acl=True)
    return {
        "vault_id": vault_id,
        "device_id": device_id,
        "recovery_key": recovery_key,
        "ed25519_pub": sign_pub,
    }


# ---------------------------------------------------------------------------
# Write-Only Capture Seal Handle (Zero Private / Symmetric / Dedup Keys)
# ---------------------------------------------------------------------------
class CaptureSealHandle:
    """Strictly write-only encryption handle for `KopiedCapture.exe`.

    Loads ONLY `vault.pub` and `vault.meta.json`. Holds zero private, metadata,
    or HMAC deduplication keys in memory.
    """

    __slots__ = ("_pub_bytes", "_vault_id", "_device_id", "_key_epoch")

    def __init__(self, paths: KopiedPaths) -> None:
        with open(paths.pub_key_path, "rb") as fh:
            pub = fh.read()
        if len(pub) != 32:
            raise ValueError("Invalid vault.pub length")
        with open(paths.vault_meta_path, "r", encoding="utf-8") as fh:
            meta = json.load(fh)

        expected_sha = meta.get("pub_sha256", "")
        if expected_sha and not hmac.compare_digest(hashlib.sha256(pub).hexdigest(), expected_sha):
            raise RuntimeError("vault.pub integrity mismatch")

        # Validate public key curve point
        x25519.X25519PublicKey.from_public_bytes(pub)

        self._pub_bytes: bytes = pub
        self._vault_id: str = validate_entity_id(meta["vault_id"])
        self._device_id: str = validate_entity_id(meta["device_id"])
        self._key_epoch: int = int(meta.get("key_epoch", 1))

    @property
    def pub_bytes(self) -> bytes:
        return self._pub_bytes

    @property
    def vault_id(self) -> str:
        return self._vault_id

    @property
    def device_id(self) -> str:
        return self._device_id

    @property
    def key_epoch(self) -> int:
        return self._key_epoch

    def seal_item(
        self,
        kind: int,
        raw_bytes: bytes,
        capture_meta: dict,
        thumb_webp: Optional[bytes] = None,
        item_id: Optional[str] = None,
    ) -> dict:
        if kind not in (KIND_TEXT, KIND_IMAGE, KIND_SCREENSHOT):
            raise ValueError(f"Invalid item kind: {kind!r}")
        if not isinstance(raw_bytes, (bytes, bytearray)):
            raise TypeError("raw_bytes must be bytes")
        raw = bytes(raw_bytes)
        clean_item_id = validate_entity_id(item_id) if item_id else uuid7()

        meta = dict(capture_meta or {})
        meta["cloud_blob_id"] = secrets.token_hex(16)
        meta["sha256"] = hashlib.sha256(raw).hexdigest()
        meta["bytes"] = len(raw)
        meta_bytes = json.dumps(meta, separators=(",", ":"), sort_keys=True).encode("utf-8")

        with SecureBuffer(os.urandom(32)) as dek_buf:
            dek = bytearray(dek_buf.to_bytes())
            try:
                enc_dek = wrap_dek_to_pub(
                    self._pub_bytes,
                    bytes(dek),
                    self._vault_id,
                    clean_item_id,
                    field_kind="item_dek",
                    key_epoch=self._key_epoch,
                )
                enc_capture_meta = seal_to_pub(
                    self._pub_bytes,
                    meta_bytes,
                    build_aad(self._vault_id, clean_item_id, "capture_meta", self._key_epoch),
                )
                if kind == KIND_TEXT and len(raw) <= INLINE_TEXT_MAX_BYTES:
                    enc_payload = encrypt_with_key(
                        bytes(dek),
                        raw,
                        build_aad(self._vault_id, clean_item_id, "inline_payload", self._key_epoch),
                    )
                    ext_blob = None
                else:
                    enc_payload = None
                    ext_blob = encrypt_blob_chunks(
                        bytes(dek),
                        raw,
                        self._vault_id,
                        clean_item_id,
                        key_epoch=self._key_epoch,
                    )

                if thumb_webp is not None:
                    enc_thumb = encrypt_with_key(
                        bytes(dek),
                        bytes(thumb_webp),
                        build_aad(self._vault_id, clean_item_id, "thumb", self._key_epoch),
                    )
                else:
                    enc_thumb = None
            finally:
                _wipe_bytearray(dek)

        return {
            "item_id": clean_item_id,
            "origin_device_id": self._device_id,
            "kind": int(kind),
            "key_epoch": int(self._key_epoch),
            "enc_dek": enc_dek,
            "enc_payload": enc_payload,
            "ext_blob": ext_blob,
            "enc_capture_meta": enc_capture_meta,
            "enc_thumb": enc_thumb,
        }


# ---------------------------------------------------------------------------
# Unlocked Vault Session (GUI / Reader Side)
# ---------------------------------------------------------------------------
class UnlockedVaultSession:
    """In-memory unlocked vault session holding secret keys inside `SecureBuffer`s."""

    def __init__(
        self,
        vault_id: str,
        device_id: str,
        key_epoch: int,
        pub_bytes: bytes,
        pub_sha256: str,
        mvk_priv: bytes,
        meta_key: bytes,
        dedup_key: bytes,
        sign_priv: bytes,
    ) -> None:
        self.vault_id = validate_entity_id(vault_id)
        self.device_id = validate_entity_id(device_id)
        self.key_epoch = int(key_epoch)
        self._pub_bytes = bytes(pub_bytes)
        self._pub_sha256 = str(pub_sha256)
        self._mvk_priv = SecureBuffer(mvk_priv)
        self._meta_key = SecureBuffer(meta_key)
        self._dedup_key = SecureBuffer(dedup_key)
        self._sign_priv = SecureBuffer(sign_priv)
        self._locked = False

    @property
    def is_locked(self) -> bool:
        return self._locked

    def _require_unlocked(self) -> None:
        if self._locked or self._mvk_priv.is_wiped:
            raise RuntimeError("Vault session is locked")

    def lock(self) -> None:
        """Scrub all in-RAM `SecureBuffer` keys immediately."""
        self._locked = True
        self._mvk_priv.wipe()
        self._meta_key.wipe()
        self._dedup_key.wipe()
        self._sign_priv.wipe()

    @classmethod
    def _from_decrypted_bundle(cls, paths: KopiedPaths, bundle_json_bytes: bytes) -> "UnlockedVaultSession":
        bundle = json.loads(bundle_json_bytes.decode("utf-8"))
        expected_pub_sha = bundle["pub_sha256"]

        with open(paths.pub_key_path, "rb") as fh:
            disk_pub = fh.read()
        if len(disk_pub) != 32 or not hmac.compare_digest(hashlib.sha256(disk_pub).hexdigest(), expected_pub_sha):
            raise RuntimeError("vault.pub integrity mismatch")

        mvk_priv = bytearray(base64.b64decode(bundle["mvk_priv"]))
        meta_key = bytearray(base64.b64decode(bundle["meta_key"]))
        dedup_key = bytearray(base64.b64decode(bundle["dedup_key"]))
        sign_priv = bytearray(base64.b64decode(bundle["sign_priv"]))
        try:
            derived_pub = (
                x25519.X25519PrivateKey.from_private_bytes(bytes(mvk_priv))
                .public_key()
                .public_bytes(encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw)
            )
            if not hmac.compare_digest(derived_pub, disk_pub):
                raise RuntimeError("vault.pub integrity mismatch")

            device_id = bundle.get("device_id")
            key_epoch = int(bundle.get("key_epoch", 1))
            if not device_id and os.path.isfile(paths.vault_meta_path):
                with open(paths.vault_meta_path, "r", encoding="utf-8") as mfh:
                    meta_doc = json.load(mfh)
                    device_id = meta_doc["device_id"]
                    key_epoch = int(meta_doc.get("key_epoch", key_epoch))

            return cls(
                vault_id=bundle["vault_id"],
                device_id=device_id,
                key_epoch=key_epoch,
                pub_bytes=disk_pub,
                pub_sha256=expected_pub_sha,
                mvk_priv=bytes(mvk_priv),
                meta_key=bytes(meta_key),
                dedup_key=bytes(dedup_key),
                sign_priv=bytes(sign_priv),
            )
        finally:
            _wipe_bytearray(mvk_priv)
            _wipe_bytearray(meta_key)
            _wipe_bytearray(dedup_key)
            _wipe_bytearray(sign_priv)

    def _serialize_bundle(self) -> bytearray:
        self._require_unlocked()
        bundle = {
            "vault_id": self.vault_id,
            "device_id": self.device_id,
            "key_epoch": self.key_epoch,
            "pub_sha256": self._pub_sha256,
            "mvk_priv": base64.b64encode(self._mvk_priv.to_bytes()).decode("ascii"),
            "meta_key": base64.b64encode(self._meta_key.to_bytes()).decode("ascii"),
            "dedup_key": base64.b64encode(self._dedup_key.to_bytes()).decode("ascii"),
            "sign_priv": base64.b64encode(self._sign_priv.to_bytes()).decode("ascii"),
        }
        return bytearray(json.dumps(bundle, separators=(",", ":"), sort_keys=True).encode("utf-8"))

    @classmethod
    def unlock_with_passphrase(cls, paths: KopiedPaths, passphrase: str) -> "UnlockedVaultSession":
        with open(paths.passphrase_slot_path, "r", encoding="utf-8") as fh:
            doc = json.load(fh)
        salt = base64.b64decode(doc["salt"])
        nonce = base64.b64decode(doc["nonce"])
        ct = base64.b64decode(doc["ct"])
        sym_key = bytearray(
            _derive_argon2_key(
                passphrase,
                salt,
                iterations=int(doc.get("iterations", _ARGON2_ITERATIONS)),
                lanes=int(doc.get("lanes", _ARGON2_LANES)),
                memory_cost=int(doc.get("memory_cost", _ARGON2_MEMORY_KIB)),
            )
        )
        aad = _slot_aad(doc["vault_id"], doc["pub_sha256"], "passphrase")
        try:
            bundle_raw = bytearray(AESGCM(bytes(sym_key)).decrypt(nonce, ct, aad))
        finally:
            _wipe_bytearray(sym_key)
        try:
            return cls._from_decrypted_bundle(paths, bytes(bundle_raw))
        finally:
            _wipe_bytearray(bundle_raw)

    @classmethod
    def unlock_with_recovery_key(
        cls,
        paths: KopiedPaths,
        recovery_key: str,
        new_passphrase: Optional[str] = None,
    ) -> "UnlockedVaultSession":
        raw24 = validate_recovery_key(recovery_key)
        with open(paths.recovery_slot_path, "r", encoding="utf-8") as fh:
            doc = json.load(fh)
        salt = base64.b64decode(doc["salt"])
        nonce = base64.b64decode(doc["nonce"])
        ct = base64.b64decode(doc["ct"])
        sym_key = bytearray(_derive_recovery_slot_key(raw24, salt))
        aad = _slot_aad(doc["vault_id"], doc["pub_sha256"], "recovery")
        try:
            bundle_raw = bytearray(AESGCM(bytes(sym_key)).decrypt(nonce, ct, aad))
        finally:
            _wipe_bytearray(sym_key)
        try:
            session = cls._from_decrypted_bundle(paths, bytes(bundle_raw))
            if new_passphrase is not None:
                _write_passphrase_slot(
                    paths,
                    bytes(bundle_raw),
                    session.vault_id,
                    session._pub_sha256,
                    new_passphrase,
                )
            return session
        finally:
            _wipe_bytearray(bundle_raw)

    @classmethod
    def unlock_with_hello(
        cls,
        paths: KopiedPaths,
        hwnd: int = 0,
        verify_fn: Optional[Callable] = None,
    ) -> "UnlockedVaultSession":
        if not os.path.isfile(paths.hello_cng_slot_path):
            raise FileNotFoundError("Windows Hello slot is not enrolled")
        _run_hello_verifier(hwnd, verify_fn)

        with open(paths.hello_cng_slot_path, "r", encoding="utf-8") as fh:
            doc = json.load(fh)
        wrapped_key = base64.b64decode(doc["wrapped_key"])
        nonce = base64.b64decode(doc["nonce"])
        ct = base64.b64decode(doc["ct"])
        wrap_key = bytearray(winauth.cng_tpm_unwrap_secret(wrapped_key))
        aad = _slot_aad(doc["vault_id"], doc["pub_sha256"], "hello_cng")
        try:
            bundle_raw = bytearray(AESGCM(bytes(wrap_key)).decrypt(nonce, ct, aad))
        finally:
            _wipe_bytearray(wrap_key)
        try:
            return cls._from_decrypted_bundle(paths, bytes(bundle_raw))
        finally:
            _wipe_bytearray(bundle_raw)

    @classmethod
    def unlock_with_dpapi_convenience(cls, paths: KopiedPaths) -> "UnlockedVaultSession":
        if not os.path.isfile(paths.dpapi_slot_path):
            raise FileNotFoundError("DPAPI convenience slot is not enabled")
        with open(paths.dpapi_slot_path, "r", encoding="utf-8") as fh:
            doc = json.load(fh)
        dpapi_key = base64.b64decode(doc["dpapi_key"])
        nonce = base64.b64decode(doc["nonce"])
        ct = base64.b64decode(doc["ct"])
        wrap_key = bytearray(_dpapi_unprotect_v41(dpapi_key))
        aad = _slot_aad(doc["vault_id"], doc["pub_sha256"], "dpapi_convenience")
        try:
            bundle_raw = bytearray(AESGCM(bytes(wrap_key)).decrypt(nonce, ct, aad))
        finally:
            _wipe_bytearray(wrap_key)
        try:
            return cls._from_decrypted_bundle(paths, bytes(bundle_raw))
        finally:
            _wipe_bytearray(bundle_raw)

    def enroll_hello_slot(
        self,
        paths: KopiedPaths,
        hwnd: int = 0,
        verify_fn: Optional[Callable] = None,
    ) -> None:
        self._require_unlocked()
        _run_hello_verifier(hwnd, verify_fn)
        bundle_raw = self._serialize_bundle()
        try:
            _write_hello_slot(paths, bytes(bundle_raw), self.vault_id, self._pub_sha256)
        finally:
            _wipe_bytearray(bundle_raw)

    def enroll_dpapi_convenience_slot(self, paths: KopiedPaths) -> None:
        self._require_unlocked()
        bundle_raw = self._serialize_bundle()
        try:
            _write_dpapi_slot(paths, bytes(bundle_raw), self.vault_id, self._pub_sha256)
        finally:
            _wipe_bytearray(bundle_raw)

    def decrypt_item_dek(self, item_id: str, key_epoch: int, enc_dek: bytes) -> bytes:
        self._require_unlocked()
        priv = bytearray(self._mvk_priv.to_bytes())
        try:
            return unwrap_dek_with_priv(
                bytes(priv),
                enc_dek,
                self.vault_id,
                validate_entity_id(item_id),
                field_kind="item_dek",
                key_epoch=int(key_epoch),
            )
        finally:
            _wipe_bytearray(priv)

    def decrypt_item_payload(self, row: dict, paths: KopiedPaths) -> bytes:
        self._require_unlocked()
        item_id = validate_entity_id(row["item_id"])
        epoch = int(row.get("key_epoch", 1))
        dek = bytearray(self.decrypt_item_dek(item_id, epoch, row["enc_dek"]))
        try:
            has_ext = bool(row.get("has_ext_blob")) or (
                row.get("enc_payload") is None and row.get("ext_blob") is not None
            )
            if has_ext:
                if row.get("ext_blob") is not None:
                    blob = bytes(row["ext_blob"])
                else:
                    bpath = paths.blob_path(item_id)
                    with open(bpath, "rb") as fh:
                        blob = fh.read()
                expected_sha = row.get("cipher_sha256")
                if expected_sha and not hmac.compare_digest(hashlib.sha256(blob).hexdigest(), expected_sha):
                    raise ValueError("External .kenc blob SHA-256 mismatch")
                return decrypt_blob_chunks(bytes(dek), blob, self.vault_id, item_id, key_epoch=epoch)

            enc_payload = row.get("enc_payload")
            if enc_payload is None:
                raise ValueError("Item row has neither enc_payload nor external blob")
            aad = build_aad(self.vault_id, item_id, "inline_payload", epoch)
            return decrypt_with_key(bytes(dek), bytes(enc_payload), aad)
        finally:
            _wipe_bytearray(dek)

    def decrypt_capture_meta(self, row: dict) -> dict:
        self._require_unlocked()
        item_id = validate_entity_id(row["item_id"])
        epoch = int(row.get("key_epoch", 1))
        aad = build_aad(self.vault_id, item_id, "capture_meta", epoch)
        priv = bytearray(self._mvk_priv.to_bytes())
        try:
            pt = unseal_with_priv(bytes(priv), bytes(row["enc_capture_meta"]), aad)
        finally:
            _wipe_bytearray(priv)
        return json.loads(pt.decode("utf-8"))

    def encrypt_user_meta(self, item_id: str, key_epoch: int, user_meta: dict) -> bytes:
        self._require_unlocked()
        clean_id = validate_entity_id(item_id)
        aad = build_aad(self.vault_id, clean_id, "user_meta", int(key_epoch))
        raw = json.dumps(user_meta or {}, separators=(",", ":"), sort_keys=True).encode("utf-8")
        mk = bytearray(self._meta_key.to_bytes())
        try:
            return encrypt_with_key(bytes(mk), raw, aad)
        finally:
            _wipe_bytearray(mk)

    def decrypt_user_meta(self, row: dict) -> dict:
        self._require_unlocked()
        blob = row.get("enc_user_meta")
        if not blob:
            return {}
        item_id = validate_entity_id(row["item_id"])
        epoch = int(row.get("key_epoch", 1))
        aad = build_aad(self.vault_id, item_id, "user_meta", epoch)
        mk = bytearray(self._meta_key.to_bytes())
        try:
            pt = decrypt_with_key(bytes(mk), bytes(blob), aad)
        finally:
            _wipe_bytearray(mk)
        return json.loads(pt.decode("utf-8"))

    def decrypt_thumbnail(self, item_id: str, key_epoch: int, enc_dek: bytes, enc_thumb: bytes) -> bytes:
        self._require_unlocked()
        clean_id = validate_entity_id(item_id)
        epoch = int(key_epoch)
        dek = bytearray(self.decrypt_item_dek(clean_id, epoch, enc_dek))
        try:
            aad = build_aad(self.vault_id, clean_id, "thumb", epoch)
            return decrypt_with_key(bytes(dek), bytes(enc_thumb), aad)
        finally:
            _wipe_bytearray(dek)

    def seal_collection(self, collection_id: str, meta: dict) -> tuple[bytes, bytes]:
        """Create `(enc_dek, enc_user_meta)` for a collection row using per-collection DEK + AAD."""
        self._require_unlocked()
        col_id = validate_entity_id(collection_id)
        dek = bytearray(os.urandom(32))
        try:
            enc_dek = wrap_dek_to_pub(
                self._pub_bytes,
                bytes(dek),
                self.vault_id,
                col_id,
                field_kind="col_dek",
                key_epoch=self.key_epoch,
            )
            raw = json.dumps(meta, separators=(",", ":"), sort_keys=True).encode("utf-8")
            aad = build_aad(self.vault_id, col_id, "col_user_meta", self.key_epoch)
            enc_meta = encrypt_with_key(bytes(dek), raw, aad)
            return enc_dek, enc_meta
        finally:
            _wipe_bytearray(dek)

    def reencrypt_collection_meta(self, collection_id: str, key_epoch: int, enc_dek: bytes, meta: dict) -> bytes:
        self._require_unlocked()
        col_id = validate_entity_id(collection_id)
        priv = bytearray(self._mvk_priv.to_bytes())
        try:
            dek = bytearray(
                unwrap_dek_with_priv(
                    bytes(priv),
                    enc_dek,
                    self.vault_id,
                    col_id,
                    field_kind="col_dek",
                    key_epoch=int(key_epoch),
                )
            )
        finally:
            _wipe_bytearray(priv)
        try:
            raw = json.dumps(meta, separators=(",", ":"), sort_keys=True).encode("utf-8")
            aad = build_aad(self.vault_id, col_id, "col_user_meta", int(key_epoch))
            return encrypt_with_key(bytes(dek), raw, aad)
        finally:
            _wipe_bytearray(dek)

    def decrypt_collection_meta(self, row: dict) -> dict:
        self._require_unlocked()
        col_id = validate_entity_id(row["collection_id"])
        epoch = int(row.get("key_epoch", 1))
        priv = bytearray(self._mvk_priv.to_bytes())
        try:
            dek = bytearray(
                unwrap_dek_with_priv(
                    bytes(priv),
                    bytes(row["enc_dek"]),
                    self.vault_id,
                    col_id,
                    field_kind="col_dek",
                    key_epoch=epoch,
                )
            )
        finally:
            _wipe_bytearray(priv)
        try:
            aad = build_aad(self.vault_id, col_id, "col_user_meta", epoch)
            pt = decrypt_with_key(bytes(dek), bytes(row["enc_user_meta"]), aad)
            return json.loads(pt.decode("utf-8"))
        finally:
            _wipe_bytearray(dek)

    def compute_dedup_hmac(self, data: bytes) -> str:
        self._require_unlocked()
        dk = bytearray(self._dedup_key.to_bytes())
        try:
            return hmac.new(bytes(dk), data, hashlib.sha256).hexdigest()
        finally:
            _wipe_bytearray(dk)

    def sign_canonical(self, data: bytes) -> bytes:
        self._require_unlocked()
        sk_raw = bytearray(self._sign_priv.to_bytes())
        try:
            sk = ed25519.Ed25519PrivateKey.from_private_bytes(bytes(sk_raw))
            return sk.sign(data)
        finally:
            _wipe_bytearray(sk_raw)


# ---------------------------------------------------------------------------
# Portable `.kopied-pack` Encrypted Archive Helpers
# ---------------------------------------------------------------------------
def _encode_pack_obj(obj: Any) -> Any:
    if isinstance(obj, (bytes, bytearray)):
        return {"__kopied_b64__": base64.b64encode(bytes(obj)).decode("ascii")}
    if isinstance(obj, dict):
        return {str(k): _encode_pack_obj(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_encode_pack_obj(v) for v in obj]
    return obj


def _decode_pack_obj(obj: Any) -> Any:
    if isinstance(obj, dict):
        if len(obj) == 1 and "__kopied_b64__" in obj:
            return base64.b64decode(obj["__kopied_b64__"])
        return {k: _decode_pack_obj(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_decode_pack_obj(v) for v in obj]
    return obj


def create_kopied_pack(records: list[dict], pack_passphrase: str) -> bytes:
    """Encrypt portable `records` into a `.kopied-pack` archive (`b'KPK1'` + Argon2id + AES-256-GCM)."""
    if not isinstance(pack_passphrase, str) or len(pack_passphrase) < 8:
        raise ValueError("Pack passphrase must be at least 8 characters")
    salt = os.urandom(16)
    nonce = os.urandom(12)
    header = _PACK_MAGIC + b"\x01" + salt + nonce
    sym_key = bytearray(_derive_argon2_key(pack_passphrase, salt))
    payload = json.dumps(_encode_pack_obj(list(records)), separators=(",", ":"), sort_keys=True).encode("utf-8")
    try:
        ct = AESGCM(bytes(sym_key)).encrypt(nonce, payload, header)
    finally:
        _wipe_bytearray(sym_key)
    return header + ct


def read_kopied_pack(pack_bytes: bytes, pack_passphrase: str) -> list[dict]:
    """Decrypt and deserialize records from a `.kopied-pack` archive."""
    header_len = 4 + 1 + 16 + 12  # 33 bytes
    if len(pack_bytes) < header_len + 16 or pack_bytes[:4] != _PACK_MAGIC or pack_bytes[4] != 1:
        raise ValueError("Invalid .kopied-pack archive header")
    header = pack_bytes[:header_len]
    salt = pack_bytes[5:21]
    nonce = pack_bytes[21:33]
    ct = pack_bytes[header_len:]

    sym_key = bytearray(_derive_argon2_key(pack_passphrase, salt))
    try:
        pt = AESGCM(bytes(sym_key)).decrypt(nonce, ct, header)
    finally:
        _wipe_bytearray(sym_key)
    decoded = _decode_pack_obj(json.loads(pt.decode("utf-8")))
    if not isinstance(decoded, list):
        raise ValueError("Malformed .kopied-pack payload")
    return decoded


# ---------------------------------------------------------------------------
# Legacy v3 KENC v1 Decryption & Key Unwrapping Helpers
# ---------------------------------------------------------------------------
def decrypt_v3_kenc(v3_priv_bytes: bytes, blob: bytes) -> bytes:
    """Decrypt a legacy Kopied v3.0 `KENC\\x01` ciphertext (`>4sBB32s12s` header)."""
    if len(v3_priv_bytes) != 32:
        raise ValueError("Invalid v3 X25519 private key length")
    if len(blob) < _V3_HEADER_SIZE + 16:
        raise ValueError("v3 KENC ciphertext too short")
    header = blob[:_V3_HEADER_SIZE]
    magic, ver, kind, eph_pub_raw, nonce = struct.unpack(_V3_HEADER_FMT, header)
    if magic != b"KENC" or ver != 1:
        raise ValueError("Invalid v3 KENC blob header")

    priv_key = x25519.X25519PrivateKey.from_private_bytes(v3_priv_bytes)
    eph_pub = x25519.X25519PublicKey.from_public_bytes(eph_pub_raw)
    shared = bytearray(priv_key.exchange(eph_pub))
    del priv_key

    try:
        sym_key = bytearray(
            HKDF(
                algorithm=hashes.SHA256(),
                length=32,
                salt=eph_pub_raw,
                info=b"kopied-vault-v1:" + bytes([kind]),
            ).derive(bytes(shared))
        )
    finally:
        _wipe_bytearray(shared)

    try:
        return AESGCM(bytes(sym_key)).decrypt(nonce, blob[_V3_HEADER_SIZE:], header)
    finally:
        _wipe_bytearray(sym_key)


def unwrap_v3_private_key(v3_base_dir: str, v3_recovery_key: Optional[str] = None) -> bytes:
    """Unwrap legacy v3 32-byte X25519 private key from `vault.key.dpapi` or `vault.key.recovery`."""
    vault_dir = os.path.join(v3_base_dir, "vault")
    dpapi_path = os.path.join(vault_dir, "vault.key.dpapi")
    rec_path = os.path.join(vault_dir, "vault.key.recovery")

    if v3_recovery_key:
        norm = _normalize_crockford_chars(v3_recovery_key)
        if not norm or any(ch not in CROCKFORD_MAP for ch in norm):
            raise ValueError("Invalid v3 recovery key")
        with open(rec_path, "r", encoding="utf-8") as fh:
            doc = json.load(fh)
        salt = base64.b64decode(doc["salt"])
        nonce = base64.b64decode(doc["nonce"])
        ct = base64.b64decode(doc["ct"])
        kdf = Scrypt(
            salt=salt,
            length=32,
            n=int(doc.get("n", 2**17)),
            r=int(doc.get("r", 8)),
            p=int(doc.get("p", 1)),
        )
        sym_key = bytearray(kdf.derive(norm.encode("ascii")))
        try:
            priv = AESGCM(bytes(sym_key)).decrypt(nonce, ct, _V3_RECOVERY_AAD)
        finally:
            _wipe_bytearray(sym_key)
        if len(priv) != 32:
            raise ValueError("Unwrapped v3 private key length invalid")
        return priv

    import win32crypt

    CRYPTPROTECT_UI_FORBIDDEN = 0x01
    with open(dpapi_path, "rb") as fh:
        dpapi_blob = fh.read()
    _, priv = win32crypt.CryptUnprotectData(
        dpapi_blob,
        _V3_DPAPI_ENTROPY,
        None,
        None,
        CRYPTPROTECT_UI_FORBIDDEN,
    )
    if len(priv) != 32:
        raise ValueError("Unwrapped v3 DPAPI private key length invalid")
    return priv
