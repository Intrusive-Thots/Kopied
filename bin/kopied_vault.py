"""
Kopied Vault Cryptography (v3.0)
------------------------------
Hybrid encryption (X25519 + HKDF-SHA256 + AES-256-GCM) with encrypt-only writer
separation and Windows DPAPI + Scrypt Recovery Key unlocking.

Wire format (KENC v1):
  4 bytes : b"KENC"
  1 byte  : format version (0x01)
  1 byte  : item kind (1=text, 2=image, 3=screenshot, 4=generic)
 32 bytes : ephemeral X25519 public key (raw)
 12 bytes : AES-GCM nonce
  N bytes : AES-256-GCM ciphertext + 16-byte tag (AAD = 50-byte header)
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import struct
import subprocess
from datetime import datetime
from typing import Optional

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

TARGET_BASE = r"C:\Kopied"
VAULT_SUBDIR = "vault"

PUB_KEY_NAME = "vault.pub"
DEDUP_KEY_NAME = "dedup.key"
DPAPI_KEY_NAME = "vault.key.dpapi"
RECOVERY_KEY_NAME = "vault.key.recovery"
META_NAME = "vault.meta.json"
PASSKEYS_NAME = "passkeys.json"

DPAPI_ENTROPY = b"KopiedVaultDPAPI-v1"
RECOVERY_AAD = b"kopied-recovery-v1"

MAGIC = b"KENC"
FORMAT_VER = 1
KIND_TEXT = 1
KIND_IMAGE = 2
KIND_SCREENSHOT = 3
KIND_GENERIC = 4

HEADER_FMT = ">4sBB32s12s"
HEADER_SIZE = struct.calcsize(HEADER_FMT)  # 50 bytes
MIN_BLOB_SIZE = HEADER_SIZE + 16  # header + 16-byte GCM tag

SCRYPT_N = 2**17  # 131072
SCRYPT_R = 8
SCRYPT_P = 1

CROCKFORD_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
CROCKFORD_MAP = {ch: idx for idx, ch in enumerate(CROCKFORD_ALPHABET)}


def _current_user_principal() -> str:
    try:
        import win32api

        sam = win32api.GetUserNameEx(2)  # NameSamCompatible: DOMAIN\User
        if sam:
            return sam
    except Exception:
        pass
    domain = os.environ.get("USERDOMAIN", "")
    user = os.environ.get("USERNAME", "")
    if domain and user:
        return f"{domain}\\{user}"
    return user


def restrict_path_to_current_user(path: str) -> None:
    """Restrict NTFS permissions on a file or directory to the current Windows user."""
    principal = _current_user_principal()
    if not principal:
        return
    is_dir = os.path.isdir(path)
    perm = f"{principal}:(OI)(CI)F" if is_dir else f"{principal}:(F)"
    try:
        subprocess.run(
            ["icacls", path, "/inheritance:r", "/grant:r", perm],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
    except OSError:
        pass


def _atomic_write_bytes(path: str, data: bytes) -> None:
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    tmp = f"{path}.tmp.{os.getpid()}"
    try:
        with open(tmp, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            try:
                os.remove(tmp)
            except OSError:
                pass


def is_encrypted_blob(data: bytes) -> bool:
    return len(data) >= MIN_BLOB_SIZE and data[:4] == MAGIC and data[4] == FORMAT_VER


def _crockford_encode(raw: bytes) -> str:
    acc = 0
    bits = 0
    chars: list[str] = []
    for byte in raw:
        acc = (acc << 8) | byte
        bits += 8
        while bits >= 5:
            bits -= 5
            chars.append(CROCKFORD_ALPHABET[(acc >> bits) & 0x1F])
    if bits > 0:
        chars.append(CROCKFORD_ALPHABET[(acc << (5 - bits)) & 0x1F])
    encoded = "".join(chars)
    return "-".join(encoded[i : i + 4] for i in range(0, len(encoded), 4))


def normalize_recovery_key(key: str) -> bytes:
    cleaned = key.strip().upper().replace("-", "").replace(" ", "")
    cleaned = cleaned.replace("O", "0").replace("I", "1").replace("L", "1")
    if not cleaned:
        raise ValueError("Empty recovery key")
    for ch in cleaned:
        if ch not in CROCKFORD_MAP:
            raise ValueError("Invalid character in recovery key")
    return cleaned.encode("ascii")


def generate_recovery_key() -> str:
    return _crockford_encode(os.urandom(24))


def _dpapi_protect(plaintext: bytes) -> bytes:
    import win32crypt

    CRYPTPROTECT_UI_FORBIDDEN = 0x01
    return win32crypt.CryptProtectData(
        plaintext,
        "Kopied Vault Private Key",
        DPAPI_ENTROPY,
        None,
        None,
        CRYPTPROTECT_UI_FORBIDDEN,
    )


def _dpapi_unprotect(blob: bytes) -> bytes:
    import win32crypt

    CRYPTPROTECT_UI_FORBIDDEN = 0x01
    _, plaintext = win32crypt.CryptUnprotectData(
        blob,
        DPAPI_ENTROPY,
        None,
        None,
        CRYPTPROTECT_UI_FORBIDDEN,
    )
    return plaintext


def _derive_recovery_sym_key(recovery_key: str, salt: bytes, n: int = SCRYPT_N, r: int = SCRYPT_R, p: int = SCRYPT_P) -> bytes:
    norm = normalize_recovery_key(recovery_key)
    kdf = Scrypt(salt=salt, length=32, n=n, r=r, p=p)
    return kdf.derive(norm)


def _seal_with_recovery_key(priv_bytes: bytes, recovery_key: str) -> dict:
    salt = os.urandom(16)
    nonce = os.urandom(12)
    sym_key = _derive_recovery_sym_key(recovery_key, salt)
    ct = AESGCM(sym_key).encrypt(nonce, priv_bytes, RECOVERY_AAD)
    return {
        "version": 1,
        "kdf": "scrypt",
        "n": SCRYPT_N,
        "r": SCRYPT_R,
        "p": SCRYPT_P,
        "salt": base64.b64encode(salt).decode("ascii"),
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "ct": base64.b64encode(ct).decode("ascii"),
    }


def _unseal_with_recovery_key(doc: dict, recovery_key: str) -> bytes:
    if doc.get("kdf") != "scrypt":
        raise ValueError("Unsupported recovery key KDF")
    salt = base64.b64decode(doc["salt"])
    nonce = base64.b64decode(doc["nonce"])
    ct = base64.b64decode(doc["ct"])
    sym_key = _derive_recovery_sym_key(
        recovery_key,
        salt,
        n=int(doc.get("n", SCRYPT_N)),
        r=int(doc.get("r", SCRYPT_R)),
        p=int(doc.get("p", SCRYPT_P)),
    )
    return AESGCM(sym_key).decrypt(nonce, ct, RECOVERY_AAD)


def vault_paths(base_dir: str = TARGET_BASE) -> dict[str, str]:
    vdir = os.path.join(base_dir, VAULT_SUBDIR)
    return {
        "vault_dir": vdir,
        "pub": os.path.join(vdir, PUB_KEY_NAME),
        "dedup": os.path.join(vdir, DEDUP_KEY_NAME),
        "dpapi": os.path.join(vdir, DPAPI_KEY_NAME),
        "recovery": os.path.join(vdir, RECOVERY_KEY_NAME),
        "meta": os.path.join(vdir, META_NAME),
        "passkeys": os.path.join(vdir, PASSKEYS_NAME),
    }


def vault_is_initialized(base_dir: str = TARGET_BASE) -> bool:
    p = vault_paths(base_dir)
    return all(os.path.isfile(p[k]) for k in ("pub", "dedup", "dpapi"))


def init_vault(base_dir: str = TARGET_BASE, recovery_out_path: Optional[str] = None) -> dict:
    """
    Idempotently initialize the Kopied Vault in <base_dir>\\vault.
    If recovery_out_path is provided on initial creation, writes the one-time recovery key there.
    """
    p = vault_paths(base_dir)
    os.makedirs(p["vault_dir"], exist_ok=True)
    restrict_path_to_current_user(p["vault_dir"])

    if vault_is_initialized(base_dir):
        meta = {}
        if os.path.isfile(p["meta"]):
            try:
                with open(p["meta"], "r", encoding="utf-8") as f:
                    meta = json.load(f)
            except Exception:
                meta = {}
        if not os.path.isfile(p["passkeys"]):
            _atomic_write_bytes(p["passkeys"], b"[]")
            restrict_path_to_current_user(p["passkeys"])
        meta["created"] = False
        return meta

    priv_key = x25519.X25519PrivateKey.generate()
    priv_bytes = priv_key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_bytes = priv_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    dedup_key = os.urandom(32)
    recovery_key = generate_recovery_key()

    dpapi_blob = _dpapi_protect(priv_bytes)
    recovery_doc = _seal_with_recovery_key(priv_bytes, recovery_key)
    fingerprint = hashlib.sha256(pub_bytes).hexdigest()[:16]
    meta = {
        "version": 1,
        "algo": "X25519-HKDF-SHA256-AES256GCM",
        "created_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "key_fingerprint": fingerprint,
        "owner": _current_user_principal(),
    }

    _atomic_write_bytes(p["pub"], pub_bytes)
    _atomic_write_bytes(p["dedup"], dedup_key)
    _atomic_write_bytes(p["dpapi"], dpapi_blob)
    _atomic_write_bytes(p["recovery"], json.dumps(recovery_doc, indent=2).encode("utf-8"))
    _atomic_write_bytes(p["meta"], json.dumps(meta, indent=2).encode("utf-8"))
    if not os.path.isfile(p["passkeys"]):
        _atomic_write_bytes(p["passkeys"], b"[]")

    for k in ("pub", "dedup", "dpapi", "recovery", "meta", "passkeys"):
        restrict_path_to_current_user(p[k])

    if recovery_out_path:
        body = (
            "Kopied Vault Recovery Key (KEEP PRIVATE & OFFLINE)\n"
            "==================================================\n"
            f"Created : {meta['created_at']}\n"
            f"Vault   : {p['vault_dir']}\n"
            f"Key ID  : {fingerprint}\n\n"
            "Recovery Key:\n"
            f"  {recovery_key}\n\n"
            "Use this key in the Kopied Viewer ('Unlock with Recovery Key') if your\n"
            "Windows profile DPAPI key cannot be decrypted.\n"
        )
        _atomic_write_bytes(recovery_out_path, body.encode("utf-8"))
        restrict_path_to_current_user(recovery_out_path)

    del priv_bytes
    meta["created"] = True
    return meta


def _derive_item_key(shared_secret: bytes, eph_pub_raw: bytes, kind: int) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=eph_pub_raw,
        info=b"kopied-vault-v1:" + bytes([kind]),
    ).derive(shared_secret)


class VaultWriter:
    """Encrypt-only handle loading ONLY vault.pub and dedup.key (zero private key access)."""

    def __init__(self, base_dir: str = TARGET_BASE) -> None:
        p = vault_paths(base_dir)
        with open(p["pub"], "rb") as f:
            pub_raw = f.read()
        with open(p["dedup"], "rb") as f:
            dedup_raw = f.read()
        if len(pub_raw) != 32 or len(dedup_raw) != 32:
            raise ValueError("Invalid vault public or dedup key length")
        self._pub_key = x25519.X25519PublicKey.from_public_bytes(pub_raw)
        self._dedup_key = dedup_raw

    def dedup_hash(self, data: bytes) -> str:
        return hmac.new(self._dedup_key, data, hashlib.sha256).hexdigest()

    def dedup_text_hash(self, text: str) -> str:
        return self.dedup_hash(text.encode("utf-8", errors="surrogatepass"))

    def encrypt_bytes(self, plaintext: bytes, kind: int = KIND_GENERIC) -> bytes:
        eph_priv = x25519.X25519PrivateKey.generate()
        eph_pub_raw = eph_priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        nonce = os.urandom(12)
        header = struct.pack(HEADER_FMT, MAGIC, FORMAT_VER, kind, eph_pub_raw, nonce)
        shared = eph_priv.exchange(self._pub_key)
        sym_key = _derive_item_key(shared, eph_pub_raw, kind)
        ct = AESGCM(sym_key).encrypt(nonce, plaintext, header)
        return header + ct

    def encrypt_to_file(self, plaintext: bytes, dest_path: str, kind: int = KIND_GENERIC) -> None:
        blob = self.encrypt_bytes(plaintext, kind=kind)
        _atomic_write_bytes(dest_path, blob)


class VaultReader:
    """In-memory decryption handle; holds private key ONLY while unlocked."""

    def __init__(self, priv_key: x25519.X25519PrivateKey, dedup_key: Optional[bytes] = None) -> None:
        self._priv_key: Optional[x25519.X25519PrivateKey] = priv_key
        self._dedup_key: Optional[bytes] = dedup_key

    @classmethod
    def unlock_with_dpapi(cls, base_dir: str = TARGET_BASE) -> "VaultReader":
        p = vault_paths(base_dir)
        with open(p["dpapi"], "rb") as f:
            dpapi_blob = f.read()
        priv_bytes = _dpapi_unprotect(dpapi_blob)
        if len(priv_bytes) != 32:
            raise ValueError("Unwrapped private key has invalid length")
        priv_key = x25519.X25519PrivateKey.from_private_bytes(priv_bytes)
        dedup_key = None
        if os.path.isfile(p["dedup"]):
            with open(p["dedup"], "rb") as f:
                dedup_key = f.read()
        return cls(priv_key, dedup_key)

    @classmethod
    def unlock_with_recovery_key(
        cls,
        base_dir: str = TARGET_BASE,
        recovery_key: str = "",
        rewrap_dpapi: bool = False,
    ) -> "VaultReader":
        p = vault_paths(base_dir)
        with open(p["recovery"], "r", encoding="utf-8") as f:
            doc = json.load(f)
        priv_bytes = _unseal_with_recovery_key(doc, recovery_key)
        if len(priv_bytes) != 32:
            raise ValueError("Unwrapped private key has invalid length")
        priv_key = x25519.X25519PrivateKey.from_private_bytes(priv_bytes)
        if rewrap_dpapi:
            dpapi_blob = _dpapi_protect(priv_bytes)
            _atomic_write_bytes(p["dpapi"], dpapi_blob)
            restrict_path_to_current_user(p["dpapi"])
        dedup_key = None
        if os.path.isfile(p["dedup"]):
            with open(p["dedup"], "rb") as f:
                dedup_key = f.read()
        return cls(priv_key, dedup_key)

    def decrypt_bytes(self, blob: bytes, expected_kind: Optional[int] = None) -> bytes:
        if self._priv_key is None:
            raise RuntimeError("Vault is locked")
        if len(blob) < MIN_BLOB_SIZE:
            raise ValueError("Ciphertext too short")
        header = blob[:HEADER_SIZE]
        magic, ver, kind, eph_pub_raw, nonce = struct.unpack(HEADER_FMT, header)
        if magic != MAGIC or ver != FORMAT_VER:
            raise ValueError("Invalid encrypted blob header")
        if expected_kind is not None and kind != expected_kind:
            raise ValueError(f"Unexpected item kind: {kind} != {expected_kind}")
        eph_pub = x25519.X25519PublicKey.from_public_bytes(eph_pub_raw)
        shared = self._priv_key.exchange(eph_pub)
        sym_key = _derive_item_key(shared, eph_pub_raw, kind)
        return AESGCM(sym_key).decrypt(nonce, blob[HEADER_SIZE:], header)

    def decrypt_file(self, path: str, expected_kind: Optional[int] = None) -> bytes:
        with open(path, "rb") as f:
            blob = f.read()
        return self.decrypt_bytes(blob, expected_kind=expected_kind)

    def close(self) -> None:
        self._priv_key = None
        self._dedup_key = None
