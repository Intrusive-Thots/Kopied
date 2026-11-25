"""
Kopied WebAuthn / Passkey Verifier (stdlib + cryptography)
----------------------------------------------------------
Supports ES256 (P-256) and RS256 passkey registration and authentication
for Origin http://localhost:8765 (RP ID "localhost") with strict UV=1,
single-use challenges, and monotonic signCount rollback checks.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import struct
import threading
import time
from datetime import datetime
from typing import Any, Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

from kopied_vault import _atomic_write_bytes, restrict_path_to_current_user

CHALLENGE_TTL_S = 120.0


def b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64u_decode(val: str) -> bytes:
    if not isinstance(val, str) or not val:
        raise ValueError("Invalid base64url value")
    pad = "=" * (-len(val) % 4)
    return base64.urlsafe_b64decode(val + pad)


# ---------------------------------------------------------------------------
# Strict minimal CBOR decoder (RFC 8949 subset needed for WebAuthn / COSE)
# ---------------------------------------------------------------------------
def _cbor_read_arg(buf: memoryview, pos: int, ai: int) -> tuple[int, int]:
    if ai < 24:
        return ai, pos
    if ai == 24:
        return buf[pos], pos + 1
    if ai == 25:
        return struct.unpack_from(">H", buf, pos)[0], pos + 2
    if ai == 26:
        return struct.unpack_from(">I", buf, pos)[0], pos + 4
    if ai == 27:
        return struct.unpack_from(">Q", buf, pos)[0], pos + 8
    raise ValueError(f"Unsupported CBOR additional info: {ai}")


def _cbor_decode_item(buf: memoryview, pos: int) -> tuple[Any, int]:
    if pos >= len(buf):
        raise ValueError("Unexpected end of CBOR data")
    initial = buf[pos]
    pos += 1
    major = initial >> 5
    ai = initial & 0x1F

    if major == 0:  # unsigned int
        val, pos = _cbor_read_arg(buf, pos, ai)
        return val, pos

    if major == 1:  # negative int (-1 - val)
        val, pos = _cbor_read_arg(buf, pos, ai)
        return -1 - val, pos

    if major == 2:  # byte string
        length, pos = _cbor_read_arg(buf, pos, ai)
        end = pos + length
        if end > len(buf):
            raise ValueError("CBOR byte string exceeds buffer")
        return bytes(buf[pos:end]), end

    if major == 3:  # text string
        length, pos = _cbor_read_arg(buf, pos, ai)
        end = pos + length
        if end > len(buf):
            raise ValueError("CBOR text string exceeds buffer")
        return bytes(buf[pos:end]).decode("utf-8"), end

    if major == 4:  # array
        length, pos = _cbor_read_arg(buf, pos, ai)
        arr = []
        for _ in range(length):
            item, pos = _cbor_decode_item(buf, pos)
            arr.append(item)
        return arr, pos

    if major == 5:  # map
        length, pos = _cbor_read_arg(buf, pos, ai)
        mp = {}
        for _ in range(length):
            k, pos = _cbor_decode_item(buf, pos)
            v, pos = _cbor_decode_item(buf, pos)
            mp[k] = v
        return mp, pos

    if major == 7:
        if ai == 20:
            return False, pos
        if ai == 21:
            return True, pos
        if ai == 22:
            return None, pos
        raise ValueError(f"Unsupported CBOR simple value: {ai}")

    raise ValueError(f"Unsupported CBOR major type: {major}")


def loads_cbor(data: bytes) -> Any:
    mv = memoryview(data)
    val, pos = _cbor_decode_item(mv, 0)
    if pos != len(mv):
        raise ValueError("Trailing bytes after CBOR object")
    return val


def loads_cbor_prefix(data: bytes) -> tuple[Any, int]:
    mv = memoryview(data)
    return _cbor_decode_item(mv, 0)


# ---------------------------------------------------------------------------
# COSE public key parsing & signature verification
# ---------------------------------------------------------------------------
def cose_to_pem_and_alg(cose_key: dict) -> tuple[str, int]:
    if not isinstance(cose_key, dict):
        raise ValueError("COSE key must be a map")
    kty = cose_key.get(1)
    alg = cose_key.get(3)

    if kty == 2 and alg == -7:
        crv = cose_key.get(-1)
        x = cose_key.get(-2)
        y = cose_key.get(-3)
        if crv != 1 or not isinstance(x, bytes) or not isinstance(y, bytes) or len(x) != 32 or len(y) != 32:
            raise ValueError("Unsupported EC2 curve or key coordinates")
        pub = ec.EllipticCurvePublicNumbers(
            int.from_bytes(x, "big"),
            int.from_bytes(y, "big"),
            ec.SECP256R1(),
        ).public_key()
    elif kty == 3 and alg == -257:
        n = cose_key.get(-1)
        e = cose_key.get(-2)
        if not isinstance(n, bytes) or not isinstance(e, bytes) or len(n) < 128:
            raise ValueError("Invalid RSA COSE key")
        pub = rsa.RSAPublicNumbers(
            int.from_bytes(e, "big"),
            int.from_bytes(n, "big"),
        ).public_key()
    else:
        raise ValueError(f"Unsupported COSE kty/alg: kty={kty}, alg={alg}")

    pem = pub.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")
    return pem, int(alg)


def verify_cose_signature(pem: str, alg: int, signature: bytes, signed_data: bytes) -> None:
    pub = serialization.load_pem_public_key(pem.encode("ascii"))
    if alg == -7:
        if not isinstance(pub, ec.EllipticCurvePublicKey):
            raise ValueError("Key type mismatch for ES256")
        pub.verify(signature, signed_data, ec.ECDSA(hashes.SHA256()))
    elif alg == -257:
        if not isinstance(pub, rsa.RSAPublicKey):
            raise ValueError("Key type mismatch for RS256")
        pub.verify(signature, signed_data, padding.PKCS1v15(), hashes.SHA256())
    else:
        raise ValueError(f"Unsupported signature algorithm: {alg}")


# ---------------------------------------------------------------------------
# Passkey Manager
# ---------------------------------------------------------------------------
class PasskeyManager:
    def __init__(
        self,
        passkeys_path: str,
        rp_id: str = "localhost",
        expected_origin: str = "http://localhost:8765",
    ) -> None:
        self.passkeys_path = passkeys_path
        self.rp_id = rp_id
        self.expected_origin = expected_origin
        self._rp_id_hash = hashlib.sha256(rp_id.encode("utf-8")).digest()
        self._lock = threading.Lock()
        self._challenges: dict[str, dict] = {}

    def _prune_challenges_locked(self) -> None:
        now = time.monotonic()
        expired = [k for k, v in self._challenges.items() if v["expires_at"] <= now]
        for k in expired:
            del self._challenges[k]

    def _load_records_locked(self) -> list[dict]:
        if not os.path.isfile(self.passkeys_path):
            return []
        try:
            with open(self.passkeys_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            return data if isinstance(data, list) else []
        except Exception:
            return []

    def _save_records_locked(self, records: list[dict]) -> None:
        _atomic_write_bytes(
            self.passkeys_path,
            json.dumps(records, indent=2).encode("utf-8"),
        )
        restrict_path_to_current_user(self.passkeys_path)

    def count(self) -> int:
        with self._lock:
            return len(self._load_records_locked())

    def list_passkeys(self) -> list[dict]:
        with self._lock:
            recs = self._load_records_locked()
            return [
                {
                    "id": r["id"],
                    "label": r.get("label", "Passkey"),
                    "alg": r.get("alg"),
                    "sign_count": r.get("sign_count", 0),
                    "created_at": r.get("created_at", ""),
                    "last_used_at": r.get("last_used_at", ""),
                }
                for r in recs
            ]

    def delete_passkey(self, cred_id: str) -> bool:
        with self._lock:
            recs = self._load_records_locked()
            filtered = [r for r in recs if r.get("id") != cred_id]
            if len(filtered) == len(recs):
                return False
            self._save_records_locked(filtered)
            return True

    def _verify_client_data(self, client_data_bytes: bytes, expected_type: str, expected_kind: str) -> None:
        try:
            client_data = json.loads(client_data_bytes.decode("utf-8"))
        except Exception as exc:
            raise ValueError(f"Invalid clientDataJSON: {exc}") from exc

        if client_data.get("type") != expected_type:
            raise ValueError("Invalid WebAuthn ceremony type")
        if client_data.get("origin") != self.expected_origin:
            raise ValueError(f"Origin mismatch: {client_data.get('origin')}")

        challenge = client_data.get("challenge")
        if not isinstance(challenge, str):
            raise ValueError("Missing WebAuthn challenge")

        entry = self._challenges.pop(challenge, None)
        if not entry:
            raise ValueError("Unknown or already used challenge")
        if entry["kind"] != expected_kind:
            raise ValueError("Challenge ceremony mismatch")
        if entry["expires_at"] < time.monotonic():
            raise ValueError("Challenge expired")

    def begin_registration(self, username: str, label: str = "Passkey") -> dict:
        with self._lock:
            self._prune_challenges_locked()
            challenge = b64u_encode(os.urandom(32))
            user_id = hashlib.sha256(f"kopied:{username}".encode("utf-8")).digest()
            recs = self._load_records_locked()
            self._challenges[challenge] = {
                "kind": "reg",
                "expires_at": time.monotonic() + CHALLENGE_TTL_S,
                "label": (label or "Passkey").strip()[:64] or "Passkey",
            }
            return {
                "challenge": challenge,
                "rp": {"name": "Kopied Archive", "id": self.rp_id},
                "user": {
                    "id": b64u_encode(user_id),
                    "name": username,
                    "displayName": f"{username} (Kopied)",
                },
                "pubKeyCredParams": [
                    {"type": "public-key", "alg": -7},
                    {"type": "public-key", "alg": -257},
                ],
                "timeout": int(CHALLENGE_TTL_S * 1000),
                "attestation": "none",
                "excludeCredentials": [
                    {"type": "public-key", "id": r["id"]} for r in recs
                ],
                "authenticatorSelection": {
                    "userVerification": "required",
                    "residentKey": "preferred",
                    "requireResidentKey": False,
                },
            }

    def finish_registration(self, payload: dict) -> dict:
        with self._lock:
            self._prune_challenges_locked()
            client_data_bytes = b64u_decode(payload.get("clientDataJSON", ""))
            # Peek challenge first so we can capture label before _verify_client_data pops it
            try:
                peek = json.loads(client_data_bytes.decode("utf-8"))
                pending_label = self._challenges.get(peek.get("challenge", ""), {}).get("label", "Passkey")
            except Exception:
                pending_label = "Passkey"

            self._verify_client_data(client_data_bytes, "webauthn.create", "reg")

            att_bytes = b64u_decode(payload.get("attestationObject", ""))
            att_obj = loads_cbor(att_bytes)
            if not isinstance(att_obj, dict) or "authData" not in att_obj:
                raise ValueError("Malformed attestationObject")

            auth_data: bytes = att_obj["authData"]
            if len(auth_data) < 55:
                raise ValueError("authData too short for attested credential")

            rp_id_hash = auth_data[:32]
            if rp_id_hash != self._rp_id_hash:
                raise ValueError("RP ID hash mismatch")

            flags = auth_data[32]
            up = bool(flags & 0x01)
            uv = bool(flags & 0x04)
            at = bool(flags & 0x40)
            if not up or not uv or not at:
                raise ValueError(f"Required flags missing (UP={up}, UV={uv}, AT={at})")

            sign_count = struct.unpack_from(">I", auth_data, 33)[0]
            # aaguid = auth_data[37:53]
            cred_id_len = struct.unpack_from(">H", auth_data, 53)[0]
            cred_end = 55 + cred_id_len
            if cred_id_len == 0 or cred_end >= len(auth_data):
                raise ValueError("Invalid credential ID length")

            cred_id_bytes = auth_data[55:cred_end]
            cred_id = b64u_encode(cred_id_bytes)
            cose_key, consumed = loads_cbor_prefix(auth_data[cred_end:])
            if cred_end + consumed != len(auth_data) and not (flags & 0x80):
                raise ValueError("Unexpected trailing data after COSE key")

            pem, alg = cose_to_pem_and_alg(cose_key)
            label = (payload.get("label") or pending_label or "Passkey").strip()[:64] or "Passkey"

            recs = self._load_records_locked()
            if any(r.get("id") == cred_id for r in recs):
                raise ValueError("Passkey already registered")

            now_iso = datetime.now().astimezone().isoformat(timespec="seconds")
            record = {
                "id": cred_id,
                "label": label,
                "alg": alg,
                "pem": pem,
                "sign_count": sign_count,
                "created_at": now_iso,
                "last_used_at": "",
            }
            recs.append(record)
            self._save_records_locked(recs)
            return {
                "id": record["id"],
                "label": record["label"],
                "alg": record["alg"],
                "sign_count": record["sign_count"],
                "created_at": record["created_at"],
            }

    def begin_authentication(self) -> dict:
        with self._lock:
            self._prune_challenges_locked()
            recs = self._load_records_locked()
            if not recs:
                raise ValueError("No passkeys registered")
            challenge = b64u_encode(os.urandom(32))
            self._challenges[challenge] = {
                "kind": "auth",
                "expires_at": time.monotonic() + CHALLENGE_TTL_S,
            }
            return {
                "challenge": challenge,
                "timeout": int(CHALLENGE_TTL_S * 1000),
                "rpId": self.rp_id,
                "userVerification": "required",
                "allowCredentials": [
                    {"type": "public-key", "id": r["id"]} for r in recs
                ],
            }

    def finish_authentication(self, payload: dict) -> dict:
        with self._lock:
            self._prune_challenges_locked()
            client_data_bytes = b64u_decode(payload.get("clientDataJSON", ""))
            # Consumes challenge immediately inside _verify_client_data (one-shot!)
            self._verify_client_data(client_data_bytes, "webauthn.get", "auth")

            cred_id = payload.get("id", "")
            auth_data = b64u_decode(payload.get("authenticatorData", ""))
            signature = b64u_decode(payload.get("signature", ""))

            if len(auth_data) < 37:
                raise ValueError("authenticatorData too short")
            if auth_data[:32] != self._rp_id_hash:
                raise ValueError("RP ID hash mismatch")

            flags = auth_data[32]
            up = bool(flags & 0x01)
            uv = bool(flags & 0x04)
            if not up or not uv:
                raise ValueError(f"User presence/verification required (UP={up}, UV={uv})")

            new_count = struct.unpack_from(">I", auth_data, 33)[0]

            recs = self._load_records_locked()
            match_idx: Optional[int] = None
            for idx, r in enumerate(recs):
                if r.get("id") == cred_id:
                    match_idx = idx
                    break
            if match_idx is None:
                raise ValueError("Unknown passkey credential")

            rec = recs[match_idx]
            signed_data = auth_data + hashlib.sha256(client_data_bytes).digest()
            try:
                verify_cose_signature(rec["pem"], int(rec["alg"]), signature, signed_data)
            except InvalidSignature as exc:
                raise ValueError("Invalid passkey signature") from exc

            old_count = int(rec.get("sign_count", 0))
            if (old_count > 0 or new_count > 0) and new_count <= old_count:
                raise ValueError("Passkey signCount rollback detected")

            rec["sign_count"] = new_count
            rec["last_used_at"] = datetime.now().astimezone().isoformat(timespec="seconds")
            self._save_records_locked(recs)
            return {
                "id": rec["id"],
                "label": rec.get("label", "Passkey"),
                "sign_count": new_count,
            }
