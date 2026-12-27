# Copyright © 2026 Devin B. Royal. All Rights Reserved.
"""ChronosMesh Python SDK — standard library only.

Seal and verify ChronosMesh execution receipts offline, verify Merkle
inclusion proofs without trusting any server, and talk to the Go verifier's
HTTP API. Hashing is byte-identical to the Rust sidecar and Go verifier
(see docs/ARCHITECTURE.md and spec/test-vectors.json).

The bundled Ed25519 is a compact pure-Python RFC 8032 implementation for
portability and auditability. It is correct but not constant-time and not
fast: for production signing use the Rust sidecar (or a vetted native
library) and keep keys in a KMS/HSM. Verification of untrusted receipts is
safe to run anywhere.
"""

from __future__ import annotations

import hashlib
import json
import struct
import time
import urllib.request
import uuid
from dataclasses import asdict, dataclass, field

__version__ = "1.0.0"
__all__ = [
    "Receipt", "ChronosSigner", "VerifierClient",
    "metadata_hash", "compute_receipt_hash", "signature_message",
    "verify_receipt", "leaf_hash", "merkle_root", "generate_proof",
    "verify_proof", "ed25519_public_key", "ed25519_sign", "ed25519_verify",
    "payload_commitment",
]

RECEIPT_DOMAIN = b"chronosmesh.receipt.v1\x00"
SIGNATURE_DOMAIN = b"chronosmesh.signature.v1\x00"
METADATA_DOMAIN = b"chronosmesh.metadata.v1\x00"


# --- canonical hashing --------------------------------------------------------

def _lp(value: str) -> bytes:
    raw = value.encode("utf-8")
    return struct.pack(">I", len(raw)) + raw


def metadata_hash(metadata: dict | None = None) -> bytes:
    h = hashlib.sha256()
    h.update(METADATA_DOMAIN)
    for key in sorted(metadata or {}):
        h.update(_lp(key))
        h.update(_lp(str(metadata[key])))
    return h.digest()


def payload_commitment(payload: bytes, salt: bytes) -> bytes:
    """Salted SHA-256 commitment: raw payloads never leave the perimeter."""
    if len(salt) < 16:
        raise ValueError("salt must be at least 16 bytes")
    return hashlib.sha256(b"chronosmesh.payload.v1\x00" + salt + payload).digest()


@dataclass
class Receipt:
    receipt_id: str
    tenant_id: str
    workflow_id: str
    sequence_num: int
    prev_receipt_hash: bytes
    current_hash: bytes
    attested_at_unix_sec: int
    attested_at_nanos: int
    signer_key_id: str
    ed25519_signature: bytes
    input_payload_hash: bytes
    output_payload_hash: bytes
    metadata_hash: bytes
    idempotency_key: str = ""

    def to_json(self) -> dict:
        return {
            "receipt_id": self.receipt_id,
            "tenant_id": self.tenant_id,
            "workflow_id": self.workflow_id,
            "sequence_num": self.sequence_num,
            "prev_receipt_hash": self.prev_receipt_hash.hex(),
            "current_hash": self.current_hash.hex(),
            "attested_at_unix_sec": self.attested_at_unix_sec,
            "attested_at_nanos": self.attested_at_nanos,
            "signer_key_id": self.signer_key_id,
            "ed25519_signature": self.ed25519_signature.hex(),
            "input_payload_hash": self.input_payload_hash.hex(),
            "output_payload_hash": self.output_payload_hash.hex(),
            "metadata_hash": self.metadata_hash.hex(),
            "idempotency_key": self.idempotency_key,
        }

    @classmethod
    def from_json(cls, data: dict) -> "Receipt":
        return cls(
            receipt_id=data["receipt_id"], tenant_id=data["tenant_id"],
            workflow_id=data["workflow_id"], sequence_num=int(data["sequence_num"]),
            prev_receipt_hash=bytes.fromhex(data["prev_receipt_hash"]),
            current_hash=bytes.fromhex(data["current_hash"]),
            attested_at_unix_sec=int(data["attested_at_unix_sec"]),
            attested_at_nanos=int(data["attested_at_nanos"]),
            signer_key_id=data["signer_key_id"],
            ed25519_signature=bytes.fromhex(data["ed25519_signature"]),
            input_payload_hash=bytes.fromhex(data["input_payload_hash"]),
            output_payload_hash=bytes.fromhex(data["output_payload_hash"]),
            metadata_hash=bytes.fromhex(data["metadata_hash"]),
            idempotency_key=data.get("idempotency_key", ""),
        )


def compute_receipt_hash(r: Receipt) -> bytes:
    h = hashlib.sha256()
    h.update(RECEIPT_DOMAIN)
    for value in (r.tenant_id, r.workflow_id, r.receipt_id, r.signer_key_id):
        h.update(_lp(value))
    h.update(struct.pack(">Q", r.sequence_num))
    h.update(r.prev_receipt_hash)
    h.update(r.input_payload_hash)
    h.update(r.output_payload_hash)
    h.update(r.metadata_hash)
    h.update(struct.pack(">q", r.attested_at_unix_sec))
    h.update(struct.pack(">i", r.attested_at_nanos))
    return h.digest()


def signature_message(current_hash: bytes) -> bytes:
    return SIGNATURE_DOMAIN + current_hash


def verify_receipt(r: Receipt, public_key: bytes) -> bool:
    """Offline counterparty check: hash recomputes and signature verifies."""
    if len(r.current_hash) != 32 or len(r.ed25519_signature) != 64:
        return False
    if compute_receipt_hash(r) != r.current_hash:
        return False
    return ed25519_verify(public_key, signature_message(r.current_hash), r.ed25519_signature)


# --- Merkle tree (domain-separated, odd leaf duplicated) ----------------------

def leaf_hash(current_hash: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + current_hash).digest()


def _node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def _fold(level: list[bytes]) -> list[bytes]:
    nxt = []
    for i in range(0, len(level), 2):
        right = level[i + 1] if i + 1 < len(level) else level[i]
        nxt.append(_node_hash(level[i], right))
    return nxt


def merkle_root(leaves: list[bytes]) -> bytes:
    if not leaves:
        raise ValueError("cannot anchor an empty batch")
    level = list(leaves)
    while len(level) > 1:
        level = _fold(level)
    return level[0]


def generate_proof(leaves: list[bytes], index: int) -> dict:
    if not 0 <= index < len(leaves):
        raise IndexError("leaf index out of range")
    siblings, directions = [], []
    level, idx = list(leaves), index
    while len(level) > 1:
        on_right = idx % 2 == 0
        if on_right:
            siblings.append(level[idx + 1] if idx + 1 < len(level) else level[idx])
        else:
            siblings.append(level[idx - 1])
        directions.append(on_right)
        level = _fold(level)
        idx //= 2
    return {
        "leaf_hash": leaves[index].hex(),
        "merkle_root": level[0].hex(),
        "siblings": [s.hex() for s in siblings],
        "directions": directions,
    }


def verify_proof(proof: dict) -> bool:
    try:
        cur = bytes.fromhex(proof["leaf_hash"])
        root = bytes.fromhex(proof["merkle_root"])
        siblings = [bytes.fromhex(s) for s in proof["siblings"]]
        directions = list(proof["directions"])
    except (KeyError, ValueError, TypeError):
        return False
    if len(cur) != 32 or len(root) != 32 or len(siblings) != len(directions):
        return False
    for sibling, on_right in zip(siblings, directions):
        if len(sibling) != 32:
            return False
        cur = _node_hash(cur, sibling) if on_right else _node_hash(sibling, cur)
    return cur == root


# --- signer (local evaluation / tests; production = Rust sidecar) -------------

def _uuid7() -> str:
    """UUIDv7: 48-bit millisecond timestamp + version/variant + randomness."""
    import os
    ms = int(time.time() * 1000)
    raw = bytearray(os.urandom(16))
    raw[0:6] = ms.to_bytes(6, "big")
    raw[6] = (raw[6] & 0x0F) | 0x70
    raw[8] = (raw[8] & 0x3F) | 0x80
    return str(uuid.UUID(bytes=bytes(raw)))


@dataclass
class ChronosSigner:
    """In-process sealer mirroring sidecar semantics (chain + idempotency)."""

    seed: bytes
    signer_key_id: str = "sidecar-ed25519-v1"
    _heads: dict = field(default_factory=dict)
    _idempotent: dict = field(default_factory=dict)

    @property
    def public_key(self) -> bytes:
        return ed25519_public_key(self.seed)

    def seal(self, tenant_id: str, workflow_id: str, input_payload_hash: bytes,
             output_payload_hash: bytes, metadata: dict | None = None,
             idempotency_key: str = "") -> Receipt:
        if len(input_payload_hash) != 32 or len(output_payload_hash) != 32:
            raise ValueError("payload hashes must be exactly 32 bytes")
        if idempotency_key and (tenant_id, idempotency_key) in self._idempotent:
            return self._idempotent[(tenant_id, idempotency_key)]
        seq, prev = self._heads.get((tenant_id, workflow_id), (0, b"\x00" * 32))
        now_ns = time.time_ns()
        receipt = Receipt(
            receipt_id=_uuid7(), tenant_id=tenant_id, workflow_id=workflow_id,
            sequence_num=seq + 1, prev_receipt_hash=prev, current_hash=b"",
            attested_at_unix_sec=now_ns // 1_000_000_000,
            attested_at_nanos=now_ns % 1_000_000_000,
            signer_key_id=self.signer_key_id, ed25519_signature=b"",
            input_payload_hash=input_payload_hash,
            output_payload_hash=output_payload_hash,
            metadata_hash=metadata_hash(metadata),
            idempotency_key=idempotency_key,
        )
        receipt.current_hash = compute_receipt_hash(receipt)
        receipt.ed25519_signature = ed25519_sign(
            self.seed, signature_message(receipt.current_hash))
        self._heads[(tenant_id, workflow_id)] = (receipt.sequence_num, receipt.current_hash)
        if idempotency_key:
            self._idempotent[(tenant_id, idempotency_key)] = receipt
        return receipt


# --- verifier HTTP client -------------------------------------------------------

class VerifierClient:
    def __init__(self, base_url: str = "http://127.0.0.1:8080", token: str = "", timeout: float = 10.0):
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.timeout = timeout

    def _call(self, method: str, path: str, body: dict | None = None) -> dict:
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.base_url + path, data=data, method=method)
        req.add_header("Content-Type", "application/json")
        if self.token:
            req.add_header("Authorization", f"Bearer {self.token}")
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            return json.loads(resp.read().decode())

    def healthz(self) -> dict:
        return self._call("GET", "/healthz")

    def stage(self, receipt: Receipt) -> dict:
        return self._call("POST", "/v1/receipts", receipt.to_json())

    def verify(self, receipt: Receipt) -> dict:
        return self._call("POST", "/v1/receipts/verify", receipt.to_json())

    def anchor(self, batch_id: str) -> dict:
        return self._call("POST", "/v1/batches/anchor", {"batch_id": batch_id})

    def proof(self, batch_id: str, receipt_id: str) -> dict:
        return self._call("GET", f"/v1/proofs/{batch_id}/{receipt_id}")


# --- pure-Python Ed25519 (RFC 8032) ---------------------------------------------
# Correctness over speed; validated against the RFC 8032 test vectors in
# tests/test_sdk.py. Not constant-time — see module docstring.

_Q = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _Q - 2, _Q)) % _Q
_I = pow(2, (_Q - 1) // 4, _Q)


def _xrecover(y: int) -> int:
    xx = (y * y - 1) * pow(_D * y * y + 1, _Q - 2, _Q)
    x = pow(xx, (_Q + 3) // 8, _Q)
    if (x * x - xx) % _Q != 0:
        x = (x * _I) % _Q
    if x % 2 != 0:
        x = _Q - x
    return x


_BY = (4 * pow(5, _Q - 2, _Q)) % _Q
_BX = _xrecover(_BY)
_B = (_BX % _Q, _BY % _Q)


def _edwards(p: tuple, q_: tuple) -> tuple:
    x1, y1 = p
    x2, y2 = q_
    denom = pow(1 + _D * x1 * x2 * y1 * y2, _Q - 2, _Q)
    x3 = (x1 * y2 + x2 * y1) * denom % _Q
    denom = pow(1 - _D * x1 * x2 * y1 * y2, _Q - 2, _Q)
    y3 = (y1 * y2 + x1 * x2) * denom % _Q
    return x3, y3


def _scalarmult(p: tuple, e: int) -> tuple:
    if e == 0:
        return 0, 1
    q_ = _scalarmult(p, e // 2)
    q_ = _edwards(q_, q_)
    if e & 1:
        q_ = _edwards(q_, p)
    return q_


def _encode_int(y: int) -> bytes:
    return y.to_bytes(32, "little")


def _encode_point(p: tuple) -> bytes:
    x, y = p
    bits = [(y >> i) & 1 for i in range(255)] + [x & 1]
    return bytes(sum(bits[i * 8 + j] << j for j in range(8)) for i in range(32))


def _decode_int(s: bytes) -> int:
    return int.from_bytes(s, "little")


def _decode_point(s: bytes) -> tuple:
    y = sum(((s[i // 8] >> (i % 8)) & 1) << i for i in range(255))
    x = _xrecover(y)
    if x & 1 != ((s[31] >> 7) & 1):
        x = _Q - x
    return x, y


def _clamp(h: bytes) -> int:
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return a


def ed25519_public_key(seed: bytes) -> bytes:
    if len(seed) != 32:
        raise ValueError("seed must be exactly 32 bytes")
    h = hashlib.sha512(seed).digest()
    return _encode_point(_scalarmult(_B, _clamp(h)))


def ed25519_sign(seed: bytes, message: bytes) -> bytes:
    if len(seed) != 32:
        raise ValueError("seed must be exactly 32 bytes")
    h = hashlib.sha512(seed).digest()
    a = _clamp(h)
    public = _encode_point(_scalarmult(_B, a))
    r = _decode_int(hashlib.sha512(h[32:] + message).digest()) % _L
    r_point = _scalarmult(_B, r)
    s = (r + _decode_int(hashlib.sha512(
        _encode_point(r_point) + public + message).digest()) * a) % _L
    return _encode_point(r_point) + _encode_int(s)


def ed25519_verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    if len(public_key) != 32 or len(signature) != 64:
        return False
    try:
        r_point = _decode_point(signature[:32])
        a_point = _decode_point(public_key)
    except Exception:
        return False
    s = _decode_int(signature[32:])
    if s >= _L:
        return False
    h = _decode_int(hashlib.sha512(
        signature[:32] + public_key + message).digest()) % _L
    return _scalarmult(_B, s) == _edwards(r_point, _scalarmult(a_point, h))

# Copyright © 2026 Devin B. Royal. All Rights Reserved.
