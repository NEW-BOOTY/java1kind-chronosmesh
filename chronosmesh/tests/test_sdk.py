# Copyright © 2026 Devin B. Royal. All Rights Reserved.
"""ChronosMesh Python SDK tests (stdlib unittest, no dependencies)."""
import hashlib
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "sdk" / "python"))

from chronosmesh import (  # noqa: E402
    ChronosSigner, Receipt, compute_receipt_hash, ed25519_public_key,
    ed25519_sign, ed25519_verify, generate_proof, leaf_hash, merkle_root,
    metadata_hash, payload_commitment, verify_proof, verify_receipt,
)

RFC_SEED = bytes.fromhex(
    "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")


class TestEd25519RFC8032(unittest.TestCase):
    def test_rfc8032_test1(self):
        pub = ed25519_public_key(RFC_SEED)
        self.assertEqual(
            pub.hex(),
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        sig = ed25519_sign(RFC_SEED, b"")
        self.assertEqual(
            sig.hex(),
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
        self.assertTrue(ed25519_verify(pub, b"", sig))
        self.assertFalse(ed25519_verify(pub, b"tampered", sig))


class TestCrossLanguageVectors(unittest.TestCase):
    def test_vectors(self):
        doc = json.loads((ROOT / "spec" / "test-vectors.json").read_text())
        self.assertEqual(metadata_hash(doc["metadata"]).hex(),
                         doc["metadata_hash_hex"])
        pub = bytes.fromhex(doc["public_key_hex"])
        leaves = []
        for entry in doc["receipts"]:
            receipt = Receipt.from_json(entry)
            self.assertEqual(compute_receipt_hash(receipt).hex(),
                             entry["current_hash"])
            self.assertTrue(verify_receipt(receipt, pub))
            leaves.append(leaf_hash(receipt.current_hash))
        self.assertEqual([leaf.hex() for leaf in leaves], doc["leaf_hashes_hex"])
        self.assertEqual(merkle_root(leaves).hex(), doc["merkle_root_hex"])
        self.assertTrue(verify_proof(doc["proof_for_receipt_2"]))
        bad = dict(doc["proof_for_receipt_2"])
        bad["merkle_root"] = "00" * 32
        self.assertFalse(verify_proof(bad))


class TestSigner(unittest.TestCase):
    def test_chain_idempotency_and_tamper(self):
        signer = ChronosSigner(RFC_SEED)
        h = lambda s: hashlib.sha256(s.encode()).digest()  # noqa: E731
        r1 = signer.seal("tenant-acme", "wf-1", h("in1"), h("out1"),
                         {"tool_name": "demo"}, idempotency_key="k1")
        again = signer.seal("tenant-acme", "wf-1", h("in1"), h("out1"),
                            {"tool_name": "demo"}, idempotency_key="k1")
        self.assertIs(r1, again)  # retry seals nothing new
        r2 = signer.seal("tenant-acme", "wf-1", h("in2"), h("out2"))
        self.assertEqual((r1.sequence_num, r2.sequence_num), (1, 2))
        self.assertEqual(r2.prev_receipt_hash, r1.current_hash)
        self.assertTrue(verify_receipt(r2, signer.public_key))
        # Relabelling to another tenant breaks the hash (identity is bound).
        forged = Receipt.from_json(r2.to_json())
        forged.tenant_id = "tenant-evil"
        self.assertFalse(verify_receipt(forged, signer.public_key))
        # JSON round-trip is lossless.
        self.assertEqual(Receipt.from_json(r2.to_json()).to_json(), r2.to_json())

    def test_payload_commitment_requires_salt(self):
        with self.assertRaises(ValueError):
            payload_commitment(b"secret", b"short")
        self.assertNotEqual(payload_commitment(b"secret", b"a" * 16),
                            payload_commitment(b"secret", b"b" * 16))


class TestMerkle(unittest.TestCase):
    def test_all_sizes(self):
        for n in range(1, 18):
            leaves = [leaf_hash(hashlib.sha256(f"leaf-{i}".encode()).digest())
                      for i in range(n)]
            root = merkle_root(leaves)
            for i in range(n):
                proof = generate_proof(leaves, i)
                self.assertEqual(proof["merkle_root"], root.hex())
                self.assertTrue(verify_proof(proof))


if __name__ == "__main__":
    unittest.main()
# Copyright © 2026 Devin B. Royal. All Rights Reserved.
