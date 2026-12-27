#!/usr/bin/env python3
# Copyright © 2026 Devin B. Royal. All Rights Reserved.
"""ChronosMesh offline demo — no Docker, no broker, no network.

Seals three agent executions, verifies them as a counterparty would,
anchors them in a Merkle batch, verifies an inclusion proof, then shows
tamper and cross-tenant replay being rejected.

    python3 examples/demo.py
"""
import hashlib
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "sdk" / "python"))

from chronosmesh import (  # noqa: E402
    ChronosSigner, Receipt, generate_proof, leaf_hash, merkle_root,
    payload_commitment, verify_proof, verify_receipt,
)


def main() -> int:
    signer = ChronosSigner(seed=os.urandom(32))
    print(f"sidecar public key: {signer.public_key.hex()}")
    salt = os.urandom(32)  # stays inside the customer perimeter

    receipts = []
    steps = [
        ("book-freight", "quote request #41", "carrier booked, $1,240"),
        ("audit-code", "repo snapshot a91f", "0 critical findings"),
        ("settle-invoice", "invoice INV-2207", "paid via ACH, ref 88-221"),
    ]
    for tool, request, result in steps:
        receipt = signer.seal(
            tenant_id="tenant-acme",
            workflow_id="wf-agent-01",
            input_payload_hash=payload_commitment(request.encode(), salt),
            output_payload_hash=payload_commitment(result.encode(), salt),
            metadata={"tool_name": tool},
            idempotency_key=f"demo-{tool}",
        )
        receipts.append(receipt)
        ok = verify_receipt(receipt, signer.public_key)
        print(f"  seq {receipt.sequence_num} {tool:<15} "
              f"hash={receipt.current_hash.hex()[:16]}… verified={ok}")
        assert ok

    leaves = [leaf_hash(r.current_hash) for r in receipts]
    root = merkle_root(leaves)
    print(f"merkle root (batch of {len(receipts)}): {root.hex()}")
    proof = generate_proof(leaves, 1)
    print(f"inclusion proof for seq 2 verifies offline: {verify_proof(proof)}")
    assert verify_proof(proof)

    tampered = Receipt.from_json(receipts[1].to_json())
    tampered.output_payload_hash = hashlib.sha256(b"forged result").digest()
    print(f"tampered output rejected: {not verify_receipt(tampered, signer.public_key)}")
    assert not verify_receipt(tampered, signer.public_key)

    relabeled = Receipt.from_json(receipts[1].to_json())
    relabeled.tenant_id = "tenant-evil"
    print(f"cross-tenant replay rejected: {not verify_receipt(relabeled, signer.public_key)}")
    assert not verify_receipt(relabeled, signer.public_key)

    print("demo OK — raw payloads never left this process; only salted "
          "commitments were sealed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
# Copyright © 2026 Devin B. Royal. All Rights Reserved.
