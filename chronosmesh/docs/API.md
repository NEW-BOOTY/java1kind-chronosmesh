<!-- Copyright © 2026 Devin B. Royal. All Rights Reserved. -->
# ChronosMesh API Reference

## gRPC — `chronos.mesh.v1.AttestationService` (sidecar, UDS)

Contract: `proto/chronos_mesh.proto`.

| RPC | Purpose |
|---|---|
| `SealExecution(ExecutionRequest) → ExecutionReceipt` | Seal one execution. `input/output_payload_hash` must be 32-byte salted commitments. Optional `prev_receipt_hash` asserts the chain head (mismatch = `FAILED_PRECONDITION`). Optional `idempotency_key` makes retries return the original receipt. |
| `StreamReceipts(stream ExecutionReceipt) → StreamAck` | Validate a receipt stream against the sidecar key; returns accepted/rejected counts and a backpressure signal past 10,000. |
| `VerifyReceipt(VerifyRequest) → VerifyResponse` | Hash + signature check for receipts sealed by this sidecar key. Merkle proofs are served by the verifier HTTP API. |

Validation: ids 1–128 chars, hashes exactly 32 bytes, ≤32 metadata entries,
keys/values ≤256 chars. Receipt ids are UUIDv7; sequences start at 1.

## HTTP — verifier

Base URL default `http://127.0.0.1:8080`. When `CHRONOS_API_TOKEN` is set,
every `/v1/*` route requires `Authorization: Bearer <token>`.

| Route | Purpose |
|---|---|
| `GET /healthz` | Liveness (unauthenticated) |
| `GET /readyz` | Staged count, batch count, latest anchor |
| `POST /v1/receipts` | Verify + stage one receipt (JSON, hex hashes) → `202` |
| `POST /v1/receipts/verify` | Verify only → `{is_valid, failure_reason?}` |
| `POST /v1/batches/anchor` `{"batch_id":"…"}` | Anchor staged receipts → `201` with root, leaf count, per-tenant counts |
| `GET /v1/proofs/{batch_id}/{receipt_id}` | Inclusion proof (siblings + directions) |

Status codes: `400` invalid receipt/JSON · `401` bad token ·
`404` unknown batch/receipt · `409` duplicate receipt/batch or chain fork ·
`422` empty batch · `429` staged batch full · `502` anchored but metering
publish failed (anchor body included; republish is idempotent).

Receipt JSON shape (see `spec/test-vectors.json` for a full example):

```json
{
  "receipt_id": "0190aaaa-0000-7000-8000-000000000001",
  "tenant_id": "tenant-acme", "workflow_id": "wf-agent-01",
  "sequence_num": 1,
  "prev_receipt_hash": "0000…", "current_hash": "0df3…",
  "attested_at_unix_sec": 1766544001, "attested_at_nanos": 1000,
  "signer_key_id": "sidecar-ed25519-v1",
  "ed25519_signature": "754e…",
  "input_payload_hash": "…", "output_payload_hash": "…",
  "metadata_hash": "adce…", "idempotency_key": "optional"
}
```

## Python SDK

```python
from chronosmesh import ChronosSigner, VerifierClient, payload_commitment, verify_proof

signer = ChronosSigner(seed=...)                      # evaluation / tests
receipt = signer.seal("tenant-acme", "wf-1",
                      payload_commitment(request_bytes, salt),
                      payload_commitment(result_bytes, salt),
                      metadata={"tool_name": "book-freight"},
                      idempotency_key="order-41")
client = VerifierClient("http://127.0.0.1:8080", token="…")
client.stage(receipt)
anchor = client.anchor("batch-2026-12-24-001")
proof = client.proof(anchor["batch_id"], receipt.receipt_id)
assert verify_proof(proof)                            # offline, zero trust
```
<!-- Copyright © 2026 Devin B. Royal. All Rights Reserved. -->
