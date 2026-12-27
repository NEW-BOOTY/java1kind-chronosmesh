<!-- Copyright © 2026 Devin B. Royal. All Rights Reserved. -->
# ChronosMesh Operations

## Run modes

| Mode | Command | Broker |
|---|---|---|
| Offline demo | `python3 examples/demo.py` | none |
| Core containers | `podman compose up --build` | none (metering disabled) |
| Metering | `BILLING_BROKER_ENABLED=true KAFKA_BROKERS=redpanda:9092 podman compose --profile billing up --build` | Redpanda + consumer |
| Kafka instead | `podman compose --profile kafka up --build` | Kafka KRaft |
| No-Docker services | `cargo run --release` in `chronos-sidecar/`; `go run ./cmd/verifier` in `verifier/` | optional |

Docker works wherever Podman is shown. Every service also runs natively —
Docker is never required.

## Environment variables

Sidecar: `CHRONOS_UDS_PATH` (default `/tmp/chronos_sidecar.sock`),
`CHRONOS_SIGNER_KEY_ID`, `CHRONOS_SIGNING_KEY_SEED_FILE` (preferred) or
`CHRONOS_SIGNING_KEY_SEED_HEX`, `CHRONOS_PUBLIC_KEY_PATH`,
`CHRONOS_STATE_PATH`, `CHRONOS_TCP_ADDR` (dev only), `RUST_LOG`.

Verifier: `CHRONOS_HTTP_ADDR` (default `127.0.0.1:8080`),
`CHRONOS_API_TOKEN`, `CHRONOS_PUBLIC_KEYS_FILE` (preferred) or
`CHRONOS_PUBLIC_KEYS_JSON`, `CHRONOS_ALLOW_MIDSTREAM_JOIN`,
`BILLING_BROKER_ENABLED` (default `false`), `KAFKA_BROKERS`,
`KAFKA_BILLING_TOPIC` (default `chronos.billing.events`).

Billing consumer: `KAFKA_BROKERS` (empty = exit cleanly), `KAFKA_TOPIC`,
`KAFKA_GROUP_ID`, `BILLING_DRY_RUN` (default `true`).

## First-boot checklist

1. Generate a seed: `openssl rand -hex 32` → secret manager → mount as
   `CHRONOS_SIGNING_KEY_SEED_FILE`. Back it up like a signing key.
2. Start the sidecar; read its public key from the log or
   `CHRONOS_PUBLIC_KEY_PATH`.
3. Register `{"<tenant>:<key-id>": "<public hex>"}` in the verifier keys
   file; set `CHRONOS_API_TOKEN`.
4. Seal a test execution, stage it, anchor a batch, export and offline-
   verify the proof (`examples/demo.py` shows the verification half).
5. Only then enable the broker profile, create the
   `chronos.billing.events` topic (auto-create is off), and keep
   `BILLING_DRY_RUN=true` until totals reconcile against anchored batches.

## Runbook notes

- **Sidecar won't start, "corrupt state"**: do not delete state to force a
  start — that forks every chain. Restore `CHRONOS_STATE_PATH` from backup
  or start a new signer key id + workflow epoch and document the break.
- **Verifier rejects "unknown signer"**: the tenant:key-id pair is not
  registered, or the sidecar restarted with an ephemeral key.
- **`409` chain fork**: two sealers share one workflow, or receipts arrived
  out of order. Serialize per workflow; investigate before enabling
  mid-stream join.
- **`502` on anchor**: batch is anchored and proofs work; metering publish
  failed. Fix the broker and republish — idempotency keys prevent
  double-billing.
- **Backpressure (`429`)**: anchor more frequently or raise `MaxStaged`;
  anchor cadence of ~5s or 10,000 receipts matches the design target.

## Retention

Export anchored roots + proofs to WORM storage (S3 Object Lock) on your
compliance schedule (typically 3–7 years). Roots are small; receipt
commitments compress well. A root exported today verifies proofs forever,
independent of this software.
<!-- Copyright © 2026 Devin B. Royal. All Rights Reserved. -->
