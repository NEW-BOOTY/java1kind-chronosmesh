#!/usr/bin/env python3
# Copyright © 2026 Devin B. Royal. All Rights Reserved.
"""build_chronosmesh.py — materialize the complete ChronosMesh repository.

Single self-contained generator, Python 3 standard library only, zero
external dependencies. Writes the full tree (proto contract, Rust sidecar,
Go verifier + billing consumer, Python SDK, compose, Dockerfiles, docs,
tests, spec vectors) plus a byte-identical copy of itself and a SHA-256
manifest.

Usage:
    python3 build_chronosmesh.py [--out-dir ./chronosmesh] [--force]
    python3 build_chronosmesh.py --out-dir ./chronosmesh --check
    python3 build_chronosmesh.py --list

Safety: writes are atomic (temp file + rename in the same directory).
Existing files that differ are never overwritten without --force.
--check verifies an existing tree against its MANIFEST.sha256.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import sys
import tempfile
from pathlib import Path

VERSION = "1.0.0"
EXECUTABLE = set(['examples/demo.py', 'scripts/run-tests.sh'])

FILES: dict[str, str] = {
    '.dockerignore': r'''# Copyright © 2026 Devin B. Royal. All Rights Reserved.
.git
.env
*.sock
state.json
**/target
**/__pycache__
# Copyright © 2026 Devin B. Royal. All Rights Reserved.
''',
    '.env.example': r'''# Copyright © 2026 Devin B. Royal. All Rights Reserved.
# Copy to .env for compose. Never commit a real seed or token.
# Generate a seed with: openssl rand -hex 32   (store it in a secret manager)
CHRONOS_SIGNING_KEY_SEED_HEX=
CHRONOS_SIGNER_KEY_ID=sidecar-ed25519-v1
# {"tenant-acme:sidecar-ed25519-v1":"<hex public key from sidecar log>"}
CHRONOS_PUBLIC_KEYS_JSON=
CHRONOS_API_TOKEN=
CHRONOS_HTTP_PORT=8080
CHRONOS_ALLOW_MIDSTREAM_JOIN=false
BILLING_BROKER_ENABLED=false
KAFKA_BROKERS=
KAFKA_BILLING_TOPIC=chronos.billing.events
BILLING_DRY_RUN=true
RUST_LOG=info
# Copyright © 2026 Devin B. Royal. All Rights Reserved.
''',
    '.github/workflows/ci.yml': r'''# Copyright © 2026 Devin B. Royal. All Rights Reserved.
name: chronosmesh-ci
on: [push, pull_request]
jobs:
  python:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with: { python-version: "3.12" }
      - run: python3 -m unittest discover -s tests -v
      - run: python3 examples/demo.py
      - run: python3 build_chronosmesh.py --out-dir /tmp/chronosmesh-check && python3 build_chronosmesh.py --out-dir /tmp/chronosmesh-check --check
  go:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-go@v5
        with: { go-version: "1.23" }
      - run: cd verifier && go vet ./... && go test ./...
      - run: cd billing-consumer && go vet ./... && go build ./...
  rust:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: sudo apt-get update && sudo apt-get install -y protobuf-compiler
      - uses: dtolnay/rust-toolchain@stable
      - run: cd chronos-sidecar && cargo test && cargo build --release
# Copyright © 2026 Devin B. Royal. All Rights Reserved.
''',
    '.gitignore': r'''# Copyright © 2026 Devin B. Royal. All Rights Reserved.
.env
*.sock
state.json
public_key.hex
target/
__pycache__/
*.pyc
/tmp/
# Copyright © 2026 Devin B. Royal. All Rights Reserved.
''',
    'CHANGELOG.md': r'''<!-- Copyright © 2026 Devin B. Royal. All Rights Reserved. -->
# Changelog

## 1.0.0 — 2026-12-24 (TECHNICAL_BETA)

Complete engineering of the ChronosMesh blueprint into a functional,
tested repository, with hardening beyond the original design:

- Self-verifying receipts: payload + metadata commitments inside the receipt
  (blueprint receipts could not be recomputed by any third party).
- Canonical domain-separated, length-prefixed hashing binding tenant,
  workflow, receipt id, signer key id, and sequence — cross-tenant replay
  and field-boundary ambiguity eliminated.
- Sidecar: persistent chain state (atomic + fsync, corrupt-state refusal),
  seed-file key loading with loud ephemeral warning, idempotent sealing,
  stale-head/fork rejection, stream validation with rejected counts,
  gRPC health, socket `0660`, graceful shutdown.
- Verifier: runnable service (`cmd/verifier`) with bearer auth, strict
  bounded JSON, replay/fork/gap guards, bounded proof store, per-tenant
  metering events with idempotency keys, publish-failure-safe anchoring.
- Billing consumer: idempotency-key deduplication, dry-run default,
  clean exit without a broker.
- Python SDK (stdlib only): offline seal/verify, Merkle proofs, HTTP client,
  RFC 8032-validated Ed25519.
- Cross-language spec vectors (`spec/test-vectors.json`) pinning Rust, Go,
  and Python to identical bytes.
- Hardened compose/Dockerfiles (non-root, read-only, cap-drop, localhost
  ports); fixed blueprint compose `KAFKA GROUP ID` typo.
- Single-file stdlib generator `build_chronosmesh.py` with atomic writes,
  `--force`, `--check`, and a SHA-256 manifest.
<!-- Copyright © 2026 Devin B. Royal. All Rights Reserved. -->
''',
    'Dockerfile.sidecar': '# Copyright © 2026 Devin B. Royal. All Rights Reserved.\n# ChronosMesh Rust sidecar — multi-stage, non-root, minimal runtime.\nFROM rust:1.83-bookworm AS build\nRUN apt-get update && apt-get install -y --no-install-recommends protobuf-compiler \\\n    && rm -rf /var/lib/apt/lists/*\nWORKDIR /src\nCOPY proto ./proto\nCOPY chronos-sidecar ./chronos-sidecar\nCOPY LICENSE ./LICENSE\nWORKDIR /src/chronos-sidecar\nRUN cargo build --release --locked 2>/dev/null || cargo build --release\n\nFROM debian:bookworm-slim\nRUN groupadd --system chronos && useradd --system --gid chronos --no-create-home chronos \\\n    && mkdir -p /run/chronos /var/lib/chronos \\\n    && chown -R chronos:chronos /run/chronos /var/lib/chronos\nCOPY --from=build /src/chronos-sidecar/target/release/chronos-sidecar /usr/local/bin/chronos-sidecar\nUSER chronos\nENV CHRONOS_UDS_PATH=/run/chronos/sidecar.sock \\\n    CHRONOS_STATE_PATH=/var/lib/chronos/state.json\nENTRYPOINT ["/usr/local/bin/chronos-sidecar"]\n# Copyright © 2026 Devin B. Royal. All Rights Reserved.\n',
    'Dockerfile.verifier': r'''# Copyright © 2026 Devin B. Royal. All Rights Reserved.
# ChronosMesh Go verifier — static binary, non-root, distroless-style runtime.
FROM golang:1.23-bookworm AS build
WORKDIR /src
COPY verifier/go.mod verifier/go.sum* ./verifier/
WORKDIR /src/verifier
RUN go mod download
WORKDIR /src
COPY verifier ./verifier
WORKDIR /src/verifier
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/verifier ./cmd/verifier

FROM debian:bookworm-slim
RUN groupadd --system chronos && useradd --system --gid chronos --no-create-home chronos
COPY --from=build /out/verifier /usr/local/bin/verifier
USER chronos
ENV CHRONOS_HTTP_ADDR=0.0.0.0:8080
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/verifier"]
# Copyright © 2026 Devin B. Royal. All Rights Reserved.
''',
    'LICENSE': r'''Copyright © 2026 Devin B. Royal. All Rights Reserved.

ChronosMesh™ — Sovereign Proof-of-Execution Mesh

PROPRIETARY LICENSE

This software and its documentation are the proprietary intellectual
property of Devin B. Royal (JAVA1KIND™). No part of this software may be
copied, modified, distributed, sublicensed, sold, or used to create
derivative works, in whole or in part, without prior written authorization
from Devin B. Royal, except under a separate written license, OEM,
evaluation, or acquisition agreement.

Evaluation use is permitted only as expressly authorized in writing.
All rights reserved. ChronosMesh™ and JAVA1KIND™ are commercial brands of
Devin B. Royal; no trademark registration is claimed by this notice.

Licensing inquiries: java1kind@programmer.net · https://java1kind.xyz

Copyright © 2026 Devin B. Royal. All Rights Reserved.
''',
    'Makefile': r'''# Copyright © 2026 Devin B. Royal. All Rights Reserved.
.PHONY: demo test test-python test-go test-rust build up down check

demo:
	python3 examples/demo.py

test: test-python test-go

test-python:
	python3 -m unittest discover -s tests -v

test-go:
	cd verifier && go vet ./... && go test ./...
	cd billing-consumer && go vet ./... && go build -o /tmp/chronos-billing-consumer .

test-rust:
	cd chronos-sidecar && cargo test

build:
	cd verifier && go build -o /tmp/chronos-verifier ./cmd/verifier
	cd chronos-sidecar && cargo build --release

check:
	python3 build_chronosmesh.py --out-dir . --check

up:
	podman compose up --build || docker compose up --build

down:
	podman compose down || docker compose down
# Copyright © 2026 Devin B. Royal. All Rights Reserved.
''',
    'README.md': '<!-- Copyright © 2026 Devin B. Royal. All Rights Reserved. -->\n# ChronosMesh™ — Sovereign Proof-of-Execution Mesh\n\n**Cryptographic execution receipts, Merkle anchoring, and metered billing\nfor autonomous AI agents and B2B microservices.**\n\nChronosMesh is a cryptographic notary and metering layer that sits between\nmicroservices and AI agents. Every completed task is sealed into an\nEd25519-signed, hash-chained receipt; receipts are verified, batched into\ndomain-separated Merkle trees, and metered per tenant — so both caller and\nprovider can prove *what executed, in what order, without tampering*, and\nsettle the cost from the same evidence. Raw payloads never leave the\ncustomer perimeter: only salted SHA-256 commitments travel.\n\n> **Status: TECHNICAL_BETA (v1.0.0).** Implemented and tested end-to-end in\n> this repository (Rust sidecar, Go verifier, Python SDK, cross-language\n> test vectors). Not yet production-qualified: no independent security\n> review, signing keys must move to KMS/HSM, and verifier state is\n> in-memory until the PostgreSQL/S3-WORM adapters land. See\n> [docs/SECURITY.md](docs/SECURITY.md) for the honest limits.\n\n## Quick start (no Docker, no broker)\n\n```bash\npython3 examples/demo.py          # seal → verify → anchor → proof → tamper-reject\npython3 -m unittest discover -s tests -v\ncd verifier && go test ./...      # Go 1.23+\n```\n\n## Quick start (containers)\n\n```bash\npodman compose up --build         # or: docker compose up --build\ncurl -s http://127.0.0.1:8080/healthz\n```\n\nCore services run with **no Kafka/Redpanda**. Metering publish and the\nbilling consumer are optional profiles:\n\n```bash\nBILLING_BROKER_ENABLED=true KAFKA_BROKERS=redpanda:9092 \\\n  podman compose --profile billing up --build\n```\n\n## Architecture\n\n```\nWorkload (API / AI agent)\n   │  UDS gRPC SealExecution          ┌──────────────────────────────┐\n   ▼                                  │ Go verifier                  │\nRust sidecar ── signed receipts ────▶ │ verify · replay/fork guard   │\n(hash chain, Ed25519, idempotency)    │ Merkle anchor · proof export │\n                                      │ per-tenant metering events   │\nCounterparty ── offline proof check ──└──────────┬───────────────────┘\n                                                 │ optional\n                                      Kafka/Redpanda ──▶ billing consumer\n```\n\n- **Data plane** — `chronos-sidecar/` (Rust, tonic/tokio): UDS gRPC,\n  per-tenant/workflow hash chains, Ed25519 sealing, idempotent retries,\n  fork/stale-head rejection, persisted chain state, key from seed file.\n- **Verification plane** — `verifier/` (Go): signature + chain validation,\n  replay guard, Merkle batch anchoring, inclusion-proof HTTP API,\n  optional Kafka metering publish behind an interface.\n- **Billing** — `billing-consumer/` (Go): optional, dry-run by default,\n  idempotency-key deduplication so redelivery never double-bills.\n- **Contract** — `proto/chronos_mesh.proto` (`chronos.mesh.v1`).\n- **SDK** — `sdk/python/` (stdlib only): seal/verify offline, verify\n  Merkle proofs without trusting any server, verifier HTTP client.\n- **Spec vectors** — `spec/test-vectors.json`: Rust, Go, and Python must\n  reproduce every hash/signature/root byte-for-byte.\n\n## What was hardened beyond the original blueprint\n\n1. **Receipts are actually verifiable.** The blueprint receipt omitted the\n   input/output commitments, so `current_hash` could never be recomputed\n   by a third party. Receipts now carry `input_payload_hash`,\n   `output_payload_hash`, and `metadata_hash`.\n2. **Identity is bound into the hash.** Tenant, workflow, receipt id,\n   signer key id, and sequence are length-prefixed into the canonical\n   hash (domain-separated). A receipt cannot be replayed cross-tenant or\n   relabelled; field-boundary ambiguity (`"ab"+"c"` vs `"a"+"bc"`) is\n   impossible.\n3. **No ephemeral-by-default keys, no fork-on-restart.** The sidecar loads\n   a seed from file/env (ephemeral mode warns loudly), persists chain\n   heads + idempotency cache atomically with fsync, and refuses to start\n   on corrupt state rather than silently forking every chain.\n4. **Replay, fork, and gap guards.** The verifier deduplicates receipt\n   ids, enforces strict sequence + prev-hash chaining, and rejected\n   receipts advance no state.\n5. **Idempotency end-to-end.** Seal retries return the original receipt;\n   billing events carry `batch_id:tenant_id` idempotency keys and the\n   consumer deduplicates them.\n6. **The verifier is runnable.** `verifier/cmd/verifier` is a real\n   service (auth token, timeouts, graceful shutdown, healthcheck) — the\n   blueprint shipped only a library behind a Dockerfile.\n7. **Hardened deployment.** Non-root, read-only, `cap_drop: ALL`,\n   localhost-bound ports, socket permissions `0660`, strict bounded JSON,\n   constant-time token comparison.\n\n## Regenerating this repository\n\nThis tree is materialized by a single stdlib-only generator:\n\n```bash\npython3 build_chronosmesh.py --out-dir ./chronosmesh          # fresh tree\npython3 build_chronosmesh.py --out-dir ./chronosmesh --force  # overwrite\npython3 build_chronosmesh.py --out-dir ./chronosmesh --check  # verify vs manifest\n```\n\n## Documentation\n\n- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — canonical hashing, data flow, design decisions\n- [docs/API.md](docs/API.md) — gRPC + HTTP reference\n- [docs/SECURITY.md](docs/SECURITY.md) — threat model, key management, honest limits\n- [docs/OPERATIONS.md](docs/OPERATIONS.md) — runbooks, env vars, scaling, retention\n\n## License\n\nProprietary. Copyright © 2026 Devin B. Royal. All Rights Reserved.\nSee [LICENSE](LICENSE). Licensing / OEM / acquisition inquiries:\njava1kind@programmer.net · https://java1kind.xyz\n<!-- Copyright © 2026 Devin B. Royal. All Rights Reserved. -->\n',
    'billing-consumer/Dockerfile': r'''# Copyright © 2026 Devin B. Royal. All Rights Reserved.
# ChronosMesh billing consumer — optional Kafka/Redpanda metering aggregator.
FROM golang:1.23-bookworm AS build
WORKDIR /src
COPY go.mod go.sum* ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/billing-consumer .

FROM debian:bookworm-slim
RUN groupadd --system chronos && useradd --system --gid chronos --no-create-home chronos
COPY --from=build /out/billing-consumer /usr/local/bin/billing-consumer
USER chronos
ENTRYPOINT ["/usr/local/bin/billing-consumer"]
# Copyright © 2026 Devin B. Royal. All Rights Reserved.
''',
    'billing-consumer/go.mod': r'''// Copyright © 2026 Devin B. Royal. All Rights Reserved.
module chronosmesh/billing-consumer

go 1.23

require github.com/segmentio/kafka-go v0.4.47

require (
	github.com/klauspost/compress v1.15.9 // indirect
	github.com/pierrec/lz4/v4 v4.1.15 // indirect
)

// Copyright © 2026 Devin B. Royal. All Rights Reserved.
''',
    'billing-consumer/go.sum': r'''github.com/davecgh/go-spew v1.1.0/go.mod h1:J7Y8YcW2NihsgmVo/mv3lAwl/skON4iLHjSsI+c5H38=
github.com/davecgh/go-spew v1.1.1 h1:vj9j/u1bqnvCEfJOwUhtlOARqs3+rkHYY13jYWTU97c=
github.com/davecgh/go-spew v1.1.1/go.mod h1:J7Y8YcW2NihsgmVo/mv3lAwl/skON4iLHjSsI+c5H38=
github.com/klauspost/compress v1.15.9 h1:wKRjX6JRtDdrE9qwa4b/Cip7ACOshUI4smpCQanqjSY=
github.com/klauspost/compress v1.15.9/go.mod h1:PhcZ0MbTNciWF3rruxRgKxI5NkcHHrHUDtV4Yw2GlzU=
github.com/pierrec/lz4/v4 v4.1.15 h1:MO0/ucJhngq7299dKLwIMtgTfbkoSPF6AoMYDd8Q4q0=
github.com/pierrec/lz4/v4 v4.1.15/go.mod h1:gZWDp/Ze/IJXGXf23ltt2EXimqmTUXEy0GFuRQyBid4=
github.com/pmezard/go-difflib v1.0.0 h1:4DBwDE0NGyQoBHbLQYPwSUPoCMWR5BEzIk/f1lZbAQM=
github.com/pmezard/go-difflib v1.0.0/go.mod h1:iKH77koFhYxTK1pcRnkKkqfTogsbg7gZNVY4sRDYZ/4=
github.com/segmentio/kafka-go v0.4.47 h1:IqziR4pA3vrZq7YdRxaT3w1/5fvIH5qpCwstUanQQB0=
github.com/segmentio/kafka-go v0.4.47/go.mod h1:HjF6XbOKh0Pjlkr5GVZxt6CsjjwnmhVOfURM5KMd8qg=
github.com/stretchr/objx v0.1.0/go.mod h1:HFkY916IF+rwdDfMAkV7OtwuqBVzrE8GR6GFx+wExME=
github.com/stretchr/objx v0.4.0/go.mod h1:YvHI0jy2hoMjB+UWwv71VJQ9isScKT/TqJzVSSt89Yw=
github.com/stretchr/testify v1.7.1/go.mod h1:6Fq8oRcR53rry900zMqJjRRixrwX3KX962/h/Wwjteg=
github.com/stretchr/testify v1.8.0 h1:pSgiaMZlXftHpm5L7V1+rVB+AZJydKsMxsQBIJw4PKk=
github.com/stretchr/testify v1.8.0/go.mod h1:yNjHg4UonilssWZ8iaSj1OCr/vHnekPRkoO+kdMU+MU=
github.com/xdg-go/pbkdf2 v1.0.0 h1:Su7DPu48wXMwC3bs7MCNG+z4FhcyEuz5dlvchbq0B0c=
github.com/xdg-go/pbkdf2 v1.0.0/go.mod h1:jrpuAogTd400dnrH08LKmI/xc1MbPOebTwRqcT5RDeI=
github.com/xdg-go/scram v1.1.2 h1:FHX5I5B4i4hKRVRBCFRxq1iQRej7WO3hhBuJf+UUySY=
github.com/xdg-go/scram v1.1.2/go.mod h1:RT/sEzTbU5y00aCK8UOx6R7YryM0iF1N2MOmC3kKLN4=
github.com/xdg-go/stringprep v1.0.4 h1:XLI/Ng3O1Atzq0oBs3TWm+5ZVgkq2aqdlvP9JtoZ6c8=
github.com/xdg-go/stringprep v1.0.4/go.mod h1:mPGuuIYwz7CmR2bT9j4GbQqutWS1zV24gijq1dTyGkM=
github.com/yuin/goldmark v1.4.13/go.mod h1:6yULJ656Px+3vBD8DxQVa3kxgyrAnzto9xy5taEt/CY=
golang.org/x/crypto v0.0.0-20190308221718-c2843e01d9a2/go.mod h1:djNgcEr1/C05ACkg1iLfiJU5Ep61QUkGW8qpdssI0+w=
golang.org/x/crypto v0.0.0-20210921155107-089bfa567519/go.mod h1:GvvjBRRGRdwPK5ydBHafDWAxML/pGHZbMvKqRZ5+Abc=
golang.org/x/crypto v0.14.0/go.mod h1:MVFd36DqK4CsrnJYDkBA3VC4m2GkXAM0PvzMCn4JQf4=
golang.org/x/mod v0.6.0-dev.0.20220419223038-86c51ed26bb4/go.mod h1:jJ57K6gSWd91VN4djpZkiMVwK6gcyfeH4XE8wZrZaV4=
golang.org/x/mod v0.8.0/go.mod h1:iBbtSCu2XBx23ZKBPSOrRkjjQPZFPuis4dIYUhu/chs=
golang.org/x/net v0.0.0-20190620200207-3b0461eec859/go.mod h1:z5CRVTTTmAJ677TzLLGU+0bjPO0LkuOLi4/5GtJWs/s=
golang.org/x/net v0.0.0-20210226172049-e18ecbb05110/go.mod h1:m0MpNAwzfU5UDzcl9v0D8zg8gWTRqZa9RBIspLL5mdg=
golang.org/x/net v0.0.0-20220722155237-a158d28d115b/go.mod h1:XRhObCWvk6IyKnWLug+ECip1KBveYUHfp+8e9klMJ9c=
golang.org/x/net v0.6.0/go.mod h1:2Tu9+aMcznHK/AK1HMvgo6xiTLG5rD5rZLDS+rp2Bjs=
golang.org/x/net v0.10.0/go.mod h1:0qNGK6F8kojg2nk9dLZ2mShWaEBan6FAoqfSigmmuDg=
golang.org/x/net v0.17.0 h1:pVaXccu2ozPjCXewfr1S7xza/zcXTity9cCdXQYSjIM=
golang.org/x/net v0.17.0/go.mod h1:NxSsAGuq816PNPmqtQdLE42eU2Fs7NoRIZrHJAlaCOE=
golang.org/x/sync v0.0.0-20190423024810-112230192c58/go.mod h1:RxMgew5VJxzue5/jJTE5uejpjVlOe/izrB70Jof72aM=
golang.org/x/sync v0.0.0-20220722155255-886fb9371eb4/go.mod h1:RxMgew5VJxzue5/jJTE5uejpjVlOe/izrB70Jof72aM=
golang.org/x/sync v0.1.0/go.mod h1:RxMgew5VJxzue5/jJTE5uejpjVlOe/izrB70Jof72aM=
golang.org/x/sys v0.0.0-20190215142949-d0b11bdaac8a/go.mod h1:STP8DvDyc/dI5b8T5hshtkjS+E42TnysNCUPdjciGhY=
golang.org/x/sys v0.0.0-20201119102817-f84b799fce68/go.mod h1:h1NjWce9XRLGQEsW7wpKNCjG9DtNlClVuFLEZdDNbEs=
golang.org/x/sys v0.0.0-20210615035016-665e8c7367d1/go.mod h1:oPkhp1MJrh7nUepCBck5+mAzfO9JrbApNNgaTdGDITg=
golang.org/x/sys v0.0.0-20220520151302-bc2c85ada10a/go.mod h1:oPkhp1MJrh7nUepCBck5+mAzfO9JrbApNNgaTdGDITg=
golang.org/x/sys v0.0.0-20220722155257-8c9f86f7a55f/go.mod h1:oPkhp1MJrh7nUepCBck5+mAzfO9JrbApNNgaTdGDITg=
golang.org/x/sys v0.5.0/go.mod h1:oPkhp1MJrh7nUepCBck5+mAzfO9JrbApNNgaTdGDITg=
golang.org/x/sys v0.8.0/go.mod h1:oPkhp1MJrh7nUepCBck5+mAzfO9JrbApNNgaTdGDITg=
golang.org/x/sys v0.13.0/go.mod h1:oPkhp1MJrh7nUepCBck5+mAzfO9JrbApNNgaTdGDITg=
golang.org/x/term v0.0.0-20201126162022-7de9c90e9dd1/go.mod h1:bj7SfCRtBDWHUb9snDiAeCFNEtKQo2Wmx5Cou7ajbmo=
golang.org/x/term v0.0.0-20210927222741-03fcf44c2211/go.mod h1:jbD1KX2456YbFQfuXm/mYQcufACuNUgVhRMnK/tPxf8=
golang.org/x/term v0.5.0/go.mod h1:jMB1sMXY+tzblOD4FWmEbocvup2/aLOaQEp7JmGp78k=
golang.org/x/term v0.8.0/go.mod h1:xPskH00ivmX89bAKVGSKKtLOWNx2+17Eiy94tnKShWo=
golang.org/x/term v0.13.0/go.mod h1:LTmsnFJwVN6bCy1rVCoS+qHT1HhALEFxKncY3WNNh4U=
golang.org/x/text v0.3.0/go.mod h1:NqM8EUOU14njkJ3fqMW+pc6Ldnwhi/IjpwHt7yyuwOQ=
golang.org/x/text v0.3.3/go.mod h1:5Zoc/QRtKVWzQhOtBMvqHzDpF6irO9z98xDceosuGiQ=
golang.org/x/text v0.3.7/go.mod h1:u+2+/6zg+i71rQMx5EYifcz6MCKuco9NR6JIITiCfzQ=
golang.org/x/text v0.3.8/go.mod h1:E6s5w1FMmriuDzIBO73fBruAKo1PCIq6d2Q6DHfQ8WQ=
golang.org/x/text v0.7.0/go.mod h1:mrYo+phRRbMaCq/xk9113O4dZlRixOauAjOtrjsXDZ8=
golang.org/x/text v0.9.0/go.mod h1:e1OnstbJyHTd6l/uOt8jFFHp6TRDWZR/bV3emEE/zU8=
golang.org/x/text v0.13.0 h1:ablQoSUd0tRdKxZewP80B+BaqeKJuVhuRxj/dkrun3k=
golang.org/x/text v0.13.0/go.mod h1:TvPlkZtksWOMsz7fbANvkp4WM8x/WCo/om8BMLbz+aE=
golang.org/x/tools v0.0.0-20180917221912-90fa682c2a6e/go.mod h1:n7NCudcB/nEzxVGmLbDWY5pfWTLqBcC2KZ6jyYvM4mQ=
golang.org/x/tools v0.0.0-20191119224855-298f0cb1881e/go.mod h1:b+2E5dAYhXwXZwtnZ6UAqBI28+e2cm9otk0dWdXHAEo=
golang.org/x/tools v0.1.12/go.mod h1:hNGJHUnrk76NpqgfD5Aqm5Crs+Hm0VOH/i9J2+nxYbc=
golang.org/x/tools v0.6.0/go.mod h1:Xwgl3UAJ/d3gWutnCtw505GrjyAbvKui8lOU390QaIU=
golang.org/x/xerrors v0.0.0-20190717185122-a985d3407aa7/go.mod h1:I/5z698sn9Ka8TeJc9MKroUUfqBBauWjQqLJ2OPfmY0=
gopkg.in/check.v1 v0.0.0-20161208181325-20d25e280405/go.mod h1:Co6ibVJAznAaIkqp8huTwlJQCZ016jof/cbN4VW5Yz0=
gopkg.in/yaml.v3 v3.0.0-20200313102051-9f266ea9e77c/go.mod h1:K4uyk7z7BCEPqu6E+C64Yfv1cQ7kz7rIZviUmN+EgEM=
gopkg.in/yaml.v3 v3.0.1 h1:fxVm/GzAzEWqLHuvctI91KS9hhNmmWOoWu0XTYJS7CA=
gopkg.in/yaml.v3 v3.0.1/go.mod h1:K4uyk7z7BCEPqu6E+C64Yfv1cQ7kz7rIZviUmN+EgEM=
''',
    'billing-consumer/main.go': r'''/* * Copyright © 2026 Devin B. Royal. * All Rights Reserved. */
// Command billing-consumer aggregates ChronosMesh metering events from
// Kafka/Redpanda (topic chronos.billing.events) into per-tenant totals.
//
// It is strictly optional: with KAFKA_BROKERS empty it exits cleanly, and
// BILLING_DRY_RUN defaults to true (aggregate and log only; no external
// billing system is touched). Events are deduplicated by idempotency key
// (batch_id:tenant_id) so broker redelivery can never double-count usage.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/segmentio/kafka-go"
)

// BillingEvent mirrors verifier.BillingEvent on the wire.
type BillingEvent struct {
	BatchID        string    `json:"batch_id"`
	TenantID       string    `json:"tenant_id"`
	VerifiedCount  uint64    `json:"verified_count"`
	MerkleRootHex  string    `json:"merkle_root_hex"`
	AnchoredAt     time.Time `json:"anchored_at"`
	IdempotencyKey string    `json:"idempotency_key"`
}

// Meter aggregates verified counts per tenant with replay protection.
type Meter struct {
	mu     sync.Mutex
	totals map[string]uint64
	seen   map[string]struct{}
	// MaxSeen bounds the dedupe set; oldest keys are not evicted (that
	// would reopen double-billing) — instead Add reports saturation so an
	// operator can move dedupe state to durable storage.
	MaxSeen int
}

const DefaultMaxSeen = 1_000_000

// Add records one event. It returns the tenant total and whether the event
// was applied (false = duplicate idempotency key, safely ignored).
func (m *Meter) Add(e BillingEvent) (uint64, bool, error) {
	if e.TenantID == "" || e.BatchID == "" {
		return 0, false, errors.New("billing event missing tenant_id or batch_id")
	}
	key := e.IdempotencyKey
	if key == "" {
		key = e.BatchID + ":" + e.TenantID
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.totals == nil {
		m.totals = make(map[string]uint64)
		m.seen = make(map[string]struct{})
	}
	if _, dup := m.seen[key]; dup {
		return m.totals[e.TenantID], false, nil
	}
	max := m.MaxSeen
	if max <= 0 {
		max = DefaultMaxSeen
	}
	if len(m.seen) >= max {
		return m.totals[e.TenantID], false, errors.New("dedupe set saturated; move metering state to durable storage before continuing")
	}
	m.seen[key] = struct{}{}
	m.totals[e.TenantID] += e.VerifiedCount
	return m.totals[e.TenantID], true, nil
}

// Totals returns a copy of per-tenant totals.
func (m *Meter) Totals() map[string]uint64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[string]uint64, len(m.totals))
	for k, v := range m.totals {
		out[k] = v
	}
	return out
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func main() {
	log.SetFlags(log.LstdFlags | log.LUTC)

	brokersRaw := strings.TrimSpace(os.Getenv("KAFKA_BROKERS"))
	if brokersRaw == "" {
		log.Println("KAFKA_BROKERS is empty; optional billing consumer exiting cleanly")
		return
	}
	var brokers []string
	for _, b := range strings.Split(brokersRaw, ",") {
		if b = strings.TrimSpace(b); b != "" {
			brokers = append(brokers, b)
		}
	}
	topic := envOr("KAFKA_TOPIC", "chronos.billing.events")
	groupID := envOr("KAFKA_GROUP_ID", "chronos-billing-meter-v1")
	dryRun := strings.EqualFold(envOr("BILLING_DRY_RUN", "true"), "true")
	log.Printf("billing consumer starting brokers=%v topic=%s group=%s dry_run=%v", brokers, topic, groupID, dryRun)
	if !dryRun {
		log.Printf("WARNING: BILLING_DRY_RUN=false but no external billing sink is wired in this build; events are aggregated and logged only")
	}

	reader := kafka.NewReader(kafka.ReaderConfig{
		Brokers:        brokers,
		GroupID:        groupID,
		Topic:          topic,
		MinBytes:       1,
		MaxBytes:       10e6,
		CommitInterval: time.Second,
	})
	defer func() { _ = reader.Close() }()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	meter := &Meter{}
	for {
		msg, err := reader.ReadMessage(ctx)
		if err != nil {
			if errors.Is(err, context.Canceled) || ctx.Err() != nil {
				log.Printf("billing consumer stopped totals=%v", meter.Totals())
				return
			}
			log.Printf("read message: %v", err)
			continue
		}
		var event BillingEvent
		if err := json.Unmarshal(msg.Value, &event); err != nil {
			log.Printf("skipping malformed billing event at offset %d: %v", msg.Offset, err)
			continue
		}
		total, applied, err := meter.Add(event)
		if err != nil {
			log.Printf("meter event batch=%s tenant=%s: %v", event.BatchID, event.TenantID, err)
			continue
		}
		if !applied {
			log.Printf("duplicate billing event ignored key=%s", event.IdempotencyKey)
			continue
		}
		log.Printf("metered tenant=%s batch=%s +%d total=%d dry_run=%v",
			event.TenantID, event.BatchID, event.VerifiedCount, total, dryRun)
	}
}
/* * Copyright © 2026 Devin B. Royal. * All Rights Reserved. */
''',
    'chronos-sidecar/Cargo.lock': r'''# This file is automatically @generated by Cargo.
# It is not intended for manual editing.
version = 4

[[package]]
name = "aho-corasick"
version = "1.1.5"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "c982642fa9e8606056828ee9a8505737230110bb1099153c79efe865c59d12ba"
dependencies = [
 "memchr",
]

[[package]]
name = "anyhow"
version = "1.0.105"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "2cb931c189b85683d69a5cfad41d4d418671e1ac413dd209f3f2fc31e3cfd902"

[[package]]
name = "async-stream"
version = "0.3.6"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "0b5a71a6f37880a80d1d7f19efd781e4b5de42c88f0722cc13bcb6cc2cfe8476"
dependencies = [
 "async-stream-impl",
 "futures-core",
 "pin-project-lite",
]

[[package]]
name = "async-stream-impl"
version = "0.3.6"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "c7c24de15d275a1ecfd47a380fb4d5ec9bfe0933f309ed5e705b775596a3574d"
dependencies = [
 "proc-macro2",
 "quote",
 "syn 2.0.119",
]

[[package]]
name = "async-trait"
version = "0.1.92"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "82f6aeea286b8eb4dd3431a1be1b59d290ace00f5bfd8e2a159bc2a05e2c1667"
dependencies = [
 "proc-macro2",
 "quote",
 "syn 3.0.10",
]

[[package]]
name = "atomic-waker"
version = "1.1.2"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "1505bd5d3d116872e7271a6d4e16d81d0c8570876c8de68093a09ac269d8aac0"

[[package]]
name = "autocfg"
version = "1.5.2"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "107d767ae7f210ff0fc54d5c3a5b82d419af40bac5d038cc0a8a85c1c9720d0c"

[[package]]
name = "axum"
version = "0.7.9"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "edca88bc138befd0323b20752846e6587272d3b03b0343c8ea28a6f819e6e71f"
dependencies = [
 "async-trait",
 "axum-core",
 "bytes",
 "futures-util",
 "http",
 "http-body",
 "http-body-util",
 "itoa",
 "matchit",
 "memchr",
 "mime",
 "percent-encoding",
 "pin-project-lite",
 "rustversion",
 "serde",
 "sync_wrapper",
 "tower 0.5.3",
 "tower-layer",
 "tower-service",
]

[[package]]
name = "axum-core"
version = "0.4.5"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "09f2bd6146b97ae3359fa0cc6d6b376d9539582c7b4220f041a33ec24c226199"
dependencies = [
 "async-trait",
 "bytes",
 "futures-util",
 "http",
 "http-body",
 "http-body-util",
 "mime",
 "pin-project-lite",
 "rustversion",
 "sync_wrapper",
 "tower-layer",
 "tower-service",
]

[[package]]
name = "base64"
version = "0.22.1"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "72b3254f16251a8381aa12e40e3c4d2f0199f8c6508fbecb9d91f575e0fbb8c6"

[[package]]
name = "base64ct"
version = "1.8.3"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "2af50177e190e07a26ab74f8b1efbfe2ef87da2116221318cb1c2e82baf7de06"

[[package]]
name = "bitflags"
version = "2.13.2"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "3ded4057c258ba199e2d26386d3af3780957ecaee6c4ef4041c6b4b8b97c0b06"

[[package]]
name = "block-buffer"
version = "0.10.4"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "3078c7629b62d3f0439517fa394996acacc5cbc91c5a20d8c658e77abd503a71"
dependencies = [
 "generic-array",
]

[[package]]
name = "bumpalo"
version = "3.20.4"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "87a0cf66fd1eb2fb7b822cb78370d82303750809bc6ba855f3f58e517d3238db"

[[package]]
name = "bytes"
version = "1.12.2"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "776dfebd015e2d8732c684a2c71003674ccb49457b539b9e82151ba38e96dd7c"

[[package]]
name = "cfg-if"
version = "1.0.5"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "4e7648175b45a9a48536d676f68d918270699102aa8dab5496df06904c914600"

[[package]]
name = "chronos-sidecar"
version = "1.0.0"
dependencies = [
 "ed25519-dalek",
 "parking_lot",
 "prost",
 "prost-types",
 "rand",
 "serde",
 "serde_json",
 "sha2",
 "tokio",
 "tokio-stream",
 "tonic",
 "tonic-build",
 "tonic-health",
 "tracing",
 "tracing-subscriber",
 "uuid",
]

[[package]]
name = "const-oid"
version = "0.9.6"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "c2459377285ad874054d797f3ccebf984978aa39129f6eafde5cdc8315b612f8"

[[package]]
name = "cpufeatures"
version = "0.2.17"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "59ed5838eebb26a2bb2e58f6d5b5316989ae9d08bab10e0e6d103e656d1b0280"
dependencies = [
 "libc",
]

[[package]]
name = "crypto-common"
version = "0.1.7"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "78c8292055d1c1df0cce5d180393dc8cce0abec0a7102adb6c7b1eef6016d60a"
dependencies = [
 "generic-array",
 "typenum",
]

[[package]]
name = "curve25519-dalek"
version = "4.1.3"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "97fb8b7c4503de7d6ae7b42ab72a5a59857b4c937ec27a3d4539dba95b5ab2be"
dependencies = [
 "cfg-if",
 "cpufeatures",
 "curve25519-dalek-derive",
 "digest",
 "fiat-crypto",
 "rustc_version",
 "subtle",
 "zeroize",
]

[[package]]
name = "curve25519-dalek-derive"
version = "0.1.1"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "f46882e17999c6cc590af592290432be3bce0428cb0d5f8b6715e4dc7b383eb3"
dependencies = [
 "proc-macro2",
 "quote",
 "syn 2.0.119",
]

[[package]]
name = "der"
version = "0.7.10"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "e7c1832837b905bbfb5101e07cc24c8deddf52f93225eee6ead5f4d63d53ddcb"
dependencies = [
 "const-oid",
 "zeroize",
]

[[package]]
name = "digest"
version = "0.10.7"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "9ed9a281f7bc9b7576e61468ba615a66a5c8cfdff42420a70aa82701a3b1e292"
dependencies = [
 "block-buffer",
 "crypto-common",
]

[[package]]
name = "ed25519"
version = "2.2.3"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "115531babc129696a58c64a4fef0a8bf9e9698629fb97e9e40767d235cfbcd53"
dependencies = [
 "pkcs8",
 "signature",
]

[[package]]
name = "ed25519-dalek"
version = "2.2.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "70e796c081cee67dc755e1a36a0a172b897fab85fc3f6bc48307991f64e4eca9"
dependencies = [
 "curve25519-dalek",
 "ed25519",
 "rand_core",
 "serde",
 "sha2",
 "subtle",
 "zeroize",
]

[[package]]
name = "either"
version = "1.19.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "0e9c71c2167ca323c882b99918929403426e2373ea17242ff5653e0d5e1058be"

[[package]]
name = "equivalent"
version = "1.0.3"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "00d174d5400e5e8fd687ad1049e2f578285fa914201b1af7e8b112a4546bd826"

[[package]]
name = "errno"
version = "0.3.15"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "e35d6e78f4cebb90e51d543db8fe41528851d6deeef6ef21ebd4bfdc1e784776"
dependencies = [
 "libc",
 "windows-sys 0.61.2",
]

[[package]]
name = "fastrand"
version = "2.5.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "da7c62ceae207dd37ea5b845da6a0696c799f85e97da1ab5b7910be3c1c80223"

[[package]]
name = "fiat-crypto"
version = "0.2.9"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "28dea519a9695b9977216879a3ebfddf92f1c08c05d984f8996aecd6ecdc811d"

[[package]]
name = "fixedbitset"
version = "0.5.9"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "5905ec755cc8386d7928353e4d356d2be3e89e81e5ca01fe630a1ca4d08dc175"

[[package]]
name = "fnv"
version = "1.0.7"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "3f9eec918d3f24069decb9af1554cad7c880e2da24a9afd88aca000531ab82c1"

[[package]]
name = "futures-channel"
version = "0.3.34"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "b1f9e3d69d39e4862ffed03ed071a76f9a13ba1d9109d355b0f0aa6b15e393c4"
dependencies = [
 "futures-core",
]

[[package]]
name = "futures-core"
version = "0.3.34"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "92d699e522242e69e3003b94ecc1f960f3a5e015aa7c5d7486e65ad01dd94f5e"

[[package]]
name = "futures-sink"
version = "0.3.34"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "1944426bf7d03f1d14f708785e4b33efd750b36d48a157b836b3efc15ede8e1d"

[[package]]
name = "futures-task"
version = "0.3.34"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "cd417de3d1d015fc3bfd2b1ea46dfc7bab72ef86f1cc7cc9c78e728b34a6d1fd"

[[package]]
name = "futures-util"
version = "0.3.34"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "0d50a92467f8ba5dd6e3ee5d4bd04d73ab2e4e1c44474a0674821dfce14b79bc"
dependencies = [
 "futures-core",
 "futures-task",
 "pin-project-lite",
 "slab",
]

[[package]]
name = "generic-array"
version = "0.14.7"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "85649ca51fd72272d7821adaf274ad91c288277713d9c18820d8499a7ff69e9a"
dependencies = [
 "typenum",
 "version_check",
]

[[package]]
name = "getrandom"
version = "0.2.17"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "ff2abc00be7fca6ebc474524697ae276ad847ad0a6b3faa4bcb027e9a4614ad0"
dependencies = [
 "cfg-if",
 "libc",
 "wasi",
]

[[package]]
name = "getrandom"
version = "0.4.4"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "5f75376cdd048a779756122d303fbc591883b726d51683b0d6f681990d188f3f"
dependencies = [
 "cfg-if",
 "libc",
 "r-efi",
]

[[package]]
name = "h2"
version = "0.4.21"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "b634322c4924093fe6a6e05ecbe5717cd3c6014934455f4ae8e5cf14ba3264a8"
dependencies = [
 "atomic-waker",
 "bytes",
 "fnv",
 "futures-core",
 "futures-sink",
 "http",
 "indexmap 2.15.0",
 "slab",
 "tokio",
 "tokio-util",
 "tracing",
]

[[package]]
name = "hashbrown"
version = "0.12.3"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "8a9ee70c43aaf417c914396645a0fa852624801b24ebb7ae78fe8272889ac888"

[[package]]
name = "hashbrown"
version = "0.17.2"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "735eaa21a6a5ffb2e84362faaeb90c05ba8e19797ca30428478cb6ea3a4921bc"

[[package]]
name = "heck"
version = "0.5.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "2304e00983f87ffb38b55b444b5e3b60a884b5d30c0fca7d82fe33449bbe55ea"

[[package]]
name = "http"
version = "1.6.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "a07dc2d082802d1782faa5b3c8ac252f3a4fc89f51e76c3f37dc2d1a5b857c05"
dependencies = [
 "bytes",
 "itoa",
]

[[package]]
name = "http-body"
version = "1.1.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "ca2a8f2913ee65f60facd6a5905613afaa448497a0230cc41ce022d93290bc2c"
dependencies = [
 "bytes",
 "http",
]

[[package]]
name = "http-body-util"
version = "0.1.5"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "23169fe34a5fbcdd3f3862e78fb9b6fccd5f02a6dc6f732547005d45631ce71c"
dependencies = [
 "bytes",
 "futures-core",
 "http",
 "http-body",
 "pin-project-lite",
]

[[package]]
name = "httparse"
version = "1.10.1"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "6dbf3de79e51f3d586ab4cb9d5c3e2c14aa28ed23d180cf89b4df0454a69cc87"

[[package]]
name = "httpdate"
version = "1.0.4"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "62d75c6c4b2ce8385bdbe2bd2355b3df6a50f75d42b18d460d05c6e094c025b3"

[[package]]
name = "hyper"
version = "1.13.1"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "0b4103e2402359816f712c8d94e2258d6a1af36030e67bdec27448b22526eb0c"
dependencies = [
 "atomic-waker",
 "bytes",
 "futures-channel",
 "futures-core",
 "h2",
 "http",
 "http-body",
 "httparse",
 "httpdate",
 "itoa",
 "pin-project-lite",
 "smallvec",
 "tokio",
 "want",
]

[[package]]
name = "hyper-timeout"
version = "0.5.2"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "2b90d566bffbce6a75bd8b09a05aa8c2cb1fabb6cb348f8840c9e4c90a0d83b0"
dependencies = [
 "hyper",
 "hyper-util",
 "pin-project-lite",
 "tokio",
 "tower-service",
]

[[package]]
name = "hyper-util"
version = "0.1.22"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "94af64f0498600fb68aac31ebe9a148489f3f12b989fc22072be2b82368e268a"
dependencies = [
 "bytes",
 "futures-channel",
 "futures-util",
 "http",
 "http-body",
 "httparse",
 "hyper",
 "libc",
 "pin-project-lite",
 "socket2 0.6.7",
 "sync_wrapper",
 "tokio",
 "tower-service",
 "tracing",
]

[[package]]
name = "indexmap"
version = "1.9.3"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "bd070e393353796e801d209ad339e89596eb4c8d430d18ede6a1cced8fafbd99"
dependencies = [
 "autocfg",
 "hashbrown 0.12.3",
]

[[package]]
name = "indexmap"
version = "2.15.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "79f7d9f3c5adb32b20c91a75e49ba642d67cf8a0c3df7432e685f2bfefa14b78"
dependencies = [
 "equivalent",
 "hashbrown 0.17.2",
]

[[package]]
name = "itertools"
version = "0.14.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "2b192c782037fadd9cfa75548310488aabdbf3d2da73885b31bd0abd03351285"
dependencies = [
 "either",
]

[[package]]
name = "itoa"
version = "1.0.19"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "3bd1574e617a9a6c1f8f8181bd7e841e1f20e4277607ef28945765188d6284d4"

[[package]]
name = "js-sys"
version = "0.3.107"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "8dc09d2154098bbf4ef54eab6b117a3c24cbbffe94046b16ee6d6d4510584d3a"
dependencies = [
 "cfg-if",
 "futures-util",
 "wasm-bindgen",
]

[[package]]
name = "lazy_static"
version = "1.5.1"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "20870f649af7073d53e38067b2a84312175d56ea15217e1b15bc83506ec50afb"

[[package]]
name = "libc"
version = "0.2.192"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "8cccbe505377e09edd634cc071be482879f2a2c6e8503a71693da34dba924308"

[[package]]
name = "linux-raw-sys"
version = "0.12.1"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "32a66949e030da00e8c7d4434b251670a91556f4144941d37452769c25d58a53"

[[package]]
name = "lock_api"
version = "0.4.14"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "224399e74b87b5f3557511d98dff8b14089b3dadafcab6bb93eab67d3aace965"
dependencies = [
 "scopeguard",
]

[[package]]
name = "log"
version = "0.4.35"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "5d15f86d12da44cd8d4ec3c73984537eb7f4cadcb9776a575a0a8a05ca11005c"

[[package]]
name = "matchers"
version = "0.2.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "d1525a2a28c7f4fa0fc98bb91ae755d1e2d1505079e05539e35bc876b5d65ae9"
dependencies = [
 "regex-automata",
]

[[package]]
name = "matchit"
version = "0.7.3"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "0e7465ac9959cc2b1404e8e2367b43684a6d13790fe23056cc8c6c5a6b7bcb94"

[[package]]
name = "memchr"
version = "2.8.4"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "4566d79b1fa17cb1520b5ec00f8d8865b2121b8e2e27a6ebbac504f45d86eb36"

[[package]]
name = "mime"
version = "0.3.18"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "d5848f5a9e8117cf94f2f90faac24a87ff81600ff8628c1e3deaab572e76bfa1"

[[package]]
name = "mio"
version = "1.2.6"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "2cdc282e00476816b4c0672d24e3cbf09caf9fef4916d8910fd9ffcefaebdc0b"
dependencies = [
 "libc",
 "wasi",
 "windows-sys 0.61.2",
]

[[package]]
name = "multimap"
version = "0.10.1"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "1d87ecb2933e8aeadb3e3a02b828fed80a7528047e68b4f424523a0981a3a084"

[[package]]
name = "nu-ansi-term"
version = "0.50.3"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "7957b9740744892f114936ab4a57b3f487491bbeafaf8083688b16841a4240e5"
dependencies = [
 "windows-sys 0.61.2",
]

[[package]]
name = "once_cell"
version = "1.21.4"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "9f7c3e4beb33f85d45ae3e3a1792185706c8e16d043238c593331cc7cd313b50"

[[package]]
name = "parking_lot"
version = "0.12.5"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "93857453250e3077bd71ff98b6a65ea6621a19bb0f559a85248955ac12c45a1a"
dependencies = [
 "lock_api",
 "parking_lot_core",
]

[[package]]
name = "parking_lot_core"
version = "0.9.12"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "2621685985a2ebf1c516881c026032ac7deafcda1a2c9b7850dc81e3dfcb64c1"
dependencies = [
 "cfg-if",
 "libc",
 "redox_syscall",
 "smallvec",
 "windows-link 0.2.1",
]

[[package]]
name = "percent-encoding"
version = "2.3.2"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "9b4f627cb1b25917193a259e49bdad08f671f8d9708acfd5fe0a8c1455d87220"

[[package]]
name = "petgraph"
version = "0.7.1"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "3672b37090dbd86368a4145bc067582552b29c27377cad4e0a306c97f9bd7772"
dependencies = [
 "fixedbitset",
 "indexmap 2.15.0",
]

[[package]]
name = "pin-project"
version = "1.2.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "a6c2123f4708bbd422630a6dae7c03f678b1ce1f1c99e4c4b3beac69c8174cc9"
dependencies = [
 "pin-project-internal",
]

[[package]]
name = "pin-project-internal"
version = "1.2.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "358938fd6df944c1e44bb328b60fb275f13c804aac47ba26a1165d45a3f87756"
dependencies = [
 "proc-macro2",
 "quote",
 "syn 3.0.10",
]

[[package]]
name = "pin-project-lite"
version = "0.2.19"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "f120c8d5021b34abd2f2ffd7ee96687cbcd6c54a3e68d86b6169f4a5cd480ffe"

[[package]]
name = "pkcs8"
version = "0.10.2"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "f950b2377845cebe5cf8b5165cb3cc1a5e0fa5cfa3e1f7f55707d8fd82e0a7b7"
dependencies = [
 "der",
 "spki",
]

[[package]]
name = "ppv-lite86"
version = "0.2.21"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "85eae3c4ed2f50dcfe72643da4befc30deadb458a9b590d720cde2f2b1e97da9"
dependencies = [
 "zerocopy",
]

[[package]]
name = "prettyplease"
version = "0.2.37"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "479ca8adacdd7ce8f1fb39ce9ecccbfe93a3f1344b3d0d97f20bc0196208f62b"
dependencies = [
 "proc-macro2",
 "syn 2.0.119",
]

[[package]]
name = "proc-macro2"
version = "1.0.107"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "985e7ec9bb745e6ce6535b544d84d6cd6f7ad8bd711c398938ae983b91a766d9"
dependencies = [
 "unicode-ident",
]

[[package]]
name = "prost"
version = "0.13.5"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "2796faa41db3ec313a31f7624d9286acf277b52de526150b7e69f3debf891ee5"
dependencies = [
 "bytes",
 "prost-derive",
]

[[package]]
name = "prost-build"
version = "0.13.5"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "be769465445e8c1474e9c5dac2018218498557af32d9ed057325ec9a41ae81bf"
dependencies = [
 "heck",
 "itertools",
 "log",
 "multimap",
 "once_cell",
 "petgraph",
 "prettyplease",
 "prost",
 "prost-types",
 "regex",
 "syn 2.0.119",
 "tempfile",
]

[[package]]
name = "prost-derive"
version = "0.13.5"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "8a56d757972c98b346a9b766e3f02746cde6dd1cd1d1d563472929fdd74bec4d"
dependencies = [
 "anyhow",
 "itertools",
 "proc-macro2",
 "quote",
 "syn 2.0.119",
]

[[package]]
name = "prost-types"
version = "0.13.5"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "52c2c1bf36ddb1a1c396b3601a3cec27c2462e45f07c386894ec3ccf5332bd16"
dependencies = [
 "prost",
]

[[package]]
name = "quote"
version = "1.0.47"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "1fbf4db142a473a8d80c26bbf18454ed458bf8d26c8219c331daecfdbd079001"
dependencies = [
 "proc-macro2",
]

[[package]]
name = "r-efi"
version = "7.2.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "985ede7b27e96936c369ba18787c9178af0ef38d130792fc88e936242a7071c4"

[[package]]
name = "rand"
version = "0.8.8"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "e058c7de0b26af77780c769414d6257830bb240f3c38477dbc2c16e5f54d6d4c"
dependencies = [
 "libc",
 "rand_chacha",
 "rand_core",
]

[[package]]
name = "rand_chacha"
version = "0.3.1"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "e6c10a63a0fa32252be49d21e7709d4d4baf8d231c2dbce1eaa8141b9b127d88"
dependencies = [
 "ppv-lite86",
 "rand_core",
]

[[package]]
name = "rand_core"
version = "0.6.4"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "ec0be4795e2f6a28069bec0b5ff3e2ac9bafc99e6a9a7dc3547996c5c816922c"
dependencies = [
 "getrandom 0.2.17",
]

[[package]]
name = "redox_syscall"
version = "0.5.18"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "ed2bf2547551a7053d6fdfafda3f938979645c44812fbfcda098faae3f1a362d"
dependencies = [
 "bitflags",
]

[[package]]
name = "regex"
version = "1.13.2"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "9807af0e638c12e753aa1b4e601791bf2a8f71274023c8bbeec12fc149950857"
dependencies = [
 "aho-corasick",
 "memchr",
 "regex-automata",
 "regex-syntax",
]

[[package]]
name = "regex-automata"
version = "0.4.19"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "41d60ef07df457506a0a1a2073112eb4aae5733dbd2813c3da77d1b0fd441158"
dependencies = [
 "aho-corasick",
 "memchr",
 "regex-syntax",
]

[[package]]
name = "regex-syntax"
version = "0.8.12"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "d902046e6a28a1e4c3cab97258a0ce11e994903f01c2d97a9447a0b3df85f4f6"

[[package]]
name = "rustc_version"
version = "0.4.1"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "cfcb3a22ef46e85b45de6ee7e79d063319ebb6594faafcf1c225ea92ab6e9b92"
dependencies = [
 "semver",
]

[[package]]
name = "rustix"
version = "1.1.7"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "78fc28619c8989d5a51b5e9d2aa50debdfbb0ede0659b117f31a1bf800072f51"
dependencies = [
 "bitflags",
 "errno",
 "libc",
 "linux-raw-sys",
 "windows-sys 0.101.0",
]

[[package]]
name = "rustversion"
version = "1.0.23"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "cf54715a573b99ac80df0bc206da022bcd442c974952c7b9720069370852e21f"

[[package]]
name = "scopeguard"
version = "1.2.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "94143f37725109f92c262ed2cf5e59bce7498c01bcc1502d7b9afe439a4e9f49"

[[package]]
name = "semver"
version = "1.0.28"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "8a7852d02fc848982e0c167ef163aaff9cd91dc640ba85e263cb1ce46fae51cd"

[[package]]
name = "serde"
version = "1.0.230"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "8437a8b4601ee770ce0c773480d21c760ee62f8fd64acfa662c4ab70a984f7a9"
dependencies = [
 "serde_core",
 "serde_derive",
]

[[package]]
name = "serde_core"
version = "1.0.230"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "10d1b8f4d9b0d838d1d99669695e4f1624eee663c864b8082bf19e9ee97d9d28"
dependencies = [
 "serde_derive",
]

[[package]]
name = "serde_derive"
version = "1.0.230"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "b0ae7ca74a3d1f19b1f0505dd53c9be96d8f4b54175516764124da7422cfb85e"
dependencies = [
 "proc-macro2",
 "quote",
 "syn 3.0.10",
]

[[package]]
name = "serde_json"
version = "1.0.157"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "debc07d7854b58dfc9e9b75c1ed833dbc8fa7e5a1458fc0c7e33d217567eb9cc"
dependencies = [
 "itoa",
 "memchr",
 "serde",
 "serde_core",
 "zmij",
]

[[package]]
name = "sha2"
version = "0.10.9"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "a7507d819769d01a365ab707794a4084392c824f54a7a6a7862f8c3d0892b283"
dependencies = [
 "cfg-if",
 "cpufeatures",
 "digest",
]

[[package]]
name = "sharded-slab"
version = "0.1.7"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "f40ca3c46823713e0d4209592e8d6e826aa57e928f09752619fc696c499637f6"
dependencies = [
 "lazy_static",
]

[[package]]
name = "signal-hook-registry"
version = "1.4.9"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "e8688983a5d291cd2220e0f2823aa7b29a2c221ae7066b5815408ea3a3808a34"
dependencies = [
 "errno",
 "libc",
]

[[package]]
name = "signature"
version = "2.2.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "77549399552de45a898a580c1b41d445bf730df867cc44e6c0233bbc4b8329de"
dependencies = [
 "rand_core",
]

[[package]]
name = "slab"
version = "0.4.12"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "0c790de23124f9ab44544d7ac05d60440adc586479ce501c1d6d7da3cd8c9cf5"

[[package]]
name = "smallvec"
version = "1.16.7"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "a45c9b37f353e2af7d6d19bee9af91fb0c46dec0cdf92fa014e882ee916cb56b"

[[package]]
name = "socket2"
version = "0.5.10"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "e22376abed350d73dd1cd119b57ffccad95b4e585a7cda43e286245ce23c0678"
dependencies = [
 "libc",
 "windows-sys 0.52.0",
]

[[package]]
name = "socket2"
version = "0.6.7"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "6c82ecb6d3ec0fdcb95f7888314ae961077031c05fb6977ed0f27dab5433f17b"
dependencies = [
 "libc",
 "windows-sys 0.61.2",
]

[[package]]
name = "spki"
version = "0.7.3"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "d91ed6c858b01f942cd56b37a94b3e0a1798290327d1236e4d9cf4eaca44d29d"
dependencies = [
 "base64ct",
 "der",
]

[[package]]
name = "subtle"
version = "2.6.1"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "13c2bddecc57b384dee18652358fb23172facb8a2c51ccc10d74c157bdea3292"

[[package]]
name = "syn"
version = "2.0.119"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "872831b642d1a07999a962a351ed35b955ea2cfc8f3862091e2a240a84f17297"
dependencies = [
 "proc-macro2",
 "quote",
 "unicode-ident",
]

[[package]]
name = "syn"
version = "3.0.10"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "4ae9ccbea3a7b0b09443036490c8f34a8b1b760fd345e5c0dae0aac718faea79"
dependencies = [
 "proc-macro2",
 "quote",
 "unicode-ident",
]

[[package]]
name = "sync_wrapper"
version = "1.0.3"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "38e2e59f9899319b8392d162b49e5c1aa92bea310f46378de43eba6e47f5aebb"

[[package]]
name = "tempfile"
version = "3.27.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "32497e9a4c7b38532efcdebeef879707aa9f794296a4f0244f6f69e9bc8574bd"
dependencies = [
 "fastrand",
 "getrandom 0.4.4",
 "once_cell",
 "rustix",
 "windows-sys 0.61.2",
]

[[package]]
name = "thread_local"
version = "1.1.10"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "1ad99c4c6d32803332c548b1af0540b357b3f5fc0be8f6c6bfe8b2e6ae784070"
dependencies = [
 "cfg-if",
]

[[package]]
name = "tokio"
version = "1.55.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "ecb21a858e7bdbe77dd1bc4a733743458aa1264d26f127ee7de297c57de2af1e"
dependencies = [
 "bytes",
 "libc",
 "mio",
 "pin-project-lite",
 "signal-hook-registry",
 "socket2 0.6.7",
 "tokio-macros",
 "windows-link 0.101.0",
]

[[package]]
name = "tokio-macros"
version = "2.7.2"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "78773a2a397f451582ce068015985c33193cf6dea8b74d2a639fe457b2f07b0e"
dependencies = [
 "proc-macro2",
 "quote",
 "syn 3.0.10",
]

[[package]]
name = "tokio-stream"
version = "0.1.19"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "a3d06f0b082ba57c26b79407372e57cf2a1e28124f78e9479fe80322cf53420b"
dependencies = [
 "futures-core",
 "pin-project-lite",
 "tokio",
]

[[package]]
name = "tokio-util"
version = "0.7.20"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "e464cf451ba96ebfc6f9b6542f17ee8b8956e33f1e40d9690624e59d7a7f8a4b"
dependencies = [
 "bytes",
 "futures-core",
 "futures-sink",
 "libc",
 "pin-project-lite",
 "tokio",
]

[[package]]
name = "tonic"
version = "0.12.3"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "877c5b330756d856ffcc4553ab34a5684481ade925ecc54bcd1bf02b1d0d4d52"
dependencies = [
 "async-stream",
 "async-trait",
 "axum",
 "base64",
 "bytes",
 "h2",
 "http",
 "http-body",
 "http-body-util",
 "hyper",
 "hyper-timeout",
 "hyper-util",
 "percent-encoding",
 "pin-project",
 "prost",
 "socket2 0.5.10",
 "tokio",
 "tokio-stream",
 "tower 0.4.13",
 "tower-layer",
 "tower-service",
 "tracing",
]

[[package]]
name = "tonic-build"
version = "0.12.3"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "9557ce109ea773b399c9b9e5dca39294110b74f1f342cb347a80d1fce8c26a11"
dependencies = [
 "prettyplease",
 "proc-macro2",
 "prost-build",
 "prost-types",
 "quote",
 "syn 2.0.119",
]

[[package]]
name = "tonic-health"
version = "0.12.3"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "1eaf34ddb812120f5c601162d5429933c9b527d901ab0e7f930d3147e33a09b2"
dependencies = [
 "async-stream",
 "prost",
 "tokio",
 "tokio-stream",
 "tonic",
]

[[package]]
name = "tower"
version = "0.4.13"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "b8fa9be0de6cf49e536ce1851f987bd21a43b771b09473c3549a6c853db37c1c"
dependencies = [
 "futures-core",
 "futures-util",
 "indexmap 1.9.3",
 "pin-project",
 "pin-project-lite",
 "rand",
 "slab",
 "tokio",
 "tokio-util",
 "tower-layer",
 "tower-service",
 "tracing",
]

[[package]]
name = "tower"
version = "0.5.3"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "ebe5ef63511595f1344e2d5cfa636d973292adc0eec1f0ad45fae9f0851ab1d4"
dependencies = [
 "futures-core",
 "futures-util",
 "pin-project-lite",
 "sync_wrapper",
 "tower-layer",
 "tower-service",
]

[[package]]
name = "tower-layer"
version = "0.3.3"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "121c2a6cda46980bb0fcd1647ffaf6cd3fc79a013de288782836f6df9c48780e"

[[package]]
name = "tower-service"
version = "0.3.3"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "8df9b6e13f2d32c91b9bd719c00d1958837bc7dec474d94952798cc8e69eeec3"

[[package]]
name = "tracing"
version = "0.1.45"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "9261c4c33832b1ab2d4467efefbcb48b616461db0bc85dbbb398ef8058d71e77"
dependencies = [
 "pin-project-lite",
 "tracing-attributes",
 "tracing-core",
]

[[package]]
name = "tracing-attributes"
version = "0.1.32"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "a1bf18edb3c3149ac77584ae2b04ad490ff938f9acf35a61296cf105509fef64"
dependencies = [
 "proc-macro2",
 "quote",
 "syn 3.0.10",
]

[[package]]
name = "tracing-core"
version = "0.1.37"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "35ce68ad442924d0ecb5b35745e9f6c4acff2825ebb76cfccafacef9eed5315f"
dependencies = [
 "valuable",
]

[[package]]
name = "tracing-log"
version = "0.2.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "ee855f1f400bd0e5c02d150ae5de3840039a3f54b025156404e34c23c03f47c3"
dependencies = [
 "log",
 "once_cell",
 "tracing-core",
]

[[package]]
name = "tracing-subscriber"
version = "0.3.24"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "9e98ad6ef3fc67ef03a0d0907ced80cb96de58862a9bcca4cb7b97405178c213"
dependencies = [
 "matchers",
 "nu-ansi-term",
 "once_cell",
 "regex-automata",
 "sharded-slab",
 "smallvec",
 "thread_local",
 "tracing",
 "tracing-core",
 "tracing-log",
]

[[package]]
name = "try-lock"
version = "0.2.5"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "e421abadd41a4225275504ea4d6566923418b7f05506fbc9c0fe86ba7396114b"

[[package]]
name = "typenum"
version = "1.20.1"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "b6f5e870be6c3b371b77fe0ee0bafb859fa4964b4404c27de1d380043c4dda20"

[[package]]
name = "unicode-ident"
version = "1.0.27"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "a2c754d6c33795a1c324727428e5a7dedb5b06195f9890bdbcba760d3e246563"

[[package]]
name = "uuid"
version = "1.30.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "22fba122fa19a06b197404c06a270ca3f71336b6be37e3caacbb1f8060bd844b"
dependencies = [
 "getrandom 0.4.4",
 "js-sys",
 "wasm-bindgen",
]

[[package]]
name = "valuable"
version = "0.1.1"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "ba73ea9cf16a25df0c8caa16c51acb937d5712a8429db78a3ee29d5dcacd3a65"

[[package]]
name = "version_check"
version = "0.9.5"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "0b928f33d975fc6ad9f86c8f283853ad26bdd5b10b7f1542aa2fa15e2289105a"

[[package]]
name = "want"
version = "0.3.2"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "ec4cdd0dd910afe868b7ef477227d8d538b46b3075031afee8a9f2acb0a2ed0b"
dependencies = [
 "try-lock",
]

[[package]]
name = "wasi"
version = "0.11.1+wasi-snapshot-preview1"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "ccf3ec651a847eb01de73ccad15eb7d99f80485de043efb2f370cd654f4ea44b"

[[package]]
name = "wasm-bindgen"
version = "0.2.130"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "a0181c14ddd6c7b8b0b0132a5f1ea2f32be0d893cd3ea97b6e3b28886b8a3d1c"
dependencies = [
 "cfg-if",
 "rustversion",
 "wasm-bindgen-macro",
 "wasm-bindgen-shared",
]

[[package]]
name = "wasm-bindgen-macro"
version = "0.2.130"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "6e931a02a39abdbf66966fc35902b5ed58344750a70885bed4ebb3d8eaf28ed9"
dependencies = [
 "quote",
 "wasm-bindgen-macro-support",
]

[[package]]
name = "wasm-bindgen-macro-support"
version = "0.2.130"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "2ca4b54280e455bd831e33a6b8e734baf432fe63fbc35c42ac14ce67a043a53a"
dependencies = [
 "bumpalo",
 "proc-macro2",
 "quote",
 "syn 3.0.10",
 "wasm-bindgen-shared",
]

[[package]]
name = "wasm-bindgen-shared"
version = "0.2.130"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "3b1f9c3798725016c6ee5f2f57869ec0831e8bbc0ab0310a86e787e97f41389e"
dependencies = [
 "unicode-ident",
]

[[package]]
name = "windows-link"
version = "0.2.1"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "f0805222e57f7521d6a62e36fa9163bc891acd422f971defe97d64e70d0a4fe5"

[[package]]
name = "windows-link"
version = "0.101.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "f4e57b2aae53a240c62b65069a63eaf8d5fa747f5d0d8e670c5210a98847bce4"

[[package]]
name = "windows-sys"
version = "0.52.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "282be5f36a8ce781fad8c8ae18fa3f9beff57ec1b52cb3de0789201425d9a33d"
dependencies = [
 "windows-targets",
]

[[package]]
name = "windows-sys"
version = "0.61.2"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "ae137229bcbd6cdf0f7b80a31df61766145077ddf49416a728b02cb3921ff3fc"
dependencies = [
 "windows-link 0.2.1",
]

[[package]]
name = "windows-sys"
version = "0.101.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "eed2df9f5f458664c87437f6758f0d93085b06433bf66b2b84c23c19f3d2012c"
dependencies = [
 "windows-link 0.101.0",
]

[[package]]
name = "windows-targets"
version = "0.52.6"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "9b724f72796e036ab90c1021d4780d4d3d648aca59e491e6b98e725b84e99973"
dependencies = [
 "windows_aarch64_gnullvm",
 "windows_aarch64_msvc",
 "windows_i686_gnu",
 "windows_i686_gnullvm",
 "windows_i686_msvc",
 "windows_x86_64_gnu",
 "windows_x86_64_gnullvm",
 "windows_x86_64_msvc",
]

[[package]]
name = "windows_aarch64_gnullvm"
version = "0.52.6"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "32a4622180e7a0ec044bb555404c800bc9fd9ec262ec147edd5989ccd0c02cd3"

[[package]]
name = "windows_aarch64_msvc"
version = "0.52.6"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "09ec2a7bb152e2252b53fa7803150007879548bc709c039df7627cabbd05d469"

[[package]]
name = "windows_i686_gnu"
version = "0.52.6"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "8e9b5ad5ab802e97eb8e295ac6720e509ee4c243f69d781394014ebfe8bbfa0b"

[[package]]
name = "windows_i686_gnullvm"
version = "0.52.6"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "0eee52d38c090b3caa76c563b86c3a4bd71ef1a819287c19d586d7334ae8ed66"

[[package]]
name = "windows_i686_msvc"
version = "0.52.6"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "240948bc05c5e7c6dabba28bf89d89ffce3e303022809e73deaefe4f6ec56c66"

[[package]]
name = "windows_x86_64_gnu"
version = "0.52.6"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "147a5c80aabfbf0c7d901cb5895d1de30ef2907eb21fbbab29ca94c5b08b1a78"

[[package]]
name = "windows_x86_64_gnullvm"
version = "0.52.6"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "24d5b23dc417412679681396f2b49f3de8c1473deb516bd34410872eff51ed0d"

[[package]]
name = "windows_x86_64_msvc"
version = "0.52.6"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "589f6da84c646204747d1270a2a5661ea66ed1cced2631d546fdfb155959f9ec"

[[package]]
name = "zerocopy"
version = "0.8.66"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "cba8a86aee14fc8cc6c208af60854b3d4ab7185a9a369a12c648faa2716ff42a"
dependencies = [
 "zerocopy-derive",
]

[[package]]
name = "zerocopy-derive"
version = "0.8.66"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "f89bca3b96ceb3cfcb4572790402f977442270d252b9a8504ebc258760c55f94"
dependencies = [
 "proc-macro2",
 "quote",
 "syn 2.0.119",
]

[[package]]
name = "zeroize"
version = "1.9.2"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "85ccff8a4805aba1eaa4cd4afcd49f7557dd2cf5fd79ffc37f8959466effc5aa"

[[package]]
name = "zmij"
version = "1.0.23"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "29666d0abbfad1e3dc4dcf6144730dd3a3ab225bbbdac83319345b1b44ccfc1b"
''',
    'chronos-sidecar/Cargo.toml': r'''# Copyright © 2026 Devin B. Royal. All Rights Reserved.
[package]
name = "chronos-sidecar"
version = "1.0.0"
edition = "2021"
description = "ChronosMesh Sovereign Proof-of-Execution Mesh — Ed25519 receipt-sealing sidecar (UDS gRPC)"
license-file = "../LICENSE"

[dependencies]
tokio = { version = "1", features = ["macros", "rt-multi-thread", "sync", "net", "signal", "time"] }
tokio-stream = { version = "0.1", features = ["net"] }
tonic = "0.12"
tonic-health = "0.12"
prost = "0.13"
prost-types = "0.13"
sha2 = "0.10"
ed25519-dalek = { version = "2", features = ["rand_core"] }
rand = "0.8"
uuid = { version = "1", features = ["v7"] }
parking_lot = "0.12"
serde = { version = "1", features = ["derive"] }
serde_json = "1"
tracing = "0.1"
tracing-subscriber = { version = "0.3", features = ["env-filter"] }

[build-dependencies]
tonic-build = "0.12"

[profile.release]
lto = true
codegen-units = 1
strip = true
# Copyright © 2026 Devin B. Royal. All Rights Reserved.
''',
    'chronos-sidecar/build.rs': r'''/* * Copyright © 2026 Devin B. Royal. * All Rights Reserved. */
fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-changed=../proto/chronos_mesh.proto");
    tonic_build::configure()
        .build_client(false)
        .compile_protos(&["../proto/chronos_mesh.proto"], &["../proto"])?;
    Ok(())
}
/* * Copyright © 2026 Devin B. Royal. * All Rights Reserved. */
''',
    'chronos-sidecar/src/main.rs': '/* * Copyright © 2026 Devin B. Royal. * All Rights Reserved. */\n//! ChronosMesh sidecar: seals executions into Ed25519-signed, hash-chained\n//! receipts over a Unix Domain Socket (no TCP exposure by default).\n//!\n//! Environment:\n//!   CHRONOS_UDS_PATH              socket path (default /tmp/chronos_sidecar.sock)\n//!   CHRONOS_SIGNER_KEY_ID         key id stamped on receipts (default sidecar-ed25519-v1)\n//!   CHRONOS_SIGNING_KEY_SEED_HEX  64-hex-char Ed25519 seed (use a secret manager)\n//!   CHRONOS_SIGNING_KEY_SEED_FILE file containing that hex seed (preferred)\n//!   CHRONOS_PUBLIC_KEY_PATH       write the hex public key here for the verifier\n//!   CHRONOS_STATE_PATH            persist chain heads + idempotency cache (JSON, fsync)\n//!   CHRONOS_TCP_ADDR              optional plaintext TCP gRPC (dev only; no TLS)\n//!   RUST_LOG                      tracing filter (default info)\n//!\n//! Without a configured seed the key is ephemeral: receipts sealed before a\n//! restart cannot be verified afterward. That mode logs a loud warning and\n//! exists only for local evaluation. Production keys belong in a KMS/HSM or\n//! enclave-sealed seed — see docs/SECURITY.md.\n\nuse std::collections::{HashMap, VecDeque};\nuse std::path::PathBuf;\nuse std::sync::Arc;\nuse std::time::{SystemTime, UNIX_EPOCH};\n\nuse ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};\nuse parking_lot::Mutex;\nuse prost_types::Timestamp;\nuse rand::rngs::OsRng;\nuse serde::{Deserialize, Serialize};\nuse sha2::{Digest, Sha256};\nuse tokio::net::UnixListener;\nuse tokio_stream::wrappers::UnixListenerStream;\nuse tonic::{transport::Server, Request, Response, Status, Streaming};\nuse uuid::Uuid;\n\npub mod chronos_mesh {\n    tonic::include_proto!("chronos.mesh.v1");\n}\n\nuse chronos_mesh::attestation_service_server::{AttestationService, AttestationServiceServer};\nuse chronos_mesh::{ExecutionReceipt, ExecutionRequest, StreamAck, VerifyRequest, VerifyResponse};\n\nconst RECEIPT_DOMAIN: &[u8] = b"chronosmesh.receipt.v1\\0";\nconst SIGNATURE_DOMAIN: &[u8] = b"chronosmesh.signature.v1\\0";\nconst METADATA_DOMAIN: &[u8] = b"chronosmesh.metadata.v1\\0";\nconst MAX_ID_LEN: usize = 128;\nconst MAX_METADATA_ENTRIES: usize = 32;\nconst MAX_METADATA_VALUE_LEN: usize = 256;\nconst MAX_IDEMPOTENCY_ENTRIES: usize = 10_000;\nconst BACKPRESSURE_STREAM_LEN: u64 = 10_000;\n\n// --- canonical hashing (byte-identical to Go verifier + Python SDK) ----------\n\nfn write_lp(hasher: &mut Sha256, value: &str) {\n    hasher.update((value.len() as u32).to_be_bytes());\n    hasher.update(value.as_bytes());\n}\n\npub fn metadata_hash(metadata: &HashMap<String, String>) -> [u8; 32] {\n    let mut keys: Vec<&String> = metadata.keys().collect();\n    keys.sort();\n    let mut hasher = Sha256::new();\n    hasher.update(METADATA_DOMAIN);\n    for key in keys {\n        write_lp(&mut hasher, key);\n        write_lp(&mut hasher, &metadata[key]);\n    }\n    hasher.finalize().into()\n}\n\n#[allow(clippy::too_many_arguments)]\npub fn compute_receipt_hash(\n    tenant_id: &str,\n    workflow_id: &str,\n    receipt_id: &str,\n    signer_key_id: &str,\n    sequence_num: u64,\n    prev_hash: &[u8],\n    input_hash: &[u8],\n    output_hash: &[u8],\n    meta_hash: &[u8],\n    seconds: i64,\n    nanos: i32,\n) -> [u8; 32] {\n    let mut hasher = Sha256::new();\n    hasher.update(RECEIPT_DOMAIN);\n    write_lp(&mut hasher, tenant_id);\n    write_lp(&mut hasher, workflow_id);\n    write_lp(&mut hasher, receipt_id);\n    write_lp(&mut hasher, signer_key_id);\n    hasher.update(sequence_num.to_be_bytes());\n    hasher.update(prev_hash);\n    hasher.update(input_hash);\n    hasher.update(output_hash);\n    hasher.update(meta_hash);\n    hasher.update(seconds.to_be_bytes());\n    hasher.update(nanos.to_be_bytes());\n    hasher.finalize().into()\n}\n\npub fn signature_message(current_hash: &[u8]) -> Vec<u8> {\n    let mut msg = Vec::with_capacity(SIGNATURE_DOMAIN.len() + current_hash.len());\n    msg.extend_from_slice(SIGNATURE_DOMAIN);\n    msg.extend_from_slice(current_hash);\n    msg\n}\n\n// --- small hex helpers (no extra dependency) ----------------------------------\n\nfn to_hex(bytes: &[u8]) -> String {\n    bytes.iter().map(|b| format!("{b:02x}")).collect()\n}\n\nfn from_hex(s: &str) -> Result<Vec<u8>, String> {\n    let s = s.trim();\n    if s.len() % 2 != 0 {\n        return Err("odd-length hex string".into());\n    }\n    (0..s.len())\n        .step_by(2)\n        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|e| e.to_string()))\n        .collect()\n}\n\n// --- persistent state ----------------------------------------------------------\n\n#[derive(Clone, Default, Serialize, Deserialize)]\nstruct WorkflowState {\n    sequence_num: u64,\n    last_hash: Vec<u8>,\n}\n\n/// Serde mirror of ExecutionReceipt for the idempotency cache on disk.\n#[derive(Clone, Serialize, Deserialize)]\nstruct StoredReceipt {\n    receipt_id: String,\n    tenant_id: String,\n    workflow_id: String,\n    sequence_num: u64,\n    prev_receipt_hash: Vec<u8>,\n    current_hash: Vec<u8>,\n    attested_seconds: i64,\n    attested_nanos: i32,\n    signer_key_id: String,\n    ed25519_signature: Vec<u8>,\n    input_payload_hash: Vec<u8>,\n    output_payload_hash: Vec<u8>,\n    metadata_hash: Vec<u8>,\n    idempotency_key: String,\n}\n\nimpl From<&ExecutionReceipt> for StoredReceipt {\n    fn from(r: &ExecutionReceipt) -> Self {\n        let ts = r.attested_at.clone().unwrap_or_default();\n        Self {\n            receipt_id: r.receipt_id.clone(),\n            tenant_id: r.tenant_id.clone(),\n            workflow_id: r.workflow_id.clone(),\n            sequence_num: r.sequence_num,\n            prev_receipt_hash: r.prev_receipt_hash.clone(),\n            current_hash: r.current_hash.clone(),\n            attested_seconds: ts.seconds,\n            attested_nanos: ts.nanos,\n            signer_key_id: r.signer_key_id.clone(),\n            ed25519_signature: r.ed25519_signature.clone(),\n            input_payload_hash: r.input_payload_hash.clone(),\n            output_payload_hash: r.output_payload_hash.clone(),\n            metadata_hash: r.metadata_hash.clone(),\n            idempotency_key: r.idempotency_key.clone(),\n        }\n    }\n}\n\nimpl From<&StoredReceipt> for ExecutionReceipt {\n    fn from(r: &StoredReceipt) -> Self {\n        Self {\n            receipt_id: r.receipt_id.clone(),\n            tenant_id: r.tenant_id.clone(),\n            workflow_id: r.workflow_id.clone(),\n            sequence_num: r.sequence_num,\n            prev_receipt_hash: r.prev_receipt_hash.clone(),\n            current_hash: r.current_hash.clone(),\n            attested_at: Some(Timestamp {\n                seconds: r.attested_seconds,\n                nanos: r.attested_nanos,\n            }),\n            signer_key_id: r.signer_key_id.clone(),\n            ed25519_signature: r.ed25519_signature.clone(),\n            input_payload_hash: r.input_payload_hash.clone(),\n            output_payload_hash: r.output_payload_hash.clone(),\n            metadata_hash: r.metadata_hash.clone(),\n            idempotency_key: r.idempotency_key.clone(),\n        }\n    }\n}\n\n#[derive(Default, Serialize, Deserialize)]\nstruct PersistedState {\n    workflows: HashMap<String, WorkflowState>,\n    idempotency: HashMap<String, StoredReceipt>,\n    idempotency_order: VecDeque<String>,\n}\n\nstruct Inner {\n    workflows: HashMap<String, WorkflowState>,\n    idempotency: HashMap<String, StoredReceipt>,\n    idempotency_order: VecDeque<String>,\n}\n\npub struct ChronosSidecar {\n    signer_key_id: String,\n    signing_key: SigningKey,\n    inner: Arc<Mutex<Inner>>,\n    state_path: Option<PathBuf>,\n}\n\nimpl ChronosSidecar {\n    pub fn new(signer_key_id: String, signing_key: SigningKey, state_path: Option<PathBuf>) -> Self {\n        let mut inner = Inner {\n            workflows: HashMap::new(),\n            idempotency: HashMap::new(),\n            idempotency_order: VecDeque::new(),\n        };\n        if let Some(path) = &state_path {\n            match std::fs::read(path) {\n                Ok(body) => match serde_json::from_slice::<PersistedState>(&body) {\n                    Ok(state) => {\n                        tracing::info!(\n                            workflows = state.workflows.len(),\n                            idempotency_entries = state.idempotency.len(),\n                            "restored sidecar state from {}",\n                            path.display()\n                        );\n                        inner.workflows = state.workflows;\n                        inner.idempotency = state.idempotency;\n                        inner.idempotency_order = state.idempotency_order;\n                    }\n                    Err(e) => {\n                        // Refusing to start beats silently forking every chain.\n                        panic!("corrupt sidecar state {}: {e}", path.display());\n                    }\n                },\n                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {\n                    tracing::info!("no prior sidecar state at {}; starting fresh", path.display());\n                }\n                Err(e) => panic!("cannot read sidecar state {}: {e}", path.display()),\n            }\n        }\n        Self {\n            signer_key_id,\n            signing_key,\n            inner: Arc::new(Mutex::new(inner)),\n            state_path,\n        }\n    }\n\n    pub fn verifying_key(&self) -> VerifyingKey {\n        self.signing_key.verifying_key()\n    }\n\n    /// Atomic persist: write temp file in the same directory, fsync, rename.\n    fn persist_locked(&self, inner: &Inner) -> Result<(), Status> {\n        let Some(path) = &self.state_path else {\n            return Ok(());\n        };\n        let state = PersistedState {\n            workflows: inner.workflows.clone(),\n            idempotency: inner.idempotency.clone(),\n            idempotency_order: inner.idempotency_order.clone(),\n        };\n        let body = serde_json::to_vec(&state)\n            .map_err(|e| Status::internal(format!("serialize state: {e}")))?;\n        let tmp = path.with_extension("tmp");\n        std::fs::write(&tmp, &body)\n            .map_err(|e| Status::internal(format!("write state: {e}")))?;\n        let file = std::fs::File::open(&tmp)\n            .map_err(|e| Status::internal(format!("open state tmp: {e}")))?;\n        file.sync_all()\n            .map_err(|e| Status::internal(format!("fsync state: {e}")))?;\n        drop(file);\n        std::fs::rename(&tmp, path)\n            .map_err(|e| Status::internal(format!("rename state: {e}")))?;\n        Ok(())\n    }\n\n    fn verify_own_receipt(&self, r: &ExecutionReceipt) -> Result<(), String> {\n        if r.signer_key_id != self.signer_key_id {\n            return Err(format!("unknown signer_key_id {}", r.signer_key_id));\n        }\n        let ts = r.attested_at.as_ref().ok_or("missing attested_at")?;\n        let recomputed = compute_receipt_hash(\n            &r.tenant_id,\n            &r.workflow_id,\n            &r.receipt_id,\n            &r.signer_key_id,\n            r.sequence_num,\n            &r.prev_receipt_hash,\n            &r.input_payload_hash,\n            &r.output_payload_hash,\n            &r.metadata_hash,\n            ts.seconds,\n            ts.nanos,\n        );\n        if recomputed.as_slice() != r.current_hash.as_slice() {\n            return Err("current_hash does not recompute".into());\n        }\n        let sig_bytes: [u8; 64] = r\n            .ed25519_signature\n            .as_slice()\n            .try_into()\n            .map_err(|_| "ed25519_signature must be 64 bytes".to_string())?;\n        let signature = Signature::from_bytes(&sig_bytes);\n        self.verifying_key()\n            .verify(&signature_message(&r.current_hash), &signature)\n            .map_err(|_| "bad ed25519 signature".to_string())\n    }\n}\n\nfn validate_id(name: &str, value: &str) -> Result<(), Status> {\n    if value.trim().is_empty() || value.len() > MAX_ID_LEN {\n        return Err(Status::invalid_argument(format!(\n            "{name} must be 1..={MAX_ID_LEN} chars"\n        )));\n    }\n    Ok(())\n}\n\nfn validate_hash(name: &str, value: &[u8]) -> Result<(), Status> {\n    if value.len() != 32 {\n        return Err(Status::invalid_argument(format!(\n            "{name} must be exactly 32 bytes, got {}",\n            value.len()\n        )));\n    }\n    Ok(())\n}\n\n#[tonic::async_trait]\nimpl AttestationService for ChronosSidecar {\n    async fn seal_execution(\n        &self,\n        request: Request<ExecutionRequest>,\n    ) -> Result<Response<ExecutionReceipt>, Status> {\n        let req = request.into_inner();\n        validate_id("tenant_id", &req.tenant_id)?;\n        validate_id("workflow_id", &req.workflow_id)?;\n        validate_hash("input_payload_hash", &req.input_payload_hash)?;\n        validate_hash("output_payload_hash", &req.output_payload_hash)?;\n        if !req.prev_receipt_hash.is_empty() {\n            validate_hash("prev_receipt_hash", &req.prev_receipt_hash)?;\n        }\n        if req.metadata.len() > MAX_METADATA_ENTRIES {\n            return Err(Status::invalid_argument(format!(\n                "metadata exceeds {MAX_METADATA_ENTRIES} entries"\n            )));\n        }\n        for (k, v) in &req.metadata {\n            if k.len() > MAX_METADATA_VALUE_LEN || v.len() > MAX_METADATA_VALUE_LEN {\n                return Err(Status::invalid_argument("metadata key/value too long"));\n            }\n        }\n        if req.idempotency_key.len() > MAX_ID_LEN {\n            return Err(Status::invalid_argument("idempotency_key too long"));\n        }\n\n        let workflow_key = format!("{}\\0{}", req.tenant_id, req.workflow_id);\n        let idem_key = if req.idempotency_key.is_empty() {\n            None\n        } else {\n            Some(format!("{}\\0{}", req.tenant_id, req.idempotency_key))\n        };\n\n        let mut inner = self.inner.lock();\n\n        // Idempotent retry: return the original receipt, seal nothing new.\n        if let Some(key) = &idem_key {\n            if let Some(stored) = inner.idempotency.get(key) {\n                return Ok(Response::new(ExecutionReceipt::from(stored)));\n            }\n        }\n\n        let state = inner.workflows.entry(workflow_key.clone()).or_insert(WorkflowState {\n            sequence_num: 0,\n            last_hash: vec![0u8; 32],\n        });\n        // The sidecar chain head is authoritative. A client asserting a\n        // different prev hash is stale or forking: reject, never rebase.\n        if !req.prev_receipt_hash.is_empty() && req.prev_receipt_hash != state.last_hash {\n            return Err(Status::failed_precondition(\n                "prev_receipt_hash does not match chain head (stale head or fork attempt)",\n            ));\n        }\n        let sequence_num = state.sequence_num + 1;\n        let prev_hash = state.last_hash.clone();\n\n        let now = SystemTime::now()\n            .duration_since(UNIX_EPOCH)\n            .map_err(|e| Status::internal(format!("system clock before epoch: {e}")))?;\n        let seconds = now.as_secs() as i64;\n        let nanos = now.subsec_nanos() as i32;\n        let receipt_id = Uuid::now_v7().to_string();\n        let meta_hash = metadata_hash(&req.metadata);\n        let current_hash = compute_receipt_hash(\n            &req.tenant_id,\n            &req.workflow_id,\n            &receipt_id,\n            &self.signer_key_id,\n            sequence_num,\n            &prev_hash,\n            &req.input_payload_hash,\n            &req.output_payload_hash,\n            &meta_hash,\n            seconds,\n            nanos,\n        );\n        let signature = self.signing_key.sign(&signature_message(&current_hash));\n\n        let receipt = ExecutionReceipt {\n            receipt_id,\n            tenant_id: req.tenant_id.clone(),\n            workflow_id: req.workflow_id.clone(),\n            sequence_num,\n            prev_receipt_hash: prev_hash,\n            current_hash: current_hash.to_vec(),\n            attested_at: Some(Timestamp { seconds, nanos }),\n            signer_key_id: self.signer_key_id.clone(),\n            ed25519_signature: signature.to_bytes().to_vec(),\n            input_payload_hash: req.input_payload_hash.clone(),\n            output_payload_hash: req.output_payload_hash.clone(),\n            metadata_hash: meta_hash.to_vec(),\n            idempotency_key: req.idempotency_key.clone(),\n        };\n\n        // Advance state, then persist before acknowledging: a crash after\n        // the reply must never resurrect an older chain head.\n        let state = inner.workflows.get_mut(&workflow_key).expect("workflow state exists");\n        state.sequence_num = sequence_num;\n        state.last_hash = current_hash.to_vec();\n        if let Some(key) = idem_key {\n            inner.idempotency.insert(key.clone(), StoredReceipt::from(&receipt));\n            inner.idempotency_order.push_back(key);\n            while inner.idempotency_order.len() > MAX_IDEMPOTENCY_ENTRIES {\n                if let Some(old) = inner.idempotency_order.pop_front() {\n                    inner.idempotency.remove(&old);\n                }\n            }\n        }\n        self.persist_locked(&inner)?;\n        Ok(Response::new(receipt))\n    }\n\n    async fn stream_receipts(\n        &self,\n        request: Request<Streaming<ExecutionReceipt>>,\n    ) -> Result<Response<StreamAck>, Status> {\n        let mut stream = request.into_inner();\n        let mut accepted: u64 = 0;\n        let mut rejected: u64 = 0;\n        while let Some(receipt) = stream.message().await? {\n            match self.verify_own_receipt(&receipt) {\n                Ok(()) => accepted += 1,\n                Err(reason) => {\n                    rejected += 1;\n                    tracing::warn!(receipt_id = %receipt.receipt_id, %reason, "rejected streamed receipt");\n                }\n            }\n        }\n        Ok(Response::new(StreamAck {\n            batch_id: Uuid::now_v7().to_string(),\n            accepted_count: accepted,\n            backpressure_signal: accepted + rejected > BACKPRESSURE_STREAM_LEN,\n            rejected_count: rejected,\n        }))\n    }\n\n    async fn verify_receipt(\n        &self,\n        request: Request<VerifyRequest>,\n    ) -> Result<Response<VerifyResponse>, Status> {\n        let req = request.into_inner();\n        let Some(receipt) = req.receipt else {\n            return Err(Status::invalid_argument("receipt is required"));\n        };\n        // Merkle inclusion proofs are served by the Go verifier\'s proof\n        // store; the sidecar attests to hash + signature validity.\n        let (is_valid, failure_reason) = match self.verify_own_receipt(&receipt) {\n            Ok(()) => (true, String::new()),\n            Err(reason) => (false, reason),\n        };\n        Ok(Response::new(VerifyResponse {\n            is_valid,\n            failure_reason,\n            merkle_root: Vec::new(),\n            merkle_path: Vec::new(),\n            receipt_id: receipt.receipt_id.clone(),\n            sequence_num: receipt.sequence_num,\n        }))\n    }\n}\n\nfn load_signing_key() -> SigningKey {\n    let seed_hex = std::env::var("CHRONOS_SIGNING_KEY_SEED_HEX").ok().filter(|v| !v.trim().is_empty());\n    let seed_file = std::env::var("CHRONOS_SIGNING_KEY_SEED_FILE").ok().filter(|v| !v.trim().is_empty());\n    let raw = match (seed_hex, seed_file) {\n        (Some(hex), _) => Some(hex),\n        (None, Some(path)) => Some(\n            std::fs::read_to_string(&path)\n                .unwrap_or_else(|e| panic!("cannot read CHRONOS_SIGNING_KEY_SEED_FILE {path}: {e}")),\n        ),\n        (None, None) => None,\n    };\n    match raw {\n        Some(hex) => {\n            let seed = from_hex(&hex).unwrap_or_else(|e| panic!("signing key seed is not valid hex: {e}"));\n            let seed: [u8; 32] = seed\n                .try_into()\n                .unwrap_or_else(|_| panic!("signing key seed must be exactly 32 bytes (64 hex chars)"));\n            SigningKey::from_bytes(&seed)\n        }\n        None => {\n            tracing::warn!(\n                "EPHEMERAL SIGNING KEY: no CHRONOS_SIGNING_KEY_SEED_HEX/FILE configured; \\\n                 receipts sealed now will not verify after a restart. Local evaluation only."\n            );\n            SigningKey::generate(&mut OsRng)\n        }\n    }\n}\n\n#[tokio::main]\nasync fn main() -> Result<(), Box<dyn std::error::Error>> {\n    tracing_subscriber::fmt()\n        .with_env_filter(\n            tracing_subscriber::EnvFilter::try_from_default_env()\n                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),\n        )\n        .init();\n\n    let signer_key_id = std::env::var("CHRONOS_SIGNER_KEY_ID")\n        .ok()\n        .filter(|v| !v.trim().is_empty())\n        .unwrap_or_else(|| "sidecar-ed25519-v1".to_string());\n    let state_path = std::env::var("CHRONOS_STATE_PATH")\n        .ok()\n        .filter(|v| !v.trim().is_empty())\n        .map(PathBuf::from);\n    if state_path.is_none() {\n        tracing::warn!("CHRONOS_STATE_PATH unset: chain heads are in-memory only; a restart forks every workflow");\n    }\n\n    let sidecar = ChronosSidecar::new(signer_key_id.clone(), load_signing_key(), state_path);\n    let public_hex = to_hex(sidecar.verifying_key().as_bytes());\n    tracing::info!(signer_key_id = %signer_key_id, public_key_hex = %public_hex, "chronosmesh sidecar identity");\n    if let Ok(path) = std::env::var("CHRONOS_PUBLIC_KEY_PATH") {\n        if !path.trim().is_empty() {\n            std::fs::write(&path, format!("{public_hex}\\n"))?;\n            tracing::info!("wrote public key to {path}");\n        }\n    }\n\n    let (mut health_reporter, health_service) = tonic_health::server::health_reporter();\n    health_reporter\n        .set_serving::<AttestationServiceServer<ChronosSidecar>>()\n        .await;\n\n    let service = AttestationServiceServer::new(sidecar);\n\n    if let Ok(addr) = std::env::var("CHRONOS_TCP_ADDR") {\n        if !addr.trim().is_empty() {\n            tracing::warn!(%addr, "CHRONOS_TCP_ADDR set: serving plaintext gRPC over TCP (no TLS) — development only");\n            let addr: std::net::SocketAddr = addr.parse()?;\n            Server::builder()\n                .add_service(health_service)\n                .add_service(service)\n                .serve_with_shutdown(addr, shutdown_signal())\n                .await?;\n            return Ok(());\n        }\n    }\n\n    let uds_path = std::env::var("CHRONOS_UDS_PATH")\n        .ok()\n        .filter(|v| !v.trim().is_empty())\n        .unwrap_or_else(|| "/tmp/chronos_sidecar.sock".to_string());\n    let path = PathBuf::from(&uds_path);\n    if let Some(parent) = path.parent() {\n        if !parent.as_os_str().is_empty() {\n            std::fs::create_dir_all(parent)?;\n        }\n    }\n    // Remove a stale socket from a previous run. If a live sidecar owned it,\n    // the bind below still succeeds only after unlink — operators must run\n    // exactly one sidecar per socket path (documented in OPERATIONS.md).\n    let _ = std::fs::remove_file(&path);\n    let listener = UnixListener::bind(&path)?;\n    #[cfg(unix)]\n    {\n        use std::os::unix::fs::PermissionsExt;\n        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o660))?;\n    }\n    tracing::info!(uds_path = %uds_path, "chronosmesh sidecar listening on Unix socket");\n\n    Server::builder()\n        .add_service(health_service)\n        .add_service(service)\n        .serve_with_incoming_shutdown(UnixListenerStream::new(listener), shutdown_signal())\n        .await?;\n    let _ = std::fs::remove_file(&path);\n    Ok(())\n}\n\nasync fn shutdown_signal() {\n    let ctrl_c = async {\n        let _ = tokio::signal::ctrl_c().await;\n    };\n    #[cfg(unix)]\n    let terminate = async {\n        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {\n            Ok(mut sig) => {\n                sig.recv().await;\n            }\n            Err(_) => std::future::pending::<()>().await,\n        }\n    };\n    #[cfg(not(unix))]\n    let terminate = std::future::pending::<()>();\n    tokio::select! {\n        _ = ctrl_c => {},\n        _ = terminate => {},\n    }\n    tracing::info!("shutdown signal received");\n}\n\n#[cfg(test)]\nmod tests {\n    use super::*;\n\n    #[test]\n    fn metadata_hash_is_order_independent_and_unambiguous() {\n        let mut a = HashMap::new();\n        a.insert("b".to_string(), "2".to_string());\n        a.insert("a".to_string(), "1".to_string());\n        let mut b = HashMap::new();\n        b.insert("a".to_string(), "1".to_string());\n        b.insert("b".to_string(), "2".to_string());\n        assert_eq!(metadata_hash(&a), metadata_hash(&b));\n\n        let mut c = HashMap::new();\n        c.insert("ab".to_string(), "c".to_string());\n        let mut d = HashMap::new();\n        d.insert("a".to_string(), "bc".to_string());\n        assert_ne!(metadata_hash(&c), metadata_hash(&d));\n    }\n\n    #[test]\n    fn receipt_hash_binds_identity_fields() {\n        let zero = [0u8; 32];\n        let base = compute_receipt_hash(\n            "tenant-a", "wf", "r1", "k1", 1, &zero, &zero, &zero, &zero, 100, 5,\n        );\n        let other_tenant = compute_receipt_hash(\n            "tenant-b", "wf", "r1", "k1", 1, &zero, &zero, &zero, &zero, 100, 5,\n        );\n        let other_seq = compute_receipt_hash(\n            "tenant-a", "wf", "r1", "k1", 2, &zero, &zero, &zero, &zero, 100, 5,\n        );\n        assert_ne!(base, other_tenant);\n        assert_ne!(base, other_seq);\n    }\n}\n/* * Copyright © 2026 Devin B. Royal. * All Rights Reserved. */\n',
    'compose.yaml': '# Copyright © 2026 Devin B. Royal. All Rights Reserved.\n# ChronosMesh core (sidecar + verifier) runs with NO broker:\n#   podman compose up --build          # or: docker compose up --build\n# Optional metering broker (pick one) + billing consumer:\n#   BILLING_BROKER_ENABLED=true KAFKA_BROKERS=redpanda:9092 \\\n#     podman compose --profile billing up --build\n#   podman compose --profile kafka up --build\nname: chronosmesh\n\nx-hardening: &hardening\n  read_only: true\n  cap_drop: [ALL]\n  security_opt: [no-new-privileges:true]\n  restart: unless-stopped\n\nservices:\n  sidecar:\n    <<: *hardening\n    build:\n      context: .\n      dockerfile: Dockerfile.sidecar\n    environment:\n      CHRONOS_UDS_PATH: /run/chronos/sidecar.sock\n      CHRONOS_STATE_PATH: /var/lib/chronos/state.json\n      CHRONOS_PUBLIC_KEY_PATH: /run/chronos/public_key.hex\n      # Provide a real seed via your secret manager; unset = ephemeral key\n      # (local evaluation only — receipts will not verify after restart).\n      CHRONOS_SIGNING_KEY_SEED_HEX: "${CHRONOS_SIGNING_KEY_SEED_HEX:-}"\n      CHRONOS_SIGNER_KEY_ID: "${CHRONOS_SIGNER_KEY_ID:-sidecar-ed25519-v1}"\n      RUST_LOG: "${RUST_LOG:-info}"\n    volumes:\n      - chronos_sock:/run/chronos\n      - chronos_state:/var/lib/chronos\n    tmpfs: [/tmp]\n\n  verifier:\n    <<: *hardening\n    build:\n      context: .\n      dockerfile: Dockerfile.verifier\n    environment:\n      CHRONOS_HTTP_ADDR: 0.0.0.0:8080\n      # Register sidecar keys as {"tenant:key-id":"<hex public key>"}.\n      # The sidecar logs its public key and writes /run/chronos/public_key.hex.\n      CHRONOS_PUBLIC_KEYS_JSON: "${CHRONOS_PUBLIC_KEYS_JSON:-}"\n      CHRONOS_API_TOKEN: "${CHRONOS_API_TOKEN:-}"\n      CHRONOS_ALLOW_MIDSTREAM_JOIN: "${CHRONOS_ALLOW_MIDSTREAM_JOIN:-false}"\n      BILLING_BROKER_ENABLED: "${BILLING_BROKER_ENABLED:-false}"\n      KAFKA_BROKERS: "${KAFKA_BROKERS:-}"\n      KAFKA_BILLING_TOPIC: "${KAFKA_BILLING_TOPIC:-chronos.billing.events}"\n    ports:\n      # Localhost only by default; put a TLS reverse proxy in front to expose.\n      - "127.0.0.1:${CHRONOS_HTTP_PORT:-8080}:8080"\n    volumes:\n      - chronos_sock:/run/chronos:ro\n    tmpfs: [/tmp]\n    depends_on: [sidecar]\n    healthcheck:\n      test: ["CMD", "/usr/local/bin/verifier", "--healthcheck"]\n      interval: 15s\n      timeout: 3s\n      retries: 3\n\n  redpanda:\n    image: docker.redpanda.com/redpandadata/redpanda:latest\n    profiles: ["redpanda", "billing"]\n    command:\n      - redpanda start\n      - --smp 1\n      - --overprovisioned\n      - --node-id 0\n      - --kafka-addr PLAINTEXT://0.0.0.0:9092,OUTSIDE://0.0.0.0:19092\n      - --advertise-kafka-addr PLAINTEXT://redpanda:9092,OUTSIDE://localhost:19092\n    ports:\n      - "127.0.0.1:19092:19092"\n    restart: unless-stopped\n\n  kafka:\n    image: apache/kafka:latest\n    profiles: ["kafka"]\n    environment:\n      KAFKA_NODE_ID: 1\n      KAFKA_PROCESS_ROLES: broker,controller\n      KAFKA_LISTENERS: PLAINTEXT://:9092,CONTROLLER://:9093\n      KAFKA_ADVERTISED_LISTENERS: PLAINTEXT://kafka:9092\n      KAFKA_CONTROLLER_LISTENER_NAMES: CONTROLLER\n      KAFKA_LISTENER_SECURITY_PROTOCOL_MAP: CONTROLLER:PLAINTEXT,PLAINTEXT:PLAINTEXT\n      KAFKA_CONTROLLER_QUORUM_VOTERS: 1@kafka:9093\n      KAFKA_OFFSETS_TOPIC_REPLICATION_FACTOR: 1\n      KAFKA_TRANSACTION_STATE_LOG_REPLICATION_FACTOR: 1\n      KAFKA_TRANSACTION_STATE_LOG_MIN_ISR: 1\n      KAFKA_AUTO_CREATE_TOPICS_ENABLE: "false"\n    ports:\n      - "127.0.0.1:9092:9092"\n    restart: unless-stopped\n\n  billing-consumer:\n    <<: *hardening\n    build:\n      context: ./billing-consumer\n      dockerfile: Dockerfile\n    profiles: ["billing"]\n    environment:\n      KAFKA_BROKERS: "${KAFKA_BROKERS:-redpanda:9092}"\n      KAFKA_TOPIC: "${KAFKA_BILLING_TOPIC:-chronos.billing.events}"\n      KAFKA_GROUP_ID: "chronos-billing-meter-v1"\n      BILLING_DRY_RUN: "${BILLING_DRY_RUN:-true}"\n    tmpfs: [/tmp]\n    depends_on: [redpanda]\n\nvolumes:\n  chronos_sock:\n  chronos_state:\n# Copyright © 2026 Devin B. Royal. All Rights Reserved.\n',
    'docs/API.md': r'''<!-- Copyright © 2026 Devin B. Royal. All Rights Reserved. -->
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
''',
    'docs/ARCHITECTURE.md': '<!-- Copyright © 2026 Devin B. Royal. All Rights Reserved. -->\n# ChronosMesh Architecture\n\n## Planes\n\n| Plane | Component | Responsibility |\n|---|---|---|\n| Data | Rust sidecar (`chronos-sidecar/`) | Seal executions next to the workload over UDS gRPC; own the hash chain and signing key |\n| Verification | Go verifier (`verifier/`) | Validate signatures/chains, guard replay/forks, anchor Merkle batches, export proofs, emit metering |\n| Metering | Billing consumer (`billing-consumer/`) | Optional Kafka/Redpanda aggregation per tenant, dry-run by default |\n| Counterparty | Python SDK (`sdk/python/`) | Offline receipt + proof verification with zero trust in any server |\n\nThe host service never blocks on persistence or billing: sealing is a local\nUDS call; verification, anchoring, and metering happen asynchronously.\n\n## Canonical receipt hashing (v1)\n\nAll three implementations (Rust, Go, Python) compute identically;\n`spec/test-vectors.json` pins the bytes.\n\n```\nmetadata_hash = SHA-256("chronosmesh.metadata.v1\\0"\n                        || lp(k1) || lp(v1) || lp(k2) || lp(v2) ...)   # sorted keys\ncurrent_hash  = SHA-256("chronosmesh.receipt.v1\\0"\n                        || lp(tenant_id) || lp(workflow_id)\n                        || lp(receipt_id) || lp(signer_key_id)\n                        || u64be(sequence_num)\n                        || prev_receipt_hash || input_payload_hash\n                        || output_payload_hash || metadata_hash\n                        || i64be(attested_at_seconds) || i32be(attested_at_nanos))\nsignature     = Ed25519("chronosmesh.signature.v1\\0" || current_hash)\nlp(x)         = u32be(len(x)) || x\n```\n\nDesign notes:\n\n- **Domain separation** (`receipt` / `signature` / `metadata` / payload\n  commitments) prevents cross-protocol hash reuse.\n- **Length-prefixing** removes field-boundary ambiguity that a separator\n  byte (the blueprint\'s `|`) cannot: a tenant id containing the separator\n  could otherwise shift field boundaries.\n- **Identity binding**: tenant/workflow/receipt/key/sequence inside the\n  hash means relabelling a receipt invalidates it — cross-tenant replay\n  fails recomputation, not just policy.\n- **Self-verifying receipts**: payload commitments and the metadata\n  commitment ride inside the receipt, so any holder can recompute\n  `current_hash` and check the signature offline.\n- **Genesis**: sequence starts at 1 with an all-zero `prev_receipt_hash`.\n  Sequences are strictly monotonic per tenant+workflow; gaps and forks are\n  rejected by the verifier and stale-head seals are rejected by the sidecar.\n\n## Merkle anchoring\n\n```\nleaf = SHA-256(0x00 || current_hash)\nnode = SHA-256(0x01 || left || right)     # odd trailing leaf duplicates\n```\n\nBatches anchor on demand (`POST /v1/batches/anchor`) up to 10,000 staged\nreceipts. Inclusion proofs are `{leaf_hash, merkle_root, siblings[],\ndirections[]}` and verify offline in any language. Anchoring emits one\nmetering event per tenant with idempotency key `batch_id:tenant_id`.\n\n## Idempotency and exactly-once metering\n\n- Seal: `tenant + idempotency_key` returns the original receipt on retry\n  (bounded cache, persisted with chain state).\n- Verify: duplicate `receipt_id` is rejected (`ErrDuplicateReceipt`).\n- Anchor: duplicate `batch_id` is rejected; a metering publish failure\n  returns the anchor with `billing_publish_error` instead of losing it,\n  and idempotency keys make republish safe.\n- Consume: the billing consumer deduplicates by idempotency key, so\n  at-least-once broker delivery cannot double-count usage.\n\n## State and persistence (current vs production)\n\n| State | This build | Production target |\n|---|---|---|\n| Sidecar chain heads + idempotency | Atomic JSON file + fsync (`CHRONOS_STATE_PATH`) | Same, or embedded KV; one sidecar per socket |\n| Signing key | Seed file/env; ephemeral only with loud warning | KMS/HSM or enclave-sealed seed |\n| Verifier keys/tracker/proofs | In-memory, bounded, concurrency-safe | PostgreSQL + Redis replay window |\n| Anchored batches | In-memory proof store (bounded eviction) | S3 Object Lock WORM, 3–7 yr retention |\n| Metering | Optional Kafka/Redpanda, dry-run consumer | Stripe metered billing / ERP webhook |\n\nInterfaces (`KeyRegistry`, `WorkflowTracker`, `BillingPublisher`,\n`ProofStore`) are the seams where those adapters plug in without touching\nverification logic.\n\n## Scaling shape\n\nSidecars scale with workloads (one per host/pod). Verifiers shard by\ntenant; the chain tracker is per tenant+workflow, so shards never contend\nacross tenants. Anchoring is O(batch) hashing with O(log n) proofs.\n<!-- Copyright © 2026 Devin B. Royal. All Rights Reserved. -->\n',
    'docs/OPERATIONS.md': r'''<!-- Copyright © 2026 Devin B. Royal. All Rights Reserved. -->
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
''',
    'docs/SECURITY.md': r'''<!-- Copyright © 2026 Devin B. Royal. All Rights Reserved. -->
# ChronosMesh Security

## What ChronosMesh proves — and what it does not

A verified receipt proves: *this sidecar key sealed this input/output
commitment pair, at this sequence position in this workflow chain, at the
attested time.* A Merkle proof additionally proves the receipt was in a
specific anchored batch. It does **not** prove the underlying computation
was correct, that the payload behind a commitment is truthful, or that the
sidecar host was uncompromised. Payload confidentiality comes from salted
commitments: keep salts inside the customer perimeter and reveal
payload+salt only to parties entitled to audit.

This is tamper-evidence, not "zero-knowledge proof" in the cryptographic
sense and not a compliance certification. SOC 2 / HIPAA / financial-audit
value comes from the evidence trail ChronosMesh produces, evaluated by
your auditors — never claim otherwise to a customer or regulator.

## Threat model highlights

| Threat | Mitigation in this build |
|---|---|
| Receipt tampering | Hash recomputation + Ed25519 signature; any field change fails |
| Cross-tenant / relabel replay | Tenant/workflow/receipt/key bound into the hash |
| Exact replay | Verifier receipt-id dedupe; seal idempotency keys |
| Chain fork / reordering / gaps | Strict sequence + prev-hash enforcement; sidecar stale-head rejection |
| Restart fork | Persisted chain heads (atomic + fsync); corrupt state refuses startup |
| Double billing | Billing idempotency keys + consumer dedupe; dry-run default |
| Payload disclosure | Salted SHA-256 commitments only; metadata is non-sensitive tags, committed by hash |
| API abuse | Bearer token (constant-time), 1 MiB bounded strict JSON, timeouts, localhost bind, non-root read-only containers |
| Key compromise | Key-id rotation: register the new key, old receipts still verify under the old id |

## Key management

- Generate the seed with a CSPRNG; store it in a secret manager and mount
  it as `CHRONOS_SIGNING_KEY_SEED_FILE` (preferred) — never commit it,
  never bake it into an image.
- Ephemeral mode (no seed configured) exists for local evaluation only and
  logs a warning: receipts will not verify after restart.
- Production target: KMS/HSM signing or an enclave-sealed seed, with the
  sidecar holding only a signing oracle handle.
- Register public keys in the verifier as
  `{"tenant:key-id": "<hex>"}` via `CHRONOS_PUBLIC_KEYS_FILE`. Rotate by
  adding the new key id, switching the sidecar, and retiring the old id
  only after its retention window closes.
- The Python SDK's pure-Python Ed25519 is correct (RFC 8032 vectors) but
  not constant-time: use it for verification and evaluation, not
  production signing.

## Honest limits (TECHNICAL_BETA)

- No independent security review or penetration test yet.
- Verifier state (keys, tracker, proofs) is in-memory: a verifier restart
  loses staged receipts and proof history until PostgreSQL/S3-WORM
  adapters land. Anchored roots already exported remain verifiable offline.
- UDS trust boundary: any local process that can write the socket
  (`0660`, group `chronos`) can seal receipts. Run one sidecar per trust
  domain; `CHRONOS_TCP_ADDR` plaintext mode is development-only.
- Timestamps are sidecar wall-clock. For non-repudiable time, anchor roots
  to an external timestamping service or transparency log.
- One sidecar per socket path: a second process unlinking the socket can
  hijack local sealing. Supervise it like any signing service.
<!-- Copyright © 2026 Devin B. Royal. All Rights Reserved. -->
''',
    'examples/demo.py': r'''#!/usr/bin/env python3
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
''',
    'proto/chronos_mesh.proto': r'''/* * Copyright © 2026 Devin B. Royal. * All Rights Reserved. */
// ChronosMesh — Sovereign Proof-of-Execution Mesh
// Canonical receipt hashing and signature rules: docs/ARCHITECTURE.md.
// Raw payloads never leave the customer perimeter: only salted SHA-256
// commitments (input_payload_hash / output_payload_hash) travel on the wire.
syntax = "proto3";

package chronos.mesh.v1;

import "google/protobuf/timestamp.proto";

option go_package = "chronosmesh/verifier/chronosmeshv1";

service AttestationService {
  // Local UDS call from host service to sidecar to seal an execution.
  rpc SealExecution(ExecutionRequest) returns (ExecutionReceipt);

  // Asynchronous stream of sealed receipts into a verification engine.
  rpc StreamReceipts(stream ExecutionReceipt) returns (StreamAck);

  // Third-party verification endpoint for B2B counterparties.
  rpc VerifyReceipt(VerifyRequest) returns (VerifyResponse);
}

message ExecutionRequest {
  string tenant_id = 1;
  string workflow_id = 2;            // Links multi-step AI agent chains.
  bytes prev_receipt_hash = 3;       // Optional client assertion of chain head;
                                     // the sidecar is authoritative and rejects
                                     // a mismatch (fork / stale-head guard).
  bytes input_payload_hash = 4;      // Salted SHA-256 of request, exactly 32 bytes.
  bytes output_payload_hash = 5;     // Salted SHA-256 of response, exactly 32 bytes.
  map<string, string> metadata = 6;  // Non-sensitive tags (model_id, tool_name).
                                     // Bound into the receipt via metadata_hash.
  string idempotency_key = 7;        // Optional; a retry with the same
                                     // tenant+key returns the original receipt
                                     // instead of sealing a duplicate.
}

message ExecutionReceipt {
  string receipt_id = 1;             // UUIDv7 (time-sortable).
  string tenant_id = 2;
  string workflow_id = 3;
  uint64 sequence_num = 4;           // Strictly monotonic per tenant+workflow, from 1.
  bytes prev_receipt_hash = 5;       // 32 bytes; all-zero for sequence 1 (genesis).
  bytes current_hash = 6;            // Canonical hash, see docs/ARCHITECTURE.md.
  google.protobuf.Timestamp attested_at = 7;
  string signer_key_id = 8;          // Key version for rotation.
  bytes ed25519_signature = 9;       // Ed25519 over the domain-separated current_hash.
  // Fields 10-13 make the receipt self-verifying. Without the payload
  // commitments and metadata commitment inside the receipt, no third party
  // could recompute current_hash — the original blueprint receipt could not
  // be independently verified at all.
  bytes input_payload_hash = 10;
  bytes output_payload_hash = 11;
  bytes metadata_hash = 12;
  string idempotency_key = 13;
}

message VerifyRequest {
  ExecutionReceipt receipt = 1;
  bool include_merkle_proof = 2;
}

message VerifyResponse {
  bool is_valid = 1;
  string failure_reason = 2;
  bytes merkle_root = 3;             // Root anchoring this receipt batch, if known.
  repeated bytes merkle_path = 4;    // Inclusion proof siblings, leaf to root.
  string receipt_id = 5;
  uint64 sequence_num = 6;
}

message StreamAck {
  string batch_id = 1;
  uint64 accepted_count = 2;
  bool backpressure_signal = 3;
  uint64 rejected_count = 4;
}
/* * Copyright © 2026 Devin B. Royal. * All Rights Reserved. */
''',
    'scripts/run-tests.sh': r'''#!/usr/bin/env bash
# Copyright © 2026 Devin B. Royal. All Rights Reserved.
# Run every test suite whose toolchain is present; report what was skipped.
set -u
cd "$(dirname "$0")/.." || exit 1
fail=0

echo "== Python SDK + generator tests =="
python3 -m unittest discover -s tests -v || fail=1

echo "== Offline demo =="
python3 examples/demo.py || fail=1

if command -v go >/dev/null 2>&1; then
  echo "== Go verifier =="
  (cd verifier && go vet ./... && go test ./...) || fail=1
  echo "== Go billing consumer =="
  (cd billing-consumer && go vet ./... && go build -o /tmp/chronos-billing-consumer .) || fail=1
else
  echo "SKIP: go not installed (verifier/billing tests not run)"
fi

if command -v cargo >/dev/null 2>&1; then
  echo "== Rust sidecar =="
  (cd chronos-sidecar && cargo test) || fail=1
else
  echo "SKIP: cargo not installed (sidecar tests not run)"
fi

exit "$fail"
# Copyright © 2026 Devin B. Royal. All Rights Reserved.
''',
    'sdk/python/chronosmesh/__init__.py': '# Copyright © 2026 Devin B. Royal. All Rights Reserved.\n"""ChronosMesh Python SDK — standard library only.\n\nSeal and verify ChronosMesh execution receipts offline, verify Merkle\ninclusion proofs without trusting any server, and talk to the Go verifier\'s\nHTTP API. Hashing is byte-identical to the Rust sidecar and Go verifier\n(see docs/ARCHITECTURE.md and spec/test-vectors.json).\n\nThe bundled Ed25519 is a compact pure-Python RFC 8032 implementation for\nportability and auditability. It is correct but not constant-time and not\nfast: for production signing use the Rust sidecar (or a vetted native\nlibrary) and keep keys in a KMS/HSM. Verification of untrusted receipts is\nsafe to run anywhere.\n"""\n\nfrom __future__ import annotations\n\nimport hashlib\nimport json\nimport struct\nimport time\nimport urllib.request\nimport uuid\nfrom dataclasses import asdict, dataclass, field\n\n__version__ = "1.0.0"\n__all__ = [\n    "Receipt", "ChronosSigner", "VerifierClient",\n    "metadata_hash", "compute_receipt_hash", "signature_message",\n    "verify_receipt", "leaf_hash", "merkle_root", "generate_proof",\n    "verify_proof", "ed25519_public_key", "ed25519_sign", "ed25519_verify",\n    "payload_commitment",\n]\n\nRECEIPT_DOMAIN = b"chronosmesh.receipt.v1\\x00"\nSIGNATURE_DOMAIN = b"chronosmesh.signature.v1\\x00"\nMETADATA_DOMAIN = b"chronosmesh.metadata.v1\\x00"\n\n\n# --- canonical hashing --------------------------------------------------------\n\ndef _lp(value: str) -> bytes:\n    raw = value.encode("utf-8")\n    return struct.pack(">I", len(raw)) + raw\n\n\ndef metadata_hash(metadata: dict | None = None) -> bytes:\n    h = hashlib.sha256()\n    h.update(METADATA_DOMAIN)\n    for key in sorted(metadata or {}):\n        h.update(_lp(key))\n        h.update(_lp(str(metadata[key])))\n    return h.digest()\n\n\ndef payload_commitment(payload: bytes, salt: bytes) -> bytes:\n    """Salted SHA-256 commitment: raw payloads never leave the perimeter."""\n    if len(salt) < 16:\n        raise ValueError("salt must be at least 16 bytes")\n    return hashlib.sha256(b"chronosmesh.payload.v1\\x00" + salt + payload).digest()\n\n\n@dataclass\nclass Receipt:\n    receipt_id: str\n    tenant_id: str\n    workflow_id: str\n    sequence_num: int\n    prev_receipt_hash: bytes\n    current_hash: bytes\n    attested_at_unix_sec: int\n    attested_at_nanos: int\n    signer_key_id: str\n    ed25519_signature: bytes\n    input_payload_hash: bytes\n    output_payload_hash: bytes\n    metadata_hash: bytes\n    idempotency_key: str = ""\n\n    def to_json(self) -> dict:\n        return {\n            "receipt_id": self.receipt_id,\n            "tenant_id": self.tenant_id,\n            "workflow_id": self.workflow_id,\n            "sequence_num": self.sequence_num,\n            "prev_receipt_hash": self.prev_receipt_hash.hex(),\n            "current_hash": self.current_hash.hex(),\n            "attested_at_unix_sec": self.attested_at_unix_sec,\n            "attested_at_nanos": self.attested_at_nanos,\n            "signer_key_id": self.signer_key_id,\n            "ed25519_signature": self.ed25519_signature.hex(),\n            "input_payload_hash": self.input_payload_hash.hex(),\n            "output_payload_hash": self.output_payload_hash.hex(),\n            "metadata_hash": self.metadata_hash.hex(),\n            "idempotency_key": self.idempotency_key,\n        }\n\n    @classmethod\n    def from_json(cls, data: dict) -> "Receipt":\n        return cls(\n            receipt_id=data["receipt_id"], tenant_id=data["tenant_id"],\n            workflow_id=data["workflow_id"], sequence_num=int(data["sequence_num"]),\n            prev_receipt_hash=bytes.fromhex(data["prev_receipt_hash"]),\n            current_hash=bytes.fromhex(data["current_hash"]),\n            attested_at_unix_sec=int(data["attested_at_unix_sec"]),\n            attested_at_nanos=int(data["attested_at_nanos"]),\n            signer_key_id=data["signer_key_id"],\n            ed25519_signature=bytes.fromhex(data["ed25519_signature"]),\n            input_payload_hash=bytes.fromhex(data["input_payload_hash"]),\n            output_payload_hash=bytes.fromhex(data["output_payload_hash"]),\n            metadata_hash=bytes.fromhex(data["metadata_hash"]),\n            idempotency_key=data.get("idempotency_key", ""),\n        )\n\n\ndef compute_receipt_hash(r: Receipt) -> bytes:\n    h = hashlib.sha256()\n    h.update(RECEIPT_DOMAIN)\n    for value in (r.tenant_id, r.workflow_id, r.receipt_id, r.signer_key_id):\n        h.update(_lp(value))\n    h.update(struct.pack(">Q", r.sequence_num))\n    h.update(r.prev_receipt_hash)\n    h.update(r.input_payload_hash)\n    h.update(r.output_payload_hash)\n    h.update(r.metadata_hash)\n    h.update(struct.pack(">q", r.attested_at_unix_sec))\n    h.update(struct.pack(">i", r.attested_at_nanos))\n    return h.digest()\n\n\ndef signature_message(current_hash: bytes) -> bytes:\n    return SIGNATURE_DOMAIN + current_hash\n\n\ndef verify_receipt(r: Receipt, public_key: bytes) -> bool:\n    """Offline counterparty check: hash recomputes and signature verifies."""\n    if len(r.current_hash) != 32 or len(r.ed25519_signature) != 64:\n        return False\n    if compute_receipt_hash(r) != r.current_hash:\n        return False\n    return ed25519_verify(public_key, signature_message(r.current_hash), r.ed25519_signature)\n\n\n# --- Merkle tree (domain-separated, odd leaf duplicated) ----------------------\n\ndef leaf_hash(current_hash: bytes) -> bytes:\n    return hashlib.sha256(b"\\x00" + current_hash).digest()\n\n\ndef _node_hash(left: bytes, right: bytes) -> bytes:\n    return hashlib.sha256(b"\\x01" + left + right).digest()\n\n\ndef _fold(level: list[bytes]) -> list[bytes]:\n    nxt = []\n    for i in range(0, len(level), 2):\n        right = level[i + 1] if i + 1 < len(level) else level[i]\n        nxt.append(_node_hash(level[i], right))\n    return nxt\n\n\ndef merkle_root(leaves: list[bytes]) -> bytes:\n    if not leaves:\n        raise ValueError("cannot anchor an empty batch")\n    level = list(leaves)\n    while len(level) > 1:\n        level = _fold(level)\n    return level[0]\n\n\ndef generate_proof(leaves: list[bytes], index: int) -> dict:\n    if not 0 <= index < len(leaves):\n        raise IndexError("leaf index out of range")\n    siblings, directions = [], []\n    level, idx = list(leaves), index\n    while len(level) > 1:\n        on_right = idx % 2 == 0\n        if on_right:\n            siblings.append(level[idx + 1] if idx + 1 < len(level) else level[idx])\n        else:\n            siblings.append(level[idx - 1])\n        directions.append(on_right)\n        level = _fold(level)\n        idx //= 2\n    return {\n        "leaf_hash": leaves[index].hex(),\n        "merkle_root": level[0].hex(),\n        "siblings": [s.hex() for s in siblings],\n        "directions": directions,\n    }\n\n\ndef verify_proof(proof: dict) -> bool:\n    try:\n        cur = bytes.fromhex(proof["leaf_hash"])\n        root = bytes.fromhex(proof["merkle_root"])\n        siblings = [bytes.fromhex(s) for s in proof["siblings"]]\n        directions = list(proof["directions"])\n    except (KeyError, ValueError, TypeError):\n        return False\n    if len(cur) != 32 or len(root) != 32 or len(siblings) != len(directions):\n        return False\n    for sibling, on_right in zip(siblings, directions):\n        if len(sibling) != 32:\n            return False\n        cur = _node_hash(cur, sibling) if on_right else _node_hash(sibling, cur)\n    return cur == root\n\n\n# --- signer (local evaluation / tests; production = Rust sidecar) -------------\n\ndef _uuid7() -> str:\n    """UUIDv7: 48-bit millisecond timestamp + version/variant + randomness."""\n    import os\n    ms = int(time.time() * 1000)\n    raw = bytearray(os.urandom(16))\n    raw[0:6] = ms.to_bytes(6, "big")\n    raw[6] = (raw[6] & 0x0F) | 0x70\n    raw[8] = (raw[8] & 0x3F) | 0x80\n    return str(uuid.UUID(bytes=bytes(raw)))\n\n\n@dataclass\nclass ChronosSigner:\n    """In-process sealer mirroring sidecar semantics (chain + idempotency)."""\n\n    seed: bytes\n    signer_key_id: str = "sidecar-ed25519-v1"\n    _heads: dict = field(default_factory=dict)\n    _idempotent: dict = field(default_factory=dict)\n\n    @property\n    def public_key(self) -> bytes:\n        return ed25519_public_key(self.seed)\n\n    def seal(self, tenant_id: str, workflow_id: str, input_payload_hash: bytes,\n             output_payload_hash: bytes, metadata: dict | None = None,\n             idempotency_key: str = "") -> Receipt:\n        if len(input_payload_hash) != 32 or len(output_payload_hash) != 32:\n            raise ValueError("payload hashes must be exactly 32 bytes")\n        if idempotency_key and (tenant_id, idempotency_key) in self._idempotent:\n            return self._idempotent[(tenant_id, idempotency_key)]\n        seq, prev = self._heads.get((tenant_id, workflow_id), (0, b"\\x00" * 32))\n        now_ns = time.time_ns()\n        receipt = Receipt(\n            receipt_id=_uuid7(), tenant_id=tenant_id, workflow_id=workflow_id,\n            sequence_num=seq + 1, prev_receipt_hash=prev, current_hash=b"",\n            attested_at_unix_sec=now_ns // 1_000_000_000,\n            attested_at_nanos=now_ns % 1_000_000_000,\n            signer_key_id=self.signer_key_id, ed25519_signature=b"",\n            input_payload_hash=input_payload_hash,\n            output_payload_hash=output_payload_hash,\n            metadata_hash=metadata_hash(metadata),\n            idempotency_key=idempotency_key,\n        )\n        receipt.current_hash = compute_receipt_hash(receipt)\n        receipt.ed25519_signature = ed25519_sign(\n            self.seed, signature_message(receipt.current_hash))\n        self._heads[(tenant_id, workflow_id)] = (receipt.sequence_num, receipt.current_hash)\n        if idempotency_key:\n            self._idempotent[(tenant_id, idempotency_key)] = receipt\n        return receipt\n\n\n# --- verifier HTTP client -------------------------------------------------------\n\nclass VerifierClient:\n    def __init__(self, base_url: str = "http://127.0.0.1:8080", token: str = "", timeout: float = 10.0):\n        self.base_url = base_url.rstrip("/")\n        self.token = token\n        self.timeout = timeout\n\n    def _call(self, method: str, path: str, body: dict | None = None) -> dict:\n        data = json.dumps(body).encode() if body is not None else None\n        req = urllib.request.Request(self.base_url + path, data=data, method=method)\n        req.add_header("Content-Type", "application/json")\n        if self.token:\n            req.add_header("Authorization", f"Bearer {self.token}")\n        with urllib.request.urlopen(req, timeout=self.timeout) as resp:\n            return json.loads(resp.read().decode())\n\n    def healthz(self) -> dict:\n        return self._call("GET", "/healthz")\n\n    def stage(self, receipt: Receipt) -> dict:\n        return self._call("POST", "/v1/receipts", receipt.to_json())\n\n    def verify(self, receipt: Receipt) -> dict:\n        return self._call("POST", "/v1/receipts/verify", receipt.to_json())\n\n    def anchor(self, batch_id: str) -> dict:\n        return self._call("POST", "/v1/batches/anchor", {"batch_id": batch_id})\n\n    def proof(self, batch_id: str, receipt_id: str) -> dict:\n        return self._call("GET", f"/v1/proofs/{batch_id}/{receipt_id}")\n\n\n# --- pure-Python Ed25519 (RFC 8032) ---------------------------------------------\n# Correctness over speed; validated against the RFC 8032 test vectors in\n# tests/test_sdk.py. Not constant-time — see module docstring.\n\n_Q = 2**255 - 19\n_L = 2**252 + 27742317777372353535851937790883648493\n_D = (-121665 * pow(121666, _Q - 2, _Q)) % _Q\n_I = pow(2, (_Q - 1) // 4, _Q)\n\n\ndef _xrecover(y: int) -> int:\n    xx = (y * y - 1) * pow(_D * y * y + 1, _Q - 2, _Q)\n    x = pow(xx, (_Q + 3) // 8, _Q)\n    if (x * x - xx) % _Q != 0:\n        x = (x * _I) % _Q\n    if x % 2 != 0:\n        x = _Q - x\n    return x\n\n\n_BY = (4 * pow(5, _Q - 2, _Q)) % _Q\n_BX = _xrecover(_BY)\n_B = (_BX % _Q, _BY % _Q)\n\n\ndef _edwards(p: tuple, q_: tuple) -> tuple:\n    x1, y1 = p\n    x2, y2 = q_\n    denom = pow(1 + _D * x1 * x2 * y1 * y2, _Q - 2, _Q)\n    x3 = (x1 * y2 + x2 * y1) * denom % _Q\n    denom = pow(1 - _D * x1 * x2 * y1 * y2, _Q - 2, _Q)\n    y3 = (y1 * y2 + x1 * x2) * denom % _Q\n    return x3, y3\n\n\ndef _scalarmult(p: tuple, e: int) -> tuple:\n    if e == 0:\n        return 0, 1\n    q_ = _scalarmult(p, e // 2)\n    q_ = _edwards(q_, q_)\n    if e & 1:\n        q_ = _edwards(q_, p)\n    return q_\n\n\ndef _encode_int(y: int) -> bytes:\n    return y.to_bytes(32, "little")\n\n\ndef _encode_point(p: tuple) -> bytes:\n    x, y = p\n    bits = [(y >> i) & 1 for i in range(255)] + [x & 1]\n    return bytes(sum(bits[i * 8 + j] << j for j in range(8)) for i in range(32))\n\n\ndef _decode_int(s: bytes) -> int:\n    return int.from_bytes(s, "little")\n\n\ndef _decode_point(s: bytes) -> tuple:\n    y = sum(((s[i // 8] >> (i % 8)) & 1) << i for i in range(255))\n    x = _xrecover(y)\n    if x & 1 != ((s[31] >> 7) & 1):\n        x = _Q - x\n    return x, y\n\n\ndef _clamp(h: bytes) -> int:\n    a = int.from_bytes(h[:32], "little")\n    a &= (1 << 254) - 8\n    a |= 1 << 254\n    return a\n\n\ndef ed25519_public_key(seed: bytes) -> bytes:\n    if len(seed) != 32:\n        raise ValueError("seed must be exactly 32 bytes")\n    h = hashlib.sha512(seed).digest()\n    return _encode_point(_scalarmult(_B, _clamp(h)))\n\n\ndef ed25519_sign(seed: bytes, message: bytes) -> bytes:\n    if len(seed) != 32:\n        raise ValueError("seed must be exactly 32 bytes")\n    h = hashlib.sha512(seed).digest()\n    a = _clamp(h)\n    public = _encode_point(_scalarmult(_B, a))\n    r = _decode_int(hashlib.sha512(h[32:] + message).digest()) % _L\n    r_point = _scalarmult(_B, r)\n    s = (r + _decode_int(hashlib.sha512(\n        _encode_point(r_point) + public + message).digest()) * a) % _L\n    return _encode_point(r_point) + _encode_int(s)\n\n\ndef ed25519_verify(public_key: bytes, message: bytes, signature: bytes) -> bool:\n    if len(public_key) != 32 or len(signature) != 64:\n        return False\n    try:\n        r_point = _decode_point(signature[:32])\n        a_point = _decode_point(public_key)\n    except Exception:\n        return False\n    s = _decode_int(signature[32:])\n    if s >= _L:\n        return False\n    h = _decode_int(hashlib.sha512(\n        signature[:32] + public_key + message).digest()) % _L\n    return _scalarmult(_B, s) == _edwards(r_point, _scalarmult(a_point, h))\n\n# Copyright © 2026 Devin B. Royal. All Rights Reserved.\n',
    'spec/test-vectors.json': r'''{
  "description": "ChronosMesh canonical hashing test vectors v1. Rust, Go, and Python implementations must reproduce every value byte-for-byte. Seed is the RFC 8032 TEST 1 key - never use it in production.",
  "seed_hex": "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
  "public_key_hex": "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
  "metadata": {
    "model_id": "m1",
    "tool_name": "demo"
  },
  "metadata_hash_hex": "adceae4b42845ad4627c25f4578d37b24b857ff2b6e929a3bb5253842a643e46",
  "receipts": [
    {
      "receipt_id": "0190aaaa-0000-7000-8000-000000000001",
      "tenant_id": "tenant-acme",
      "workflow_id": "wf-agent-01",
      "sequence_num": 1,
      "prev_receipt_hash": "0000000000000000000000000000000000000000000000000000000000000000",
      "current_hash": "0df35e0cc4d2c4e081c47d2e0bd95ab3fc5e541b896dbc0c6239e5d34aedaaf8",
      "attested_at_unix_sec": 1766544001,
      "attested_at_nanos": 1000,
      "signer_key_id": "sidecar-ed25519-v1",
      "ed25519_signature": "754ef13c7dbb5e5468f8a1e607672dd4a4fe86c1e1656d5c6271beb57ca88efe2763efca99795b0e114acf78783a8d4ff949e24fe66ce27d7d66216ed44e1e08",
      "input_payload_hash": "f7218970d1a5858b1d37bd7f2935222ceb12c787fc91ee5e9ebf03584d5b2a02",
      "output_payload_hash": "6caa1c4e2813bdc354829b0bef56d2abaa7ab037db7af85eb39d9ae350d2135c",
      "metadata_hash": "adceae4b42845ad4627c25f4578d37b24b857ff2b6e929a3bb5253842a643e46",
      "idempotency_key": ""
    },
    {
      "receipt_id": "0190aaaa-0000-7000-8000-000000000002",
      "tenant_id": "tenant-acme",
      "workflow_id": "wf-agent-01",
      "sequence_num": 2,
      "prev_receipt_hash": "0df35e0cc4d2c4e081c47d2e0bd95ab3fc5e541b896dbc0c6239e5d34aedaaf8",
      "current_hash": "56d6df8eb1dce677bfabbfb23b0804244f058fff3765eb113bd366d28b506bf1",
      "attested_at_unix_sec": 1766544002,
      "attested_at_nanos": 2000,
      "signer_key_id": "sidecar-ed25519-v1",
      "ed25519_signature": "26502a70de99744f2561b60e28c2e31693ae2b054b15b1678c3a9613cbd0177e526ab59ac31cfa5737a6ea30f18399b3a9b911fdac513674708da5848517f30c",
      "input_payload_hash": "c7eecf410e5f1762cd663f0095b8fd5afb11343a08218ab27a83085228d07e54",
      "output_payload_hash": "9dccc0eb88cc1073007590a3ef4828e1852085808d2d37008c83f9b529110e4c",
      "metadata_hash": "adceae4b42845ad4627c25f4578d37b24b857ff2b6e929a3bb5253842a643e46",
      "idempotency_key": ""
    },
    {
      "receipt_id": "0190aaaa-0000-7000-8000-000000000003",
      "tenant_id": "tenant-acme",
      "workflow_id": "wf-agent-01",
      "sequence_num": 3,
      "prev_receipt_hash": "56d6df8eb1dce677bfabbfb23b0804244f058fff3765eb113bd366d28b506bf1",
      "current_hash": "1d453589320b08dd59436600665a7e435cdd7fa456d55a94a35184d0a98c0b3a",
      "attested_at_unix_sec": 1766544003,
      "attested_at_nanos": 3000,
      "signer_key_id": "sidecar-ed25519-v1",
      "ed25519_signature": "af963ffccf362e5dbf316340b5a931f6532df9b3fdd0e596af3065f4661f4bff1c38b6be5dcd5ed81ee1231939a8bbb2b5a5ca425f41406ca0d3313fed2b140e",
      "input_payload_hash": "0e94dabee9c86bbcbaec775789d3a64c8689c5ae5876fa4d6ccd3143db5dd74f",
      "output_payload_hash": "aea9d0cedf9501aa1cad06b00cdc850b6ca0078f9c9f897e1d0cce4112862c54",
      "metadata_hash": "adceae4b42845ad4627c25f4578d37b24b857ff2b6e929a3bb5253842a643e46",
      "idempotency_key": ""
    }
  ],
  "leaf_hashes_hex": [
    "56c3f6a05b23959da1a8eab3f05efc17ef072c9dbd85212a973dece2b138c6ba",
    "26c08160871e9e071eebdea428676ede81bb78f5212b80bc474ab1ab21f446f6",
    "00e0b9b976a0ca1ff9e39ec3ec96835ef53ffaa25257030e89cb97ac9568b996"
  ],
  "merkle_root_hex": "08a3ca56ae47e4d16b89978d9688cee2f59612176bb1420d60fb6aada5220e82",
  "proof_for_receipt_2": {
    "leaf_hash": "26c08160871e9e071eebdea428676ede81bb78f5212b80bc474ab1ab21f446f6",
    "merkle_root": "08a3ca56ae47e4d16b89978d9688cee2f59612176bb1420d60fb6aada5220e82",
    "siblings": [
      "56c3f6a05b23959da1a8eab3f05efc17ef072c9dbd85212a973dece2b138c6ba",
      "faab76a34c358f2afa186f78a1bc02851678333389dc8e1c7ebd6d021f0f4a98"
    ],
    "directions": [
      false,
      true
    ]
  }
}
''',
    'tests/test_build_chronosmesh.py': '# Copyright © 2026 Devin B. Royal. All Rights Reserved.\n"""Generator tests: fresh materialization, overwrite guard, --check."""\nimport hashlib\nimport subprocess\nimport sys\nimport tempfile\nimport unittest\nfrom pathlib import Path\n\nROOT = Path(__file__).resolve().parent.parent\nGENERATOR = ROOT / "build_chronosmesh.py"\n\n\ndef run(*args):\n    return subprocess.run([sys.executable, str(GENERATOR), *args],\n                          capture_output=True, text=True)\n\n\nclass TestGenerator(unittest.TestCase):\n    def test_fresh_force_and_check(self):\n        with tempfile.TemporaryDirectory() as tmp:\n            out = Path(tmp) / "chronosmesh"\n            result = run("--out-dir", str(out))\n            self.assertEqual(result.returncode, 0, result.stderr)\n            for expected in (\n                "proto/chronos_mesh.proto",\n                "chronos-sidecar/src/main.rs",\n                "verifier/merkle.go",\n                "verifier/http_api_test.go",\n                "billing-consumer/main.go",\n                "compose.yaml",\n                "Dockerfile.sidecar",\n                "Dockerfile.verifier",\n                "billing-consumer/Dockerfile",\n                "build_chronosmesh.py",\n                "MANIFEST.sha256",\n            ):\n                self.assertTrue((out / expected).is_file(), expected)\n            # The generated generator is byte-identical to this one.\n            self.assertEqual((out / "build_chronosmesh.py").read_bytes(),\n                             GENERATOR.read_bytes())\n            # Copyright top and bottom on source files.\n            proto = (out / "proto/chronos_mesh.proto").read_text()\n            self.assertTrue(proto.startswith("/* * Copyright © 2026 Devin B. Royal."))\n            self.assertTrue(proto.rstrip().endswith("All Rights Reserved. */"))\n            # Manifest verifies.\n            self.assertEqual(run("--out-dir", str(out), "--check").returncode, 0)\n            # Re-run without --force over identical tree is a no-op success.\n            self.assertEqual(run("--out-dir", str(out)).returncode, 0)\n            # A locally modified file blocks overwrite without --force...\n            target = out / "README.md"\n            target.write_text(target.read_text() + "\\nlocal edit\\n")\n            blocked = run("--out-dir", str(out))\n            self.assertNotEqual(blocked.returncode, 0)\n            self.assertIn("--force", blocked.stderr + blocked.stdout)\n            # ...and --check now reports the tamper.\n            self.assertNotEqual(run("--out-dir", str(out), "--check").returncode, 0)\n            # --force restores it.\n            self.assertEqual(run("--out-dir", str(out), "--force").returncode, 0)\n            self.assertEqual(run("--out-dir", str(out), "--check").returncode, 0)\n            # Manifest hashes are real.\n            for line in (out / "MANIFEST.sha256").read_text().splitlines():\n                digest, rel = line.split("  ", 1)\n                actual = hashlib.sha256((out / rel).read_bytes()).hexdigest()\n                self.assertEqual(digest, actual, rel)\n\n\nif __name__ == "__main__":\n    unittest.main()\n# Copyright © 2026 Devin B. Royal. All Rights Reserved.\n',
    'tests/test_sdk.py': r'''# Copyright © 2026 Devin B. Royal. All Rights Reserved.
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
''',
    'verifier/cmd/verifier/main.go': '/* * Copyright © 2026 Devin B. Royal. * All Rights Reserved. */\n// Command verifier runs the ChronosMesh verification & anchoring service.\n//\n// Environment:\n//\n//\tCHRONOS_HTTP_ADDR            listen address (default 127.0.0.1:8080)\n//\tCHRONOS_API_TOKEN            bearer token required on /v1/* (recommended)\n//\tCHRONOS_PUBLIC_KEYS_JSON     {"tenant:key-id":"<hex ed25519 public key>", ...}\n//\tCHRONOS_PUBLIC_KEYS_FILE     same JSON, from a file (preferred over env)\n//\tCHRONOS_ALLOW_MIDSTREAM_JOIN "true" to accept a workflow first seen past seq 1\n//\tBILLING_BROKER_ENABLED       "true" enables Kafka/Redpanda metering publish\n//\tKAFKA_BROKERS                comma-separated brokers (only when enabled)\n//\tKAFKA_BILLING_TOPIC          default chronos.billing.events\npackage main\n\nimport (\n\t"context"\n\t"encoding/json"\n\t"errors"\n\t"log"\n\t"net/http"\n\t"os"\n\t"os/signal"\n\t"strings"\n\t"syscall"\n\t"time"\n\n\tverifier "chronosmesh/verifier"\n)\n\nfunc envOr(key, fallback string) string {\n\tif v := strings.TrimSpace(os.Getenv(key)); v != "" {\n\t\treturn v\n\t}\n\treturn fallback\n}\n\nfunc loadKeys(reg *verifier.MemoryKeyRegistry) (int, error) {\n\traw := strings.TrimSpace(os.Getenv("CHRONOS_PUBLIC_KEYS_JSON"))\n\tif path := strings.TrimSpace(os.Getenv("CHRONOS_PUBLIC_KEYS_FILE")); path != "" {\n\t\tbody, err := os.ReadFile(path)\n\t\tif err != nil {\n\t\t\treturn 0, err\n\t\t}\n\t\traw = strings.TrimSpace(string(body))\n\t}\n\tif raw == "" {\n\t\treturn 0, nil\n\t}\n\tvar entries map[string]string\n\tif err := json.Unmarshal([]byte(raw), &entries); err != nil {\n\t\treturn 0, err\n\t}\n\tfor id, pubHex := range entries {\n\t\ttenant, keyID, found := strings.Cut(id, ":")\n\t\tif !found || tenant == "" || keyID == "" {\n\t\t\treturn 0, errors.New("public key entry must be \\"tenant:key-id\\": " + id)\n\t\t}\n\t\tif err := reg.RegisterHex(tenant, keyID, pubHex); err != nil {\n\t\t\treturn 0, err\n\t\t}\n\t}\n\treturn len(entries), nil\n}\n\nfunc main() {\n\t// Container healthcheck: `verifier --healthcheck` probes /healthz on\n\t// the configured address and exits 0/1 (no curl/wget in the image).\n\tif len(os.Args) > 1 && os.Args[1] == "--healthcheck" {\n\t\taddr := envOr("CHRONOS_HTTP_ADDR", "127.0.0.1:8080")\n\t\thost, port, found := strings.Cut(addr, ":")\n\t\tif !found {\n\t\t\tos.Exit(1)\n\t\t}\n\t\tif host == "0.0.0.0" || host == "" {\n\t\t\thost = "127.0.0.1"\n\t\t}\n\t\tclient := &http.Client{Timeout: 2 * time.Second}\n\t\tresp, err := client.Get("http://" + host + ":" + port + "/healthz")\n\t\tif err != nil || resp.StatusCode != http.StatusOK {\n\t\t\tos.Exit(1)\n\t\t}\n\t\t_ = resp.Body.Close()\n\t\treturn\n\t}\n\tlog.SetFlags(log.LstdFlags | log.LUTC)\n\n\tkeys := verifier.NewMemoryKeyRegistry()\n\tn, err := loadKeys(keys)\n\tif err != nil {\n\t\tlog.Fatalf("load public keys: %v", err)\n\t}\n\tif n == 0 {\n\t\tlog.Printf("WARNING: no sidecar public keys configured (CHRONOS_PUBLIC_KEYS_JSON/FILE); every receipt will be rejected as unknown signer")\n\t} else {\n\t\tlog.Printf("registered %d sidecar public key(s)", n)\n\t}\n\n\ttracker := verifier.NewMemoryWorkflowTracker()\n\ttracker.AllowMidStreamJoin = strings.EqualFold(envOr("CHRONOS_ALLOW_MIDSTREAM_JOIN", "false"), "true")\n\n\tbrokerEnabled := strings.EqualFold(envOr("BILLING_BROKER_ENABLED", "false"), "true")\n\tpublisher, err := verifier.PublisherFromEnv(brokerEnabled, os.Getenv("KAFKA_BROKERS"), envOr("KAFKA_BILLING_TOPIC", "chronos.billing.events"))\n\tif err != nil {\n\t\tlog.Fatalf("billing publisher: %v", err)\n\t}\n\tdefer func() { _ = publisher.Close() }()\n\tlog.Printf("billing broker enabled=%v", brokerEnabled)\n\n\ttoken := os.Getenv("CHRONOS_API_TOKEN")\n\tif token == "" {\n\t\tlog.Printf("WARNING: CHRONOS_API_TOKEN is empty; /v1/* is unauthenticated (local development only)")\n\t}\n\n\tapi := verifier.NewAPI(\n\t\tverifier.NewMerkleVerifier(keys, tracker),\n\t\tverifier.NewProofStore(),\n\t\tverifier.WithPublisher(publisher),\n\t\tverifier.WithAuthToken(token),\n\t)\n\n\taddr := envOr("CHRONOS_HTTP_ADDR", "127.0.0.1:8080")\n\tsrv := &http.Server{\n\t\tAddr:              addr,\n\t\tHandler:           api.Routes(),\n\t\tReadHeaderTimeout: 5 * time.Second,\n\t\tReadTimeout:       15 * time.Second,\n\t\tWriteTimeout:      15 * time.Second,\n\t\tIdleTimeout:       60 * time.Second,\n\t\tMaxHeaderBytes:    1 << 20,\n\t}\n\n\tctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)\n\tdefer stop()\n\tgo func() {\n\t\t<-ctx.Done()\n\t\tshutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)\n\t\tdefer cancel()\n\t\t_ = srv.Shutdown(shutdownCtx)\n\t}()\n\n\tlog.Printf("chronosmesh verifier listening on %s", addr)\n\tif err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {\n\t\tlog.Fatalf("serve: %v", err)\n\t}\n\tlog.Printf("chronosmesh verifier stopped")\n}\n/* * Copyright © 2026 Devin B. Royal. * All Rights Reserved. */\n',
    'verifier/go.mod': r'''// Copyright © 2026 Devin B. Royal. All Rights Reserved.
module chronosmesh/verifier

go 1.23

require github.com/segmentio/kafka-go v0.4.47

require (
	github.com/klauspost/compress v1.15.9 // indirect
	github.com/pierrec/lz4/v4 v4.1.15 // indirect
)

// Copyright © 2026 Devin B. Royal. All Rights Reserved.
''',
    'verifier/go.sum': r'''github.com/davecgh/go-spew v1.1.0/go.mod h1:J7Y8YcW2NihsgmVo/mv3lAwl/skON4iLHjSsI+c5H38=
github.com/davecgh/go-spew v1.1.1 h1:vj9j/u1bqnvCEfJOwUhtlOARqs3+rkHYY13jYWTU97c=
github.com/davecgh/go-spew v1.1.1/go.mod h1:J7Y8YcW2NihsgmVo/mv3lAwl/skON4iLHjSsI+c5H38=
github.com/klauspost/compress v1.15.9 h1:wKRjX6JRtDdrE9qwa4b/Cip7ACOshUI4smpCQanqjSY=
github.com/klauspost/compress v1.15.9/go.mod h1:PhcZ0MbTNciWF3rruxRgKxI5NkcHHrHUDtV4Yw2GlzU=
github.com/pierrec/lz4/v4 v4.1.15 h1:MO0/ucJhngq7299dKLwIMtgTfbkoSPF6AoMYDd8Q4q0=
github.com/pierrec/lz4/v4 v4.1.15/go.mod h1:gZWDp/Ze/IJXGXf23ltt2EXimqmTUXEy0GFuRQyBid4=
github.com/pmezard/go-difflib v1.0.0 h1:4DBwDE0NGyQoBHbLQYPwSUPoCMWR5BEzIk/f1lZbAQM=
github.com/pmezard/go-difflib v1.0.0/go.mod h1:iKH77koFhYxTK1pcRnkKkqfTogsbg7gZNVY4sRDYZ/4=
github.com/segmentio/kafka-go v0.4.47 h1:IqziR4pA3vrZq7YdRxaT3w1/5fvIH5qpCwstUanQQB0=
github.com/segmentio/kafka-go v0.4.47/go.mod h1:HjF6XbOKh0Pjlkr5GVZxt6CsjjwnmhVOfURM5KMd8qg=
github.com/stretchr/objx v0.1.0/go.mod h1:HFkY916IF+rwdDfMAkV7OtwuqBVzrE8GR6GFx+wExME=
github.com/stretchr/objx v0.4.0/go.mod h1:YvHI0jy2hoMjB+UWwv71VJQ9isScKT/TqJzVSSt89Yw=
github.com/stretchr/testify v1.7.1/go.mod h1:6Fq8oRcR53rry900zMqJjRRixrwX3KX962/h/Wwjteg=
github.com/stretchr/testify v1.8.0 h1:pSgiaMZlXftHpm5L7V1+rVB+AZJydKsMxsQBIJw4PKk=
github.com/stretchr/testify v1.8.0/go.mod h1:yNjHg4UonilssWZ8iaSj1OCr/vHnekPRkoO+kdMU+MU=
github.com/xdg-go/pbkdf2 v1.0.0 h1:Su7DPu48wXMwC3bs7MCNG+z4FhcyEuz5dlvchbq0B0c=
github.com/xdg-go/pbkdf2 v1.0.0/go.mod h1:jrpuAogTd400dnrH08LKmI/xc1MbPOebTwRqcT5RDeI=
github.com/xdg-go/scram v1.1.2 h1:FHX5I5B4i4hKRVRBCFRxq1iQRej7WO3hhBuJf+UUySY=
github.com/xdg-go/scram v1.1.2/go.mod h1:RT/sEzTbU5y00aCK8UOx6R7YryM0iF1N2MOmC3kKLN4=
github.com/xdg-go/stringprep v1.0.4 h1:XLI/Ng3O1Atzq0oBs3TWm+5ZVgkq2aqdlvP9JtoZ6c8=
github.com/xdg-go/stringprep v1.0.4/go.mod h1:mPGuuIYwz7CmR2bT9j4GbQqutWS1zV24gijq1dTyGkM=
github.com/yuin/goldmark v1.4.13/go.mod h1:6yULJ656Px+3vBD8DxQVa3kxgyrAnzto9xy5taEt/CY=
golang.org/x/crypto v0.0.0-20190308221718-c2843e01d9a2/go.mod h1:djNgcEr1/C05ACkg1iLfiJU5Ep61QUkGW8qpdssI0+w=
golang.org/x/crypto v0.0.0-20210921155107-089bfa567519/go.mod h1:GvvjBRRGRdwPK5ydBHafDWAxML/pGHZbMvKqRZ5+Abc=
golang.org/x/crypto v0.14.0/go.mod h1:MVFd36DqK4CsrnJYDkBA3VC4m2GkXAM0PvzMCn4JQf4=
golang.org/x/mod v0.6.0-dev.0.20220419223038-86c51ed26bb4/go.mod h1:jJ57K6gSWd91VN4djpZkiMVwK6gcyfeH4XE8wZrZaV4=
golang.org/x/mod v0.8.0/go.mod h1:iBbtSCu2XBx23ZKBPSOrRkjjQPZFPuis4dIYUhu/chs=
golang.org/x/net v0.0.0-20190620200207-3b0461eec859/go.mod h1:z5CRVTTTmAJ677TzLLGU+0bjPO0LkuOLi4/5GtJWs/s=
golang.org/x/net v0.0.0-20210226172049-e18ecbb05110/go.mod h1:m0MpNAwzfU5UDzcl9v0D8zg8gWTRqZa9RBIspLL5mdg=
golang.org/x/net v0.0.0-20220722155237-a158d28d115b/go.mod h1:XRhObCWvk6IyKnWLug+ECip1KBveYUHfp+8e9klMJ9c=
golang.org/x/net v0.6.0/go.mod h1:2Tu9+aMcznHK/AK1HMvgo6xiTLG5rD5rZLDS+rp2Bjs=
golang.org/x/net v0.10.0/go.mod h1:0qNGK6F8kojg2nk9dLZ2mShWaEBan6FAoqfSigmmuDg=
golang.org/x/net v0.17.0 h1:pVaXccu2ozPjCXewfr1S7xza/zcXTity9cCdXQYSjIM=
golang.org/x/net v0.17.0/go.mod h1:NxSsAGuq816PNPmqtQdLE42eU2Fs7NoRIZrHJAlaCOE=
golang.org/x/sync v0.0.0-20190423024810-112230192c58/go.mod h1:RxMgew5VJxzue5/jJTE5uejpjVlOe/izrB70Jof72aM=
golang.org/x/sync v0.0.0-20220722155255-886fb9371eb4/go.mod h1:RxMgew5VJxzue5/jJTE5uejpjVlOe/izrB70Jof72aM=
golang.org/x/sync v0.1.0/go.mod h1:RxMgew5VJxzue5/jJTE5uejpjVlOe/izrB70Jof72aM=
golang.org/x/sys v0.0.0-20190215142949-d0b11bdaac8a/go.mod h1:STP8DvDyc/dI5b8T5hshtkjS+E42TnysNCUPdjciGhY=
golang.org/x/sys v0.0.0-20201119102817-f84b799fce68/go.mod h1:h1NjWce9XRLGQEsW7wpKNCjG9DtNlClVuFLEZdDNbEs=
golang.org/x/sys v0.0.0-20210615035016-665e8c7367d1/go.mod h1:oPkhp1MJrh7nUepCBck5+mAzfO9JrbApNNgaTdGDITg=
golang.org/x/sys v0.0.0-20220520151302-bc2c85ada10a/go.mod h1:oPkhp1MJrh7nUepCBck5+mAzfO9JrbApNNgaTdGDITg=
golang.org/x/sys v0.0.0-20220722155257-8c9f86f7a55f/go.mod h1:oPkhp1MJrh7nUepCBck5+mAzfO9JrbApNNgaTdGDITg=
golang.org/x/sys v0.5.0/go.mod h1:oPkhp1MJrh7nUepCBck5+mAzfO9JrbApNNgaTdGDITg=
golang.org/x/sys v0.8.0/go.mod h1:oPkhp1MJrh7nUepCBck5+mAzfO9JrbApNNgaTdGDITg=
golang.org/x/sys v0.13.0/go.mod h1:oPkhp1MJrh7nUepCBck5+mAzfO9JrbApNNgaTdGDITg=
golang.org/x/term v0.0.0-20201126162022-7de9c90e9dd1/go.mod h1:bj7SfCRtBDWHUb9snDiAeCFNEtKQo2Wmx5Cou7ajbmo=
golang.org/x/term v0.0.0-20210927222741-03fcf44c2211/go.mod h1:jbD1KX2456YbFQfuXm/mYQcufACuNUgVhRMnK/tPxf8=
golang.org/x/term v0.5.0/go.mod h1:jMB1sMXY+tzblOD4FWmEbocvup2/aLOaQEp7JmGp78k=
golang.org/x/term v0.8.0/go.mod h1:xPskH00ivmX89bAKVGSKKtLOWNx2+17Eiy94tnKShWo=
golang.org/x/term v0.13.0/go.mod h1:LTmsnFJwVN6bCy1rVCoS+qHT1HhALEFxKncY3WNNh4U=
golang.org/x/text v0.3.0/go.mod h1:NqM8EUOU14njkJ3fqMW+pc6Ldnwhi/IjpwHt7yyuwOQ=
golang.org/x/text v0.3.3/go.mod h1:5Zoc/QRtKVWzQhOtBMvqHzDpF6irO9z98xDceosuGiQ=
golang.org/x/text v0.3.7/go.mod h1:u+2+/6zg+i71rQMx5EYifcz6MCKuco9NR6JIITiCfzQ=
golang.org/x/text v0.3.8/go.mod h1:E6s5w1FMmriuDzIBO73fBruAKo1PCIq6d2Q6DHfQ8WQ=
golang.org/x/text v0.7.0/go.mod h1:mrYo+phRRbMaCq/xk9113O4dZlRixOauAjOtrjsXDZ8=
golang.org/x/text v0.9.0/go.mod h1:e1OnstbJyHTd6l/uOt8jFFHp6TRDWZR/bV3emEE/zU8=
golang.org/x/text v0.13.0 h1:ablQoSUd0tRdKxZewP80B+BaqeKJuVhuRxj/dkrun3k=
golang.org/x/text v0.13.0/go.mod h1:TvPlkZtksWOMsz7fbANvkp4WM8x/WCo/om8BMLbz+aE=
golang.org/x/tools v0.0.0-20180917221912-90fa682c2a6e/go.mod h1:n7NCudcB/nEzxVGmLbDWY5pfWTLqBcC2KZ6jyYvM4mQ=
golang.org/x/tools v0.0.0-20191119224855-298f0cb1881e/go.mod h1:b+2E5dAYhXwXZwtnZ6UAqBI28+e2cm9otk0dWdXHAEo=
golang.org/x/tools v0.1.12/go.mod h1:hNGJHUnrk76NpqgfD5Aqm5Crs+Hm0VOH/i9J2+nxYbc=
golang.org/x/tools v0.6.0/go.mod h1:Xwgl3UAJ/d3gWutnCtw505GrjyAbvKui8lOU390QaIU=
golang.org/x/xerrors v0.0.0-20190717185122-a985d3407aa7/go.mod h1:I/5z698sn9Ka8TeJc9MKroUUfqBBauWjQqLJ2OPfmY0=
gopkg.in/check.v1 v0.0.0-20161208181325-20d25e280405/go.mod h1:Co6ibVJAznAaIkqp8huTwlJQCZ016jof/cbN4VW5Yz0=
gopkg.in/yaml.v3 v3.0.0-20200313102051-9f266ea9e77c/go.mod h1:K4uyk7z7BCEPqu6E+C64Yfv1cQ7kz7rIZviUmN+EgEM=
gopkg.in/yaml.v3 v3.0.1 h1:fxVm/GzAzEWqLHuvctI91KS9hhNmmWOoWu0XTYJS7CA=
gopkg.in/yaml.v3 v3.0.1/go.mod h1:K4uyk7z7BCEPqu6E+C64Yfv1cQ7kz7rIZviUmN+EgEM=
''',
    'verifier/http_api.go': r'''/* * Copyright © 2026 Devin B. Royal. * All Rights Reserved. */
package verifier

import (
	"context"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
)

// ReceiptJSON is the HTTP wire form of a Receipt (hashes/signature in hex).
type ReceiptJSON struct {
	ReceiptID         string `json:"receipt_id"`
	TenantID          string `json:"tenant_id"`
	WorkflowID        string `json:"workflow_id"`
	SequenceNum       uint64 `json:"sequence_num"`
	PrevReceiptHash   string `json:"prev_receipt_hash"`
	CurrentHash       string `json:"current_hash"`
	AttestedAtUnixSec int64  `json:"attested_at_unix_sec"`
	AttestedAtNanos   int32  `json:"attested_at_nanos"`
	SignerKeyID       string `json:"signer_key_id"`
	Ed25519Signature  string `json:"ed25519_signature"`
	InputPayloadHash  string `json:"input_payload_hash"`
	OutputPayloadHash string `json:"output_payload_hash"`
	MetadataHash      string `json:"metadata_hash"`
	IdempotencyKey    string `json:"idempotency_key,omitempty"`
}

func (j ReceiptJSON) ToReceipt() (Receipt, error) {
	decode := func(name, s string) ([]byte, error) {
		b, err := hex.DecodeString(strings.TrimSpace(s))
		if err != nil {
			return nil, fmt.Errorf("%w: %s is not hex", ErrInvalidReceipt, name)
		}
		return b, nil
	}
	var err error
	r := Receipt{
		ReceiptID: j.ReceiptID, TenantID: j.TenantID, WorkflowID: j.WorkflowID,
		SequenceNum: j.SequenceNum, AttestedAtUnixSec: j.AttestedAtUnixSec,
		AttestedAtNanos: j.AttestedAtNanos, SignerKeyID: j.SignerKeyID,
		IdempotencyKey: j.IdempotencyKey,
	}
	if r.PrevReceiptHash, err = decode("prev_receipt_hash", j.PrevReceiptHash); err != nil {
		return r, err
	}
	if r.CurrentHash, err = decode("current_hash", j.CurrentHash); err != nil {
		return r, err
	}
	if r.Ed25519Signature, err = decode("ed25519_signature", j.Ed25519Signature); err != nil {
		return r, err
	}
	if r.InputPayloadHash, err = decode("input_payload_hash", j.InputPayloadHash); err != nil {
		return r, err
	}
	if r.OutputPayloadHash, err = decode("output_payload_hash", j.OutputPayloadHash); err != nil {
		return r, err
	}
	if r.MetadataHash, err = decode("metadata_hash", j.MetadataHash); err != nil {
		return r, err
	}
	return r, nil
}

// ReceiptToJSON converts a Receipt to its wire form.
func ReceiptToJSON(r Receipt) ReceiptJSON {
	return ReceiptJSON{
		ReceiptID: r.ReceiptID, TenantID: r.TenantID, WorkflowID: r.WorkflowID,
		SequenceNum: r.SequenceNum, PrevReceiptHash: hex.EncodeToString(r.PrevReceiptHash),
		CurrentHash: hex.EncodeToString(r.CurrentHash), AttestedAtUnixSec: r.AttestedAtUnixSec,
		AttestedAtNanos: r.AttestedAtNanos, SignerKeyID: r.SignerKeyID,
		Ed25519Signature:  hex.EncodeToString(r.Ed25519Signature),
		InputPayloadHash:  hex.EncodeToString(r.InputPayloadHash),
		OutputPayloadHash: hex.EncodeToString(r.OutputPayloadHash),
		MetadataHash:      hex.EncodeToString(r.MetadataHash),
		IdempotencyKey:    r.IdempotencyKey,
	}
}

// --- proof store ---------------------------------------------------------------

type storedBatch struct {
	Anchor BatchAnchor
	Leaves [][]byte
	Index  map[string]int
}

// ProofStore retains anchored batches so inclusion proofs can be exported
// later. In-memory by default; swap for PostgreSQL + S3 Object Lock (WORM)
// for compliance retention. Bounded: oldest batches evict past MaxBatches.
type ProofStore struct {
	mu         sync.RWMutex
	batches    map[string]storedBatch
	order      []string
	MaxBatches int // 0 = default
}

const DefaultMaxBatches = 10_000

func NewProofStore() *ProofStore {
	return &ProofStore{batches: make(map[string]storedBatch)}
}

var ErrDuplicateBatch = errors.New("batch_id already anchored")

func (s *ProofStore) Save(anchor BatchAnchor, leaves [][]byte, receiptIDs []string) error {
	if len(leaves) != len(receiptIDs) {
		return errors.New("leaves and receiptIDs length mismatch")
	}
	idx := make(map[string]int, len(receiptIDs))
	for i, id := range receiptIDs {
		if _, dup := idx[id]; dup {
			return fmt.Errorf("%w: %s", ErrDuplicateReceipt, id)
		}
		idx[id] = i
	}
	copied := make([][]byte, len(leaves))
	for i := range leaves {
		copied[i] = append([]byte(nil), leaves[i]...)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.batches[anchor.BatchID]; exists {
		return fmt.Errorf("%w: %s", ErrDuplicateBatch, anchor.BatchID)
	}
	s.batches[anchor.BatchID] = storedBatch{Anchor: anchor, Leaves: copied, Index: idx}
	s.order = append(s.order, anchor.BatchID)
	max := s.MaxBatches
	if max <= 0 {
		max = DefaultMaxBatches
	}
	for len(s.order) > max {
		delete(s.batches, s.order[0])
		s.order = s.order[1:]
	}
	return nil
}

func (s *ProofStore) Get(batchID string) (storedBatch, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	b, ok := s.batches[batchID]
	return b, ok
}

// ProofFor returns the inclusion proof for one receipt in one batch.
func (s *ProofStore) ProofFor(batchID, receiptID string) (InclusionProof, BatchAnchor, bool) {
	b, ok := s.Get(batchID)
	if !ok {
		return InclusionProof{}, BatchAnchor{}, false
	}
	i, ok := b.Index[receiptID]
	if !ok {
		return InclusionProof{}, BatchAnchor{}, false
	}
	proof, err := GenerateProof(b.Leaves, i)
	if err != nil {
		return InclusionProof{}, BatchAnchor{}, false
	}
	return proof, b.Anchor, true
}

func (s *ProofStore) LatestAnchor() (BatchAnchor, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.order) == 0 {
		return BatchAnchor{}, false
	}
	return s.batches[s.order[len(s.order)-1]].Anchor, true
}

func (s *ProofStore) BatchCount() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.batches)
}

// --- HTTP API ------------------------------------------------------------------

// API exposes the verifier over HTTP:
//
//	GET  /healthz                              liveness (unauthenticated)
//	GET  /readyz                               readiness + staged/batch counts
//	POST /v1/receipts                          verify + stage one receipt
//	POST /v1/receipts/verify                   verify only (counterparty check)
//	POST /v1/batches/anchor  {batch_id}        anchor staged receipts, publish metering
//	GET  /v1/proofs/{batch_id}/{receipt_id}    export an inclusion proof
//
// When AuthToken is set, every /v1/* route requires
// "Authorization: Bearer <token>" (constant-time compared).
type API struct {
	verifier  *MerkleVerifier
	store     *ProofStore
	publisher BillingPublisher
	authToken string

	mu        sync.Mutex
	stagedIDs []string
}

type APIOption func(*API)

func WithPublisher(p BillingPublisher) APIOption {
	return func(a *API) {
		if p != nil {
			a.publisher = p
		}
	}
}

func WithAuthToken(token string) APIOption {
	return func(a *API) { a.authToken = token }
}

func NewAPI(v *MerkleVerifier, store *ProofStore, opts ...APIOption) *API {
	a := &API{verifier: v, store: store, publisher: NoopPublisher{}}
	for _, opt := range opts {
		opt(a)
	}
	return a
}

// RecordStagedID notes a receipt staged through this API (operational
// bookkeeping; the verifier remains the authority on batch contents).
func (a *API) RecordStagedID(receiptID string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.stagedIDs = append(a.stagedIDs, receiptID)
}

func (a *API) Routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", a.healthz)
	mux.HandleFunc("GET /readyz", a.readyz)
	mux.Handle("POST /v1/receipts", a.auth(http.HandlerFunc(a.stageReceipt)))
	mux.Handle("POST /v1/receipts/verify", a.auth(http.HandlerFunc(a.verifyReceipt)))
	mux.Handle("POST /v1/batches/anchor", a.auth(http.HandlerFunc(a.anchorBatch)))
	mux.Handle("GET /v1/proofs/{batch_id}/{receipt_id}", a.auth(http.HandlerFunc(a.getProof)))
	return securityHeaders(mux)
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

func (a *API) auth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if a.authToken != "" {
			got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			if subtle.ConstantTimeCompare([]byte(got), []byte(a.authToken)) != 1 {
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// decodeJSON reads one strict, size-bounded JSON object.
func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body: " + err.Error()})
		return false
	}
	return true
}

func statusFor(err error) int {
	switch {
	case errors.Is(err, ErrDuplicateReceipt), errors.Is(err, ErrDuplicateBatch), errors.Is(err, ErrChainFork):
		return http.StatusConflict
	case errors.Is(err, ErrEmptyBatch):
		return http.StatusUnprocessableEntity
	case errors.Is(err, ErrBatchTooLarge):
		return http.StatusTooManyRequests
	default:
		return http.StatusBadRequest
	}
}

func (a *API) healthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "service": "chronosmesh-verifier"})
}

func (a *API) readyz(w http.ResponseWriter, _ *http.Request) {
	resp := map[string]any{
		"status": "ready", "staged": a.verifier.StagedCount(), "batches": a.store.BatchCount(),
	}
	if latest, ok := a.store.LatestAnchor(); ok {
		resp["latest_batch_id"] = latest.BatchID
		resp["latest_merkle_root"] = hex.EncodeToString(latest.MerkleRoot)
	}
	writeJSON(w, http.StatusOK, resp)
}

func (a *API) stageReceipt(w http.ResponseWriter, r *http.Request) {
	var body ReceiptJSON
	if !decodeJSON(w, r, &body) {
		return
	}
	receipt, err := body.ToReceipt()
	if err != nil {
		writeJSON(w, statusFor(err), map[string]string{"error": err.Error()})
		return
	}
	if err := a.verifier.VerifyAndStage(receipt); err != nil {
		writeJSON(w, statusFor(err), map[string]string{"error": err.Error()})
		return
	}
	a.RecordStagedID(receipt.ReceiptID)
	writeJSON(w, http.StatusAccepted, map[string]any{
		"staged": true, "receipt_id": receipt.ReceiptID, "staged_count": a.verifier.StagedCount(),
	})
}

func (a *API) verifyReceipt(w http.ResponseWriter, r *http.Request) {
	var body ReceiptJSON
	if !decodeJSON(w, r, &body) {
		return
	}
	receipt, err := body.ToReceipt()
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"is_valid": false, "failure_reason": err.Error()})
		return
	}
	if err := a.verifier.VerifyReceipt(receipt); err != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"is_valid": false, "failure_reason": err.Error(), "receipt_id": receipt.ReceiptID,
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"is_valid": true, "receipt_id": receipt.ReceiptID, "sequence_num": receipt.SequenceNum,
	})
}

type anchorRequest struct {
	BatchID string `json:"batch_id"`
}

func (a *API) anchorBatch(w http.ResponseWriter, r *http.Request) {
	var body anchorRequest
	if !decodeJSON(w, r, &body) {
		return
	}
	if _, exists := a.store.Get(body.BatchID); exists {
		writeJSON(w, http.StatusConflict, map[string]string{"error": ErrDuplicateBatch.Error() + ": " + body.BatchID})
		return
	}
	anchor, leaves, ids, err := a.verifier.AnchorBatch(body.BatchID)
	if err != nil {
		writeJSON(w, statusFor(err), map[string]string{"error": err.Error()})
		return
	}
	if err := a.store.Save(anchor, leaves, ids); err != nil {
		writeJSON(w, statusFor(err), map[string]string{"error": err.Error()})
		return
	}
	a.mu.Lock()
	a.stagedIDs = nil
	a.mu.Unlock()

	resp := map[string]any{
		"batch_id":      anchor.BatchID,
		"merkle_root":   hex.EncodeToString(anchor.MerkleRoot),
		"leaf_count":    anchor.LeafCount,
		"anchored_at":   anchor.AnchoredAt.Format(time.RFC3339Nano),
		"tenant_counts": anchor.TenantCounts,
		"receipt_ids":   ids,
	}
	// Metering publish failure must not lose the anchor: report it, and the
	// idempotency keys make a later republish safe.
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	if err := a.publisher.Publish(ctx, BillingEventsForAnchor(anchor)); err != nil {
		resp["billing_publish_error"] = err.Error()
		writeJSON(w, http.StatusBadGateway, resp)
		return
	}
	writeJSON(w, http.StatusCreated, resp)
}

func (a *API) getProof(w http.ResponseWriter, r *http.Request) {
	batchID := r.PathValue("batch_id")
	receiptID := r.PathValue("receipt_id")
	proof, anchor, ok := a.store.ProofFor(batchID, receiptID)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "receipt not found in batch"})
		return
	}
	siblings := make([]string, len(proof.Siblings))
	for i, s := range proof.Siblings {
		siblings[i] = hex.EncodeToString(s)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"batch_id":       anchor.BatchID,
		"receipt_id":     receiptID,
		"leaf_hash":      hex.EncodeToString(proof.LeafHash),
		"merkle_root":    hex.EncodeToString(proof.Root),
		"siblings":       siblings,
		"directions":     proof.Directions, // true = sibling on the right
		"leaf_count":     anchor.LeafCount,
		"anchored_at":    anchor.AnchoredAt.Format(time.RFC3339Nano),
		"proof_verified": VerifyProof(proof),
	})
}
/* * Copyright © 2026 Devin B. Royal. * All Rights Reserved. */
''',
    'verifier/http_api_test.go': r'''/* * Copyright © 2026 Devin B. Royal. * All Rights Reserved. */
package verifier

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

// seal builds a correctly signed receipt the way the sidecar does.
func seal(t *testing.T, priv ed25519.PrivateKey, tenant, workflow, keyID string, seq uint64, prevHash []byte) Receipt {
	t.Helper()
	inHash := sha256.Sum256([]byte(fmt.Sprintf("input-%s-%d", workflow, seq)))
	outHash := sha256.Sum256([]byte(fmt.Sprintf("output-%s-%d", workflow, seq)))
	r := Receipt{
		ReceiptID:         fmt.Sprintf("0190-test-%04d", seq),
		TenantID:          tenant,
		WorkflowID:        workflow,
		SequenceNum:       seq,
		PrevReceiptHash:   append([]byte(nil), prevHash...),
		AttestedAtUnixSec: 1766544000 + int64(seq),
		AttestedAtNanos:   int32(1000 * seq),
		SignerKeyID:       keyID,
		InputPayloadHash:  inHash[:],
		OutputPayloadHash: outHash[:],
		MetadataHash:      MetadataHash(map[string]string{"tool_name": "demo"}),
	}
	r.CurrentHash = ComputeReceiptHash(r)
	r.Ed25519Signature = ed25519.Sign(priv, SignatureMessage(r.CurrentHash))
	return r
}

func TestVerifyAndStageAnchorAndHTTPProofExport(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}
	const (
		tenantID   = "tenant-acme"
		workflowID = "wf-agent-01"
		keyID      = "sidecar-ed25519-v1"
		batchID    = "batch-001"
	)
	keys := NewMemoryKeyRegistry()
	if err := keys.Register(tenantID, keyID, pub); err != nil {
		t.Fatal(err)
	}
	mv := NewMerkleVerifier(keys, NewMemoryWorkflowTracker())
	store := NewProofStore()
	api := NewAPI(mv, store)
	handler := api.Routes()

	prevHash := make([]byte, sha256.Size)
	receipts := make([]Receipt, 0, 3)
	for i := 1; i <= 3; i++ {
		r := seal(t, priv, tenantID, workflowID, keyID, uint64(i), prevHash)
		if err := mv.VerifyAndStage(r); err != nil {
			t.Fatalf("VerifyAndStage seq %d: %v", i, err)
		}
		api.RecordStagedID(r.ReceiptID)
		receipts = append(receipts, r)
		prevHash = r.CurrentHash
	}

	// Health.
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("healthz = %d", rec.Code)
	}

	// Anchor over HTTP.
	body, _ := json.Marshal(map[string]string{"batch_id": batchID})
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/batches/anchor", bytes.NewReader(body)))
	if rec.Code != http.StatusCreated {
		t.Fatalf("anchor = %d body=%s", rec.Code, rec.Body.String())
	}
	var anchorResp struct {
		BatchID      string            `json:"batch_id"`
		MerkleRoot   string            `json:"merkle_root"`
		LeafCount    int               `json:"leaf_count"`
		TenantCounts map[string]uint64 `json:"tenant_counts"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &anchorResp); err != nil {
		t.Fatal(err)
	}
	if anchorResp.LeafCount != 3 || anchorResp.TenantCounts[tenantID] != 3 || len(anchorResp.MerkleRoot) != 64 {
		t.Fatalf("bad anchor response: %+v", anchorResp)
	}

	// Export and independently verify a proof for every receipt.
	for _, r := range receipts {
		rec = httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/proofs/"+batchID+"/"+r.ReceiptID, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("proof %s = %d body=%s", r.ReceiptID, rec.Code, rec.Body.String())
		}
		var pr struct {
			LeafHash   string   `json:"leaf_hash"`
			MerkleRoot string   `json:"merkle_root"`
			Siblings   []string `json:"siblings"`
			Directions []bool   `json:"directions"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &pr); err != nil {
			t.Fatal(err)
		}
		proof := InclusionProof{Directions: pr.Directions}
		proof.LeafHash, _ = hex.DecodeString(pr.LeafHash)
		proof.Root, _ = hex.DecodeString(pr.MerkleRoot)
		for _, s := range pr.Siblings {
			b, _ := hex.DecodeString(s)
			proof.Siblings = append(proof.Siblings, b)
		}
		if !VerifyProof(proof) {
			t.Fatalf("proof for %s does not verify", r.ReceiptID)
		}
		if pr.MerkleRoot != anchorResp.MerkleRoot {
			t.Fatalf("proof root != anchor root")
		}
	}

	// Missing receipt -> 404.
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/proofs/"+batchID+"/nope", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("missing proof = %d, want 404", rec.Code)
	}

	// Tampered receipt is rejected and stages nothing.
	tampered := seal(t, priv, tenantID, workflowID, keyID, 4, prevHash)
	tampered.CurrentHash[0] ^= 0xff
	if err := mv.VerifyAndStage(tampered); !errors.Is(err, ErrHashMismatch) {
		t.Fatalf("tampered hash err = %v, want ErrHashMismatch", err)
	}
	if mv.StagedCount() != 0 {
		t.Fatalf("tampered receipt staged something")
	}
}

func TestReplayForkAndSequenceGapRejected(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	keys := NewMemoryKeyRegistry()
	_ = keys.Register("t1", "k1", pub)
	mv := NewMerkleVerifier(keys, NewMemoryWorkflowTracker())

	genesis := seal(t, priv, "t1", "wf", "k1", 1, make([]byte, 32))
	if err := mv.VerifyAndStage(genesis); err != nil {
		t.Fatal(err)
	}
	// Exact replay.
	if err := mv.VerifyAndStage(genesis); !errors.Is(err, ErrDuplicateReceipt) {
		t.Fatalf("replay err = %v", err)
	}
	// Fork: seq 2 but prev hash is not the chain head.
	fork := seal(t, priv, "t1", "wf", "k1", 2, make([]byte, 32))
	fork.ReceiptID = "fork-2"
	fork.CurrentHash = ComputeReceiptHash(fork)
	fork.Ed25519Signature = ed25519.Sign(priv, SignatureMessage(fork.CurrentHash))
	if err := mv.VerifyAndStage(fork); !errors.Is(err, ErrChainFork) {
		t.Fatalf("fork err = %v", err)
	}
	// Gap: seq 3 directly after seq 1.
	gap := seal(t, priv, "t1", "wf", "k1", 3, genesis.CurrentHash)
	if err := mv.VerifyAndStage(gap); !errors.Is(err, ErrChainFork) {
		t.Fatalf("gap err = %v", err)
	}
	// Cross-tenant replay: same receipt relabelled to another tenant must
	// fail hash recomputation (tenant is bound into the hash).
	relabeled := genesis
	relabeled.TenantID = "t2"
	relabeled.ReceiptID = "relabeled"
	if err := mv.VerifyReceipt(relabeled); !errors.Is(err, ErrHashMismatch) {
		t.Fatalf("cross-tenant err = %v", err)
	}
	// Unknown signer.
	unknown := seal(t, priv, "t1", "wf2", "k-unknown", 1, make([]byte, 32))
	if err := mv.VerifyReceipt(unknown); !errors.Is(err, ErrUnknownSigner) {
		t.Fatalf("unknown signer err = %v", err)
	}
	// The honest seq 2 still stages after all those rejections (rejected
	// receipts advanced no state).
	second := seal(t, priv, "t1", "wf", "k1", 2, genesis.CurrentHash)
	if err := mv.VerifyAndStage(second); err != nil {
		t.Fatalf("honest seq2 after rejections: %v", err)
	}
}

func TestHTTPStageVerifyAndAuth(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	keys := NewMemoryKeyRegistry()
	_ = keys.Register("t1", "k1", pub)
	mv := NewMerkleVerifier(keys, NewMemoryWorkflowTracker())
	api := NewAPI(mv, NewProofStore(), WithAuthToken("secret-token"))
	handler := api.Routes()

	r := seal(t, priv, "t1", "wf", "k1", 1, make([]byte, 32))
	body, _ := json.Marshal(ReceiptToJSON(r))

	// No token -> 401.
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/receipts", bytes.NewReader(body)))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated stage = %d, want 401", rec.Code)
	}
	// With token -> 202.
	req := httptest.NewRequest(http.MethodPost, "/v1/receipts", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer secret-token")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("stage = %d body=%s", rec.Code, rec.Body.String())
	}
	// Verify-only endpoint reports validity without staging.
	req = httptest.NewRequest(http.MethodPost, "/v1/receipts/verify", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer secret-token")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	var vr struct {
		IsValid bool `json:"is_valid"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &vr)
	if rec.Code != http.StatusOK || !vr.IsValid {
		t.Fatalf("verify = %d %+v", rec.Code, vr)
	}
	if mv.StagedCount() != 1 {
		t.Fatalf("verify-only staged a receipt")
	}
	// Anchoring an empty batch after draining -> 422; duplicate batch -> 409.
	anchor := func(id string) int {
		b, _ := json.Marshal(map[string]string{"batch_id": id})
		req := httptest.NewRequest(http.MethodPost, "/v1/batches/anchor", bytes.NewReader(b))
		req.Header.Set("Authorization", "Bearer secret-token")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec.Code
	}
	if code := anchor("b1"); code != http.StatusCreated {
		t.Fatalf("anchor b1 = %d", code)
	}
	if code := anchor("b1"); code != http.StatusConflict {
		t.Fatalf("duplicate anchor = %d, want 409", code)
	}
	if code := anchor("b2"); code != http.StatusUnprocessableEntity {
		t.Fatalf("empty anchor = %d, want 422", code)
	}
}

func TestMerkleProofAllSizes(t *testing.T) {
	for n := 1; n <= 17; n++ {
		leaves := make([][]byte, n)
		for i := range leaves {
			h := sha256.Sum256([]byte(fmt.Sprintf("leaf-%d", i)))
			leaves[i] = domainLeafHash(h[:])
		}
		root := merkleRoot(leaves)
		for i := range leaves {
			proof, err := GenerateProof(leaves, i)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(proof.Root, root) || !VerifyProof(proof) {
				t.Fatalf("n=%d i=%d proof failed", n, i)
			}
			// A flipped sibling must not verify.
			if len(proof.Siblings) > 0 {
				proof.Siblings[0][0] ^= 0xff
				if VerifyProof(proof) {
					t.Fatalf("n=%d i=%d tampered proof verified", n, i)
				}
			}
		}
	}
}

func TestMetadataHashOrderIndependent(t *testing.T) {
	a := MetadataHash(map[string]string{"b": "2", "a": "1"})
	b := MetadataHash(map[string]string{"a": "1", "b": "2"})
	if !bytes.Equal(a, b) {
		t.Fatal("metadata hash depends on map order")
	}
	if bytes.Equal(a, MetadataHash(map[string]string{"a": "1", "b": "3"})) {
		t.Fatal("metadata hash ignores values")
	}
	// Length-prefixing: {"ab":"c"} must differ from {"a":"bc"}.
	if bytes.Equal(MetadataHash(map[string]string{"ab": "c"}), MetadataHash(map[string]string{"a": "bc"})) {
		t.Fatal("metadata hash is ambiguous across field boundaries")
	}
}
/* * Copyright © 2026 Devin B. Royal. * All Rights Reserved. */
''',
    'verifier/merkle.go': '/* * Copyright © 2026 Devin B. Royal. * All Rights Reserved. */\n// Package verifier is the ChronosMesh verification and anchoring engine:\n// it validates Ed25519-signed, hash-chained execution receipts, guards\n// against replay and chain forks, and anchors batches into a\n// domain-separated SHA-256 Merkle tree with inclusion proofs.\n//\n// Canonical hashing (must match the Rust sidecar and the Python SDK byte\n// for byte; see docs/ARCHITECTURE.md and spec/test-vectors.json):\n//\n//\tcurrent_hash = SHA-256(\n//\t    "chronosmesh.receipt.v1\\x00"\n//\t    || lp(tenant_id) || lp(workflow_id) || lp(receipt_id) || lp(signer_key_id)\n//\t    || u64be(sequence_num)\n//\t    || prev_receipt_hash || input_payload_hash || output_payload_hash\n//\t    || metadata_hash || i64be(attested_at_seconds) || i32be(attested_at_nanos))\n//\n// where lp(x) is u32be(len(x)) || x. Every identity field is bound into the\n// hash, so a receipt cannot be replayed under another tenant, workflow,\n// receipt id, or signer key. The Ed25519 signature covers\n// "chronosmesh.signature.v1\\x00" || current_hash.\npackage verifier\n\nimport (\n\t"bytes"\n\t"crypto/ed25519"\n\t"crypto/sha256"\n\t"encoding/binary"\n\t"encoding/hex"\n\t"errors"\n\t"fmt"\n\t"sort"\n\t"strings"\n\t"sync"\n\t"time"\n)\n\nconst (\n\treceiptDomain   = "chronosmesh.receipt.v1\\x00"\n\tsignatureDomain = "chronosmesh.signature.v1\\x00"\n\tmetadataDomain  = "chronosmesh.metadata.v1\\x00"\n\n\t// MaxIDLength bounds tenant/workflow/receipt/key identifiers.\n\tMaxIDLength = 128\n\t// MaxMetadataEntries bounds receipt metadata.\n\tMaxMetadataEntries = 32\n\t// MaxMetadataValueLength bounds one metadata key or value.\n\tMaxMetadataValueLength = 256\n)\n\n// Sentinel errors; callers should match with errors.Is.\nvar (\n\tErrInvalidReceipt   = errors.New("invalid receipt")\n\tErrUnknownSigner    = errors.New("unknown signer key")\n\tErrBadSignature     = errors.New("bad ed25519 signature")\n\tErrHashMismatch     = errors.New("current_hash does not recompute")\n\tErrDuplicateReceipt = errors.New("duplicate receipt_id (replay)")\n\tErrChainFork        = errors.New("hash chain fork or sequence gap")\n\tErrEmptyBatch       = errors.New("no staged receipts to anchor")\n\tErrBatchTooLarge    = errors.New("staged batch exceeds configured maximum")\n)\n\n// Receipt is one sealed execution. Hash fields are raw 32-byte values.\ntype Receipt struct {\n\tReceiptID         string\n\tTenantID          string\n\tWorkflowID        string\n\tSequenceNum       uint64\n\tPrevReceiptHash   []byte\n\tCurrentHash       []byte\n\tAttestedAtUnixSec int64\n\tAttestedAtNanos   int32\n\tSignerKeyID       string\n\tEd25519Signature  []byte\n\tInputPayloadHash  []byte\n\tOutputPayloadHash []byte\n\tMetadataHash      []byte\n\tIdempotencyKey    string\n}\n\n// InclusionProof proves one leaf is in a batch Merkle tree.\ntype InclusionProof struct {\n\tLeafHash   []byte\n\tRoot       []byte\n\tSiblings   [][]byte\n\tDirections []bool // true = sibling is on the right, false = on the left\n}\n\n// BatchAnchor is the signed-off result of anchoring one batch.\ntype BatchAnchor struct {\n\tBatchID      string\n\tMerkleRoot   []byte\n\tLeafCount    int\n\tAnchoredAt   time.Time\n\tTenantCounts map[string]uint64 // verified receipts per tenant (metering)\n}\n\n// KeyRegistry resolves a tenant\'s sidecar public key by key id, so keys can\n// rotate without invalidating receipts sealed under older key ids.\ntype KeyRegistry interface {\n\tPublicKey(tenantID, signerKeyID string) (ed25519.PublicKey, bool)\n}\n\n// WorkflowTracker enforces per tenant+workflow sequence and chain rules.\ntype WorkflowTracker interface {\n\tCheckAndAdvance(tenantID, workflowID string, seq uint64, prevHash, currentHash []byte) error\n}\n\n// --- canonical hashing -------------------------------------------------------\n\nfunc writeLP(h interface{ Write([]byte) (int, error) }, s string) {\n\tvar n [4]byte\n\tbinary.BigEndian.PutUint32(n[:], uint32(len(s)))\n\t_, _ = h.Write(n[:])\n\t_, _ = h.Write([]byte(s))\n}\n\n// MetadataHash commits to receipt metadata deterministically (sorted keys,\n// length-prefixed), independent of map iteration order.\nfunc MetadataHash(metadata map[string]string) []byte {\n\th := sha256.New()\n\t_, _ = h.Write([]byte(metadataDomain))\n\tkeys := make([]string, 0, len(metadata))\n\tfor k := range metadata {\n\t\tkeys = append(keys, k)\n\t}\n\tsort.Strings(keys)\n\tfor _, k := range keys {\n\t\twriteLP(h, k)\n\t\twriteLP(h, metadata[k])\n\t}\n\treturn h.Sum(nil)\n}\n\n// ComputeReceiptHash is the canonical current_hash. Exported so SDKs,\n// auditors, and tests recompute exactly what the sidecar sealed.\nfunc ComputeReceiptHash(r Receipt) []byte {\n\th := sha256.New()\n\t_, _ = h.Write([]byte(receiptDomain))\n\twriteLP(h, r.TenantID)\n\twriteLP(h, r.WorkflowID)\n\twriteLP(h, r.ReceiptID)\n\twriteLP(h, r.SignerKeyID)\n\tvar u64 [8]byte\n\tbinary.BigEndian.PutUint64(u64[:], r.SequenceNum)\n\t_, _ = h.Write(u64[:])\n\t_, _ = h.Write(r.PrevReceiptHash)\n\t_, _ = h.Write(r.InputPayloadHash)\n\t_, _ = h.Write(r.OutputPayloadHash)\n\t_, _ = h.Write(r.MetadataHash)\n\tvar i64 [8]byte\n\tbinary.BigEndian.PutUint64(i64[:], uint64(r.AttestedAtUnixSec))\n\t_, _ = h.Write(i64[:])\n\tvar i32 [4]byte\n\tbinary.BigEndian.PutUint32(i32[:], uint32(r.AttestedAtNanos))\n\t_, _ = h.Write(i32[:])\n\treturn h.Sum(nil)\n}\n\n// SignatureMessage is the exact byte string the Ed25519 signature covers.\nfunc SignatureMessage(currentHash []byte) []byte {\n\tmsg := make([]byte, 0, len(signatureDomain)+len(currentHash))\n\tmsg = append(msg, signatureDomain...)\n\tmsg = append(msg, currentHash...)\n\treturn msg\n}\n\n// recomputeHash keeps the blueprint\'s helper name for tests and callers that\n// only have the hash-chain fields; new code should use ComputeReceiptHash.\nfunc recomputeHash(r Receipt) []byte { return ComputeReceiptHash(r) }\n\n// ValidateReceiptShape checks field presence and sizes before any crypto.\nfunc ValidateReceiptShape(r Receipt) error {\n\tfor name, v := range map[string]string{\n\t\t"receipt_id": r.ReceiptID, "tenant_id": r.TenantID,\n\t\t"workflow_id": r.WorkflowID, "signer_key_id": r.SignerKeyID,\n\t} {\n\t\tif strings.TrimSpace(v) == "" || len(v) > MaxIDLength {\n\t\t\treturn fmt.Errorf("%w: %s must be 1..%d chars", ErrInvalidReceipt, name, MaxIDLength)\n\t\t}\n\t}\n\tif r.SequenceNum == 0 {\n\t\treturn fmt.Errorf("%w: sequence_num must start at 1", ErrInvalidReceipt)\n\t}\n\tfor name, b := range map[string][]byte{\n\t\t"prev_receipt_hash": r.PrevReceiptHash, "current_hash": r.CurrentHash,\n\t\t"input_payload_hash": r.InputPayloadHash, "output_payload_hash": r.OutputPayloadHash,\n\t\t"metadata_hash": r.MetadataHash,\n\t} {\n\t\tif len(b) != sha256.Size {\n\t\t\treturn fmt.Errorf("%w: %s must be %d bytes, got %d", ErrInvalidReceipt, name, sha256.Size, len(b))\n\t\t}\n\t}\n\tif len(r.Ed25519Signature) != ed25519.SignatureSize {\n\t\treturn fmt.Errorf("%w: ed25519_signature must be %d bytes", ErrInvalidReceipt, ed25519.SignatureSize)\n\t}\n\tif r.AttestedAtNanos < 0 || r.AttestedAtNanos > 999_999_999 {\n\t\treturn fmt.Errorf("%w: attested_at nanos out of range", ErrInvalidReceipt)\n\t}\n\tif r.SequenceNum == 1 && !bytes.Equal(r.PrevReceiptHash, make([]byte, sha256.Size)) {\n\t\treturn fmt.Errorf("%w: genesis receipt prev_receipt_hash must be all zero", ErrInvalidReceipt)\n\t}\n\treturn nil\n}\n\n// --- in-memory registries (swap for Redis/PostgreSQL in production) ---------\n\n// MemoryKeyRegistry is a concurrency-safe KeyRegistry.\ntype MemoryKeyRegistry struct {\n\tmu   sync.RWMutex\n\tkeys map[string]ed25519.PublicKey\n}\n\nfunc NewMemoryKeyRegistry() *MemoryKeyRegistry {\n\treturn &MemoryKeyRegistry{keys: make(map[string]ed25519.PublicKey)}\n}\n\nfunc (r *MemoryKeyRegistry) Register(tenantID, signerKeyID string, pub ed25519.PublicKey) error {\n\tif len(pub) != ed25519.PublicKeySize {\n\t\treturn fmt.Errorf("%w: public key must be %d bytes", ErrInvalidReceipt, ed25519.PublicKeySize)\n\t}\n\tr.mu.Lock()\n\tdefer r.mu.Unlock()\n\tr.keys[tenantID+"\\x00"+signerKeyID] = append(ed25519.PublicKey(nil), pub...)\n\treturn nil\n}\n\n// RegisterHex registers a hex-encoded public key (the sidecar logs its key\n// in this form; see CHRONOS_PUBLIC_KEYS_JSON in cmd/verifier).\nfunc (r *MemoryKeyRegistry) RegisterHex(tenantID, signerKeyID, pubHex string) error {\n\tpub, err := hex.DecodeString(strings.TrimSpace(pubHex))\n\tif err != nil {\n\t\treturn fmt.Errorf("decode public key hex: %w", err)\n\t}\n\treturn r.Register(tenantID, signerKeyID, ed25519.PublicKey(pub))\n}\n\nfunc (r *MemoryKeyRegistry) PublicKey(tenantID, signerKeyID string) (ed25519.PublicKey, bool) {\n\tr.mu.RLock()\n\tdefer r.mu.RUnlock()\n\tpub, ok := r.keys[tenantID+"\\x00"+signerKeyID]\n\treturn pub, ok\n}\n\n// MemoryWorkflowTracker enforces strictly monotonic sequences and an\n// unbroken hash chain per tenant+workflow. By default a workflow must be\n// observed from genesis (sequence 1); AllowMidStreamJoin relaxes that for\n// onboarding a workflow whose early receipts were anchored elsewhere — the\n// chain is still enforced from the first observed receipt onward.\ntype MemoryWorkflowTracker struct {\n\tmu                 sync.Mutex\n\tAllowMidStreamJoin bool\n\tstate              map[string]workflowHead\n}\n\ntype workflowHead struct {\n\tseq      uint64\n\tlastHash []byte\n}\n\nfunc NewMemoryWorkflowTracker() *MemoryWorkflowTracker {\n\treturn &MemoryWorkflowTracker{state: make(map[string]workflowHead)}\n}\n\nfunc (t *MemoryWorkflowTracker) CheckAndAdvance(tenantID, workflowID string, seq uint64, prevHash, currentHash []byte) error {\n\tt.mu.Lock()\n\tdefer t.mu.Unlock()\n\tkey := tenantID + "\\x00" + workflowID\n\thead, seen := t.state[key]\n\tif !seen {\n\t\tif seq != 1 && !t.AllowMidStreamJoin {\n\t\t\treturn fmt.Errorf("%w: first observed sequence for %s/%s is %d, want 1 (or enable mid-stream join)", ErrChainFork, tenantID, workflowID, seq)\n\t\t}\n\t} else {\n\t\tif seq != head.seq+1 {\n\t\t\treturn fmt.Errorf("%w: sequence %d, want %d", ErrChainFork, seq, head.seq+1)\n\t\t}\n\t\tif !bytes.Equal(prevHash, head.lastHash) {\n\t\t\treturn fmt.Errorf("%w: prev_receipt_hash does not match chain head", ErrChainFork)\n\t\t}\n\t}\n\tt.state[key] = workflowHead{seq: seq, lastHash: append([]byte(nil), currentHash...)}\n\treturn nil\n}\n\n// --- Merkle tree --------------------------------------------------------------\n\nfunc domainLeafHash(currentHash []byte) []byte {\n\th := sha256.New()\n\t_, _ = h.Write([]byte{0x00})\n\t_, _ = h.Write(currentHash)\n\treturn h.Sum(nil)\n}\n\nfunc domainNodeHash(left, right []byte) []byte {\n\th := sha256.New()\n\t_, _ = h.Write([]byte{0x01})\n\t_, _ = h.Write(left)\n\t_, _ = h.Write(right)\n\treturn h.Sum(nil)\n}\n\n// merkleRoot folds leaves pairwise, duplicating an odd trailing leaf.\nfunc merkleRoot(leaves [][]byte) []byte {\n\tif len(leaves) == 0 {\n\t\treturn nil\n\t}\n\tlevel := leaves\n\tfor len(level) > 1 {\n\t\tnext := make([][]byte, 0, (len(level)+1)/2)\n\t\tfor i := 0; i < len(level); i += 2 {\n\t\t\tright := level[i]\n\t\t\tif i+1 < len(level) {\n\t\t\t\tright = level[i+1]\n\t\t\t}\n\t\t\tnext = append(next, domainNodeHash(level[i], right))\n\t\t}\n\t\tlevel = next\n\t}\n\treturn level[0]\n}\n\n// GenerateProof builds an inclusion proof for leaves[index].\nfunc GenerateProof(leaves [][]byte, index int) (InclusionProof, error) {\n\tif index < 0 || index >= len(leaves) {\n\t\treturn InclusionProof{}, fmt.Errorf("%w: leaf index %d out of range", ErrInvalidReceipt, index)\n\t}\n\tproof := InclusionProof{LeafHash: append([]byte(nil), leaves[index]...)}\n\tlevel := leaves\n\tidx := index\n\tfor len(level) > 1 {\n\t\tvar sibling []byte\n\t\tsiblingOnRight := idx%2 == 0\n\t\tswitch {\n\t\tcase siblingOnRight && idx+1 < len(level):\n\t\t\tsibling = level[idx+1]\n\t\tcase siblingOnRight: // odd trailing leaf duplicates itself\n\t\t\tsibling = level[idx]\n\t\tdefault:\n\t\t\tsibling = level[idx-1]\n\t\t}\n\t\tproof.Siblings = append(proof.Siblings, append([]byte(nil), sibling...))\n\t\tproof.Directions = append(proof.Directions, siblingOnRight)\n\t\tnext := make([][]byte, 0, (len(level)+1)/2)\n\t\tfor i := 0; i < len(level); i += 2 {\n\t\t\tright := level[i]\n\t\t\tif i+1 < len(level) {\n\t\t\t\tright = level[i+1]\n\t\t\t}\n\t\t\tnext = append(next, domainNodeHash(level[i], right))\n\t\t}\n\t\tlevel = next\n\t\tidx /= 2\n\t}\n\tproof.Root = append([]byte(nil), level[0]...)\n\treturn proof, nil\n}\n\n// VerifyProof checks an inclusion proof against its claimed root. It needs\n// no keys and no server: any counterparty can run it offline.\nfunc VerifyProof(p InclusionProof) bool {\n\tif len(p.LeafHash) != sha256.Size || len(p.Root) != sha256.Size ||\n\t\tlen(p.Siblings) != len(p.Directions) {\n\t\treturn false\n\t}\n\tcur := p.LeafHash\n\tfor i, sibling := range p.Siblings {\n\t\tif len(sibling) != sha256.Size {\n\t\t\treturn false\n\t\t}\n\t\tif p.Directions[i] {\n\t\t\tcur = domainNodeHash(cur, sibling)\n\t\t} else {\n\t\t\tcur = domainNodeHash(sibling, cur)\n\t\t}\n\t}\n\treturn bytes.Equal(cur, p.Root)\n}\n\n// --- verifier -----------------------------------------------------------------\n\n// MerkleVerifier validates receipts and stages them for batch anchoring.\n// Safe for concurrent use.\ntype MerkleVerifier struct {\n\tkeys    KeyRegistry\n\ttracker WorkflowTracker\n\n\t// MaxStaged bounds one batch (backpressure); 0 means the default.\n\tMaxStaged int\n\t// Now is injectable for deterministic tests.\n\tNow func() time.Time\n\n\tmu           sync.Mutex\n\tpending      [][]byte // leaf hashes, in staging order\n\tpendingIDs   []string\n\tpendingCount map[string]uint64\n\tindex        map[string]int // receiptID -> leaf index in current batch\n\tseen         map[string]struct{}\n}\n\nconst DefaultMaxStaged = 10_000\n\nfunc NewMerkleVerifier(keys KeyRegistry, tracker WorkflowTracker) *MerkleVerifier {\n\treturn &MerkleVerifier{\n\t\tkeys:         keys,\n\t\ttracker:      tracker,\n\t\tNow:          time.Now,\n\t\tpendingCount: make(map[string]uint64),\n\t\tindex:        make(map[string]int),\n\t\tseen:         make(map[string]struct{}),\n\t}\n}\n\n// VerifyReceipt checks shape, hash recomputation, and signature only — no\n// chain state, no staging. This is the counterparty/offline check.\nfunc (v *MerkleVerifier) VerifyReceipt(r Receipt) error {\n\tif err := ValidateReceiptShape(r); err != nil {\n\t\treturn err\n\t}\n\tif !bytes.Equal(ComputeReceiptHash(r), r.CurrentHash) {\n\t\treturn ErrHashMismatch\n\t}\n\tpub, ok := v.keys.PublicKey(r.TenantID, r.SignerKeyID)\n\tif !ok {\n\t\treturn fmt.Errorf("%w: tenant=%s key=%s", ErrUnknownSigner, r.TenantID, r.SignerKeyID)\n\t}\n\tif !ed25519.Verify(pub, SignatureMessage(r.CurrentHash), r.Ed25519Signature) {\n\t\treturn ErrBadSignature\n\t}\n\treturn nil\n}\n\n// VerifyAndStage validates a receipt (shape, recomputation, signature,\n// replay, chain order) and stages its leaf for the next AnchorBatch.\n// A rejected receipt advances no state.\nfunc (v *MerkleVerifier) VerifyAndStage(r Receipt) error {\n\tif err := v.VerifyReceipt(r); err != nil {\n\t\treturn err\n\t}\n\tv.mu.Lock()\n\tdefer v.mu.Unlock()\n\tmax := v.MaxStaged\n\tif max <= 0 {\n\t\tmax = DefaultMaxStaged\n\t}\n\tif len(v.pending) >= max {\n\t\treturn ErrBatchTooLarge\n\t}\n\tif _, dup := v.seen[r.ReceiptID]; dup {\n\t\treturn fmt.Errorf("%w: %s", ErrDuplicateReceipt, r.ReceiptID)\n\t}\n\tif v.tracker != nil {\n\t\tif err := v.tracker.CheckAndAdvance(r.TenantID, r.WorkflowID, r.SequenceNum, r.PrevReceiptHash, r.CurrentHash); err != nil {\n\t\t\treturn err\n\t\t}\n\t}\n\tv.seen[r.ReceiptID] = struct{}{}\n\tv.index[r.ReceiptID] = len(v.pending)\n\tv.pending = append(v.pending, domainLeafHash(r.CurrentHash))\n\tv.pendingIDs = append(v.pendingIDs, r.ReceiptID)\n\tv.pendingCount[r.TenantID]++\n\treturn nil\n}\n\n// StagedCount reports how many receipts wait for anchoring.\nfunc (v *MerkleVerifier) StagedCount() int {\n\tv.mu.Lock()\n\tdefer v.mu.Unlock()\n\treturn len(v.pending)\n}\n\n// AnchorBatch seals every staged receipt into one Merkle batch and clears\n// the staging area. It returns the anchor plus the leaves and receipt ids\n// (in leaf order) so the caller can persist them in a ProofStore.\nfunc (v *MerkleVerifier) AnchorBatch(batchID string) (BatchAnchor, [][]byte, []string, error) {\n\tif strings.TrimSpace(batchID) == "" || len(batchID) > MaxIDLength {\n\t\treturn BatchAnchor{}, nil, nil, fmt.Errorf("%w: batch_id must be 1..%d chars", ErrInvalidReceipt, MaxIDLength)\n\t}\n\tv.mu.Lock()\n\tdefer v.mu.Unlock()\n\tif len(v.pending) == 0 {\n\t\treturn BatchAnchor{}, nil, nil, ErrEmptyBatch\n\t}\n\tleaves := v.pending\n\tids := v.pendingIDs\n\tcounts := v.pendingCount\n\tanchor := BatchAnchor{\n\t\tBatchID:      batchID,\n\t\tMerkleRoot:   merkleRoot(leaves),\n\t\tLeafCount:    len(leaves),\n\t\tAnchoredAt:   v.Now().UTC(),\n\t\tTenantCounts: counts,\n\t}\n\tv.pending = nil\n\tv.pendingIDs = nil\n\tv.pendingCount = make(map[string]uint64)\n\tv.index = make(map[string]int)\n\treturn anchor, leaves, ids, nil\n}\n/* * Copyright © 2026 Devin B. Royal. * All Rights Reserved. */\n',
    'verifier/publisher.go': r'''/* * Copyright © 2026 Devin B. Royal. * All Rights Reserved. */
package verifier

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/segmentio/kafka-go"
)

// BillingEvent is one tenant's metered usage for one anchored batch.
// IdempotencyKey (batch_id + tenant_id) lets consumers deduplicate
// redeliveries, so a retried publish can never double-bill.
type BillingEvent struct {
	BatchID        string    `json:"batch_id"`
	TenantID       string    `json:"tenant_id"`
	VerifiedCount  uint64    `json:"verified_count"`
	MerkleRootHex  string    `json:"merkle_root_hex"`
	AnchoredAt     time.Time `json:"anchored_at"`
	IdempotencyKey string    `json:"idempotency_key"`
}

// BillingEventsForAnchor expands an anchor into one event per tenant.
func BillingEventsForAnchor(a BatchAnchor) []BillingEvent {
	events := make([]BillingEvent, 0, len(a.TenantCounts))
	for tenant, count := range a.TenantCounts {
		events = append(events, BillingEvent{
			BatchID:        a.BatchID,
			TenantID:       tenant,
			VerifiedCount:  count,
			MerkleRootHex:  hex.EncodeToString(a.MerkleRoot),
			AnchoredAt:     a.AnchoredAt,
			IdempotencyKey: a.BatchID + ":" + tenant,
		})
	}
	return events
}

// BillingPublisher is the metering seam. Broker integration is strictly
// optional: the core verifier runs with NoopPublisher and no Kafka at all.
type BillingPublisher interface {
	Publish(ctx context.Context, events []BillingEvent) error
	Close() error
}

// NoopPublisher discards events (broker disabled). Anchoring, proofs, and
// the HTTP API are unaffected.
type NoopPublisher struct{}

func (NoopPublisher) Publish(context.Context, []BillingEvent) error { return nil }
func (NoopPublisher) Close() error                                  { return nil }

// KafkaPublisher publishes billing events to Kafka/Redpanda. The tenant id
// is the message key, so per-tenant ordering is preserved within a partition.
type KafkaPublisher struct {
	writer *kafka.Writer
}

func NewKafkaPublisher(brokers []string, topic string) (*KafkaPublisher, error) {
	clean := make([]string, 0, len(brokers))
	for _, b := range brokers {
		if b = strings.TrimSpace(b); b != "" {
			clean = append(clean, b)
		}
	}
	if len(clean) == 0 {
		return nil, fmt.Errorf("kafka publisher: no brokers configured")
	}
	if strings.TrimSpace(topic) == "" {
		topic = "chronos.billing.events"
	}
	return &KafkaPublisher{writer: &kafka.Writer{
		Addr:                   kafka.TCP(clean...),
		Topic:                  topic,
		Balancer:               &kafka.Hash{},
		RequiredAcks:           kafka.RequireAll,
		AllowAutoTopicCreation: false,
	}}, nil
}

func (p *KafkaPublisher) Publish(ctx context.Context, events []BillingEvent) error {
	if len(events) == 0 {
		return nil
	}
	msgs := make([]kafka.Message, 0, len(events))
	for _, e := range events {
		body, err := json.Marshal(e)
		if err != nil {
			return fmt.Errorf("marshal billing event: %w", err)
		}
		msgs = append(msgs, kafka.Message{
			Key:   []byte(e.TenantID),
			Value: body,
			Headers: []kafka.Header{
				{Key: "idempotency-key", Value: []byte(e.IdempotencyKey)},
			},
		})
	}
	if err := p.writer.WriteMessages(ctx, msgs...); err != nil {
		return fmt.Errorf("publish billing events: %w", err)
	}
	return nil
}

func (p *KafkaPublisher) Close() error { return p.writer.Close() }

// PublisherFromEnv builds the publisher the deployment asked for:
// broker disabled (the default) returns NoopPublisher and never dials.
func PublisherFromEnv(enabled bool, brokersCSV, topic string) (BillingPublisher, error) {
	if !enabled {
		return NoopPublisher{}, nil
	}
	return NewKafkaPublisher(strings.Split(brokersCSV, ","), topic)
}
/* * Copyright © 2026 Devin B. Royal. * All Rights Reserved. */
''',
    'verifier/vectors_test.go': r'''/* * Copyright © 2026 Devin B. Royal. * All Rights Reserved. */
package verifier

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

// TestCrossLanguageVectors pins Go hashing/signatures/Merkle to the shared
// spec vectors the Rust sidecar and Python SDK also reproduce.
func TestCrossLanguageVectors(t *testing.T) {
	body, err := os.ReadFile("../spec/test-vectors.json")
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	var doc struct {
		PublicKeyHex    string            `json:"public_key_hex"`
		Metadata        map[string]string `json:"metadata"`
		MetadataHashHex string            `json:"metadata_hash_hex"`
		Receipts        []ReceiptJSON     `json:"receipts"`
		LeafHashesHex   []string          `json:"leaf_hashes_hex"`
		MerkleRootHex   string            `json:"merkle_root_hex"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(MetadataHash(doc.Metadata)); got != doc.MetadataHashHex {
		t.Fatalf("metadata hash = %s, want %s", got, doc.MetadataHashHex)
	}
	keys := NewMemoryKeyRegistry()
	if err := keys.RegisterHex("tenant-acme", "sidecar-ed25519-v1", doc.PublicKeyHex); err != nil {
		t.Fatal(err)
	}
	mv := NewMerkleVerifier(keys, NewMemoryWorkflowTracker())
	var leaves [][]byte
	for i, rj := range doc.Receipts {
		r, err := rj.ToReceipt()
		if err != nil {
			t.Fatal(err)
		}
		if err := mv.VerifyAndStage(r); err != nil {
			t.Fatalf("vector receipt %d rejected: %v", i, err)
		}
		leaf := domainLeafHash(r.CurrentHash)
		if hex.EncodeToString(leaf) != doc.LeafHashesHex[i] {
			t.Fatalf("leaf %d mismatch", i)
		}
		leaves = append(leaves, leaf)
	}
	if got := hex.EncodeToString(merkleRoot(leaves)); got != doc.MerkleRootHex {
		t.Fatalf("merkle root = %s, want %s", got, doc.MerkleRootHex)
	}
	anchor, _, _, err := mv.AnchorBatch("vector-batch")
	if err != nil {
		t.Fatal(err)
	}
	wantRoot, _ := hex.DecodeString(doc.MerkleRootHex)
	if !bytes.Equal(anchor.MerkleRoot, wantRoot) || anchor.TenantCounts["tenant-acme"] != 3 {
		t.Fatalf("anchor mismatch: %+v", anchor)
	}
}
/* * Copyright © 2026 Devin B. Royal. * All Rights Reserved. */
''',
}


def _self_source() -> str | None:
    try:
        return Path(__file__).read_text(encoding="utf-8")
    except (OSError, NameError):
        return None


def _all_files() -> dict[str, str]:
    files = dict(FILES)
    own = _self_source()
    if own is not None:
        files["build_chronosmesh.py"] = own
    return files


def _manifest(files: dict[str, str]) -> str:
    lines = []
    for rel in sorted(files):
        digest = hashlib.sha256(files[rel].encode("utf-8")).hexdigest()
        lines.append(f"{digest}  {rel}")
    return "\n".join(lines) + "\n"


def _atomic_write(path: Path, content: str, executable: bool) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".chronos-tmp-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, 0o755 if executable else 0o644)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _safe_join(out_dir: Path, rel: str) -> Path:
    target = (out_dir / rel).resolve()
    if out_dir.resolve() not in target.parents and target != out_dir.resolve():
        raise ValueError(f"refusing path outside out-dir: {rel}")
    return target


def generate(out_dir: Path, force: bool) -> int:
    files = _all_files()
    files["MANIFEST.sha256"] = _manifest(files)

    conflicts, identical = [], 0
    for rel, content in files.items():
        target = _safe_join(out_dir, rel)
        if target.is_file():
            if target.read_text(encoding="utf-8", errors="replace") == content:
                identical += 1
            else:
                conflicts.append(rel)
    if conflicts and not force:
        print(f"refusing to overwrite {len(conflicts)} modified file(s) "
              f"in {out_dir} without --force:", file=sys.stderr)
        for rel in conflicts:
            print(f"  {rel}", file=sys.stderr)
        return 2

    written = 0
    for rel in sorted(files):
        target = _safe_join(out_dir, rel)
        if target.is_file() and \
                target.read_text(encoding="utf-8", errors="replace") == files[rel]:
            continue
        _atomic_write(target, files[rel], rel in EXECUTABLE or rel == "build_chronosmesh.py")
        written += 1
    print(f"ChronosMesh v{VERSION} -> {out_dir}: "
          f"{written} written, {identical} unchanged, {len(files)} total files")
    print("Next: python3 examples/demo.py   |   bash scripts/run-tests.sh   |   "
          "podman compose up --build")
    return 0


def check(out_dir: Path) -> int:
    manifest_path = out_dir / "MANIFEST.sha256"
    if not manifest_path.is_file():
        print(f"no MANIFEST.sha256 in {out_dir}", file=sys.stderr)
        return 2
    bad = []
    for line in manifest_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        digest, rel = line.split("  ", 1)
        target = _safe_join(out_dir, rel)
        if not target.is_file():
            bad.append(f"missing: {rel}")
        elif hashlib.sha256(target.read_bytes()).hexdigest() != digest:
            bad.append(f"modified: {rel}")
    if bad:
        print(f"check FAILED for {out_dir}:", file=sys.stderr)
        for entry in bad:
            print(f"  {entry}", file=sys.stderr)
        return 1
    print(f"check OK: {out_dir} matches MANIFEST.sha256")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Materialize the complete ChronosMesh repository "
                    "(stdlib only, atomic writes).")
    parser.add_argument("--out-dir", default="./chronosmesh",
                        help="output directory (default ./chronosmesh)")
    parser.add_argument("--force", action="store_true",
                        help="overwrite existing files that differ")
    parser.add_argument("--check", action="store_true",
                        help="verify --out-dir against its MANIFEST.sha256 and exit")
    parser.add_argument("--list", action="store_true",
                        help="list the files that would be generated and exit")
    args = parser.parse_args(argv)

    if args.list:
        for rel in sorted(_all_files()):
            print(rel)
        print("MANIFEST.sha256")
        return 0
    out_dir = Path(args.out_dir)
    if args.check:
        return check(out_dir)
    return generate(out_dir, force=args.force)


if __name__ == "__main__":
    raise SystemExit(main())
# Copyright © 2026 Devin B. Royal. All Rights Reserved.
