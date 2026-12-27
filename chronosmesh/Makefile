# Copyright © 2026 Devin B. Royal. All Rights Reserved.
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
