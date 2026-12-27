/* * Copyright © 2026 Devin B. Royal. * All Rights Reserved. */
// Command verifier runs the ChronosMesh verification & anchoring service.
//
// Environment:
//
//	CHRONOS_HTTP_ADDR            listen address (default 127.0.0.1:8080)
//	CHRONOS_API_TOKEN            bearer token required on /v1/* (recommended)
//	CHRONOS_PUBLIC_KEYS_JSON     {"tenant:key-id":"<hex ed25519 public key>", ...}
//	CHRONOS_PUBLIC_KEYS_FILE     same JSON, from a file (preferred over env)
//	CHRONOS_ALLOW_MIDSTREAM_JOIN "true" to accept a workflow first seen past seq 1
//	BILLING_BROKER_ENABLED       "true" enables Kafka/Redpanda metering publish
//	KAFKA_BROKERS                comma-separated brokers (only when enabled)
//	KAFKA_BILLING_TOPIC          default chronos.billing.events
package main

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	verifier "chronosmesh/verifier"
)

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func loadKeys(reg *verifier.MemoryKeyRegistry) (int, error) {
	raw := strings.TrimSpace(os.Getenv("CHRONOS_PUBLIC_KEYS_JSON"))
	if path := strings.TrimSpace(os.Getenv("CHRONOS_PUBLIC_KEYS_FILE")); path != "" {
		body, err := os.ReadFile(path)
		if err != nil {
			return 0, err
		}
		raw = strings.TrimSpace(string(body))
	}
	if raw == "" {
		return 0, nil
	}
	var entries map[string]string
	if err := json.Unmarshal([]byte(raw), &entries); err != nil {
		return 0, err
	}
	for id, pubHex := range entries {
		tenant, keyID, found := strings.Cut(id, ":")
		if !found || tenant == "" || keyID == "" {
			return 0, errors.New("public key entry must be \"tenant:key-id\": " + id)
		}
		if err := reg.RegisterHex(tenant, keyID, pubHex); err != nil {
			return 0, err
		}
	}
	return len(entries), nil
}

func main() {
	// Container healthcheck: `verifier --healthcheck` probes /healthz on
	// the configured address and exits 0/1 (no curl/wget in the image).
	if len(os.Args) > 1 && os.Args[1] == "--healthcheck" {
		addr := envOr("CHRONOS_HTTP_ADDR", "127.0.0.1:8080")
		host, port, found := strings.Cut(addr, ":")
		if !found {
			os.Exit(1)
		}
		if host == "0.0.0.0" || host == "" {
			host = "127.0.0.1"
		}
		client := &http.Client{Timeout: 2 * time.Second}
		resp, err := client.Get("http://" + host + ":" + port + "/healthz")
		if err != nil || resp.StatusCode != http.StatusOK {
			os.Exit(1)
		}
		_ = resp.Body.Close()
		return
	}
	log.SetFlags(log.LstdFlags | log.LUTC)

	keys := verifier.NewMemoryKeyRegistry()
	n, err := loadKeys(keys)
	if err != nil {
		log.Fatalf("load public keys: %v", err)
	}
	if n == 0 {
		log.Printf("WARNING: no sidecar public keys configured (CHRONOS_PUBLIC_KEYS_JSON/FILE); every receipt will be rejected as unknown signer")
	} else {
		log.Printf("registered %d sidecar public key(s)", n)
	}

	tracker := verifier.NewMemoryWorkflowTracker()
	tracker.AllowMidStreamJoin = strings.EqualFold(envOr("CHRONOS_ALLOW_MIDSTREAM_JOIN", "false"), "true")

	brokerEnabled := strings.EqualFold(envOr("BILLING_BROKER_ENABLED", "false"), "true")
	publisher, err := verifier.PublisherFromEnv(brokerEnabled, os.Getenv("KAFKA_BROKERS"), envOr("KAFKA_BILLING_TOPIC", "chronos.billing.events"))
	if err != nil {
		log.Fatalf("billing publisher: %v", err)
	}
	defer func() { _ = publisher.Close() }()
	log.Printf("billing broker enabled=%v", brokerEnabled)

	token := os.Getenv("CHRONOS_API_TOKEN")
	if token == "" {
		log.Printf("WARNING: CHRONOS_API_TOKEN is empty; /v1/* is unauthenticated (local development only)")
	}

	api := verifier.NewAPI(
		verifier.NewMerkleVerifier(keys, tracker),
		verifier.NewProofStore(),
		verifier.WithPublisher(publisher),
		verifier.WithAuthToken(token),
	)

	addr := envOr("CHRONOS_HTTP_ADDR", "127.0.0.1:8080")
	srv := &http.Server{
		Addr:              addr,
		Handler:           api.Routes(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()

	log.Printf("chronosmesh verifier listening on %s", addr)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("serve: %v", err)
	}
	log.Printf("chronosmesh verifier stopped")
}
/* * Copyright © 2026 Devin B. Royal. * All Rights Reserved. */
