/* * Copyright © 2026 Devin B. Royal. * All Rights Reserved. */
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
