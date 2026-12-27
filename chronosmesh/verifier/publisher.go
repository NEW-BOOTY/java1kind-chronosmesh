/* * Copyright © 2026 Devin B. Royal. * All Rights Reserved. */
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
