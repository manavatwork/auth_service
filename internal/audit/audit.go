package audit

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	"github.com/google/uuid"
)

// DBTX abstracts *sql.DB and *sql.Tx so audit events can commit atomically
// alongside administrative mutations.
type DBTX interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// Event describes a durable security or administrative audit record.
type Event struct {
	ActorID    *uuid.UUID
	Action     string
	TargetType string
	TargetID   string
	OldValue   any
	NewValue   any
	Metadata   any
}

// Record inserts an audit event using the provided DB connection or active transaction.
func Record(ctx context.Context, db DBTX, ev Event) error {
	oldJSON, err := marshalNullable(ev.OldValue)
	if err != nil {
		return fmt.Errorf("marshal audit old_value: %w", err)
	}
	newJSON, err := marshalNullable(ev.NewValue)
	if err != nil {
		return fmt.Errorf("marshal audit new_value: %w", err)
	}
	metaJSON, err := marshalNullable(ev.Metadata)
	if err != nil {
		return fmt.Errorf("marshal audit metadata: %w", err)
	}

	_, err = db.ExecContext(ctx, `
		INSERT INTO audit_events (id, actor_id, action, target_type, target_id, old_value, new_value, metadata, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
	`, uuid.New(), ev.ActorID, ev.Action, ev.TargetType, ev.TargetID, oldJSON, newJSON, metaJSON, time.Now().UTC())
	if err != nil {
		return fmt.Errorf("insert audit_event %q: %w", ev.Action, err)
	}
	return nil
}

func marshalNullable(v any) (any, error) {
	if v == nil {
		return nil, nil
	}
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return string(b), nil
}
