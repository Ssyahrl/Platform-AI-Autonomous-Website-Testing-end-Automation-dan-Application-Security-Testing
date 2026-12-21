package execution

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestManagerPollHeartbeatOncePublishesRedactedPhaseAndMessageWithoutRedundantDBWrite(t *testing.T) {
	b := NewEventBroker(BrokerConfig{})
	defer b.Close()

	execID := "ffffffff-ffff-4fff-8fff-fffffffffff6"
	sub, err := b.Subscribe(context.Background(), execID, "")
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	defer sub.Close()

	outDir := t.TempDir()
	hbPath := filepath.Join(outDir, "heartbeat.json")
	ts := time.Date(2026, 12, 16, 6, 30, 0, 0, time.UTC)

	svc := &Service{
		broker: b,
		nowFn:  func() time.Time { return ts },
	}
	mgr := &Manager{svc: svc}

	raw, _ := json.Marshal(WorkerHeartbeat{
		Timestamp: ts.Format(time.RFC3339),
		Phase:     "nav/step-1",
		Message:   "Bearer secret-jwt-token reading /work/secrets/proxy.token",
	})
	if err := os.WriteFile(hbPath, raw, 0o600); err != nil {
		t.Fatalf("write heartbeat.json: %v", err)
	}

	// Unchanged DB timestamp ts -> publishes sanitized telemetry directly to broker without touching DB.
	nextRec, nextPhase, nextMsg := mgr.pollHeartbeatOnce(context.Background(), execID, "w-1", outDir, ts, "", "")
	if !nextRec.Equal(ts) || nextPhase != "nav_step-1" || strings.Contains(nextMsg, "secret-jwt-token") || strings.Contains(nextMsg, "/work/secrets") {
		t.Fatalf("unexpected state from pollHeartbeatOnce: ts=%v phase=%q msg=%q", nextRec, nextPhase, nextMsg)
	}

	select {
	case ev := <-sub.Events():
		if ev.Type != BrokerEventHeartbeat || ev.Heartbeat == nil {
			t.Fatalf("expected heartbeat event, got %+v", ev)
		}
		if ev.Heartbeat.Phase == nil || *ev.Heartbeat.Phase != "nav_step-1" {
			t.Fatalf("unexpected sanitized phase: %v", ev.Heartbeat.Phase)
		}
		if ev.Heartbeat.Message == nil || strings.Contains(*ev.Heartbeat.Message, "secret-jwt-token") || strings.Contains(*ev.Heartbeat.Message, "/work/secrets") {
			t.Fatalf("unredacted heartbeat message leaked secrets: %v", ev.Heartbeat.Message)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for sanitized heartbeat")
	}

	// Identical tick -> emits zero duplicate broker events.
	mgr.pollHeartbeatOnce(context.Background(), execID, "w-1", outDir, nextRec, nextPhase, nextMsg)
	select {
	case dup := <-sub.Events():
		t.Fatalf("expected zero duplicate heartbeat events, got %+v", dup)
	case <-time.After(25 * time.Millisecond):
	}
}
