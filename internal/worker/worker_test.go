package worker

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/RivoCP/agent/internal/config"
	"github.com/RivoCP/agent/internal/datalog"
	"github.com/RivoCP/agent/internal/handlers"
)

type slowStubHandler struct {
	tables  []string
	delay   time.Duration
	onDone  func(id int)
}

func (s *slowStubHandler) Tables() []string { return s.tables }
func (s *slowStubHandler) Handle(_ context.Context, job datalog.Job, _ *handlers.ReloadQueue) (string, error) {
	if s.delay > 0 {
		time.Sleep(s.delay)
	}
	if s.onDone != nil {
		s.onDone(job.DatalogID)
	}
	return "ok", nil
}

func TestTwoLaneAsyncJobDoesNotBlockFastLane(t *testing.T) {
	var ackMu sync.Mutex
	acked := make([]int, 0, 2)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodPost && len(r.URL.Path) > 0 {
			ackMu.Lock()
			acked = append(acked, len(acked)+1)
			ackMu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"acknowledged": true})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
	}))
	defer srv.Close()

	cfg := config.Config{
		ServerID:      1,
		NodeName:      "test-node",
		PanelAPIURL:   srv.URL,
		PanelAPIToken: "test-token",
		DryRun:        true,
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	w := New(cfg, logger)

	var orderMu sync.Mutex
	finishOrder := make([]int, 0, 2)
	recordFinish := func(id int) {
		orderMu.Lock()
		finishOrder = append(finishOrder, id)
		orderMu.Unlock()
	}

	w.registry.Register(&slowStubHandler{tables: []string{"rivo_security_audits"}, delay: 120 * time.Millisecond, onDone: recordFinish})
	w.registry.Register(&slowStubHandler{tables: []string{"web_domain"}, delay: 0, onDone: recordFinish})

	jobs := []datalog.Job{
		{DatalogID: 10, DBTable: "rivo_security_audits", Action: "i"},
		{DatalogID: 11, DBTable: "web_domain", Action: "i"},
	}

	if err := w.processBatch(context.Background(), jobs); err != nil {
		t.Fatalf("processBatch failed: %v", err)
	}
	w.WaitAsync()

	orderMu.Lock()
	defer orderMu.Unlock()
	if len(finishOrder) != 2 {
		t.Fatalf("expected 2 finished jobs, got %d", len(finishOrder))
	}
	// Fast-lane job #11 must finish BEFORE slow async job #10
	if finishOrder[0] != 11 || finishOrder[1] != 10 {
		t.Fatalf("expected fast-lane job 11 before async job 10, got order %v", finishOrder)
	}
}
