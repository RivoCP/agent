package datalog

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestClientFetchAckAndMonitor(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer secret-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/agent/jobs":
			_ = json.NewEncoder(w).Encode(JobsResponse{
				ServerID:      1,
				LastDatalogID: 10,
				Jobs: []Job{
					{DatalogID: 11, ServerID: 1, DBTable: "web_domain", Action: "u", New: map[string]any{"domain": "drloki.fun"}},
				},
			})
		case "/agent/jobs/11/ack":
			w.WriteHeader(http.StatusOK)
		case "/agent/monitor":
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	c := NewClient(srv.URL, "secret-token")
	res, err := c.FetchJobs(context.Background(), 1, 10)
	if err != nil {
		t.Fatalf("FetchJobs failed: %v", err)
	}
	if len(res.Jobs) != 1 || res.Jobs[0].DatalogID != 11 {
		t.Fatalf("unexpected jobs response: %+v", res)
	}
	if err := c.AckJob(context.Background(), 1, 11, "ok", "applied"); err != nil {
		t.Fatalf("AckJob failed: %v", err)
	}
	if err := c.PushMonitor(context.Background(), MonitorPayload{ServerID: 1, Load1: 0.2}); err != nil {
		t.Fatalf("PushMonitor failed: %v", err)
	}
}
