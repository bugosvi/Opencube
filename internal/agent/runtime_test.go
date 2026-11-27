package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestAgentTLSDefaultsAndRetryUnseenOnPostFailure(t *testing.T) {
	// 1. Default clients must NOT set InsecureSkipVerify
	rtDefault := NewRuntime(Config{HubURL: "https://hub.example", ClusterID: "cls-1", AgentToken: "tok"})
	if tr, ok := rtDefault.hubClient.Transport.(*http.Transport); ok && tr.TLSClientConfig != nil && tr.TLSClientConfig.InsecureSkipVerify {
		t.Fatalf("expected hubClient InsecureSkipVerify to default to false")
	}
	if tr, ok := rtDefault.kubeClient.Transport.(*http.Transport); ok && tr.TLSClientConfig != nil && tr.TLSClientConfig.InsecureSkipVerify {
		t.Fatalf("expected kubeClient InsecureSkipVerify to default to false")
	}

	// 2. Empty KubeAPIURL must return ("unknown", 0)
	ver, nodes := rtDefault.probeClusterMetadata(context.Background())
	if ver != "unknown" || nodes != 0 {
		t.Fatalf("expected (unknown, 0) when KubeAPIURL is empty, got (%q, %d)", ver, nodes)
	}

	// 3. Event UID must NOT be marked seen when postHub fails, allowing retry on next cycle
	kubeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/version":
			_ = json.NewEncoder(w).Encode(map[string]string{"gitVersion": "v1.31.0"})
		case "/api/v1/nodes":
			_ = json.NewEncoder(w).Encode(map[string]any{"items": []any{1}})
		case "/api/v1/events":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []map[string]any{{
					"metadata":       map[string]string{"uid": "ev-retry-1", "namespace": "payments"},
					"involvedObject": map[string]string{"kind": "Deployment", "name": "api", "namespace": "payments"},
					"reason":         "OOMKilling",
					"message":        "OOMKilled",
					"type":           "Warning",
					"count":          1,
				}},
			})
		}
	}))
	defer kubeSrv.Close()

	var signalCalls atomic.Int32
	hubSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/agents/heartbeat" {
			w.WriteHeader(http.StatusOK)
			return
		}
		if r.URL.Path == "/api/v1/signals" {
			if signalCalls.Add(1) == 1 {
				http.Error(w, "temporary hub outage", http.StatusServiceUnavailable)
				return
			}
			w.WriteHeader(http.StatusCreated)
			return
		}
		http.NotFound(w, r)
	}))
	defer hubSrv.Close()

	rt := NewRuntime(Config{
		HubURL:     hubSrv.URL,
		ClusterID:  "cls-1",
		AgentToken: "tok",
		KubeAPIURL: kubeSrv.URL,
		HTTPClient: hubSrv.Client(),
	})

	// First cycle: signal post fails with 503 -> must NOT mark seen
	if err := rt.RunOnce(context.Background()); err != nil {
		t.Fatalf("RunOnce 1: %v", err)
	}
	if signalCalls.Load() != 1 {
		t.Fatalf("expected 1 signal call on cycle 1, got %d", signalCalls.Load())
	}

	// Second cycle: retries same event and succeeds (201) -> marks seen
	if err := rt.RunOnce(context.Background()); err != nil {
		t.Fatalf("RunOnce 2: %v", err)
	}
	if signalCalls.Load() != 2 {
		t.Fatalf("expected retry on cycle 2 (total 2 calls), got %d", signalCalls.Load())
	}

	// Third cycle: already seen -> deduplicated, no additional signal call
	if err := rt.RunOnce(context.Background()); err != nil {
		t.Fatalf("RunOnce 3: %v", err)
	}
	if signalCalls.Load() != 2 {
		t.Fatalf("expected deduplication on cycle 3 (total 2 calls), got %d", signalCalls.Load())
	}
}
