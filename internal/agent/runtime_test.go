package agent

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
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
	if rtDefault.cfg.Version != "v0.4.0" {
		t.Fatalf("expected default agent version v0.4.0, got %q", rtDefault.cfg.Version)
	}
}

func TestAgentSPIFFESVIDFileHotReloadAndUnixSocket(t *testing.T) {
	dir := t.TempDir()
	svidPath := filepath.Join(dir, "jwt_svid.token")
	if err := os.WriteFile(svidPath, []byte("svid-token-v1\n"), 0o600); err != nil {
		t.Fatalf("write svid v1: %v", err)
	}

	var gotAuth atomic.Value
	hubSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth.Store(r.Header.Get("Authorization"))
		w.WriteHeader(http.StatusOK)
	}))
	defer hubSrv.Close()

	rt := NewRuntime(Config{
		HubURL:         hubSrv.URL,
		ClusterID:      "cls-spiffe",
		SPIFFESVIDFile: svidPath,
		HTTPClient:     hubSrv.Client(),
	})

	if err := rt.RunOnce(context.Background()); err != nil {
		t.Fatalf("RunOnce v1: %v", err)
	}
	if gotAuth.Load() != "Bearer svid-token-v1" {
		t.Fatalf("expected rotated svid v1 bearer token, got %v", gotAuth.Load())
	}

	if err := os.WriteFile(svidPath, []byte("svid-token-v2\n"), 0o600); err != nil {
		t.Fatalf("write svid v2: %v", err)
	}
	if err := rt.RunOnce(context.Background()); err != nil {
		t.Fatalf("RunOnce v2: %v", err)
	}
	if gotAuth.Load() != "Bearer svid-token-v2" {
		t.Fatalf("expected rotated svid v2 bearer token, got %v", gotAuth.Load())
	}

	sockPath := filepath.Join(dir, "agent.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix socket: %v", err)
	}
	defer ln.Close()
	unixSrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]string{"token": "unix-svid-token-99"})
		}),
	}
	go func() { _ = unixSrv.Serve(ln) }()
	defer unixSrv.Close()

	rtSock := NewRuntime(Config{
		HubURL:               hubSrv.URL,
		ClusterID:            "cls-spiffe",
		SPIFFEEndpointSocket: "unix://" + sockPath,
		HTTPClient:           hubSrv.Client(),
	})
	if err := rtSock.RunOnce(context.Background()); err != nil {
		t.Fatalf("RunOnce unix socket: %v", err)
	}
	if gotAuth.Load() != "Bearer unix-svid-token-99" {
		t.Fatalf("expected unix socket svid bearer token, got %v", gotAuth.Load())
	}
}
