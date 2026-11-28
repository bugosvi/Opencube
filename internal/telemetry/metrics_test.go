package telemetry

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestRegistryPrometheus004ExpositionAndEscaping(t *testing.T) {
	reg := NewRegistry()
	reg.SetBuildInfo("v0.4.0", "multi", "postgres")
	reg.SetTunnelCountFunc(func() int { return 3 })
	reg.RecordSignalIngested("k8s-events", "OOMKilled", "high")
	reg.RecordGuardrailDecision("auto-git")
	reg.RecordProposalOutcome("auto_merged")
	reg.RecordLLMRCA("openai", "tool-loop", "ok", 250*time.Millisecond)
	reg.RecordAuditEvent(`proposal."quoted"\newline` + "\n" + `event`)
	reg.RecordChatOps("slack", "ok")

	var buf bytes.Buffer
	if err := reg.RenderPrometheus(&buf); err != nil {
		t.Fatalf("RenderPrometheus: %v", err)
	}
	out := buf.String()

	required := []string{
		"# HELP opencube_build_info OpenCube Hub build and runtime metadata.",
		"# TYPE opencube_build_info gauge",
		`opencube_build_info{db_driver="postgres",hub_mode="multi",version="v0.4.0"} 1`,
		"# TYPE opencube_agent_tunnels_active gauge",
		"opencube_agent_tunnels_active 3",
		`opencube_signals_ingested_total{severity="high",signal_type="OOMKilled",source="k8s-events"} 1`,
		`opencube_guardrail_decisions_total{effect="auto-git"} 1`,
		`opencube_proposals_total{outcome="auto_merged"} 1`,
		`opencube_llm_rca_invocations_total{mode="tool-loop",outcome="ok",provider="openai"} 1`,
		`opencube_llm_rca_duration_seconds_bucket{provider="openai",le="0.25"} 1`,
		`opencube_llm_rca_duration_seconds_bucket{provider="openai",le="+Inf"} 1`,
		`opencube_llm_rca_duration_seconds_count{provider="openai"} 1`,
		`opencube_audit_events_total{action="proposal.\"quoted\"\\newline\nevent"} 1`,
		`opencube_chatops_notifications_total{outcome="ok",provider="slack"} 1`,
	}
	for _, want := range required {
		if !strings.Contains(out, want) {
			t.Errorf("Prometheus output missing expected line %q\nFull output:\n%s", want, out)
		}
	}
}

func TestMetricsHandlerBearerAuthAndConcurrency(t *testing.T) {
	reg := NewRegistry()

	// Concurrent updates under -race
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			reg.RecordSignalIngested("prometheus", "HighCPU", "medium")
			reg.ObserveHistogram("opencube_http_request_duration_seconds", 0.042, "method", "GET", "route", "/api/v1/clusters")
			var b bytes.Buffer
			_ = reg.RenderPrometheus(&b)
		}(i)
	}
	wg.Wait()

	h := reg.Handler("secret-metrics-token")

	// Missing token -> 401
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without bearer token, got %d", rec.Code)
	}

	// Wrong token -> 401
	rec2 := httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	req2.Header.Set("Authorization", "Bearer wrong-token")
	h.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 with wrong token, got %d", rec2.Code)
	}

	// Valid token -> 200 with Prometheus 0.0.4 Content-Type
	rec3 := httptest.NewRecorder()
	req3 := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	req3.Header.Set("Authorization", "Bearer secret-metrics-token")
	h.ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusOK {
		t.Fatalf("expected 200 with valid bearer token, got %d", rec3.Code)
	}
	if ct := rec3.Header().Get("Content-Type"); ct != PrometheusContentType {
		t.Fatalf("unexpected Content-Type %q", ct)
	}
	body := rec3.Body.String()
	if !strings.Contains(body, `opencube_signals_ingested_total{severity="medium",signal_type="HighCPU",source="prometheus"} 32`) {
		t.Fatalf("expected 32 concurrent signal counts, got:\n%s", body)
	}
	if !strings.Contains(body, `opencube_http_request_duration_seconds_bucket{method="GET",route="/api/v1/clusters",le="+Inf"} 32`) {
		t.Fatalf("expected +Inf bucket == 32, got:\n%s", body)
	}
}

func TestNormalizeRoutePreventsCardinalityExplosion(t *testing.T) {
	if got := NormalizeRoute("GET /api/v1/clusters/{id}/explorer/nodes", "/api/v1/clusters/cls-12345678/explorer/nodes"); got != "/api/v1/clusters/{id}/explorer/nodes" {
		t.Fatalf("expected Go 1.22 ServeMux pattern preserved, got %q", got)
	}
	if got := NormalizeRoute("", "/api/v1/proposals/prp-a1b2c3d4/approve"); got != "/api/v1/proposals/:id/approve" {
		t.Fatalf("expected dynamic proposal ID normalized, got %q", got)
	}
	if got := NormalizeRoute("", "/random-unauthenticated-probe-9999"); got != "/unmatched" {
		t.Fatalf("expected unknown non-API path collapsed to /unmatched, got %q", got)
	}
	if got := NormalizeRoute("", "/api/v1/nonexistent/probe/12345"); got != "/api/unmatched" {
		t.Fatalf("expected unknown API path collapsed to /api/unmatched, got %q", got)
	}

	reg := NewRegistry()
	mw := reg.HTTPMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	for i := 0; i < 200; i++ {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest("CUSTOMMETHOD", "/rand-"+strings.Repeat("x", (i%20)+1)+"/"+string(rune('a'+(i%26))), nil)
		mw.ServeHTTP(rec, req)
	}
	var buf bytes.Buffer
	_ = reg.RenderPrometheus(&buf)
	out := buf.String()
	if !strings.Contains(out, `opencube_http_requests_total{method="OTHER",route="/unmatched",status="404"} 200`) {
		t.Fatalf("expected 200 random requests collapsed into single OTHER+/unmatched series, got:\n%s", out)
	}
}
