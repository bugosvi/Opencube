package llm_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/bugosvi/Opencube/internal/domain"
	"github.com/bugosvi/Opencube/internal/llm"
)

func TestDeterministicFallbackWhenEndpointUnconfigured(t *testing.T) {
	inv, err := llm.NewInvestigator(llm.Config{})
	if err != nil {
		t.Fatalf("NewInvestigator empty config: %v", err)
	}
	if inv.HasRemoteEndpoint() {
		t.Fatalf("expected HasRemoteEndpoint()=false when endpoint is empty")
	}

	cases := []struct {
		sigType    string
		wantAction string
		minConf    float64
	}{
		{sigType: "OOMKilled", wantAction: "rightsize-memory", minConf: 0.85},
		{sigType: "CrashLoopBackOff", wantAction: "rollback-image", minConf: 0.85},
		{sigType: "HighSaturation", wantAction: "scale-replicas", minConf: 0.85},
		{sigType: "ProbeUnhealthy", wantAction: "tune-probe", minConf: 0.85},
		{sigType: "CustomAnomaly", wantAction: "inspect-workload-logs", minConf: 0.50},
	}

	for _, tc := range cases {
		rca, err := inv.Investigate(context.Background(), llm.InvestigationInput{
			Incident: &domain.Incident{
				ID:           "inc-1",
				ClusterID:    "cls-1",
				Namespace:    "payments",
				ResourceKind: "Deployment",
				ResourceName: "checkout-api",
				SignalType:   tc.sigType,
				Severity:     domain.SeverityHigh,
				SignalCount:  2,
			},
		})
		if err != nil {
			t.Fatalf("Investigate(%s): %v", tc.sigType, err)
		}
		if rca.Provider != llm.ProviderDeterministic || rca.RecommendedAction != tc.wantAction || rca.Confidence < tc.minConf {
			t.Fatalf("unexpected fallback RCA for %s: %+v", tc.sigType, rca)
		}
		if rca.AnalyzedAt.IsZero() || rca.RootCause == "" || rca.Summary == "" {
			t.Fatalf("expected populated RCA fields, got %+v", rca)
		}
	}
}

func TestBYOOpenAICompatibleInvestigator(t *testing.T) {
	var sawAuthHeader string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawAuthHeader = r.Header.Get("Authorization")
		if r.URL.Path != "/v1/chat/completions" {
			http.NotFound(w, r)
			return
		}
		// Return markdown-fenced JSON to verify fence stripping as well
		content := "```json\n{\"root_cause\":\"Connection pool saturation in checkout-api\",\"confidence\":0.91,\"recommended_action\":\"scale-replicas\",\"summary\":\"Scale replicas from 2 to 4 via Git PR to relieve pool saturation.\"}\n```"
		_ = json.NewEncoder(w).Encode(map[string]any{
			"model": "gpt-4o-mini-enterprise",
			"choices": []map[string]any{
				{
					"message": map[string]string{
						"role":    "assistant",
						"content": content,
					},
				},
			},
		})
	}))
	defer srv.Close()

	inv, err := llm.NewInvestigator(llm.Config{
		Endpoint:   srv.URL + "/v1/chat/completions",
		APIKey:     "hub-only-secret-key",
		Model:      "gpt-4o-mini-enterprise",
		HTTPClient: srv.Client(),
	})
	if err != nil {
		t.Fatalf("NewInvestigator: %v", err)
	}
	if !inv.HasRemoteEndpoint() {
		t.Fatalf("expected HasRemoteEndpoint()=true")
	}

	rca, err := inv.Investigate(context.Background(), llm.InvestigationInput{
		Incident: &domain.Incident{
			ID:           "inc-99",
			ClusterID:    "cls-prod",
			Namespace:    "payments",
			ResourceKind: "Deployment",
			ResourceName: "checkout-api",
			SignalType:   "HighSaturation",
			Severity:     domain.SeverityCritical,
			SignalCount:  4,
		},
		Signals: []domain.Signal{
			{Type: "HighSaturation", Severity: domain.SeverityCritical, Source: "otel", Message: "HTTP 503 queue full"},
		},
	})
	if err != nil {
		t.Fatalf("Investigate BYO LLM: %v", err)
	}
	if sawAuthHeader != "Bearer hub-only-secret-key" {
		t.Fatalf("expected Hub-scoped Bearer header, got %q", sawAuthHeader)
	}
	if rca.Provider != llm.ProviderOpenAICompat || rca.Model != "gpt-4o-mini-enterprise" {
		t.Fatalf("unexpected provider/model: %+v", rca)
	}
	if rca.RecommendedAction != "scale-replicas" || rca.Confidence != 0.91 {
		t.Fatalf("unexpected RCA payload: %+v", rca)
	}
}

func TestInvestigatorEndpointValidationAndBodyLimit(t *testing.T) {
	// Plain HTTP to remote non-loopback host MUST be rejected so API keys never leak over cleartext
	if _, err := llm.NewInvestigator(llm.Config{
		Endpoint: "http://api.external-llm.example.com/v1/chat/completions",
		APIKey:   "secret",
	}); err == nil {
		t.Fatalf("expected non-loopback plain HTTP LLM endpoint to be rejected")
	}

	// HTTPS remote endpoint is permitted
	if _, err := llm.NewInvestigator(llm.Config{
		Endpoint: "https://api.external-llm.example.com/v1/chat/completions",
		APIKey:   "secret",
	}); err != nil {
		t.Fatalf("expected HTTPS LLM endpoint to be valid, got %v", err)
	}

	// Oversized response body MUST be rejected cleanly via LimitReader
	hugeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(strings.Repeat("A", 4096)))
	}))
	defer hugeSrv.Close()

	inv, err := llm.NewInvestigator(llm.Config{
		Endpoint:         hugeSrv.URL,
		MaxResponseBytes: 512,
		HTTPClient:       hugeSrv.Client(),
	})
	if err != nil {
		t.Fatalf("NewInvestigator: %v", err)
	}
	if _, err := inv.Investigate(context.Background(), llm.InvestigationInput{
		Incident: &domain.Incident{ID: "inc-huge", Namespace: "payments", ResourceName: "api"},
	}); err == nil || !strings.Contains(err.Error(), "exceeded") {
		t.Fatalf("expected response size limit error, got %v", err)
	}
}

func TestInvestigatorSSRFRedirectRefusalSanitizationAndPromptBounds(t *testing.T) {
	// 1. Reject embedded userinfo and cloud metadata / link-local IPs in ValidateEndpointURL
	forbiddenURLs := []string{
		"https://user:secret@api.example.com/v1/chat/completions",
		"https://169.254.169.254/latest/meta-data/",
		"http://169.254.169.254/latest/meta-data/",
		"https://169.254.10.20/v1/chat/completions",
		"https://[fe80::1]/v1/chat/completions",
		"https://metadata.google.internal/computeMetadata/v1/",
	}
	for _, u := range forbiddenURLs {
		if _, err := llm.NewInvestigator(llm.Config{Endpoint: u, APIKey: "k"}); err == nil {
			t.Fatalf("expected SSRF/userinfo endpoint %q to be rejected", u)
		}
	}

	// 2. Refuse HTTP redirects so Bearer API keys cannot be redirected to internal targets
	redirectTargetHit := false
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		redirectTargetHit = true
		w.WriteHeader(http.StatusOK)
	}))
	defer targetSrv.Close()

	redirectSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, targetSrv.URL+"/steal", http.StatusFound)
	}))
	defer redirectSrv.Close()

	invRedir, err := llm.NewInvestigator(llm.Config{
		Endpoint:   redirectSrv.URL + "/v1/chat/completions",
		APIKey:     "hub-secret-key",
		HTTPClient: redirectSrv.Client(),
	})
	if err != nil {
		t.Fatalf("NewInvestigator redirect test: %v", err)
	}
	if _, err := invRedir.Investigate(context.Background(), llm.InvestigationInput{
		Incident: &domain.Incident{ID: "inc-redir", Namespace: "payments", ResourceName: "api"},
	}); err == nil || !strings.Contains(strings.ToLower(err.Error()), "redirect") {
		t.Fatalf("expected redirect refusal error, got %v", err)
	}
	if redirectTargetHit {
		t.Fatalf("CRITICAL: LLM client followed redirect to target server!")
	}

	// 3. Error sanitization: query string secrets and raw upstream body must NOT leak in returned errors
	errSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "internal-db-password=LEAKED_BODY_TOKEN", http.StatusInternalServerError)
	}))
	defer errSrv.Close()

	invErrSrv, err := llm.NewInvestigator(llm.Config{
		Endpoint:   errSrv.URL + "/v1/chat/completions?api_key=TOP_SECRET_QUERY_KEY",
		APIKey:     "header-secret",
		HTTPClient: errSrv.Client(),
	})
	if err != nil {
		t.Fatalf("NewInvestigator error sanitization test: %v", err)
	}
	_, invErr := invErrSrv.Investigate(context.Background(), llm.InvestigationInput{
		Incident: &domain.Incident{ID: "inc-err", Namespace: "payments", ResourceName: "api"},
	})
	if invErr == nil {
		t.Fatalf("expected error on HTTP 500 from LLM")
	}
	if strings.Contains(invErr.Error(), "TOP_SECRET_QUERY_KEY") || strings.Contains(invErr.Error(), "LEAKED_BODY_TOKEN") {
		t.Fatalf("sensitive query/body leaked in LLM error: %v", invErr)
	}

	// 4. Prompt injection bounds: verify max_tokens=400, untrusted data instruction, and message/summary truncation
	var capturedBody map[string]any
	inspectSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&capturedBody)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"model": "gpt-4o-mini",
			"choices": []map[string]any{
				{
					"message": map[string]string{
						"role":    "assistant",
						"content": `{"root_cause":"OOM","confidence":0.9,"recommended_action":"rightsize-memory","summary":"Increase memory"}`,
					},
				},
			},
		})
	}))
	defer inspectSrv.Close()

	invInspect, err := llm.NewInvestigator(llm.Config{
		Endpoint:   inspectSrv.URL + "/v1/chat/completions",
		HTTPClient: inspectSrv.Client(),
	})
	if err != nil {
		t.Fatalf("NewInvestigator inspect test: %v", err)
	}
	longMsg := strings.Repeat("X", 2000)
	longSummary := strings.Repeat("Y", 2000)
	if _, err := invInspect.Investigate(context.Background(), llm.InvestigationInput{
		Incident: &domain.Incident{ID: "inc-trunc", Namespace: "payments", ResourceName: "api", Summary: longSummary},
		Signals:  []domain.Signal{{Type: "OOMKilled", Message: longMsg}},
	}); err != nil {
		t.Fatalf("Investigate inspect test: %v", err)
	}
	if maxTok, ok := capturedBody["max_tokens"].(float64); !ok || int(maxTok) != 400 {
		t.Fatalf("expected max_tokens=400 in LLM request body, got %v", capturedBody["max_tokens"])
	}
	msgs, _ := capturedBody["messages"].([]any)
	if len(msgs) != 2 {
		t.Fatalf("expected 2 messages, got %d", len(msgs))
	}
	sysMsg := msgs[0].(map[string]any)["content"].(string)
	userMsg := msgs[1].(map[string]any)["content"].(string)
	if !strings.Contains(strings.ToLower(sysMsg), "untrusted") {
		t.Fatalf("expected system prompt to mark telemetry JSON as untrusted data, got: %s", sysMsg)
	}
	if strings.Contains(userMsg, strings.Repeat("X", 600)) || strings.Contains(userMsg, strings.Repeat("Y", 600)) {
		t.Fatalf("expected untrusted message and summary fields to be truncated in user payload")
	}
}
