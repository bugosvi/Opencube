package signals

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/bugosvi/Opencube/internal/domain"
)

func TestNormalizeK8sEventAndPrometheusAdapter(t *testing.T) {
	sig, ok := NormalizeK8sEvent("cls-1", "system:agent:cls-1", "https://grafana.acme.io/d/k8s", K8sRawEvent{
		Reason:        "OOMKilling",
		Message:       "Memory cgroup out of memory: Killed process 4112 (checkout)",
		Type:          "Warning",
		Namespace:     "payments",
		InvolvedKind:  "Pod",
		InvolvedName:  "checkout-api-7b9d85c4f-k9m2z",
		ContainerName: "checkout-api",
		Count:         3,
	})
	if !ok {
		t.Fatalf("expected OOMKilling event to normalize")
	}
	if sig.Type != "OOMKilled" || sig.Kind != "Deployment" || sig.ResourceName != "checkout-api" || sig.Severity != domain.SeverityHigh {
		t.Fatalf("unexpected normalized signal: %+v", sig)
	}

	var seenQueries []string
	promSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("query")
		seenQueries = append(seenQueries, q)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": "success",
			"data": map[string]any{
				"resultType": "vector",
				"result": []map[string]any{{
					"metric": map[string]string{
						"namespace": "catalog",
						"pod":       "search-svc-7b9d85c4f-k9m2z",
						"container": "search-svc",
					},
					"value": []any{1795800000, "0.93"},
				}},
			},
		})
	}))
	defer promSrv.Close()

	adapter := NewPrometheusAdapter(promSrv.Client())
	polled, err := adapter.PollBaselineSignals(context.Background(), "cls-1", "system:agent:cls-1", promSrv.URL, "https://grafana.acme.io/d/k8s")
	if err != nil {
		t.Fatalf("PollBaselineSignals: %v", err)
	}
	if len(seenQueries) != 2 {
		t.Fatalf("expected 2 PromQL queries, got %d", len(seenQueries))
	}
	for _, q := range seenQueries {
		if !strings.Contains(q, "by (namespace, pod, container)") {
			t.Fatalf("expected PromQL query to group by (namespace, pod, container), got: %s", q)
		}
	}
	if len(polled) == 0 || polled[0].ResourceName != "search-svc" {
		t.Fatalf("expected prometheus saturation signal inferred from pod name to search-svc, got %+v", polled)
	}

	// Non-200 response from Prometheus MUST return an error
	errProm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "service unavailable", http.StatusServiceUnavailable)
	}))
	defer errProm.Close()
	if _, err := NewPrometheusAdapter(errProm.Client()).PollBaselineSignals(context.Background(), "cls-1", "system:agent:cls-1", errProm.URL, ""); err == nil {
		t.Fatalf("expected error on Prometheus HTTP 503")
	}

	// Verify inferDeploymentFromPodName does NOT falsely strip names like "my-app-cache"
	if got := inferDeploymentFromPodName("my-app-cache"); got != "my-app-cache" {
		t.Fatalf("expected my-app-cache not to be stripped, got %q", got)
	}
	if got := inferDeploymentFromPodName("checkout-api-7b9d85c4f-k9m2z"); got != "checkout-api" {
		t.Fatalf("expected checkout-api from RS pod name, got %q", got)
	}
}
