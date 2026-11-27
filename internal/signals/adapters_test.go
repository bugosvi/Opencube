package signals

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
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

	promSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": "success",
			"data": map[string]any{
				"resultType": "vector",
				"result": []map[string]any{{
					"metric": map[string]string{
						"namespace":  "catalog",
						"deployment": "search-svc",
						"container":  "search-svc",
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
	if len(polled) == 0 || polled[0].ResourceName != "search-svc" {
		t.Fatalf("expected prometheus saturation signal on search-svc, got %+v", polled)
	}
}
