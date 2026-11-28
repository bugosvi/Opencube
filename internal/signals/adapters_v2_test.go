package signals_test

import (
	"testing"

	"github.com/bugosvi/Opencube/internal/domain"
	"github.com/bugosvi/Opencube/internal/signals"
)

func TestNormalizeAlertmanagerWebhook(t *testing.T) {
	payload := signals.AlertmanagerPayload{
		Status: "firing",
		Alerts: []signals.AlertmanagerAlert{
			{
				Status: "firing",
				Labels: map[string]string{
					"alertname":  "KubeContainerOOMKilled",
					"namespace":  "payments",
					"deployment": "checkout-api",
					"severity":   "critical",
				},
				Annotations: map[string]string{
					"summary": "checkout-api exceeded memory cgroup limit",
				},
				GeneratorURL: "https://prometheus.acme.io/graph?g0.expr=oom",
			},
			{
				// Resolved alerts must be ignored
				Status: "resolved",
				Labels: map[string]string{
					"alertname":  "HighCPU",
					"namespace":  "payments",
					"deployment": "checkout-api",
				},
			},
			{
				// Unsafe javascript: generatorURL must be rejected when monitoringBaseURL is empty
				Status: "firing",
				Labels: map[string]string{
					"alertname":  "HighLatencySaturation",
					"namespace":  "payments",
					"deployment": "billing-api",
					"severity":   "warning",
				},
				GeneratorURL: "javascript:alert(1)",
			},
		},
	}

	out, err := signals.NormalizeAlertmanagerWebhook("cls-1", "agent-1", "", payload)
	if err != nil {
		t.Fatalf("NormalizeAlertmanagerWebhook: %v", err)
	}
	if len(out) != 2 {
		t.Fatalf("expected 2 valid firing alerts normalized, got %d: %+v", len(out), out)
	}
	if out[0].Type != "OOMKilled" || out[0].Severity != domain.SeverityCritical || out[0].ResourceName != "checkout-api" || out[0].Source != "alertmanager" {
		t.Fatalf("unexpected first normalized alert: %+v", out[0])
	}
	if out[1].Type != "HighSaturation" || out[1].Severity != domain.SeverityMedium || out[1].MonitoringURL != "" {
		t.Fatalf("unexpected second normalized alert (check XSS URL filter): %+v", out[1])
	}

	// Path-traversal namespace MUST return a validation error
	if _, err := signals.NormalizeAlertmanagerWebhook("cls-1", "agent-1", "", signals.AlertmanagerPayload{
		Status: "firing",
		Alerts: []signals.AlertmanagerAlert{
			{
				Status: "firing",
				Labels: map[string]string{
					"alertname":  "KubePodCrashLooping",
					"namespace":  "../../etc",
					"deployment": "evil",
				},
			},
		},
	}); err == nil {
		t.Fatalf("expected path-traversal namespace to be rejected")
	}
}

func TestNormalizeOTelPayload(t *testing.T) {
	payload := signals.OTelSignalPayload{
		ResourceAttributes: map[string]string{
			"k8s.namespace.name":  "payments",
			"k8s.deployment.name": "ledger-api",
		},
		Records: []signals.OTelRecord{
			{
				Name:         "container.oom_killed",
				SeverityText: "CRITICAL",
				Body:         "Process killed due to cgroup memory limit",
			},
			{
				Name:         "custom.connection_pool_exhausted",
				SeverityText: "ERROR",
				Body:         "Postgres pool max_conns=50 saturated",
				Attributes:   map[string]string{"k8s.deployment.name": "auth-api"},
			},
		},
	}

	out, err := signals.NormalizeOTelPayload("cls-1", "agent-1", "https://grafana.acme.io", payload)
	if err != nil {
		t.Fatalf("NormalizeOTelPayload: %v", err)
	}
	if len(out) != 2 {
		t.Fatalf("expected 2 normalized OTel signals, got %d: %+v", len(out), out)
	}
	if out[0].Type != "OOMKilled" || out[0].Severity != domain.SeverityCritical || out[0].ResourceName != "ledger-api" || out[0].Source != "opentelemetry" {
		t.Fatalf("unexpected first OTel signal: %+v", out[0])
	}
	if out[1].ResourceName != "auth-api" || out[1].Severity != domain.SeverityHigh {
		t.Fatalf("unexpected second OTel signal: %+v", out[1])
	}

	// Path-traversal namespace MUST be rejected
	if _, err := signals.NormalizeOTelPayload("cls-1", "agent-1", "", signals.OTelSignalPayload{
		Name:       "traversal.attempt",
		Attributes: map[string]string{"k8s.namespace.name": "../secret", "k8s.deployment.name": "app"},
	}); err == nil {
		t.Fatalf("expected path-traversal OTel namespace to be rejected")
	}

	// Non-nil zero or negative metric values below threshold MUST be non-actionable (ignored)
	zero := 0.0
	neg := -0.5
	lowOut, err := signals.NormalizeOTelPayload("cls-1", "agent-1", "", signals.OTelSignalPayload{
		ResourceAttributes: map[string]string{
			"k8s.namespace.name":  "payments",
			"k8s.deployment.name": "checkout-api",
		},
		Records: []signals.OTelRecord{
			{Name: "system.cpu.utilization", Value: &zero},
			{Name: "container.memory.utilization", Value: &neg},
			{Name: "container.restarts", Value: &zero},
		},
	})
	if err != nil {
		t.Fatalf("NormalizeOTelPayload zero/negative values: %v", err)
	}
	if len(lowOut) != 0 {
		t.Fatalf("expected 0 actionable signals for value=0/negative below thresholds, got %d: %+v", len(lowOut), lowOut)
	}

	// Name that sanitizes to empty/underscores must fall back to "OTelAnomaly"
	punctOut, err := signals.NormalizeOTelPayload("cls-1", "agent-1", "", signals.OTelSignalPayload{
		ResourceAttributes: map[string]string{
			"k8s.namespace.name":  "payments",
			"k8s.deployment.name": "checkout-api",
		},
		Records: []signals.OTelRecord{
			{Name: "!!!@@@###", SeverityText: "ERROR"},
		},
	})
	if err != nil || len(punctOut) != 1 || punctOut[0].Type != "OTelAnomaly" {
		t.Fatalf("expected fallback signal type 'OTelAnomaly', got %+v err=%v", punctOut, err)
	}
}
