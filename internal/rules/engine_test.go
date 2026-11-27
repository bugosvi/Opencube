package rules

import (
	"strings"
	"testing"

	"github.com/bugosvi/Opencube/internal/domain"
)

func TestDeterministicRemediationRules(t *testing.T) {
	eng := NewEngine()

	// 1. OOMKilled -> memory bump
	oomPlan, ok := eng.Evaluate(domain.Signal{
		ClusterID:    "cls-1",
		Type:         "OOMKilled",
		Severity:     domain.SeverityHigh,
		Namespace:    "payments",
		Kind:         "Deployment",
		ResourceName: "checkout-api",
		Message:      "Container checkout-api was OOMKilled",
	}, "workloads", nil)
	if !ok {
		t.Fatalf("expected OOM rule match")
	}
	if !strings.Contains(oomPlan.UnifiedDiff, "memory: 512Mi") || !strings.Contains(oomPlan.UnifiedDiff, "+              memory: 1024Mi") {
		t.Fatalf("unexpected OOM unified diff:\n%s", oomPlan.UnifiedDiff)
	}

	// 2. CrashLoopBackOff -> image rollback
	crashPlan, ok := eng.Evaluate(domain.Signal{
		ClusterID:    "cls-1",
		Type:         "CrashLoopBackOff",
		Severity:     domain.SeverityCritical,
		Namespace:    "payments",
		Kind:         "Deployment",
		ResourceName: "checkout-api",
		Message:      "Back-off restarting failed container",
	}, "workloads", nil)
	if !ok {
		t.Fatalf("expected CrashLoopBackOff rule match")
	}
	if !strings.Contains(crashPlan.UnifiedDiff, "+          image: ghcr.io/acme/checkout-api:v1.4.1") {
		t.Fatalf("unexpected rollback unified diff:\n%s", crashPlan.UnifiedDiff)
	}
}
