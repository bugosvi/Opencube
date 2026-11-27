package guardrails

import (
	"testing"
	"time"

	"github.com/bugosvi/Opencube/internal/domain"
)

func TestGuardrailsV1Evaluation(t *testing.T) {
	eng := NewEngine()
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)

	policies := []domain.GuardrailPolicy{
		*DefaultClusterPolicy("cls-1", "prod-eu"),
	}

	// 1. Standard workload OOM proposal -> propose with >= 2 reviewers (High severity)
	dec := eng.Evaluate(policies, CandidateAction{
		ClusterID:    "cls-1",
		SignalType:   "OOMKilled",
		Action:       "rightsize-memory",
		Namespace:    "payments",
		ResourceKind: "Deployment",
		ResourceName: "checkout-api",
		Severity:     domain.SeverityHigh,
	}, now)
	if dec.Effect != domain.PolicyEffectPropose || dec.RequiredReviewers < 2 {
		t.Fatalf("expected propose with >=2 reviewers, got %+v", dec)
	}

	// 2. Protected system namespace -> denied even when cluster policy allows propose
	decSys := eng.Evaluate(policies, CandidateAction{
		ClusterID:    "cls-1",
		SignalType:   "CrashLoopBackOff",
		Action:       "rollback-image",
		Namespace:    "kube-system",
		ResourceKind: "Deployment",
		ResourceName: "coredns",
		Severity:     domain.SeverityCritical,
	}, now)
	if decSys.Effect != domain.PolicyEffectDeny {
		t.Fatalf("expected kube-system action to be denied, got %+v", decSys)
	}

	// 3. Blast radius MaxReplicaDelta exceeded -> denied
	decScale := eng.Evaluate(policies, CandidateAction{
		ClusterID:    "cls-1",
		SignalType:   "HighSaturation",
		Action:       "scale-replicas",
		Namespace:    "payments",
		ResourceKind: "Deployment",
		ResourceName: "checkout-api",
		Severity:     domain.SeverityMedium,
		ReplicaDelta: 8, // exceeds MaxReplicaDelta=3
	}, now)
	if decScale.Effect != domain.PolicyEffectDeny {
		t.Fatalf("expected replica delta 8 to be denied, got %+v", decScale)
	}

	// 4. V1 safety clamp: even if an auto-git policy were evaluated, V1 clamps to propose
	autoPol := domain.GuardrailPolicy{
		ID:        "pol-auto",
		Name:      "legacy-auto",
		Scope:     domain.PolicyScopeCluster,
		ClusterID: "cls-1",
		Priority:  500,
		Effect:    domain.PolicyEffectAutoGit,
	}
	if err := autoPol.ValidateV1(); err == nil {
		t.Fatalf("expected ValidateV1 to reject auto-git in V1")
	}
	decClamp := eng.Evaluate([]domain.GuardrailPolicy{autoPol}, CandidateAction{
		ClusterID:    "cls-1",
		Namespace:    "payments",
		ResourceKind: "Deployment",
		ResourceName: "checkout-api",
		Severity:     domain.SeverityMedium,
	}, now)
	if decClamp.Effect != domain.PolicyEffectPropose {
		t.Fatalf("expected V1 engine to clamp auto-git to propose, got %+v", decClamp)
	}
}
