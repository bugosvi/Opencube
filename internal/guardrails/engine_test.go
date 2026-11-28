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

	// 4. Blast radius MaxNamespaces exceeded -> denied
	decNS := eng.Evaluate(policies, CandidateAction{
		ClusterID:      "cls-1",
		SignalType:     "HighSaturation",
		Action:         "scale-replicas",
		Namespace:      "payments",
		NamespaceCount: 2, // exceeds MaxNamespaces=1
		ResourceKind:   "Deployment",
		ResourceName:   "checkout-api",
		Severity:       domain.SeverityMedium,
	}, now)
	if decNS.Effect != domain.PolicyEffectDeny {
		t.Fatalf("expected namespace count 2 to be denied by MaxNamespaces=1, got %+v", decNS)
	}

	// 5. V1 safety clamp: even if an auto-git policy were evaluated, V1 clamps to propose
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

func TestGuardrailPolicyValidationHardening(t *testing.T) {
	invalidCases := []struct {
		name string
		pol  domain.GuardrailPolicy
	}{
		{
			name: "label-selector without labels",
			pol: domain.GuardrailPolicy{
				Name:   "empty-labels",
				Scope:  domain.PolicyScopeLabelSelector,
				Effect: domain.PolicyEffectDeny,
			},
		},
		{
			name: "negative priority",
			pol: domain.GuardrailPolicy{
				Name:     "neg-prio",
				Scope:    domain.PolicyScopeGlobal,
				Priority: -5,
				Effect:   domain.PolicyEffectPropose,
			},
		},
		{
			name: "negative constraint",
			pol: domain.GuardrailPolicy{
				Name:        "neg-constraint",
				Scope:       domain.PolicyScopeGlobal,
				Effect:      domain.PolicyEffectPropose,
				Constraints: domain.PolicyConstraints{MaxNamespaces: -1},
			},
		},
		{
			name: "partial time window",
			pol: domain.GuardrailPolicy{
				Name:        "partial-window",
				Scope:       domain.PolicyScopeGlobal,
				Effect:      domain.PolicyEffectPropose,
				Constraints: domain.PolicyConstraints{AllowedStartUTC: "09:00"},
			},
		},
		{
			name: "invalid HH:MM",
			pol: domain.GuardrailPolicy{
				Name:        "bad-hhmm",
				Scope:       domain.PolicyScopeGlobal,
				Effect:      domain.PolicyEffectPropose,
				Constraints: domain.PolicyConstraints{AllowedStartUTC: "25:00", AllowedEndUTC: "17:00"},
			},
		},
	}
	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.pol.ValidateV1(); err == nil {
				t.Fatalf("expected ValidateV1 error for %s", tc.name)
			}
		})
	}
}

func TestGuardrailsV2AutoGitAutonomyAndSafetyBoundaries(t *testing.T) {
	eng := NewEngine()
	now := time.Date(2026, 11, 28, 14, 30, 0, 0, time.UTC)

	// 1. ValidateV2 MUST reject cross-cluster auto-git (global, label-selector, and namespace with empty cluster_id) per Spec §14.2
	globalAuto := domain.GuardrailPolicy{
		Name:   "global-auto-forbidden",
		Scope:  domain.PolicyScopeGlobal,
		Effect: domain.PolicyEffectAutoGit,
		Constraints: domain.PolicyConstraints{
			AllowlistedRunbooks: []string{"rightsize-memory"},
		},
	}
	if err := globalAuto.ValidateV2(); err == nil {
		t.Fatalf("expected ValidateV2 to reject global auto-git (cross-cluster deferred to V3)")
	}

	nsEmptyClusterAuto := domain.GuardrailPolicy{
		ID:        "pol-ns-empty-cluster",
		Name:      "ns-empty-cluster-auto-forbidden",
		Scope:     domain.PolicyScopeNamespace,
		ClusterID: "",
		Namespace: "payments",
		Priority:  400,
		Effect:    domain.PolicyEffectAutoGit,
		Constraints: domain.PolicyConstraints{
			AllowlistedRunbooks: []string{"rightsize-memory"},
		},
	}
	if err := nsEmptyClusterAuto.ValidateV2(); err == nil {
		t.Fatalf("expected ValidateV2 to reject namespace-scoped auto-git with empty cluster_id")
	}

	// Engine MUST also clamp namespace-scoped auto-git with empty cluster_id to 'propose'
	decNSEmptyCluster := eng.Evaluate([]domain.GuardrailPolicy{nsEmptyClusterAuto}, CandidateAction{
		ClusterID:     "cls-1",
		Action:        "rightsize-memory",
		Namespace:     "payments",
		ResourceKind:  "Deployment",
		ResourceName:  "checkout-api",
		Severity:      domain.SeverityHigh,
		Confidence:    0.95,
		SignedRunbook: true,
	}, now)
	if decNSEmptyCluster.Effect != domain.PolicyEffectPropose {
		t.Fatalf("expected namespace-scoped auto-git without cluster_id to be clamped to propose, got %+v", decNSEmptyCluster)
	}

	labelAuto := domain.GuardrailPolicy{
		Name:   "label-auto-forbidden",
		Scope:  domain.PolicyScopeLabelSelector,
		Match:  domain.PolicyMatch{Labels: map[string]string{"tier": "stateless"}},
		Effect: domain.PolicyEffectAutoGit,
		Constraints: domain.PolicyConstraints{
			AllowlistedRunbooks: []string{"scale-replicas"},
		},
	}
	if err := labelAuto.ValidateV2(); err == nil {
		t.Fatalf("expected ValidateV2 to reject label-selector auto-git (cross-cluster deferred to V3)")
	}

	// Engine MUST also clamp cross-cluster auto-git to 'propose' if ever passed directly
	decCrossCluster := eng.Evaluate([]domain.GuardrailPolicy{globalAuto}, CandidateAction{
		ClusterID:     "cls-1",
		Action:        "rightsize-memory",
		Namespace:     "payments",
		ResourceKind:  "Deployment",
		ResourceName:  "checkout-api",
		Severity:      domain.SeverityHigh,
		Confidence:    0.95,
		SignedRunbook: true,
	}, now)
	if decCrossCluster.Effect != domain.PolicyEffectPropose {
		t.Fatalf("expected cross-cluster auto-git to be clamped to propose, got %+v", decCrossCluster)
	}

	// 2. ValidateV2 MUST reject empty or wildcard allowlisted_runbooks
	emptyRunbooks := domain.GuardrailPolicy{
		Name:      "empty-runbooks",
		Scope:     domain.PolicyScopeCluster,
		ClusterID: "cls-1",
		Effect:    domain.PolicyEffectAutoGit,
	}
	if err := emptyRunbooks.ValidateV2(); err == nil {
		t.Fatalf("expected ValidateV2 to reject auto-git with empty allowlisted_runbooks")
	}
	wildcardRunbooks := emptyRunbooks
	wildcardRunbooks.Constraints.AllowlistedRunbooks = []string{"*"}
	if err := wildcardRunbooks.ValidateV2(); err == nil {
		t.Fatalf("expected ValidateV2 to reject wildcard '*' allowlisted_runbooks")
	}

	// 3. Valid namespace-scoped auto-git policy
	nsAuto := domain.GuardrailPolicy{
		ID:        "pol-payments-auto",
		Name:      "payments-auto-git",
		Scope:     domain.PolicyScopeNamespace,
		ClusterID: "cls-1",
		Namespace: "payments",
		Priority:  350,
		Effect:    domain.PolicyEffectAutoGit,
		Constraints: domain.PolicyConstraints{
			MaxReplicaDelta:      3,
			MaxNamespaces:        1,
			AllowlistedRunbooks:  []string{"rightsize-memory", "rule-high-saturation-scale"},
			MinConfidence:        0.85,
			RequireSignedRunbook: true,
			AllowedStartUTC:      "09:00",
			AllowedEndUTC:        "18:00",
		},
	}
	if err := nsAuto.ValidateV2(); err != nil {
		t.Fatalf("expected valid V2 namespace auto-git policy, got %v", err)
	}

	policies := []domain.GuardrailPolicy{*DefaultClusterPolicy("cls-1", "prod-eu"), nsAuto}

	// 4. Allowlisted action + confidence >= 0.85 + signed + within UTC window -> auto-git!
	decAuto := eng.Evaluate(policies, CandidateAction{
		ClusterID:     "cls-1",
		SignalType:    "OOMKilled",
		RuleID:        "rule-oom-rightsize-memory",
		Action:        "rightsize-memory",
		Namespace:     "payments",
		ResourceKind:  "Deployment",
		ResourceName:  "checkout-api",
		Severity:      domain.SeverityHigh,
		Confidence:    0.92,
		SignedRunbook: true,
	}, now)
	if decAuto.Effect != domain.PolicyEffectAutoGit || decAuto.RequiredReviewers != 0 {
		t.Fatalf("expected auto-git decision, got %+v", decAuto)
	}

	// 5. Match via RuleID in allowlisted_runbooks -> auto-git!
	decByRule := eng.Evaluate(policies, CandidateAction{
		ClusterID:     "cls-1",
		SignalType:    "HighSaturation",
		RuleID:        "rule-high-saturation-scale",
		Action:        "scale-replicas",
		ReplicaDelta:  2,
		Namespace:     "payments",
		ResourceKind:  "Deployment",
		ResourceName:  "checkout-api",
		Severity:      domain.SeverityHigh,
		Confidence:    0.88,
		SignedRunbook: true,
	}, now)
	if decByRule.Effect != domain.PolicyEffectAutoGit {
		t.Fatalf("expected RuleID allowlist match to return auto-git, got %+v", decByRule)
	}

	// 6. Low confidence (0.72 < 0.85) -> cleanly downgraded/escalated to 'propose'
	decLowConf := eng.Evaluate(policies, CandidateAction{
		ClusterID:     "cls-1",
		Action:        "rightsize-memory",
		Namespace:     "payments",
		ResourceKind:  "Deployment",
		ResourceName:  "checkout-api",
		Severity:      domain.SeverityHigh,
		Confidence:    0.72,
		SignedRunbook: true,
	}, now)
	if decLowConf.Effect != domain.PolicyEffectPropose {
		t.Fatalf("expected low confidence to downgrade to propose, got %+v", decLowConf)
	}

	// 7. Non-allowlisted action ('rollback-image') -> downgraded to 'propose'
	decNonAllow := eng.Evaluate(policies, CandidateAction{
		ClusterID:     "cls-1",
		Action:        "rollback-image",
		Namespace:     "payments",
		ResourceKind:  "Deployment",
		ResourceName:  "checkout-api",
		Severity:      domain.SeverityHigh,
		Confidence:    0.95,
		SignedRunbook: true,
	}, now)
	if decNonAllow.Effect != domain.PolicyEffectPropose {
		t.Fatalf("expected non-allowlisted action to downgrade to propose, got %+v", decNonAllow)
	}

	// 8. Unsigned runbook when RequireSignedRunbook=true -> downgraded to 'propose'
	decUnsigned := eng.Evaluate(policies, CandidateAction{
		ClusterID:     "cls-1",
		Action:        "rightsize-memory",
		Namespace:     "payments",
		ResourceKind:  "Deployment",
		ResourceName:  "checkout-api",
		Severity:      domain.SeverityHigh,
		Confidence:    0.95,
		SignedRunbook: false,
	}, now)
	if decUnsigned.Effect != domain.PolicyEffectPropose {
		t.Fatalf("expected unsigned runbook to downgrade to propose, got %+v", decUnsigned)
	}

	// 9. Outside UTC maintenance window -> downgraded to 'propose'
	offHours := time.Date(2026, 11, 28, 22, 15, 0, 0, time.UTC)
	decOffHours := eng.Evaluate(policies, CandidateAction{
		ClusterID:     "cls-1",
		Action:        "rightsize-memory",
		Namespace:     "payments",
		ResourceKind:  "Deployment",
		ResourceName:  "checkout-api",
		Severity:      domain.SeverityHigh,
		Confidence:    0.95,
		SignedRunbook: true,
	}, offHours)
	if decOffHours.Effect != domain.PolicyEffectPropose {
		t.Fatalf("expected outside-window candidate to downgrade to propose, got %+v", decOffHours)
	}

	// 10. Blast radius breach (ReplicaDelta=6 > MaxReplicaDelta=3) -> still DENIED
	decBlast := eng.Evaluate(policies, CandidateAction{
		ClusterID:     "cls-1",
		RuleID:        "rule-high-saturation-scale",
		Action:        "scale-replicas",
		ReplicaDelta:  6,
		Namespace:     "payments",
		ResourceKind:  "Deployment",
		ResourceName:  "checkout-api",
		Severity:      domain.SeverityHigh,
		Confidence:    0.95,
		SignedRunbook: true,
	}, now)
	if decBlast.Effect != domain.PolicyEffectDeny {
		t.Fatalf("expected blast-radius breach to be denied even under auto-git policy, got %+v", decBlast)
	}
}
