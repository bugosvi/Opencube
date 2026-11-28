package guardrails

import (
	"testing"
	"time"

	"github.com/bugosvi/Opencube/internal/domain"
)

func TestValidateV3CrossClusterPolicyGuardrails(t *testing.T) {
	validV3CrossClusterAutoGit := domain.GuardrailPolicy{
		Name:     "global-guarded-memory-autogit",
		Scope:    domain.PolicyScopeGlobal,
		Priority: 400,
		Effect:   domain.PolicyEffectAutoGit,
		Constraints: domain.PolicyConstraints{
			AllowlistedRunbooks:  []string{"rightsize-memory"},
			RequireSignedRunbook: true,
			MinConfidence:        0.92,
			CrossCluster: domain.CrossClusterConstraints{
				Enabled:                  true,
				MaxClusters:              3,
				CanaryFirst:              true,
				AllowCrossClusterAutoGit: true,
				RequiredQuorumReviewers:  2,
			},
		},
	}
	if err := validV3CrossClusterAutoGit.ValidateV3(); err != nil {
		t.Fatalf("expected valid V3 cross-cluster auto-git policy to pass, got %v", err)
	}

	// V2 validator must continue rejecting cross-cluster auto-git
	if err := validV3CrossClusterAutoGit.ValidateV2(); err == nil {
		t.Fatalf("expected ValidateV2 to remain backward-compatible and reject global auto-git")
	}

	invalidCases := []struct {
		name   string
		mutate func(*domain.GuardrailPolicy)
	}{
		{
			name: "cross_cluster not enabled",
			mutate: func(p *domain.GuardrailPolicy) {
				p.Constraints.CrossCluster.Enabled = false
			},
		},
		{
			name: "allow_cross_cluster_auto_git false",
			mutate: func(p *domain.GuardrailPolicy) {
				p.Constraints.CrossCluster.AllowCrossClusterAutoGit = false
			},
		},
		{
			name: "max_clusters zero",
			mutate: func(p *domain.GuardrailPolicy) {
				p.Constraints.CrossCluster.MaxClusters = 0
			},
		},
		{
			name: "require_signed_runbook false",
			mutate: func(p *domain.GuardrailPolicy) {
				p.Constraints.RequireSignedRunbook = false
			},
		},
		{
			name: "min_confidence below 0.90",
			mutate: func(p *domain.GuardrailPolicy) {
				p.Constraints.MinConfidence = 0.85
			},
		},
		{
			name: "empty allowlisted_runbooks",
			mutate: func(p *domain.GuardrailPolicy) {
				p.Constraints.AllowlistedRunbooks = nil
			},
		},
	}

	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			cp := validV3CrossClusterAutoGit
			tc.mutate(&cp)
			if err := cp.ValidateV3(); err == nil {
				t.Fatalf("expected ValidateV3 to reject %s", tc.name)
			}
		})
	}
}

func TestEngineV3BlastRadiusCanaryStagingAndQuorum(t *testing.T) {
	eng := NewEngine()
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)

	pol := domain.GuardrailPolicy{
		ID:       "pol-xcluster-canary",
		Name:     "fleet-canary-autogit",
		Scope:    domain.PolicyScopeLabelSelector,
		Priority: 500,
		Effect:   domain.PolicyEffectAutoGit,
		Match: domain.PolicyMatch{
			Labels: map[string]string{"tier": "payments"},
		},
		Constraints: domain.PolicyConstraints{
			AllowlistedRunbooks:  []string{"rightsize-memory"},
			RequireSignedRunbook: true,
			MinConfidence:        0.90,
			CrossCluster: domain.CrossClusterConstraints{
				Enabled:                  true,
				MaxClusters:              3,
				CanaryFirst:              true,
				AllowCrossClusterAutoGit: true,
				RequiredQuorumReviewers:  3,
			},
		},
	}

	baseCandidate := CandidateAction{
		ClusterID:        "cls-1",
		ClusterLabels:    map[string]string{"tier": "payments"},
		SignalType:       "OOMKilled",
		RuleID:           "rule-oom-rightsize-memory",
		Action:           "rightsize-memory",
		Namespace:        "payments",
		NamespaceCount:   1,
		AffectedClusters: 2,
		IsCanary:         true,
		ResourceKind:     "Deployment",
		ResourceName:     "checkout-api",
		Severity:         domain.SeverityMedium,
		Confidence:       0.93,
		SignedRunbook:    true,
	}

	// 1. Canary target in a 2-cluster rollout (<= MaxClusters=3) gets autonomous auto-git
	decCanary := eng.Evaluate([]domain.GuardrailPolicy{pol}, baseCandidate, now)
	if decCanary.Effect != domain.PolicyEffectAutoGit || !decCanary.CanaryRequired {
		t.Fatalf("expected canary cluster to get auto-git with CanaryRequired=true, got %+v", decCanary)
	}

	// 2. Follower (non-canary) target in the same rollout is staged to 'propose' with quorum reviewers (3)
	follower := baseCandidate
	follower.ClusterID = "cls-2"
	follower.IsCanary = false
	decFollower := eng.Evaluate([]domain.GuardrailPolicy{pol}, follower, now)
	if decFollower.Effect != domain.PolicyEffectPropose || decFollower.RequiredReviewers != 3 || !decFollower.CanaryRequired {
		t.Fatalf("expected follower cluster to be staged to propose with 3 quorum reviewers, got %+v", decFollower)
	}

	// 3. Exceeding MaxClusters (4 > 3) is hard-denied
	blastExceeded := baseCandidate
	blastExceeded.AffectedClusters = 4
	decDeny := eng.Evaluate([]domain.GuardrailPolicy{pol}, blastExceeded, now)
	if decDeny.Effect != domain.PolicyEffectDeny || decDeny.MaxClusters != 3 {
		t.Fatalf("expected rollout exceeding MaxClusters=3 to be denied, got %+v", decDeny)
	}

	// 4. Default cross-cluster quorum requires >= 2 reviewers even on low severity when no explicit quorum is configured
	decDefaultQuorum := eng.Evaluate(nil, CandidateAction{
		ClusterID:        "cls-1",
		Namespace:        "payments",
		ResourceKind:     "Deployment",
		ResourceName:     "checkout-api",
		Severity:         domain.SeverityLow,
		AffectedClusters: 2,
	}, now)
	if decDefaultQuorum.Effect != domain.PolicyEffectPropose || decDefaultQuorum.RequiredReviewers < 2 {
		t.Fatalf("expected >= 2 quorum reviewers for multi-cluster proposal, got %+v", decDefaultQuorum)
	}

	// 5. Tightest non-zero CrossCluster.MaxClusters across ALL matching policies MUST be enforced,
	// even if the highest-priority policy specifies a looser MaxClusters ceiling.
	strictPlatformCap := domain.GuardrailPolicy{
		ID:       "pol-platform-tight-cap",
		Name:     "platform-max-1-cluster",
		Scope:    domain.PolicyScopeGlobal,
		Priority: 100, // lower priority than pol (500), but tighter MaxClusters=1!
		Effect:   domain.PolicyEffectPropose,
		Constraints: domain.PolicyConstraints{
			CrossCluster: domain.CrossClusterConstraints{
				Enabled:     true,
				MaxClusters: 1,
			},
		},
	}
	decTight := eng.Evaluate([]domain.GuardrailPolicy{pol, strictPlatformCap}, baseCandidate, now)
	if decTight.Effect != domain.PolicyEffectDeny || decTight.MaxClusters != 1 || decTight.PolicyID != "pol-platform-tight-cap" {
		t.Fatalf("expected tightest MaxClusters=1 across matching policies to deny 2-cluster rollout, got %+v", decTight)
	}
}
