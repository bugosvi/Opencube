package guardrails

import (
	"fmt"
	"strings"
	"time"

	"github.com/bugosvi/Opencube/internal/domain"
)

var DefaultProtectedNamespaces = map[string]bool{
	"kube-system":     true,
	"kube-public":     true,
	"kube-node-lease": true,
	"opencube-system": true,
	"argocd":          true,
	"cattle-system":   true,
	"cert-manager":    true,
}

const (
	DefaultMinAutoGitConfidence             = 0.80
	DefaultMinCrossClusterAutoGitConfidence = 0.90
)

type CandidateAction struct {
	ClusterID        string
	ClusterLabels    map[string]string
	SignalType       string
	RuleID           string
	Action           string
	Namespace        string
	NamespaceCount   int
	AffectedClusters int  // defaults to 1 when <= 0
	IsCanary         bool // true when evaluating the canary target cluster in a staged rollout
	ResourceKind     string
	ResourceName     string
	Severity         domain.Severity
	ReplicaDelta     int
	Confidence       float64
	SignedRunbook    bool
}

type Decision struct {
	Effect            domain.PolicyEffect `json:"effect"`
	PolicyID          string              `json:"policy_id"`
	PolicyName        string              `json:"policy_name"`
	Reason            string              `json:"reason"`
	RequiredReviewers int                 `json:"required_reviewers"`
	CanaryRequired    bool                `json:"canary_required,omitempty"`
	MaxClusters       int                 `json:"max_clusters,omitempty"`
}

func DefaultClusterPolicy(clusterID, clusterName string) *domain.GuardrailPolicy {
	return &domain.GuardrailPolicy{
		Name:        fmt.Sprintf("default-propose-only-%s", clusterName),
		Description: "Default OpenCube Guardrail profile attached on cluster onboarding: propose-only via Git PR, system namespaces protected.",
		Scope:       domain.PolicyScopeCluster,
		ClusterID:   clusterID,
		Priority:    100,
		Effect:      domain.PolicyEffectPropose,
		Constraints: domain.PolicyConstraints{
			MaxReplicaDelta:   3,
			MaxNamespaces:     1,
			RequiredReviewers: 1,
		},
		Escalation: "notify-platform-sre",
	}
}

type Engine struct{}

func NewEngine() *Engine {
	return &Engine{}
}

func (e *Engine) Evaluate(policies []domain.GuardrailPolicy, c CandidateAction, now time.Time) Decision {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	affectedClusters := c.AffectedClusters
	if affectedClusters <= 0 {
		affectedClusters = 1
	}

	var matched []domain.GuardrailPolicy
	for _, p := range policies {
		if matchesPolicy(p, c) {
			matched = append(matched, p)
		}
	}

	// Sort: higher priority wins; on tie, stricter effect wins (deny > propose > auto-git).
	for i := 0; i < len(matched); i++ {
		for j := i + 1; j < len(matched); j++ {
			swap := false
			if matched[j].Priority > matched[i].Priority {
				swap = true
			} else if matched[j].Priority == matched[i].Priority && effectSafetyRank(matched[j].Effect) > effectSafetyRank(matched[i].Effect) {
				swap = true
			}
			if swap {
				matched[i], matched[j] = matched[j], matched[i]
			}
		}
	}

	// Protected system namespace hard check unless allowlisted by the highest-priority matching policy.
	isProtectedNS := DefaultProtectedNamespaces[c.Namespace]

	if len(matched) == 0 {
		if isProtectedNS {
			return Decision{
				Effect:     domain.PolicyEffectDeny,
				PolicyID:   "builtin-protected-namespaces",
				PolicyName: "builtin-protected-namespaces",
				Reason:     fmt.Sprintf("namespace %q is a protected system namespace and not allowlisted", c.Namespace),
			}
		}
		reviewers := DefaultReviewersForSeverity(c.Severity, 1)
		if affectedClusters > 1 && reviewers < 2 {
			reviewers = 2
		}
		return Decision{
			Effect:            domain.PolicyEffectPropose,
			PolicyID:          "builtin-default-propose-only",
			PolicyName:        "builtin-default-propose-only",
			Reason:            "no explicit policy matched; applying safe default (propose-only via Git PR)",
			RequiredReviewers: reviewers,
			CanaryRequired:    affectedClusters > 1,
		}
	}

	winner := matched[0]
	cc := winner.Constraints.CrossCluster

	// Compute the tightest non-zero CrossCluster.MaxClusters blast-radius ceiling across ALL matching policies.
	tightestMax := cc.MaxClusters
	tightestPolicy := winner
	for _, mp := range matched {
		if mp.Constraints.CrossCluster.MaxClusters > 0 {
			if tightestMax <= 0 || mp.Constraints.CrossCluster.MaxClusters < tightestMax {
				tightestMax = mp.Constraints.CrossCluster.MaxClusters
				tightestPolicy = mp
			}
		}
	}
	effectiveMaxClusters := tightestMax

	if winner.Effect == domain.PolicyEffectDeny {
		return Decision{
			Effect:      domain.PolicyEffectDeny,
			PolicyID:    winner.ID,
			PolicyName:  winner.Name,
			Reason:      fmt.Sprintf("denied by GuardrailPolicy %q (priority %d)", winner.Name, winner.Priority),
			MaxClusters: effectiveMaxClusters,
		}
	}

	if isProtectedNS && !containsStr(winner.Constraints.AllowlistedNamespaces, c.Namespace) {
		return Decision{
			Effect:      domain.PolicyEffectDeny,
			PolicyID:    winner.ID,
			PolicyName:  winner.Name,
			Reason:      fmt.Sprintf("namespace %q is protected and not in policy %q allowlisted_namespaces", c.Namespace, winner.Name),
			MaxClusters: effectiveMaxClusters,
		}
	}

	if winner.Constraints.MaxReplicaDelta > 0 && absInt(c.ReplicaDelta) > winner.Constraints.MaxReplicaDelta {
		return Decision{
			Effect:      domain.PolicyEffectDeny,
			PolicyID:    winner.ID,
			PolicyName:  winner.Name,
			Reason:      fmt.Sprintf("replica delta %d exceeds policy %q max_replica_delta (%d)", c.ReplicaDelta, winner.Name, winner.Constraints.MaxReplicaDelta),
			MaxClusters: effectiveMaxClusters,
		}
	}

	nsCount := c.NamespaceCount
	if nsCount <= 0 {
		nsCount = 1
	}
	if winner.Constraints.MaxNamespaces > 0 && nsCount > winner.Constraints.MaxNamespaces {
		return Decision{
			Effect:      domain.PolicyEffectDeny,
			PolicyID:    winner.ID,
			PolicyName:  winner.Name,
			Reason:      fmt.Sprintf("namespace count %d exceeds policy %q max_namespaces (%d)", nsCount, winner.Name, winner.Constraints.MaxNamespaces),
			MaxClusters: effectiveMaxClusters,
		}
	}

	// Enforce tightest CrossCluster.MaxClusters blast-radius ceiling across all matching policies.
	if tightestMax > 0 && affectedClusters > tightestMax {
		return Decision{
			Effect:      domain.PolicyEffectDeny,
			PolicyID:    tightestPolicy.ID,
			PolicyName:  tightestPolicy.Name,
			Reason:      fmt.Sprintf("affected clusters %d exceeds policy %q cross_cluster.max_clusters (%d)", affectedClusters, tightestPolicy.Name, tightestMax),
			MaxClusters: tightestMax,
		}
	}

	reviewers := DefaultReviewersForSeverity(c.Severity, winner.Constraints.RequiredReviewers)
	if cc.RequiredQuorumReviewers > reviewers {
		reviewers = cc.RequiredQuorumReviewers
	}
	if affectedClusters > 1 && reviewers < 2 {
		reviewers = 2
	}

	if winner.Effect == domain.PolicyEffectAutoGit {
		isCrossClusterScope := (winner.Scope != domain.PolicyScopeCluster && winner.Scope != domain.PolicyScopeNamespace) || strings.TrimSpace(winner.ClusterID) == ""

		if isCrossClusterScope || affectedClusters > 1 {
			if !cc.Enabled || !cc.AllowCrossClusterAutoGit || cc.MaxClusters <= 0 || !winner.Constraints.RequireSignedRunbook || winner.Constraints.MinConfidence < DefaultMinCrossClusterAutoGitConfidence {
				return Decision{
					Effect:            domain.PolicyEffectPropose,
					PolicyID:          winner.ID,
					PolicyName:        winner.Name,
					Reason:            fmt.Sprintf("policy %q uses cross-cluster scope %q (cluster_id=%q, affected_clusters=%d) without explicit V3 cross_cluster auto-git guardrails; clamped to 'propose' requiring %d reviewer(s)", winner.Name, winner.Scope, winner.ClusterID, affectedClusters, reviewers),
					RequiredReviewers: reviewers,
					CanaryRequired:    cc.CanaryFirst || affectedClusters > 1,
					MaxClusters:       effectiveMaxClusters,
				}
			}
		}

		if cc.CanaryFirst && affectedClusters > 1 && !c.IsCanary {
			return Decision{
				Effect:            domain.PolicyEffectPropose,
				PolicyID:          winner.ID,
				PolicyName:        winner.Name,
				Reason:            fmt.Sprintf("policy %q requires canary_first rollout; non-canary cluster downgraded to 'propose' (%d quorum reviewers) awaiting canary verification", winner.Name, reviewers),
				RequiredReviewers: reviewers,
				CanaryRequired:    true,
				MaxClusters:       effectiveMaxClusters,
			}
		}

		if !matchesAllowlistedRunbook(winner.Constraints.AllowlistedRunbooks, c.Action, c.RuleID) {
			return Decision{
				Effect:            domain.PolicyEffectPropose,
				PolicyID:          winner.ID,
				PolicyName:        winner.Name,
				Reason:            fmt.Sprintf("action %q (rule %q) is not in policy %q allowlisted_runbooks; downgraded to 'propose' for human review", c.Action, c.RuleID, winner.Name),
				RequiredReviewers: reviewers,
				CanaryRequired:    cc.CanaryFirst,
				MaxClusters:       effectiveMaxClusters,
			}
		}

		if winner.Constraints.RequireSignedRunbook && !c.SignedRunbook {
			return Decision{
				Effect:            domain.PolicyEffectPropose,
				PolicyID:          winner.ID,
				PolicyName:        winner.Name,
				Reason:            fmt.Sprintf("policy %q requires a signed runbook; downgraded to 'propose' for human review", winner.Name),
				RequiredReviewers: reviewers,
				CanaryRequired:    cc.CanaryFirst,
				MaxClusters:       effectiveMaxClusters,
			}
		}

		if winner.Constraints.AllowedStartUTC != "" && winner.Constraints.AllowedEndUTC != "" {
			if !inUTCWindow(now, winner.Constraints.AllowedStartUTC, winner.Constraints.AllowedEndUTC) {
				return Decision{
					Effect:            domain.PolicyEffectPropose,
					PolicyID:          winner.ID,
					PolicyName:        winner.Name,
					Reason:            fmt.Sprintf("current UTC time %s is outside policy %q auto-git window %s–%s; downgraded to 'propose' for human review", now.Format("15:04"), winner.Name, winner.Constraints.AllowedStartUTC, winner.Constraints.AllowedEndUTC),
					RequiredReviewers: reviewers,
					CanaryRequired:    cc.CanaryFirst,
					MaxClusters:       effectiveMaxClusters,
				}
			}
		}

		minConf := winner.Constraints.MinConfidence
		if minConf <= 0 {
			minConf = DefaultMinAutoGitConfidence
		}
		if isCrossClusterScope && minConf < DefaultMinCrossClusterAutoGitConfidence {
			minConf = DefaultMinCrossClusterAutoGitConfidence
		}
		if c.Confidence < minConf {
			return Decision{
				Effect:            domain.PolicyEffectPropose,
				PolicyID:          winner.ID,
				PolicyName:        winner.Name,
				Reason:            fmt.Sprintf("confidence %.2f is below policy %q min_confidence threshold %.2f; escalated to 'propose' for human review", c.Confidence, winner.Name, minConf),
				RequiredReviewers: reviewers,
				CanaryRequired:    cc.CanaryFirst,
				MaxClusters:       effectiveMaxClusters,
			}
		}

		return Decision{
			Effect:            domain.PolicyEffectAutoGit,
			PolicyID:          winner.ID,
			PolicyName:        winner.Name,
			Reason:            fmt.Sprintf("approved for autonomous GitOps merge by GuardrailPolicy %q (allowlisted runbook, confidence %.2f >= %.2f)", winner.Name, c.Confidence, minConf),
			RequiredReviewers: 0,
			CanaryRequired:    cc.CanaryFirst,
			MaxClusters:       effectiveMaxClusters,
		}
	}

	if winner.Constraints.AllowedStartUTC != "" && winner.Constraints.AllowedEndUTC != "" {
		if !inUTCWindow(now, winner.Constraints.AllowedStartUTC, winner.Constraints.AllowedEndUTC) {
			return Decision{
				Effect:      domain.PolicyEffectDeny,
				PolicyID:    winner.ID,
				PolicyName:  winner.Name,
				Reason:      fmt.Sprintf("current UTC time %s is outside policy %q window %s–%s", now.Format("15:04"), winner.Name, winner.Constraints.AllowedStartUTC, winner.Constraints.AllowedEndUTC),
				MaxClusters: effectiveMaxClusters,
			}
		}
	}

	reason := fmt.Sprintf("allowed as Git PR proposal by GuardrailPolicy %q", winner.Name)
	if winner.Effect != domain.PolicyEffectPropose {
		reason = fmt.Sprintf("policy %q requested %q; clamped to 'propose' by OpenCube Guardrails safety boundary", winner.Name, winner.Effect)
	}

	return Decision{
		Effect:            domain.PolicyEffectPropose,
		PolicyID:          winner.ID,
		PolicyName:        winner.Name,
		Reason:            reason,
		RequiredReviewers: reviewers,
		CanaryRequired:    cc.CanaryFirst || affectedClusters > 1,
		MaxClusters:       effectiveMaxClusters,
	}
}

func effectSafetyRank(e domain.PolicyEffect) int {
	switch e {
	case domain.PolicyEffectDeny:
		return 3
	case domain.PolicyEffectPropose:
		return 2
	case domain.PolicyEffectAutoGit:
		return 1
	default:
		return 0
	}
}

func matchesAllowlistedRunbook(allowlist []string, action, ruleID string) bool {
	if len(allowlist) == 0 {
		return false
	}
	action = strings.TrimSpace(action)
	ruleID = strings.TrimSpace(ruleID)
	ruleName := strings.TrimPrefix(ruleID, "runbook:")
	for _, entry := range allowlist {
		entry = strings.TrimSpace(entry)
		if entry == "" || entry == "*" {
			continue
		}
		if action != "" && strings.EqualFold(entry, action) {
			return true
		}
		if ruleID != "" && (strings.EqualFold(entry, ruleID) || strings.EqualFold(entry, ruleName)) {
			return true
		}
	}
	return false
}

func DefaultReviewersForSeverity(sev domain.Severity, configured int) int {
	minRev := 1
	if sev == domain.SeverityHigh || sev == domain.SeverityCritical {
		minRev = 2
	}
	if configured > minRev {
		return configured
	}
	return minRev
}

func matchesPolicy(p domain.GuardrailPolicy, c CandidateAction) bool {
	switch p.Scope {
	case domain.PolicyScopeGlobal:
		// applies everywhere unless narrowed in Match
	case domain.PolicyScopeCluster:
		if p.ClusterID != "" && p.ClusterID != c.ClusterID {
			return false
		}
	case domain.PolicyScopeNamespace:
		if p.ClusterID != "" && p.ClusterID != c.ClusterID {
			return false
		}
		if p.Namespace != "" && p.Namespace != c.Namespace {
			return false
		}
	case domain.PolicyScopeLabelSelector:
		if len(p.Match.Labels) == 0 {
			return false
		}
		for k, v := range p.Match.Labels {
			if c.ClusterLabels[k] != v {
				return false
			}
		}
	}

	if len(p.Match.Namespaces) > 0 && !containsStr(p.Match.Namespaces, c.Namespace) {
		return false
	}
	if len(p.Match.Signals) > 0 && !containsFold(p.Match.Signals, c.SignalType) {
		return false
	}
	if len(p.Match.Actions) > 0 && !containsFold(p.Match.Actions, c.Action) {
		return false
	}
	if len(p.Match.Resources) > 0 {
		qualified := fmt.Sprintf("%s/%s", c.ResourceKind, c.ResourceName)
		if !containsFold(p.Match.Resources, c.ResourceKind) && !containsFold(p.Match.Resources, c.ResourceName) && !containsFold(p.Match.Resources, qualified) {
			return false
		}
	}
	if len(p.Match.Severities) > 0 {
		found := false
		for _, s := range p.Match.Severities {
			if s == c.Severity {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func containsStr(list []string, target string) bool {
	for _, item := range list {
		if item == target {
			return true
		}
	}
	return false
}

func containsFold(list []string, target string) bool {
	for _, item := range list {
		if strings.EqualFold(item, target) || item == "*" {
			return true
		}
	}
	return false
}

func absInt(v int) int {
	if v < 0 {
		return -v
	}
	return v
}

func inUTCWindow(now time.Time, startHHMM, endHHMM string) bool {
	cur := now.Format("15:04")
	if startHHMM <= endHHMM {
		return cur >= startHHMM && cur <= endHHMM
	}
	// Overnight window e.g. 22:00 -> 04:00
	return cur >= startHHMM || cur <= endHHMM
}
