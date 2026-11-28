package domain

import (
	"strings"
	"testing"
)

func TestExtractGitRepoOrgAndBoundaryValidation(t *testing.T) {
	t.Run("ExtractGitRepoOrgForProvider GitHub strict 2-segment enforcement", func(t *testing.T) {
		valid := []struct {
			raw      string
			provider GitProviderType
			wantOrg  string
			wantNS   string
		}{
			{"https://github.com/allowed-org/service-gitops", GitProviderGitHub, "allowed-org", "allowed-org"},
			{"https://github.com/allowed-org/service-gitops.git", GitProviderGitHub, "allowed-org", "allowed-org"},
			{"git@github.com:allowed-org/service-gitops.git", GitProviderGitHub, "allowed-org", "allowed-org"},
			{"ssh://git@github.com/allowed-org/service-gitops.git", GitProviderGitHub, "allowed-org", "allowed-org"},
			{"https://gitlab.corp.internal/platform/payments/checkout-gitops.git", GitProviderGitLab, "platform", "platform/payments"},
			{"git@gitlab.corp.internal:platform/payments/checkout-gitops.git", GitProviderGitLab, "platform", "platform/payments"},
		}
		for _, tc := range valid {
			org, ns, err := ExtractGitRepoOrgForProvider(tc.raw, tc.provider)
			if err != nil {
				t.Fatalf("expected %q (%s) to parse, got error: %v", tc.raw, tc.provider, err)
			}
			if org != tc.wantOrg || ns != tc.wantNS {
				t.Fatalf("for %q got org=%q ns=%q, want org=%q ns=%q", tc.raw, org, ns, tc.wantOrg, tc.wantNS)
			}
		}

		invalid := []struct {
			name     string
			raw      string
			provider GitProviderType
		}{
			{"github multi-segment https", "https://github.com/allowed-org/evil-org/repo", GitProviderGitHub},
			{"github multi-segment ssh", "git@github.com:allowed-org/evil-org/repo.git", GitProviderGitHub},
			{"github host even when provider empty", "https://github.com/allowed-org/evil-org/repo", ""},
			{"github enterprise multi-segment", "https://ghe.corp.internal/allowed-org/evil-org/repo", GitProviderGitHub},
			{"embedded userinfo in https", "https://token:secret@github.com/allowed-org/repo", GitProviderGitHub},
			{"query string in repo url", "https://github.com/allowed-org/repo?ref=main", GitProviderGitHub},
			{"fragment in repo url", "https://github.com/allowed-org/repo#readme", GitProviderGitHub},
			{"traversal segment", "https://gitlab.corp.internal/allowed-org/../evil-org/repo", GitProviderGitLab},
			{"missing repo segment", "https://github.com/allowed-org", GitProviderGitHub},
		}
		for _, tc := range invalid {
			if _, _, err := ExtractGitRepoOrgForProvider(tc.raw, tc.provider); err == nil {
				t.Fatalf("expected %s (%q) to be rejected", tc.name, tc.raw)
			}
		}
	})

	t.Run("ValidateRepoOrgBoundary prevents prefix bypass, multi-segment GitHub, and GitLab sibling subgroup bypass", func(t *testing.T) {
		ten := Tenant{
			ID:             "payments",
			Slug:           "payments",
			Name:           "Payments BU",
			AllowedGitOrgs: []string{"allowed-org", "platform/payments"},
		}

		allowedCases := []struct {
			url      string
			provider GitProviderType
		}{
			{"https://github.com/allowed-org/checkout-gitops", GitProviderGitHub},
			{"git@github.com:allowed-org/checkout-gitops.git", GitProviderGitHub},
			{"https://gitlab.corp.internal/allowed-org/subteam/checkout-gitops.git", GitProviderGitLab},
			{"https://gitlab.corp.internal/platform/payments/checkout-gitops.git", GitProviderGitLab},
			{"https://gitlab.corp.internal/platform/payments/eu/checkout-gitops.git", GitProviderGitLab},
		}
		for _, tc := range allowedCases {
			if err := ten.ValidateRepoOrgBoundaryForProvider(tc.url, tc.provider); err != nil {
				t.Fatalf("expected %q (%s) allowed, got %v", tc.url, tc.provider, err)
			}
		}

		rejectedCases := []struct {
			name     string
			url      string
			provider GitProviderType
		}{
			{"prefix bypass hyphen", "https://github.com/allowed-org-evil/repo", GitProviderGitHub},
			{"prefix bypass suffix", "https://github.com/allowed-org2/repo", GitProviderGitHub},
			{"multi-segment github desync", "https://github.com/allowed-org/evil-org/repo", GitProviderGitHub},
			{"gitlab sibling subgroup bypass", "https://gitlab.corp.internal/platform/other/repo.git", GitProviderGitLab},
			{"gitlab parent group only", "https://gitlab.corp.internal/platform/repo.git", GitProviderGitLab},
			{"gitlab subgroup prefix bypass", "https://gitlab.corp.internal/platform/payments-evil/repo.git", GitProviderGitLab},
			{"unrelated org ssh", "git@github.com:rogue-org/repo.git", GitProviderGitHub},
		}
		for _, tc := range rejectedCases {
			if err := ten.ValidateRepoOrgBoundaryForProvider(tc.url, tc.provider); err == nil {
				t.Fatalf("expected %s (%q) to be rejected by org boundary", tc.name, tc.url)
			}
		}
	})
}

func TestTenantGitAndArgoValidation(t *testing.T) {
	// Valid tenant with GlobalPolicyRepoURL inside AllowedGitOrgs
	validTen := Tenant{
		ID:                  "payments",
		Slug:                "payments",
		Name:                "Payments BU",
		GlobalPolicyRepoURL: "https://github.com/payments-org/platform-policies",
		AllowedGitOrgs:      []string{"payments-org"},
		MaxClusters:         5,
	}
	if err := validTen.Validate(); err != nil {
		t.Fatalf("expected valid tenant, got %v", err)
	}

	// GlobalPolicyRepoURL outside AllowedGitOrgs must fail
	badPolicyTen := validTen
	badPolicyTen.GlobalPolicyRepoURL = "https://github.com/rogue-org/platform-policies"
	if err := badPolicyTen.Validate(); err == nil {
		t.Fatalf("expected Tenant.Validate to reject GlobalPolicyRepoURL outside AllowedGitOrgs")
	}

	// GlobalPolicyRepoURL with multi-segment GitHub path must fail
	badMultiSegTen := validTen
	badMultiSegTen.GlobalPolicyRepoURL = "https://github.com/payments-org/evil-org/platform-policies"
	if err := badMultiSegTen.Validate(); err == nil {
		t.Fatalf("expected Tenant.Validate to reject multi-segment GitHub GlobalPolicyRepoURL")
	}

	// GitBinding rejects policy_repo_url with embedded userinfo or multi-segment GitHub path
	gbBadPolicy := GitBinding{
		ClusterID:     "cls-1",
		Provider:      GitProviderGitHub,
		Topology:      GitTopologyHubOfHubs,
		RepoURL:       "https://github.com/payments-org/cluster-gitops",
		PolicyRepoURL: "https://user:pass@github.com/payments-org/policies",
	}
	if err := gbBadPolicy.Validate(); err == nil {
		t.Fatalf("expected GitBinding.Validate to reject policy_repo_url with userinfo")
	}

	gbMultiSeg := GitBinding{
		ClusterID: "cls-1",
		Provider:  GitProviderGitHub,
		Topology:  GitTopologyRepoPerCluster,
		RepoURL:   "https://github.com/payments-org/evil-org/cluster-gitops",
	}
	if err := gbMultiSeg.Validate(); err == nil {
		t.Fatalf("expected GitBinding.Validate to reject 3-segment GitHub repo_url")
	}

	// ValidateHTTPURL rejects embedded userinfo
	if err := ValidateHTTPURL("https://admin:secret@argocd.corp.internal"); err == nil || !strings.Contains(err.Error(), "userinfo") {
		t.Fatalf("expected ValidateHTTPURL to reject userinfo, got %v", err)
	}

	// ArgoBinding.Validate strictly allowlists mode and rejects query/fragment on ServerURL
	for _, badMode := range []string{"fleet", "flux", "custom"} {
		ab := ArgoBinding{ClusterID: "cls-1", Mode: badMode}
		if err := ab.Validate(); err == nil {
			t.Fatalf("expected ArgoBinding.Validate to reject mode %q", badMode)
		}
	}
	abQuery := ArgoBinding{
		ClusterID: "cls-1",
		Mode:      "byo",
		ServerURL: "https://argocd.corp.internal?token=leak",
	}
	if err := abQuery.Validate(); err == nil {
		t.Fatalf("expected ArgoBinding.Validate to reject query params on ServerURL")
	}
	abValid := ArgoBinding{
		ClusterID: "cls-1",
		Mode:      "hub-managed",
		ServerURL: "https://argocd.corp.internal",
	}
	if err := abValid.Validate(); err != nil {
		t.Fatalf("expected valid ArgoBinding, got %v", err)
	}
}
