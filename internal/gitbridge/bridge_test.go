package gitbridge

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bugosvi/Opencube/internal/domain"
)

func TestLocalGitBridgeOpenAndMergePR(t *testing.T) {
	ctx := context.Background()
	repoDir := filepath.Join(t.TempDir(), "eks-gitops")
	bridge := NewBridge(Config{LocalReposDir: t.TempDir()})

	binding := &domain.GitBinding{
		ClusterID:    "cls-eks",
		Provider:     domain.GitProviderLocal,
		Topology:     domain.GitTopologyRepoPerCluster,
		RepoURL:      "https://git.acme.internal/gitops/eks-gitops",
		LocalPath:    repoDir,
		BaseBranch:   "main",
		ManifestRoot: "workloads",
	}

	proposal := &domain.Proposal{
		ID:               "prp-101",
		ClusterID:        "cls-eks",
		RuleID:           "rule-oom-memory-rightsize",
		Action:           "rightsize-memory",
		Title:            "Rightsize memory limit for payments/checkout-api",
		Rationale:        "OOMKilled detected",
		Namespace:        "payments",
		ResourceKind:     "Deployment",
		ResourceName:     "checkout-api",
		Severity:         domain.SeverityHigh,
		FilePath:         "workloads/payments/checkout-api.yaml",
		ProposedManifest: "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: checkout-api\n",
		PolicyID:         "pol-default",
		PolicyName:       "default-propose-only",
		Effect:           domain.PolicyEffectPropose,
		RequiredReviewers: 2,
		ActorID:          "system:agent:cls-eks",
	}

	res, err := bridge.OpenProposalPR(ctx, binding, proposal)
	if err != nil {
		t.Fatalf("OpenProposalPR: %v", err)
	}
	if res.PRNumber != 1 || res.CommitSHA == "" || !strings.Contains(res.Branch, "prp-101") {
		t.Fatalf("unexpected PR result: %+v", res)
	}

	// Before human approval, main branch must NOT contain the proposed manifest yet!
	if _, exists := bridge.ReadManifest(ctx, binding, proposal.FilePath); exists {
		t.Fatalf("expected main branch to remain untouched before human approval")
	}

	proposal.GitBranch = res.Branch
	proposal.PRNumber = res.PRNumber
	mergeSHA, err := bridge.MergeProposalPR(ctx, binding, proposal, "dana@acme.io")
	if err != nil || mergeSHA == "" {
		t.Fatalf("MergeProposalPR: sha=%q err=%v", mergeSHA, err)
	}

	// After human approval + merge, main branch contains the proposed manifest!
	mergedContent, exists := bridge.ReadManifest(ctx, binding, proposal.FilePath)
	if !exists || !strings.Contains(mergedContent, "checkout-api") {
		t.Fatalf("expected merged manifest on main, got exists=%v content=%q", exists, mergedContent)
	}

	// Verify cluster boundary enforcement: another cluster cannot write to cls-eks binding
	crossProposal := *proposal
	crossProposal.ClusterID = "cls-other"
	if _, err := bridge.OpenProposalPR(ctx, binding, &crossProposal); err == nil {
		t.Fatalf("expected cross-cluster Git write to be rejected")
	}
}

func TestGitHubProviderOpenAndMergePR(t *testing.T) {
	ctx := context.Background()
	mux := http.NewServeMux()
	mux.HandleFunc("/repos/acme/prod-gitops/git/ref/heads/main", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"object": map[string]any{"sha": "base-sha-111"}})
	})
	mux.HandleFunc("/repos/acme/prod-gitops/git/refs", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"ref": "refs/heads/opencube/propose/prp-gh1"})
	})
	mux.HandleFunc("/repos/acme/prod-gitops/contents/workloads/payments/checkout.yaml", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"commit": map[string]any{"sha": "commit-sha-222"}})
	})
	mux.HandleFunc("/repos/acme/prod-gitops/pulls", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"number": 42, "html_url": "https://github.com/acme/prod-gitops/pull/42"})
	})
	mux.HandleFunc("/repos/acme/prod-gitops/pulls/42/merge", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"sha": "merged-sha-333"})
	})
	ghSrv := httptest.NewServer(mux)
	defer ghSrv.Close()

	bridge := NewBridge(Config{
		GitHubAPIBase: ghSrv.URL,
		GitHubToken:   "ghs_test_app_token",
		HTTPClient:    ghSrv.Client(),
	})
	binding := &domain.GitBinding{
		ClusterID:    "cls-gh",
		Provider:     domain.GitProviderGitHub,
		Topology:     domain.GitTopologyRepoPerCluster,
		RepoURL:      "https://github.com/acme/prod-gitops",
		BaseBranch:   "main",
		ManifestRoot: "workloads",
	}
	p := &domain.Proposal{
		ID:               "prp-gh1",
		ClusterID:        "cls-gh",
		Title:            "Scale checkout replicas",
		Namespace:        "payments",
		FilePath:         "workloads/payments/checkout.yaml",
		ProposedManifest: "kind: Deployment\n",
		Effect:           domain.PolicyEffectPropose,
	}
	res, err := bridge.OpenProposalPR(ctx, binding, p)
	if err != nil || res.PRNumber != 42 {
		t.Fatalf("GitHub OpenProposalPR: res=%+v err=%v", res, err)
	}
	p.PRNumber = res.PRNumber
	sha, err := bridge.MergeProposalPR(ctx, binding, p, "operator@acme.io")
	if err != nil || sha != "merged-sha-333" {
		t.Fatalf("GitHub MergeProposalPR: sha=%q err=%v", sha, err)
	}
}
