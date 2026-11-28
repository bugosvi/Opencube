package gitbridge

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bugosvi/Opencube/internal/domain"
)

func TestLocalGitBridgeOpenAndMergePR(t *testing.T) {
	ctx := context.Background()
	reposDir := t.TempDir()
	bridge := NewBridge(Config{LocalReposDir: reposDir})

	binding := &domain.GitBinding{
		ClusterID:    "cls-eks",
		Provider:     domain.GitProviderLocal,
		Topology:     domain.GitTopologyRepoPerCluster,
		RepoURL:      "https://git.acme.internal/gitops/eks-gitops",
		BaseBranch:   "main",
		ManifestRoot: "workloads",
	}

	proposal := &domain.Proposal{
		ID:                "prp-101",
		ClusterID:         "cls-eks",
		RuleID:            "rule-oom-memory-rightsize",
		Action:            "rightsize-memory",
		Title:             "Rightsize memory limit for payments/checkout-api",
		Rationale:         "OOMKilled detected",
		Namespace:         "payments",
		ResourceKind:      "Deployment",
		ResourceName:      "checkout-api",
		Severity:          domain.SeverityHigh,
		FilePath:          "workloads/payments/checkout-api.yaml",
		ProposedManifest:  "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: checkout-api\n",
		PolicyID:          "pol-default",
		PolicyName:        "default-propose-only",
		Effect:            domain.PolicyEffectPropose,
		RequiredReviewers: 2,
		ActorID:           "system:agent:cls-eks",
	}

	res, err := bridge.OpenProposalPR(ctx, binding, proposal)
	if err != nil {
		t.Fatalf("OpenProposalPR: %v", err)
	}
	if res.PRNumber != 1 || res.CommitSHA == "" || !strings.Contains(res.Branch, "prp-101") {
		t.Fatalf("unexpected PR result: %+v", res)
	}

	// Verify local repo was strictly confined under reposDir/cls-eks
	expectedRepo := filepath.Join(reposDir, "cls-eks")
	if _, err := os.Stat(filepath.Join(expectedRepo, ".git")); err != nil {
		t.Fatalf("expected confined git repo at %s: %v", expectedRepo, err)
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

func TestLocalGitBridgePathTraversalAndArgInjectionRejected(t *testing.T) {
	ctx := context.Background()
	bridge := NewBridge(Config{LocalReposDir: t.TempDir()})
	binding := &domain.GitBinding{
		ClusterID:    "cls-sec",
		Provider:     domain.GitProviderLocal,
		Topology:     domain.GitTopologyRepoPerCluster,
		RepoURL:      "https://git.acme.internal/gitops/sec",
		BaseBranch:   "main",
		ManifestRoot: "workloads",
	}

	badPaths := []string{
		"../../outside.yaml",
		"/etc/passwd",
		".git/config",
		"workloads/../../escape.yaml",
	}
	for _, pth := range badPaths {
		prop := &domain.Proposal{
			ID:               "prp-sec1",
			ClusterID:        "cls-sec",
			FilePath:         pth,
			ProposedManifest: "kind: Deployment\n",
			Effect:           domain.PolicyEffectPropose,
		}
		if _, err := bridge.OpenProposalPR(ctx, binding, prop); err == nil {
			t.Fatalf("expected file_path %q to be rejected", pth)
		}
	}

	// Invalid branch names must be rejected
	badBranches := []string{"-flag", "main..evil", "bad branch", "foo.lock", "bad/"}
	for _, br := range badBranches {
		badBinding := *binding
		badBinding.BaseBranch = br
		prop := &domain.Proposal{
			ID:               "prp-sec2",
			ClusterID:        "cls-sec",
			FilePath:         "workloads/default/app.yaml",
			ProposedManifest: "kind: Deployment\n",
			Effect:           domain.PolicyEffectPropose,
		}
		if _, err := bridge.OpenProposalPR(ctx, &badBinding, prop); err == nil {
			t.Fatalf("expected base_branch %q to be rejected", br)
		}
	}
}

func TestLocalGitBridgeMergeConflictAbortsCleanly(t *testing.T) {
	ctx := context.Background()
	bridge := NewBridge(Config{LocalReposDir: t.TempDir()})
	binding := &domain.GitBinding{
		ClusterID:    "cls-conflict",
		Provider:     domain.GitProviderLocal,
		Topology:     domain.GitTopologyRepoPerCluster,
		RepoURL:      "https://git.acme.internal/gitops/conflict",
		BaseBranch:   "main",
		ManifestRoot: "workloads",
	}

	p1 := &domain.Proposal{
		ID:               "prp-c1",
		ClusterID:        "cls-conflict",
		Title:            "Change 1",
		Namespace:        "payments",
		FilePath:         "workloads/payments/app.yaml",
		ProposedManifest: "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: app\nspec:\n  replicas: 2\n  template:\n    spec:\n      containers:\n        - name: app\n          resources:\n            limits:\n              memory: 1024Mi\n",
		Effect:           domain.PolicyEffectPropose,
	}
	p2 := &domain.Proposal{
		ID:               "prp-c2",
		ClusterID:        "cls-conflict",
		Title:            "Change 2",
		Namespace:        "payments",
		FilePath:         "workloads/payments/app.yaml",
		ProposedManifest: "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: app\nspec:\n  replicas: 2\n  template:\n    spec:\n      containers:\n        - name: app\n          resources:\n            limits:\n              memory: 2048Mi\n",
		Effect:           domain.PolicyEffectPropose,
	}

	res1, err := bridge.OpenProposalPR(ctx, binding, p1)
	if err != nil {
		t.Fatalf("open p1: %v", err)
	}
	res2, err := bridge.OpenProposalPR(ctx, binding, p2)
	if err != nil {
		t.Fatalf("open p2: %v", err)
	}

	p1.GitBranch, p1.PRNumber = res1.Branch, res1.PRNumber
	if _, err := bridge.MergeProposalPR(ctx, binding, p1, "alice@acme.io"); err != nil {
		t.Fatalf("merge p1: %v", err)
	}

	// Merging p2 conflicts with p1 on the same file; must fail AND abort merge so repo stays clean!
	p2.GitBranch, p2.PRNumber = res2.Branch, res2.PRNumber
	if _, err := bridge.MergeProposalPR(ctx, binding, p2, "bob@acme.io"); err == nil {
		t.Fatalf("expected merge conflict error for p2")
	}

	// Verify repo is clean (no MERGE_HEAD left behind) and subsequent PRs still succeed
	repoPath, _ := bridge.LocalRepoPath(binding)
	if _, err := os.Stat(filepath.Join(repoPath, ".git", "MERGE_HEAD")); !os.IsNotExist(err) {
		t.Fatalf("expected MERGE_HEAD to be cleared after merge --abort")
	}
	p3 := &domain.Proposal{
		ID:               "prp-c3",
		ClusterID:        "cls-conflict",
		Title:            "Change 3",
		Namespace:        "payments",
		FilePath:         "workloads/payments/other.yaml",
		ProposedManifest: "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: other\nspec:\n  replicas: 2\n",
		Effect:           domain.PolicyEffectPropose,
	}
	if _, err := bridge.OpenProposalPR(ctx, binding, p3); err != nil {
		t.Fatalf("expected subsequent PR after aborted merge to succeed, got: %v", err)
	}
}

func TestGitHubAndGitLabProvidersAndSCPURLs(t *testing.T) {
	ctx := context.Background()

	// Verify SCP-style SSH URL parsing
	owner, repo := parseOwnerRepo(&domain.GitBinding{RepoURL: "git@github.com:acme/prod-gitops.git"})
	if owner != "acme" || repo != "prod-gitops" {
		t.Fatalf("unexpected SCP GitHub parse: %q / %q", owner, repo)
	}
	glProj := parseGitLabProject(&domain.GitBinding{RepoURL: "git@gitlab.com:acme/platform/eks-gitops.git"})
	if glProj != "acme/platform/eks-gitops" {
		t.Fatalf("unexpected SCP GitLab parse: %q", glProj)
	}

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
	// GitLab merge endpoint returning merge_commit_sha
	mux.HandleFunc("/projects/acme%2Feks-gitops/merge_requests/7/merge", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"merge_commit_sha": "gitlab-merge-sha-999"})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	bridge := NewBridge(Config{
		GitHubAPIBase: srv.URL,
		GitHubToken:   "ghs_test_app_token",
		GitLabAPIBase: srv.URL,
		GitLabToken:   "glpat_test_token",
		HTTPClient:    srv.Client(),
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
		ProposedManifest: "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: checkout\nspec:\n  replicas: 4\n",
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

	// Verify GitLab merge decodes merge_commit_sha
	glBinding := &domain.GitBinding{
		ClusterID: "cls-gl",
		Provider:  domain.GitProviderGitLab,
		RepoURL:   "https://gitlab.com/acme/eks-gitops",
	}
	glProp := &domain.Proposal{ID: "prp-gl1", ClusterID: "cls-gl", PRNumber: 7}
	glSHA, err := bridge.MergeProposalPR(ctx, glBinding, glProp, "operator@acme.io")
	if err != nil || glSHA != "gitlab-merge-sha-999" {
		t.Fatalf("GitLab MergeProposalPR: sha=%q err=%v", glSHA, err)
	}
}

func TestListClusterManifests_DiscoverySymlinksNonYAMLAndCap(t *testing.T) {
	ctx := context.Background()
	reposDir := t.TempDir()
	outsideDir := t.TempDir()
	bridge := NewBridge(Config{LocalReposDir: reposDir})

	binding := &domain.GitBinding{
		ClusterID:    "cls-manifests",
		Provider:     domain.GitProviderLocal,
		Topology:     domain.GitTopologyRepoPerCluster,
		RepoURL:      "https://git.acme.internal/gitops/manifests",
		BaseBranch:   "main",
		ManifestRoot: "workloads",
	}

	repoPath, err := bridge.EnsureLocalRepo(ctx, binding)
	if err != nil {
		t.Fatalf("EnsureLocalRepo: %v", err)
	}

	// 1. Committed valid YAML + YML under workloads/
	validYAML := "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: api\n  namespace: payments\n"
	validYML := "apiVersion: apps/v1\nkind: StatefulSet\nmetadata:\n  name: ledger\n  namespace: payments\n"
	if err := os.MkdirAll(filepath.Join(repoPath, "workloads", "payments"), 0o755); err != nil {
		t.Fatalf("mkdir workloads/payments: %v", err)
	}
	if err := os.WriteFile(filepath.Join(repoPath, "workloads", "payments", "api.yaml"), []byte(validYAML), 0o644); err != nil {
		t.Fatalf("write api.yaml: %v", err)
	}
	if err := os.WriteFile(filepath.Join(repoPath, "workloads", "payments", "ledger.yml"), []byte(validYML), 0o644); err != nil {
		t.Fatalf("write ledger.yml: %v", err)
	}

	// 2. Non-YAML file under workloads/ and YAML file outside workloads/
	if err := os.WriteFile(filepath.Join(repoPath, "workloads", "payments", "notes.txt"), []byte("ignore me\n"), 0o644); err != nil {
		t.Fatalf("write notes.txt: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(repoPath, "other"), 0o755); err != nil {
		t.Fatalf("mkdir other: %v", err)
	}
	if err := os.WriteFile(filepath.Join(repoPath, "other", "outside.yaml"), []byte(validYAML), 0o644); err != nil {
		t.Fatalf("write outside.yaml: %v", err)
	}

	// 3. Committed symlink inside workloads/ pointing outside repo (git mode 120000)
	secretTarget := filepath.Join(outsideDir, "secret.yaml")
	if err := os.WriteFile(secretTarget, []byte("secret: leaked\n"), 0o644); err != nil {
		t.Fatalf("write outside secret: %v", err)
	}
	if err := os.Symlink(secretTarget, filepath.Join(repoPath, "workloads", "payments", "evil-link.yaml")); err != nil {
		t.Fatalf("symlink evil-link.yaml: %v", err)
	}

	// 4. Oversized YAML blob (> 256 KiB cap)
	oversized := "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: huge\n# " + strings.Repeat("A", maxClusterManifestBlobBytes+1024) + "\n"
	if err := os.WriteFile(filepath.Join(repoPath, "workloads", "payments", "oversized.yaml"), []byte(oversized), 0o644); err != nil {
		t.Fatalf("write oversized.yaml: %v", err)
	}

	if _, err := runGit(ctx, repoPath, "add", "-A"); err != nil {
		t.Fatalf("git add: %v", err)
	}
	if _, err := runGit(ctx, repoPath, "-c", "user.name=Test", "-c", "user.email=test@opencube.io", "commit", "-m", "add test manifests"); err != nil {
		t.Fatalf("git commit: %v", err)
	}

	// 5. Untracked working tree YAML must NOT be returned
	if err := os.WriteFile(filepath.Join(repoPath, "workloads", "payments", "untracked.yaml"), []byte(validYAML), 0o644); err != nil {
		t.Fatalf("write untracked.yaml: %v", err)
	}

	got := bridge.ListClusterManifests(ctx, binding)
	if len(got) != 2 {
		t.Fatalf("expected exactly 2 committed regular YAML blobs, got %d: %v", len(got), got)
	}
	if _, ok := got["workloads/payments/api.yaml"]; !ok {
		t.Fatalf("expected workloads/payments/api.yaml to be discovered")
	}
	if _, ok := got["workloads/payments/ledger.yml"]; !ok {
		t.Fatalf("expected workloads/payments/ledger.yml to be discovered")
	}
	for _, forbidden := range []string{
		"workloads/payments/notes.txt",
		"other/outside.yaml",
		"workloads/payments/evil-link.yaml",
		"workloads/payments/oversized.yaml",
		"workloads/payments/untracked.yaml",
	} {
		if _, exists := got[forbidden]; exists {
			t.Fatalf("expected %q to be excluded from ListClusterManifests", forbidden)
		}
	}

	// 6. Symlinked cluster repo directory must be rejected by resolveLocalPath & ListClusterManifests
	if err := os.Symlink(repoPath, filepath.Join(reposDir, "cls-symlink")); err != nil {
		t.Fatalf("symlink cls-symlink: %v", err)
	}
	symBinding := &domain.GitBinding{
		ClusterID:    "cls-symlink",
		Provider:     domain.GitProviderLocal,
		BaseBranch:   "main",
		ManifestRoot: "workloads",
	}
	if _, err := bridge.LocalRepoPath(symBinding); err == nil {
		t.Fatalf("expected symlinked cluster repo path to be rejected")
	}
	if symOut := bridge.ListClusterManifests(ctx, symBinding); len(symOut) != 0 {
		t.Fatalf("expected empty result for symlinked cluster repo, got %d items", len(symOut))
	}
}
