package gitbridge_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bugosvi/Opencube/internal/domain"
	"github.com/bugosvi/Opencube/internal/gitbridge"
)

func TestHelmAndKustomizeAutoDetectionAndPatching(t *testing.T) {
	helmIn := `
replicaCount: 2
image:
  tag: v1.2.3
resources:
  limits:
    memory: 512Mi
  requests:
    memory: 256Mi
`
	helmOut, summary, _, err := gitbridge.PatchHelmValues(helmIn, gitbridge.PatchMutation{
		Action: "rightsize-memory", ResourceName: "checkout-api", MemoryBumpPercent: 100, MaxMemoryMi: 4096,
	})
	if err != nil {
		t.Fatalf("PatchHelmValues: %v", err)
	}
	if !strings.Contains(helmOut, "1024Mi") {
		t.Fatalf("expected bumped helm memory 1024Mi, got:\n%s\nsummary=%s", helmOut, summary)
	}
	if !strings.Contains(helmOut, "replicaCount: 2") || !strings.Contains(helmOut, "tag: v1.2.3") {
		t.Fatalf("helm patch must preserve unrelated keys:\n%s", helmOut)
	}

	kustIn := `
apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
resources:
  - deployment.yaml
patches:
  - target:
      kind: Deployment
      name: checkout-api
    patch: |-
      - op: replace
        path: /spec/replicas
        value: 2
`
	kustOut, kSummary, _, err := gitbridge.PatchKustomizeOverlay(kustIn, gitbridge.PatchMutation{
		Action: "scale-replicas", ResourceKind: "Deployment", ResourceName: "checkout-api", ReplicaDelta: 2,
	})
	if err != nil {
		t.Fatalf("PatchKustomizeOverlay: %v", err)
	}
	if !strings.Contains(kustOut, "resources:") || !strings.Contains(kustOut, "deployment.yaml") {
		t.Fatalf("kustomize patch must preserve resources list:\n%s\nsummary=%s", kustOut, kSummary)
	}

	layout := gitbridge.DetectWorkloadLayoutWithReader("workloads", "payments", "checkout-api", "auto", func(rel string) (string, bool) {
		switch {
		case strings.HasSuffix(rel, "Chart.yaml"):
			return "apiVersion: v2\nname: checkout-api\nversion: 0.1.0\n", true
		case strings.HasSuffix(rel, "values.yaml"):
			return helmIn, true
		default:
			return "", false
		}
	})
	if layout.Type != gitbridge.LayoutHelmValues {
		t.Fatalf("expected helm-values layout, got %+v", layout)
	}
}

func TestValidateManifestDryRunBlocksMalformedAndPrivilegedYAML(t *testing.T) {
	okYAML := `
apiVersion: apps/v1
kind: Deployment
metadata:
  name: checkout-api
  namespace: payments
spec:
  replicas: 2
  template:
    spec:
      containers:
      - name: api
        image: ghcr.io/acme/checkout-api:v1
        resources:
          limits:
            memory: 512Mi
`
	if err := gitbridge.ValidateManifestDryRun(okYAML); err != nil {
		t.Fatalf("valid YAML rejected: %v", err)
	}

	if err := gitbridge.ValidateManifestDryRun("not: [valid"); err == nil {
		t.Fatalf("expected malformed YAML rejection")
	}

	privileged := `
apiVersion: apps/v1
kind: Deployment
metadata:
  name: bad
spec:
  replicas: 1
  template:
    spec:
      containers:
      - name: x
        image: busybox
        securityContext:
          privileged: true
`
	if err := gitbridge.ValidateManifestDryRun(privileged); err == nil || !strings.Contains(strings.ToLower(err.Error()), "privileged") {
		t.Fatalf("expected privileged rejection, got %v", err)
	}

	hostNet := `
apiVersion: apps/v1
kind: Deployment
metadata:
  name: bad
spec:
  replicas: 1
  template:
    spec:
      hostNetwork: true
      containers:
      - name: x
        image: busybox
`
	if err := gitbridge.ValidateManifestDryRun(hostNet); err == nil || !strings.Contains(strings.ToLower(err.Error()), "hostnetwork") {
		t.Fatalf("expected hostNetwork rejection, got %v", err)
	}
}

func TestLocalGitRevertNoFFMergeCommit(t *testing.T) {
	tmp := t.TempDir()
	repo := filepath.Join(tmp, "gitops")
	if err := os.MkdirAll(filepath.Join(repo, "workloads", "payments"), 0o755); err != nil {
		t.Fatal(err)
	}
	run := func(dir string, args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=Test", "GIT_AUTHOR_EMAIL=test@opencube.io", "GIT_COMMITTER_NAME=Test", "GIT_COMMITTER_EMAIL=test@opencube.io")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}

	run(tmp, "init", "-b", "main", "gitops")
	run(repo, "config", "user.email", "test@opencube.io")
	run(repo, "config", "user.name", "Test")

	original := `apiVersion: apps/v1
kind: Deployment
metadata:
  name: checkout-api
  namespace: payments
spec:
  replicas: 2
  template:
    spec:
      containers:
      - name: api
        image: ghcr.io/acme/checkout-api:v1
        resources:
          limits:
            memory: 512Mi
`
	manifestPath := filepath.Join(repo, "workloads", "payments", "checkout-api.yaml")
	if err := os.WriteFile(manifestPath, []byte(original), 0o644); err != nil {
		t.Fatal(err)
	}
	run(repo, "add", ".")
	run(repo, "commit", "-m", "bootstrap")

	bridge := gitbridge.NewBridge(gitbridge.Config{LocalReposDir: tmp})
	binding := &domain.GitBinding{
		ClusterID:  "cls-test",
		Provider:   domain.GitProviderLocal,
		RepoURL:    "https://git.opencube.local/gitops/cls-test",
		BaseBranch: "main",
		Topology:   domain.GitTopologyRepoPerCluster,
	}
	// Point local resolution at LocalReposDir/<clusterID>
	clusterRepo := filepath.Join(tmp, "cls-test")
	if err := os.RemoveAll(clusterRepo); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(repo, clusterRepo); err != nil {
		t.Fatal(err)
	}

	prop := &domain.Proposal{
		ID:               "prp-revert-test",
		ClusterID:        "cls-test",
		Namespace:        "payments",
		ResourceKind:     "Deployment",
		ResourceName:     "checkout-api",
		Action:           "rightsize-memory",
		Title:            "Rightsize memory for payments/checkout-api",
		FilePath:         "workloads/payments/checkout-api.yaml",
		ProposedManifest: strings.ReplaceAll(original, "512Mi", "1024Mi"),
		Effect:           domain.PolicyEffectPropose,
		Status:           domain.ProposalStatusProposed,
		CreatedAt:        time.Now().UTC(),
		UpdatedAt:        time.Now().UTC(),
	}
	opened, err := bridge.OpenProposalPR(context.Background(), binding, prop)
	if err != nil {
		t.Fatalf("OpenProposalPR: %v", err)
	}
	prop.GitBranch = opened.Branch
	prop.PRNumber = opened.PRNumber
	prop.PRURL = opened.PRURL
	prop.GitCommitSHA = opened.CommitSHA

	mergeSHA, err := bridge.MergeProposalPR(context.Background(), binding, prop, "tester")
	if err != nil {
		t.Fatalf("MergeProposalPR: %v", err)
	}
	if strings.TrimSpace(mergeSHA) == "" {
		t.Fatalf("expected merge commit SHA")
	}

	mergedYAML, err := os.ReadFile(filepath.Join(clusterRepo, "workloads", "payments", "checkout-api.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(mergedYAML), "1024Mi") {
		t.Fatalf("expected merged YAML to contain 1024Mi, got:\n%s", mergedYAML)
	}

	rev, err := bridge.RevertProposalMerge(context.Background(), binding, mergeSHA, "soak regression")
	if err != nil {
		t.Fatalf("RevertProposalMerge: %v", err)
	}
	if strings.TrimSpace(rev.RevertCommitSHA) == "" {
		t.Fatalf("expected revert commit SHA, got %+v", rev)
	}

	restored, err := os.ReadFile(filepath.Join(clusterRepo, "workloads", "payments", "checkout-api.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(restored), "512Mi") || strings.Contains(string(restored), "1024Mi") {
		t.Fatalf("expected exact original memory after revert, got:\n%s", restored)
	}
}
