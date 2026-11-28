package hub_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bugosvi/Opencube/internal/argocd"
	"github.com/bugosvi/Opencube/internal/auth"
	"github.com/bugosvi/Opencube/internal/domain"
	"github.com/bugosvi/Opencube/internal/gitbridge"
	"github.com/bugosvi/Opencube/internal/guardrails"
	"github.com/bugosvi/Opencube/internal/hub"
	"github.com/bugosvi/Opencube/internal/llm"
	"github.com/bugosvi/Opencube/internal/rules"
	"github.com/bugosvi/Opencube/internal/store"
)

func TestOpenCubeV4RunbooksSoakAndAutoRollback(t *testing.T) {
	tmp := t.TempDir()
	st, err := store.NewSQLiteStore(filepath.Join(tmp, "hub-v4.db"))
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	defer st.Close()

	authn, err := auth.NewAuthenticator(auth.Config{
		SigningSecret: []byte("v4-signing-secret-0123456789abcd"),
		EnableDevOIDC: true,
	})
	if err != nil {
		t.Fatalf("NewAuthenticator: %v", err)
	}

	argoSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": map[string]any{
				"sync":   map[string]any{"status": "Synced", "revision": "v4-rev"},
				"health": map[string]any{"status": "Healthy"},
			},
		})
	}))
	defer argoSrv.Close()

	runbookSecret := []byte("v4-runbook-hmac-secret-0123456789")
	bridge := gitbridge.NewBridge(gitbridge.Config{LocalReposDir: filepath.Join(tmp, "repos")})
	inv, err := llm.NewInvestigator(llm.Config{})
	if err != nil {
		t.Fatalf("NewInvestigator: %v", err)
	}
	hubSrv := hub.NewServer(hub.Config{
		HubMode:              domain.HubModeMulti,
		Store:                st,
		Auth:                 authn,
		Guardrails:           guardrails.NewEngine(),
		Rules:                rules.NewEngine(),
		GitBridge:            bridge,
		Investigator:         inv,
		SoakDuration:         2 * time.Minute,
		RunbookSigningSecret: runbookSecret,
		ArgoAdapter: argocd.NewAdapter(argocd.Config{
			AllowedServerURLs: []string{argoSrv.URL},
			HTTPClient:        argoSrv.Client(),
		}),
	})
	ts := httptest.NewServer(hubSrv.Handler())
	defer ts.Close()

	adminTok, _ := authn.IssueUserToken("admin@opencube.io", "admin@opencube.io", "Admin", auth.RoleAdmin, 0)

	var provisioned hub.ProvisionClusterResponse
	doReq(t, ts.URL, adminTok, http.MethodPost, "/api/v1/clusters/provision", map[string]any{
		"name":                "rke2-v4-soak",
		"environment":         "production",
		"infra_provider":      "docker",
		"kubernetes_version":  "v1.31.4+rke2r1",
		"control_plane_nodes": 1,
		"worker_nodes":        1,
		"git_provider":        "local",
		"git_topology":        "repo-per-cluster",
		"argo_mode":           "byo",
		"argo_server_url":     argoSrv.URL,
	}, http.StatusCreated, &provisioned)

	repoPath := filepath.Join(tmp, "repos", provisioned.Cluster.ID)
	manifestDir := filepath.Join(repoPath, "workloads", "payments")
	if err := os.MkdirAll(manifestDir, 0o755); err != nil {
		t.Fatal(err)
	}
	seedYAML := `apiVersion: apps/v1
kind: Deployment
metadata:
  name: checkout-api
  namespace: payments
spec:
  replicas: 2
  template:
    spec:
      containers:
      - name: checkout-api
        image: ghcr.io/acme/checkout-api:v1
        resources:
          limits:
            memory: 512Mi
          requests:
            memory: 256Mi
`
	if err := os.WriteFile(filepath.Join(manifestDir, "checkout-api.yaml"), []byte(seedYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repoPath
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test", "GIT_AUTHOR_EMAIL=test@opencube.io",
			"GIT_COMMITTER_NAME=Test", "GIT_COMMITTER_EMAIL=test@opencube.io",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	runGit("add", ".")
	runGit("commit", "-m", "seed checkout-api")

	var unsignedRB domain.Runbook
	doReq(t, ts.URL, adminTok, http.MethodPost, "/api/v1/runbooks", map[string]any{
		"name":              "unsigned-rightsize",
		"cluster_id":        provisioned.Cluster.ID,
		"signal_types":      []string{"OOMKilled"},
		"namespace_pattern": "payments",
		"action":            "rightsize-memory",
		"patch_strategy":    "plain-manifest",
		"confidence":        0.95,
		"priority":          100,
		"enabled":           true,
		"signature":         "hmac-sha256:deadbeef",
	}, http.StatusCreated, &unsignedRB)
	if unsignedRB.SignatureVerified {
		t.Fatalf("tampered signature must not verify: %+v", unsignedRB)
	}

	var signedRB domain.Runbook
	doReq(t, ts.URL, adminTok, http.MethodPost, "/api/v1/runbooks?sign=true", map[string]any{
		"name":              "signed-rightsize",
		"cluster_id":        provisioned.Cluster.ID,
		"signal_types":      []string{"OOMKilled"},
		"namespace_pattern": "payments",
		"action":            "rightsize-memory",
		"patch_strategy":    "plain-manifest",
		"confidence":        0.95,
		"priority":          900,
		"enabled":           true,
	}, http.StatusCreated, &signedRB)
	if !signedRB.SignatureVerified || !strings.HasPrefix(signedRB.Signature, "hmac-sha256:") {
		t.Fatalf("expected Hub-signed runbook to verify: %+v", signedRB)
	}

	var autoPol domain.GuardrailPolicy
	doReq(t, ts.URL, adminTok, http.MethodPost, "/api/v1/policies", map[string]any{
		"name":       "v4-signed-autogit",
		"scope":      "namespace",
		"cluster_id": provisioned.Cluster.ID,
		"namespace":  "payments",
		"priority":   450,
		"effect":     "auto-git",
		"constraints": map[string]any{
			"allowlisted_runbooks":   []string{"rightsize-memory"},
			"min_confidence":         0.85,
			"require_signed_runbook": true,
		},
	}, http.StatusCreated, &autoPol)
	_ = autoPol

	var first hub.SignalProcessResult
	doReq(t, ts.URL, provisioned.AgentToken, http.MethodPost, "/api/v1/signals", map[string]any{
		"cluster_id":    provisioned.Cluster.ID,
		"type":          "OOMKilled",
		"severity":      "high",
		"namespace":     "payments",
		"kind":          "Deployment",
		"resource_name": "checkout-api",
		"message":       "Memory cgroup out of memory: Killed process checkout-api",
	}, http.StatusCreated, &first)
	if first.Proposal == nil {
		t.Fatalf("expected proposal from OOM signal")
	}
	if first.Proposal.Effect != domain.PolicyEffectAutoGit ||
		(first.Proposal.Status != domain.ProposalStatusSynced && first.Proposal.Status != domain.ProposalStatusApproved) {
		t.Fatalf("expected auto-git merged proposal, got %+v", first.Proposal)
	}
	if strings.TrimSpace(first.Proposal.GitCommitSHA) == "" {
		t.Fatalf("expected merge commit SHA on proposal")
	}
	if first.Proposal.SoakUntil == nil {
		t.Fatalf("expected soak window stamped on auto-git merge")
	}

	mergedYAML, err := os.ReadFile(filepath.Join(repoPath, "workloads", "payments", "checkout-api.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(mergedYAML), "1024Mi") {
		t.Fatalf("expected rightsized memory 1024Mi in merged YAML:\n%s", mergedYAML)
	}

	var second hub.SignalProcessResult
	doReq(t, ts.URL, provisioned.AgentToken, http.MethodPost, "/api/v1/signals", map[string]any{
		"cluster_id":    provisioned.Cluster.ID,
		"type":          "OOMKilled",
		"severity":      "critical",
		"namespace":     "payments",
		"kind":          "Deployment",
		"resource_name": "checkout-api",
		"message":       "Recurring OOMKilled during soak window",
	}, http.StatusCreated, &second)

	var props []domain.Proposal
	doReq(t, ts.URL, adminTok, http.MethodGet, "/api/v1/proposals?cluster_id="+provisioned.Cluster.ID, nil, http.StatusOK, &props)
	var rolled *domain.Proposal
	for i := range props {
		if props[i].ID == first.Proposal.ID {
			rolled = &props[i]
			break
		}
	}
	if rolled == nil || rolled.Status != domain.ProposalStatusRolledBack {
		t.Fatalf("expected original auto-git proposal rolled_back, got %+v (all=%+v)", rolled, props)
	}
	if strings.TrimSpace(rolled.RollbackCommitSHA) == "" {
		t.Fatalf("expected rollback commit SHA on proposal %+v", rolled)
	}

	restored, err := os.ReadFile(filepath.Join(repoPath, "workloads", "payments", "checkout-api.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(restored), "512Mi") {
		t.Fatalf("expected YAML restored to 512Mi after auto-rollback, got:\n%s", restored)
	}

	var audit []domain.AuditEvent
	doReq(t, ts.URL, adminTok, http.MethodGet, "/api/v1/audit-events?cluster_id="+provisioned.Cluster.ID, nil, http.StatusOK, &audit)
	found := false
	for _, ev := range audit {
		if ev.EventType == "proposal.auto_rolled_back" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected proposal.auto_rolled_back audit event, got %+v", audit)
	}
}
