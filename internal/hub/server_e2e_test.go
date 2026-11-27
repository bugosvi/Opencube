package hub_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bugosvi/Opencube/internal/agent"
	"github.com/bugosvi/Opencube/internal/argocd"
	"github.com/bugosvi/Opencube/internal/auth"
	"github.com/bugosvi/Opencube/internal/domain"
	"github.com/bugosvi/Opencube/internal/gitbridge"
	"github.com/bugosvi/Opencube/internal/guardrails"
	"github.com/bugosvi/Opencube/internal/hub"
	"github.com/bugosvi/Opencube/internal/rules"
	"github.com/bugosvi/Opencube/internal/store"
)

func TestOpenCubeV1EndToEndLifecycle(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()

	st, err := store.NewSQLiteStore(filepath.Join(tmp, "hub.db"))
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	defer st.Close()

	authn, err := auth.NewAuthenticator(auth.Config{
		SigningSecret: []byte("0123456789abcdef0123456789abcdef"),
		EnableDevOIDC: true,
	})
	if err != nil {
		t.Fatalf("NewAuthenticator: %v", err)
	}

	// Mock BYO Argo CD server
	argoSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": map[string]any{
				"sync":   map[string]any{"status": "Synced", "revision": "gitops-synced-rev-001"},
				"health": map[string]any{"status": "Healthy"},
			},
		})
	}))
	defer argoSrv.Close()

	// Mock Kubernetes API server (read-only /version, /api/v1/nodes, /api/v1/events)
	kubeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/version":
			_ = json.NewEncoder(w).Encode(map[string]string{"gitVersion": "v1.31.2-eks"})
		case "/api/v1/nodes":
			_ = json.NewEncoder(w).Encode(map[string]any{"items": []any{1, 2, 3, 4}})
		case "/api/v1/events":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []map[string]any{
					{
						"metadata": map[string]string{"uid": "ev-oom-1", "namespace": "payments"},
						"involvedObject": map[string]string{
							"kind":      "Pod",
							"name":      "checkout-api-5c689d8b4-z8p2k",
							"namespace": "payments",
						},
						"reason":  "OOMKilling",
						"message": "Memory cgroup out of memory: Killed process 891 (checkout-api)",
						"type":    "Warning",
						"count":   2,
					},
					{
						"metadata": map[string]string{"uid": "ev-sys-1", "namespace": "kube-system"},
						"involvedObject": map[string]string{
							"kind":      "Deployment",
							"name":      "coredns",
							"namespace": "kube-system",
						},
						"reason":  "BackOff",
						"message": "Back-off restarting failed container coredns",
						"type":    "Warning",
						"count":   4,
					},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer kubeSrv.Close()

	bridge := gitbridge.NewBridge(gitbridge.Config{LocalReposDir: filepath.Join(tmp, "repos")})
	hubSrv := hub.NewServer(hub.Config{
		HubMode:     domain.HubModeMulti,
		Store:       st,
		Auth:        authn,
		Guardrails:  guardrails.NewEngine(),
		Rules:       rules.NewEngine(),
		GitBridge:   bridge,
		ArgoAdapter: argocd.NewAdapter(argocd.Config{HTTPClient: argoSrv.Client()}),
	})
	ts := httptest.NewServer(hubSrv.Handler())
	defer ts.Close()

	// 1. Operator logs in
	var loginRes struct {
		Token string `json:"token"`
	}
	doReq(t, ts.URL, "", http.MethodPost, "/api/v1/auth/login", map[string]any{
		"email": "noam@opencube.io",
		"name":  "Noam",
		"role":  "admin",
	}, http.StatusOK, &loginRes)

	// 2. Import existing EKS cluster
	var importRes hub.ImportClusterRequest
	_ = importRes
	var imported hub.ImportClusterResponse
	doReq(t, ts.URL, loginRes.Token, http.MethodPost, "/api/v1/clusters", map[string]any{
		"name":            "eks-eu-central",
		"distribution":    "eks",
		"environment":     "production",
		"git_provider":    "local",
		"git_topology":    "repo-per-cluster",
		"argo_mode":       "byo",
		"argo_server_url": argoSrv.URL,
		"monitoring_url":  "https://grafana.acme.io/d/workloads",
	}, http.StatusCreated, &imported)

	if imported.Cluster.ID == "" || imported.AgentToken == "" || !strings.Contains(imported.AgentManifestYAML, "opencube-agent-least-privilege") {
		t.Fatalf("invalid import response: %+v", imported)
	}

	// 3. Run real Cluster Agent cycle against mock K8s API + live Hub
	agentRT := agent.NewRuntime(agent.Config{
		HubURL:     ts.URL,
		ClusterID:  imported.Cluster.ID,
		AgentToken: imported.AgentToken,
		KubeAPIURL: kubeSrv.URL,
		HTTPClient: ts.Client(),
	})
	if err := agentRT.RunOnce(ctx); err != nil {
		t.Fatalf("agent RunOnce: %v", err)
	}

	// 4. Verify proposals: payments/checkout-api must be 'proposed' with a real Git PR; kube-system/coredns must be 'denied'
	var proposals []domain.Proposal
	doReq(t, ts.URL, loginRes.Token, http.MethodGet, "/api/v1/proposals?cluster_id="+imported.Cluster.ID, nil, http.StatusOK, &proposals)
	if len(proposals) != 2 {
		t.Fatalf("expected 2 proposals (1 proposed, 1 denied), got %d: %+v", len(proposals), proposals)
	}

	var checkoutProp, corednsProp *domain.Proposal
	for i := range proposals {
		if proposals[i].ResourceName == "checkout-api" {
			checkoutProp = &proposals[i]
		} else if proposals[i].ResourceName == "coredns" {
			corednsProp = &proposals[i]
		}
	}
	if checkoutProp == nil || checkoutProp.Status != domain.ProposalStatusProposed || checkoutProp.PRNumber != 1 {
		t.Fatalf("expected checkout-api proposal in 'proposed' state with PR #1, got %+v", checkoutProp)
	}
	if corednsProp == nil || corednsProp.Status != domain.ProposalStatusDenied {
		t.Fatalf("expected kube-system coredns proposal to be 'denied', got %+v", corednsProp)
	}

	// 5. Security check: Agent token MUST be forbidden from approving its own proposal!
	doReq(t, ts.URL, imported.AgentToken, http.MethodPost, "/api/v1/proposals/"+checkoutProp.ID+"/approve", map[string]any{}, http.StatusForbidden, nil)

	// 6. Security check: V1 policy API MUST reject auto-git policies!
	doReq(t, ts.URL, loginRes.Token, http.MethodPost, "/api/v1/policies", map[string]any{
		"name":       "unsafe-auto",
		"scope":      "cluster",
		"cluster_id": imported.Cluster.ID,
		"effect":     "auto-git",
	}, http.StatusBadRequest, nil)

	// 7. Human operator approves checkout-api PR -> merges via Git Bridge -> syncs via Argo CD adapter!
	var approved domain.Proposal
	doReq(t, ts.URL, loginRes.Token, http.MethodPost, "/api/v1/proposals/"+checkoutProp.ID+"/approve", map[string]any{}, http.StatusOK, &approved)
	if approved.Status != domain.ProposalStatusSynced || approved.ApprovedBy != "noam@opencube.io" || !strings.Contains(approved.ArgoSyncResult, "Synced") {
		t.Fatalf("expected approved proposal to reach 'synced' with Argo summary, got %+v", approved)
	}

	// 8. Verify immutable audit trail contains full chain
	var audits []domain.AuditEvent
	doReq(t, ts.URL, loginRes.Token, http.MethodGet, "/api/v1/audit-events?cluster_id="+imported.Cluster.ID, nil, http.StatusOK, &audits)
	if len(audits) < 4 {
		t.Fatalf("expected >=4 audit events (import, deny, pr_opened, approved_and_synced), got %d", len(audits))
	}
}

func doReq(t *testing.T, baseURL, token, method, path string, body any, wantStatus int, out any) {
	t.Helper()
	var rdr *bytes.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		rdr = bytes.NewReader(raw)
	} else {
		rdr = bytes.NewReader(nil)
	}
	req, err := http.NewRequest(method, baseURL+path, rdr)
	if err != nil {
		t.Fatalf("new req: %v", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do req %s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != wantStatus {
		var msg bytes.Buffer
		_, _ = msg.ReadFrom(resp.Body)
		t.Fatalf("%s %s: got status %d, want %d (%s)", method, path, resp.StatusCode, wantStatus, msg.String())
	}
	if out != nil {
		if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
			t.Fatalf("decode %s %s: %v", method, path, err)
		}
	}
}
