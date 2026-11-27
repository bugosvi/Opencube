package hub_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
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
	"gopkg.in/yaml.v3"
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
		HubMode:            domain.HubModeMulti,
		CORSAllowedOrigins: []string{"https://console.opencube.local"},
		Store:              st,
		Auth:               authn,
		Guardrails:         guardrails.NewEngine(),
		Rules:              rules.NewEngine(),
		GitBridge:          bridge,
		ArgoAdapter: argocd.NewAdapter(argocd.Config{
			AllowedServerURLs: []string{argoSrv.URL},
			HTTPClient:        argoSrv.Client(),
		}),
	})
	ts := httptest.NewServer(hubSrv.Handler())
	defer ts.Close()

	// 1. Two distinct human operators log in (for 2-reviewer High-severity quorum)
	var admin1, admin2 struct {
		Token string `json:"token"`
	}
	doReq(t, ts.URL, "", http.MethodPost, "/api/v1/auth/login", map[string]any{
		"email": "noam@opencube.io",
		"name":  "Noam",
		"role":  "admin",
	}, http.StatusOK, &admin1)
	doReq(t, ts.URL, "", http.MethodPost, "/api/v1/auth/login", map[string]any{
		"email": "dana@opencube.io",
		"name":  "Dana",
		"role":  "operator",
	}, http.StatusOK, &admin2)

	// 2. Import existing EKS cluster
	var imported hub.ImportClusterResponse
	doReq(t, ts.URL, admin1.Token, http.MethodPost, "/api/v1/clusters", map[string]any{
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
	doReq(t, ts.URL, admin1.Token, http.MethodGet, "/api/v1/proposals?cluster_id="+imported.Cluster.ID, nil, http.StatusOK, &proposals)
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
	if checkoutProp == nil || checkoutProp.Status != domain.ProposalStatusProposed || checkoutProp.PRNumber != 1 || checkoutProp.RequiredReviewers != 2 {
		t.Fatalf("expected checkout-api proposal in 'proposed' state with PR #1 and 2 required reviewers, got %+v", checkoutProp)
	}
	if corednsProp == nil || corednsProp.Status != domain.ProposalStatusDenied {
		t.Fatalf("expected kube-system coredns proposal to be 'denied', got %+v", corednsProp)
	}

	// 5. Security check: Agent token MUST be forbidden from approving its own proposal!
	doReq(t, ts.URL, imported.AgentToken, http.MethodPost, "/api/v1/proposals/"+checkoutProp.ID+"/approve", map[string]any{}, http.StatusForbidden, nil)

	// 6. Security check: V1 policy API MUST reject auto-git policies!
	doReq(t, ts.URL, admin1.Token, http.MethodPost, "/api/v1/policies", map[string]any{
		"name":       "unsafe-auto",
		"scope":      "cluster",
		"cluster_id": imported.Cluster.ID,
		"effect":     "auto-git",
	}, http.StatusBadRequest, nil)

	// 7. Multi-approver RequiredReviewers flow (RequiredReviewers == 2):
	//    a) First operator approves -> status stays 'proposed', 1/2 approvals recorded
	var firstApproval domain.Proposal
	doReq(t, ts.URL, admin1.Token, http.MethodPost, "/api/v1/proposals/"+checkoutProp.ID+"/approve", map[string]any{}, http.StatusOK, &firstApproval)
	if firstApproval.Status != domain.ProposalStatusProposed || len(firstApproval.Approvals) != 1 || firstApproval.Approvals[0] != "noam@opencube.io" {
		t.Fatalf("expected first approval to keep status 'proposed' with 1 approval, got %+v", firstApproval)
	}

	//    b) Duplicate approval by same operator -> rejected with 409 Conflict
	doReq(t, ts.URL, admin1.Token, http.MethodPost, "/api/v1/proposals/"+checkoutProp.ID+"/approve", map[string]any{}, http.StatusConflict, nil)

	//    c) Second distinct operator approves -> merges via Git Bridge -> syncs via Argo CD adapter!
	var approved domain.Proposal
	doReq(t, ts.URL, admin2.Token, http.MethodPost, "/api/v1/proposals/"+checkoutProp.ID+"/approve", map[string]any{}, http.StatusOK, &approved)
	if approved.Status != domain.ProposalStatusSynced || len(approved.Approvals) != 2 || !strings.Contains(approved.ArgoSyncResult, "Synced") {
		t.Fatalf("expected second approval to reach 'synced' with 2 approvals and Argo summary, got %+v", approved)
	}

	// 8. Verify immutable audit trail contains full chain including approval_recorded & approved_and_synced
	var audits []domain.AuditEvent
	doReq(t, ts.URL, admin1.Token, http.MethodGet, "/api/v1/audit-events?cluster_id="+imported.Cluster.ID, nil, http.StatusOK, &audits)
	if len(audits) < 5 {
		t.Fatalf("expected >=5 audit events (import, deny, pr_opened, approval_recorded, approved_and_synced), got %d", len(audits))
	}
	foundRecorded, foundSynced := false, false
	for _, ev := range audits {
		if ev.EventType == "proposal.approval_recorded" {
			foundRecorded = true
		}
		if ev.EventType == "proposal.approved_and_synced" {
			foundSynced = true
		}
	}
	if !foundRecorded || !foundSynced {
		t.Fatalf("expected both proposal.approval_recorded and proposal.approved_and_synced audit events, got %+v", audits)
	}
}

func TestSecurityAccessControlValidationCORSAndManifests(t *testing.T) {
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

	bridge := gitbridge.NewBridge(gitbridge.Config{LocalReposDir: filepath.Join(tmp, "repos")})
	hubSrv := hub.NewServer(hub.Config{
		HubMode:            domain.HubModeMulti,
		CORSAllowedOrigins: []string{"https://trusted.opencube.io"},
		Store:              st,
		Auth:               authn,
		Guardrails:         guardrails.NewEngine(),
		Rules:              rules.NewEngine(),
		GitBridge:          bridge,
		ArgoAdapter:        argocd.NewAdapter(argocd.Config{}),
	})
	ts := httptest.NewServer(hubSrv.Handler())
	defer ts.Close()

	adminTok, _ := authn.IssueUserToken("admin@acme.io", "admin@acme.io", "Admin", auth.RoleAdmin, 0)
	opTok, _ := authn.IssueUserToken("op@acme.io", "op@acme.io", "Operator", auth.RoleOperator, 0)
	viewerTok, _ := authn.IssueUserToken("viewer@acme.io", "viewer@acme.io", "Viewer", auth.RoleViewer, 0)

	// 1. Import cluster cleanly (without ArgoServerURL -> Argo stays Pending/Unknown)
	var imported hub.ImportClusterResponse
	doReq(t, ts.URL, adminTok, http.MethodPost, "/api/v1/clusters", map[string]any{
		"name":         "prod-us",
		"distribution": "eks",
		"git_provider": "local",
	}, http.StatusCreated, &imported)
	agentTok := imported.AgentToken

	// 2. Broken Access Control checks:
	// Viewer MUST be forbidden on signal ingest and agent heartbeat
	doReq(t, ts.URL, viewerTok, http.MethodPost, "/api/v1/signals", map[string]any{
		"cluster_id":    imported.Cluster.ID,
		"type":          "OOMKilled",
		"namespace":     "payments",
		"resource_name": "api",
	}, http.StatusForbidden, nil)
	doReq(t, ts.URL, viewerTok, http.MethodPost, "/api/v1/agents/heartbeat", map[string]any{
		"cluster_id": imported.Cluster.ID,
	}, http.StatusForbidden, nil)

	// Operator MUST be forbidden on agent heartbeat
	doReq(t, ts.URL, opTok, http.MethodPost, "/api/v1/agents/heartbeat", map[string]any{
		"cluster_id": imported.Cluster.ID,
	}, http.StatusForbidden, nil)

	// Agent MUST be allowed on /api/v1/auth/me and heartbeat, but FORBIDDEN on all human read endpoints
	doReq(t, ts.URL, agentTok, http.MethodGet, "/api/v1/auth/me", nil, http.StatusOK, nil)
	doReq(t, ts.URL, agentTok, http.MethodPost, "/api/v1/agents/heartbeat", map[string]any{
		"cluster_id": imported.Cluster.ID,
	}, http.StatusOK, nil)
	for _, path := range []string{
		"/api/v1/overview",
		"/api/v1/clusters",
		"/api/v1/clusters/" + imported.Cluster.ID,
		"/api/v1/policies",
		"/api/v1/agents",
		"/api/v1/signals",
		"/api/v1/incidents",
		"/api/v1/proposals",
		"/api/v1/git-bindings",
		"/api/v1/argo-bindings",
		"/api/v1/audit-events",
	} {
		doReq(t, ts.URL, agentTok, http.MethodGet, path, nil, http.StatusForbidden, nil)
	}

	// 3. Path traversal & arbitrary local_repo_path rejection
	doReq(t, ts.URL, adminTok, http.MethodPost, "/api/v1/clusters", map[string]any{
		"name":            "bad-local-path",
		"git_provider":    "local",
		"local_repo_path": "/tmp/arbitrary-escape",
	}, http.StatusBadRequest, nil)
	doReq(t, ts.URL, adminTok, http.MethodPost, "/api/v1/clusters", map[string]any{
		"name":          "bad-manifest-root",
		"git_provider":  "local",
		"manifest_root": "../../etc",
	}, http.StatusBadRequest, nil)
	doReq(t, ts.URL, adminTok, http.MethodPost, "/api/v1/clusters", map[string]any{
		"name":         "bad-branch",
		"git_provider": "local",
		"base_branch":  "--upload-pack=evil",
	}, http.StatusBadRequest, nil)
	doReq(t, ts.URL, opTok, http.MethodPost, "/api/v1/signals", map[string]any{
		"cluster_id":    imported.Cluster.ID,
		"type":          "OOMKilled",
		"namespace":     "../../etc",
		"resource_name": "api",
	}, http.StatusBadRequest, nil)
	doReq(t, ts.URL, opTok, http.MethodPost, "/api/v1/signals", map[string]any{
		"cluster_id":    imported.Cluster.ID,
		"type":          "OOMKilled",
		"namespace":     "payments",
		"resource_name": "../pwn",
	}, http.StatusBadRequest, nil)

	// 4. Stored XSS URL rejection (javascript: scheme)
	doReq(t, ts.URL, adminTok, http.MethodPost, "/api/v1/clusters", map[string]any{
		"name":           "xss-cluster",
		"git_provider":   "local",
		"monitoring_url": "javascript:alert(1)",
	}, http.StatusBadRequest, nil)
	doReq(t, ts.URL, opTok, http.MethodPost, "/api/v1/signals", map[string]any{
		"cluster_id":     imported.Cluster.ID,
		"type":           "OOMKilled",
		"namespace":      "payments",
		"resource_name":  "api",
		"monitoring_url": "javascript:alert(document.cookie)",
	}, http.StatusBadRequest, nil)

	// 5. No live Argo server -> approving medium-severity (1 reviewer) proposal stays 'approved', NEVER fabricates 'synced',
	//    and emits 'proposal.approved' audit event; duplicate signal deduplicates open proposal.
	var sigRes1, sigRes2 struct {
		Proposal     *domain.Proposal `json:"proposal"`
		Deduplicated bool             `json:"deduplicated"`
	}
	doReq(t, ts.URL, opTok, http.MethodPost, "/api/v1/signals", map[string]any{
		"cluster_id":    imported.Cluster.ID,
		"type":          "HighSaturation",
		"severity":      "medium",
		"namespace":     "payments",
		"resource_name": "billing-api",
		"message":       "CPU > 85%",
	}, http.StatusCreated, &sigRes1)
	doReq(t, ts.URL, opTok, http.MethodPost, "/api/v1/signals", map[string]any{
		"cluster_id":    imported.Cluster.ID,
		"type":          "HighSaturation",
		"severity":      "medium",
		"namespace":     "payments",
		"resource_name": "billing-api",
		"message":       "CPU > 90%",
	}, http.StatusCreated, &sigRes2)
	if !sigRes2.Deduplicated || sigRes2.Proposal.ID != sigRes1.Proposal.ID {
		t.Fatalf("expected duplicate signal to deduplicate open proposal %s, got %+v", sigRes1.Proposal.ID, sigRes2)
	}

	var approvedNoArgo domain.Proposal
	doReq(t, ts.URL, adminTok, http.MethodPost, "/api/v1/proposals/"+sigRes1.Proposal.ID+"/approve", map[string]any{}, http.StatusOK, &approvedNoArgo)
	if approvedNoArgo.Status != domain.ProposalStatusApproved {
		t.Fatalf("expected proposal without live Argo server to remain 'approved' (not fabricated 'synced'), got %q", approvedNoArgo.Status)
	}

	// 6. CORS allowlist & security headers (no wildcard *)
	reqAllow, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/health", nil)
	reqAllow.Header.Set("Origin", "https://trusted.opencube.io")
	respAllow, err := http.DefaultClient.Do(reqAllow)
	if err != nil {
		t.Fatalf("health allow origin: %v", err)
	}
	respAllow.Body.Close()
	if got := respAllow.Header.Get("Access-Control-Allow-Origin"); got != "https://trusted.opencube.io" {
		t.Fatalf("expected echoed allowed origin, got %q", got)
	}
	if respAllow.Header.Get("X-Content-Type-Options") != "nosniff" || respAllow.Header.Get("X-Frame-Options") != "DENY" || respAllow.Header.Get("Content-Security-Policy") == "" {
		t.Fatalf("missing expected security headers: %+v", respAllow.Header)
	}

	reqDeny, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/health", nil)
	reqDeny.Header.Set("Origin", "https://evil.example.com")
	respDeny, err := http.DefaultClient.Do(reqDeny)
	if err != nil {
		t.Fatalf("health deny origin: %v", err)
	}
	respDeny.Body.Close()
	if got := respDeny.Header.Get("Access-Control-Allow-Origin"); got != "" {
		t.Fatalf("expected disallowed origin to receive no ACAO header, got %q", got)
	}

	// 7. YAML injection safety + least-privilege RBAC in RenderLeastPrivilegeAgentManifest
	manifest := hub.RenderLeastPrivilegeAgentManifest(
		&domain.Cluster{
			ID:            "cls-yaml",
			PrometheusURL: "https://prom.example\n        - name: pwned",
			MonitoringURL: "https://grafana.example",
		},
		"https://hub.example",
		"tok-123\n  EXTRA_KEY: pwned",
	)
	dec := yaml.NewDecoder(bytes.NewReader([]byte(manifest)))
	var docs []map[string]any
	for {
		var d map[string]any
		err := dec.Decode(&d)
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("RenderLeastPrivilegeAgentManifest produced invalid YAML: %v\n%s", err, manifest)
		}
		docs = append(docs, d)
	}
	if len(docs) != 6 {
		t.Fatalf("expected 6 YAML manifests in agent bundle, got %d", len(docs))
	}
	if strings.Contains(manifest, "Proposals") {
		t.Fatalf("agent manifest must not contain capitalized 'Proposals' typo")
	}
	// Verify guardrailpolicies rule is strictly read-only
	cr := docs[2]
	rulesList := cr["rules"].([]any)
	for _, rItem := range rulesList {
		rm := rItem.(map[string]any)
		resources := rm["resources"].([]any)
		verbs := rm["verbs"].([]any)
		for _, res := range resources {
			if res == "guardrailpolicies" {
				for _, v := range verbs {
					if v != "get" && v != "list" && v != "watch" {
						t.Fatalf("guardrailpolicies must be read-only in ClusterRole, found verb %v", v)
					}
				}
			}
		}
	}
	// Verify Secret stringData wasn't injected with EXTRA_KEY
	secData := docs[4]["stringData"].(map[string]any)
	if _, injected := secData["EXTRA_KEY"]; injected {
		t.Fatalf("YAML injection succeeded in Secret stringData: %+v", secData)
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
