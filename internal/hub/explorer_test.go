package hub_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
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
	"github.com/bugosvi/Opencube/internal/explorer"
	"github.com/bugosvi/Opencube/internal/gitbridge"
	"github.com/bugosvi/Opencube/internal/guardrails"
	"github.com/bugosvi/Opencube/internal/hub"
	"github.com/bugosvi/Opencube/internal/rules"
	"github.com/bugosvi/Opencube/internal/store"
	"github.com/golang-jwt/jwt/v5"
	"gopkg.in/yaml.v3"
)

func TestHubClusterExplorer_RBAC_TenantIsolation_Audit_And_CLI(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()

	st, err := store.NewSQLiteStore(filepath.Join(tmp, "explorer.db"))
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	defer st.Close()

	signingSecret := "super-secret-hub-signing-key-32b!"
	authn, err := auth.NewAuthenticator(auth.Config{
		SigningSecret: []byte(signingSecret),
		EnableDevOIDC: true,
	})
	if err != nil {
		t.Fatalf("NewAuthenticator: %v", err)
	}

	srv := hub.NewServer(hub.Config{
		HubMode:      domain.HubModeMulti,
		PublicHubURL: "https://hub.opencube.local:8443",
		Store:        st,
		Auth:         authn,
		Guardrails:   guardrails.NewEngine(),
		Rules:        rules.NewEngine(),
		GitBridge:    gitbridge.NewBridge(gitbridge.Config{LocalReposDir: filepath.Join(tmp, "git-repos")}),
		ArgoAdapter:  argocd.NewAdapter(argocd.Config{}),
	})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	doReq := func(method, path, token string, body any) (*http.Response, []byte) {
		t.Helper()
		var rdr io.Reader
		if body != nil {
			b, err := json.Marshal(body)
			if err != nil {
				t.Fatalf("marshal body: %v", err)
			}
			rdr = bytes.NewReader(b)
		}
		req, err := http.NewRequest(method, ts.URL+path, rdr)
		if err != nil {
			t.Fatalf("new request: %v", err)
		}
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("do request %s %s: %v", method, path, err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		return resp, raw
	}

	loginDev := func(email string, role auth.Role, tenantID string) string {
		t.Helper()
		resp, raw := doReq(http.MethodPost, "/api/v1/auth/login", "", map[string]any{
			"email":     email,
			"name":      email,
			"role":      role,
			"tenant_id": tenantID,
		})
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("login %s failed (%d): %s", email, resp.StatusCode, string(raw))
		}
		var out struct {
			Token string `json:"token"`
		}
		_ = json.Unmarshal(raw, &out)
		return out.Token
	}

	adminTok := loginDev("admin@opencube.local", auth.RoleAdmin, "default")

	// Create two isolated tenants
	for _, ten := range []string{"tenant-alpha", "tenant-beta"} {
		resp, raw := doReq(http.MethodPost, "/api/v1/tenants", adminTok, map[string]any{
			"id":           ten,
			"name":         "Tenant " + ten,
			"max_clusters": 10,
		})
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("create tenant %s failed (%d): %s", ten, resp.StatusCode, string(raw))
		}
	}

	opAlphaTok := loginDev("op@alpha.io", auth.RoleOperator, "tenant-alpha")
	viewerAlphaTok := loginDev("viewer@alpha.io", auth.RoleViewer, "tenant-alpha")
	opBetaTok := loginDev("op@beta.io", auth.RoleOperator, "tenant-beta")

	// Import cluster in tenant-alpha and cluster in tenant-beta
	importCluster := func(tok, tenantID, name, apiURL string) string {
		t.Helper()
		resp, raw := doReq(http.MethodPost, "/api/v1/clusters", tok, map[string]any{
			"tenant_id":      tenantID,
			"name":           name,
			"distribution":   "rke2",
			"environment":    "production",
			"api_server_url": apiURL,
			"git_provider":   "local",
			"git_topology":   "repo-per-cluster",
			"argo_mode":      "hub-managed",
		})
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("import cluster %s failed (%d): %s", name, resp.StatusCode, string(raw))
		}
		var out struct {
			Cluster domain.Cluster `json:"cluster"`
		}
		_ = json.Unmarshal(raw, &out)
		return out.Cluster.ID
	}

	clsAlphaID := importCluster(opAlphaTok, "tenant-alpha", "alpha-rke2-prod", "https://alpha-k8s.example.com:6443")
	clsBetaID := importCluster(opBetaTok, "tenant-beta", "beta-rke2-prod", "https://beta-k8s.example.com:6443")

	// Mint an agent token scoped to clsAlphaID to verify RoleAgent is blocked on all human explorer routes
	agentTok, err := authn.IssueClusterAgentToken(clsAlphaID, time.Hour)
	if err != nil {
		t.Fatalf("IssueAgentToken: %v", err)
	}

	// Enable sidecar & ingest OOMKilled signal on clsAlphaID so workloads/logs/events reflect live state
	resp, raw := doReq(http.MethodPost, "/api/v1/sidecars", opAlphaTok, map[string]any{
		"cluster_id":    clsAlphaID,
		"namespace":     "payments",
		"workload_kind": "Deployment",
		"workload_name": "checkout-api",
		"metrics_port":  9090,
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("enable sidecar failed (%d): %s", resp.StatusCode, string(raw))
	}

	resp, raw = doReq(http.MethodPost, "/api/v1/signals", opAlphaTok, map[string]any{
		"cluster_id":    clsAlphaID,
		"source":        "k8s-events",
		"type":          "OOMKilled",
		"severity":      "critical",
		"namespace":     "payments",
		"kind":          "Deployment",
		"resource_name": "checkout-api",
		"message":       "checkout-api container OOMKilled at 512Mi",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("ingest signal failed (%d): %s", resp.StatusCode, string(raw))
	}

	// Discover primary pod for payments/checkout-api on clsAlphaID
	resp, raw = doReq(http.MethodGet, "/api/v1/clusters/"+clsAlphaID+"/explorer/workloads", viewerAlphaTok, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("viewer workloads failed (%d): %s", resp.StatusCode, string(raw))
	}
	var wv explorer.WorkloadsView
	if err := json.Unmarshal(raw, &wv); err != nil {
		t.Fatalf("unmarshal workloads: %v", err)
	}
	var targetPod string
	for _, p := range wv.Pods {
		if p.Namespace == "payments" && p.WorkloadName == "checkout-api" {
			targetPod = p.Name
			if p.Status != "OOMKilled" || !p.HasSidecar {
				t.Fatalf("expected pod status OOMKilled and has_sidecar=true, got %#v", p)
			}
			break
		}
	}
	if targetPod == "" {
		t.Fatal("expected pod for payments/checkout-api")
	}

	// 1. Verify tenant isolation across ALL read explorer endpoints (alpha operator cannot read beta cluster; agent gets 403)
	readPathsOnCluster := func(cid string) []string {
		return []string{
			"/api/v1/clusters/" + cid + "/kubeconfig",
			"/api/v1/clusters/" + cid + "/explorer/summary",
			"/api/v1/clusters/" + cid + "/explorer/nodes",
			"/api/v1/clusters/" + cid + "/explorer/namespaces",
			"/api/v1/clusters/" + cid + "/explorer/workloads",
			"/api/v1/clusters/" + cid + "/explorer/services",
			"/api/v1/clusters/" + cid + "/explorer/events",
			"/api/v1/clusters/" + cid + "/explorer/crds",
			"/api/v1/clusters/" + cid + "/explorer/crds/guardrailpolicies.opencube.io/instances",
			"/api/v1/clusters/" + cid + "/explorer/pods/payments/" + targetPod + "/logs?tail=50&search=oom",
		}
	}

	for _, p := range readPathsOnCluster(clsBetaID) {
		r1, _ := doReq(http.MethodGet, p, opAlphaTok, nil)
		if r1.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 cross-tenant isolation on GET %s for tenant-alpha operator, got %d", p, r1.StatusCode)
		}
		r2, _ := doReq(http.MethodGet, p, viewerAlphaTok, nil)
		if r2.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 cross-tenant isolation on GET %s for tenant-alpha viewer, got %d", p, r2.StatusCode)
		}
	}

	for _, p := range readPathsOnCluster(clsAlphaID) {
		rViewer, body := doReq(http.MethodGet, p, viewerAlphaTok, nil)
		if rViewer.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 for same-tenant viewer on GET %s, got %d: %s", p, rViewer.StatusCode, string(body))
		}
		rAgent, _ := doReq(http.MethodGet, p, agentTok, nil)
		if rAgent.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 for RoleAgent on GET %s, got %d", p, rAgent.StatusCode)
		}
	}

	// 2. Verify Kubeconfig JSON + ?download=1 + secret leak absence + audit event
	resp, raw = doReq(http.MethodGet, "/api/v1/clusters/"+clsAlphaID+"/kubeconfig?download=1", opAlphaTok, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("kubeconfig download failed (%d): %s", resp.StatusCode, string(raw))
	}
	if !strings.Contains(resp.Header.Get("Content-Type"), "application/yaml") {
		t.Fatalf("expected Content-Type application/yaml, got %q", resp.Header.Get("Content-Type"))
	}
	if !strings.Contains(resp.Header.Get("Content-Disposition"), `filename="alpha-rke2-prod-kubeconfig.yaml"`) {
		t.Fatalf("unexpected Content-Disposition: %q", resp.Header.Get("Content-Disposition"))
	}
	if resp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("expected X-Content-Type-Options=nosniff, got %q", resp.Header.Get("X-Content-Type-Options"))
	}
	if resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("expected Cache-Control=no-store, got %q", resp.Header.Get("Cache-Control"))
	}
	if strings.Contains(string(raw), signingSecret) || strings.Contains(string(raw), opAlphaTok) {
		t.Fatal("kubeconfig YAML leaked Hub signing secret or bearer token!")
	}

	// 2b. Verify CRDInstances JSON contract (crd.kind, instances[].age, 404 unknown, 400 invalid)
	resp, raw = doReq(http.MethodGet, "/api/v1/clusters/"+clsAlphaID+"/explorer/crds/applications.argoproj.io/instances", viewerAlphaTok, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("CRDInstances applications.argoproj.io failed (%d): %s", resp.StatusCode, string(raw))
	}
	var crdResp explorer.CRDInstancesResponse
	if err := json.Unmarshal(raw, &crdResp); err != nil {
		t.Fatalf("unmarshal CRDInstancesResponse: %v", err)
	}
	if crdResp.CRD.Kind != "Application" || crdResp.CRD.Name != "applications.argoproj.io" {
		t.Fatalf("expected nested crd.kind=Application, got %#v", crdResp.CRD)
	}
	if len(crdResp.Instances) == 0 || strings.TrimSpace(crdResp.Instances[0].Age) == "" {
		t.Fatalf("expected non-empty instances[].age, got %#v", crdResp.Instances)
	}
	if r, _ := doReq(http.MethodGet, "/api/v1/clusters/"+clsAlphaID+"/explorer/crds/unknown.example.com/instances", viewerAlphaTok, nil); r.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown CRD, got %d", r.StatusCode)
	}
	if r, _ := doReq(http.MethodGet, "/api/v1/clusters/"+clsAlphaID+"/explorer/crds/bad!crd/instances", viewerAlphaTok, nil); r.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid crd_name, got %d", r.StatusCode)
	}

	// 2c. Verify PodLogs query validation & tail clamping
	logsBase := "/api/v1/clusters/" + clsAlphaID + "/explorer/pods/payments/" + targetPod + "/logs"
	for _, badQuery := range []string{"?tail=abc", "?timestamps=maybe", "?container=BAD_CONTAINER!"} {
		if r, body := doReq(http.MethodGet, logsBase+badQuery, viewerAlphaTok, nil); r.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected 400 for PodLogs query %q, got %d: %s", badQuery, r.StatusCode, string(body))
		}
	}
	if r, _ := doReq(http.MethodGet, "/api/v1/clusters/"+clsAlphaID+"/explorer/pods/INVALID_NS/"+targetPod+"/logs", viewerAlphaTok, nil); r.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid namespace in PodLogs, got %d", r.StatusCode)
	}
	if r, body := doReq(http.MethodGet, logsBase+"?tail=0&timestamps=false", viewerAlphaTok, nil); r.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 with clamped tail=1 for ?tail=0&timestamps=false, got %d: %s", r.StatusCode, string(body))
	} else {
		var clamped explorer.PodLogsResponse
		_ = json.Unmarshal(body, &clamped)
		if len(clamped.Lines) != 1 || clamped.Lines[0].Timestamp != "" {
			t.Fatalf("expected 1 line with omitted timestamp, got %#v", clamped.Lines)
		}
	}

	// 3. Verify Pod Exec RBAC (viewer=403, agent=403, cross-tenant operator=403) & Guardrail allowlist/deny + Audit Trail
	execAlphaPath := "/api/v1/clusters/" + clsAlphaID + "/explorer/pods/payments/" + targetPod + "/exec"
	execBetaPath := "/api/v1/clusters/" + clsBetaID + "/explorer/pods/payments/" + targetPod + "/exec"

	if r, _ := doReq(http.MethodPost, execAlphaPath, viewerAlphaTok, map[string]any{"command": "whoami"}); r.StatusCode != http.StatusForbidden {
		t.Fatalf("expected viewer to be forbidden (403) on pod exec, got %d", r.StatusCode)
	}
	if r, _ := doReq(http.MethodPost, execAlphaPath, agentTok, map[string]any{"command": "whoami"}); r.StatusCode != http.StatusForbidden {
		t.Fatalf("expected RoleAgent to be forbidden (403) on pod exec, got %d", r.StatusCode)
	}
	if r, _ := doReq(http.MethodPost, execBetaPath, opAlphaTok, map[string]any{"command": "whoami"}); r.StatusCode != http.StatusForbidden {
		t.Fatalf("expected cross-tenant operator to be forbidden (403) on pod exec, got %d", r.StatusCode)
	}

	// Allowed read-only diagnostic command
	resp, raw = doReq(http.MethodPost, execAlphaPath, opAlphaTok, map[string]any{
		"command": "free -m",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("allowed pod exec failed (%d): %s", resp.StatusCode, string(raw))
	}
	var allowExec explorer.PodExecResponse
	_ = json.Unmarshal(raw, &allowExec)
	if !allowExec.Allowed || allowExec.GuardrailEffect != domain.PolicyEffectRuntimeAllowlist || allowExec.ExitCode != 0 {
		t.Fatalf("expected runtime-allowlist exit 0, got %#v", allowExec)
	}

	// Denied destructive command
	resp, raw = doReq(http.MethodPost, execAlphaPath, opAlphaTok, map[string]any{
		"command": "rm -rf /tmp",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("denied pod exec HTTP failed (%d): %s", resp.StatusCode, string(raw))
	}
	var denyExec explorer.PodExecResponse
	_ = json.Unmarshal(raw, &denyExec)
	if denyExec.Allowed || denyExec.GuardrailEffect != domain.PolicyEffectDeny || denyExec.ExitCode != 126 {
		t.Fatalf("expected Guardrail deny exit 126, got %#v", denyExec)
	}

	// Denied hardened allowlist bypass attempts (`env sh`, `ls` traversal, `cat` traversal/shadow)
	for _, bypassCmd := range []string{"env sh", "ls /app/../etc", "cat /etc/shadow"} {
		r, body := doReq(http.MethodPost, execAlphaPath, opAlphaTok, map[string]any{"command": bypassCmd})
		if r.StatusCode != http.StatusOK {
			t.Fatalf("expected HTTP 200 guardrail deny for %q, got %d: %s", bypassCmd, r.StatusCode, string(body))
		}
		var bRes explorer.PodExecResponse
		_ = json.Unmarshal(body, &bRes)
		if bRes.Allowed || bRes.GuardrailEffect != domain.PolicyEffectDeny || bRes.ExitCode != 126 {
			t.Fatalf("expected guardrail deny for %q, got %#v", bypassCmd, bRes)
		}
	}

	// Malformed newline-injected command must return 400 AND emit a deny audit event
	if r, body := doReq(http.MethodPost, execAlphaPath, opAlphaTok, map[string]any{"command": "whoami\nid"}); r.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for newline-injected pod exec command, got %d: %s", r.StatusCode, string(body))
	}

	// Verify immutable audit chain & presence of cluster.kubeconfig_exported and pod.exec_diagnostic events (allow, deny, validation_error)
	audits, err := st.ListAuditEventsByTenant(ctx, "tenant-alpha", clsAlphaID, "", 100, 0)
	if err != nil {
		t.Fatalf("ListAuditEventsByTenant: %v", err)
	}
	var sawKubeExport, sawExecAllow, sawExecDeny, sawExecValidationDeny bool
	for _, ev := range audits {
		if ev.TenantID != "tenant-alpha" {
			t.Fatalf("unexpected tenant_id %q in tenant-alpha audit query", ev.TenantID)
		}
		switch ev.EventType {
		case "cluster.kubeconfig_exported":
			sawKubeExport = true
		case "pod.exec_diagnostic":
			if ev.Effect == domain.PolicyEffectRuntimeAllowlist && strings.Contains(ev.Evidence, `"command":"free -m"`) && strings.Contains(ev.Evidence, `"result":"allowed"`) {
				sawExecAllow = true
			}
			if ev.Effect == domain.PolicyEffectDeny && strings.Contains(ev.Evidence, `"command":"rm -rf /tmp"`) && strings.Contains(ev.Evidence, `"result":"denied"`) {
				sawExecDeny = true
			}
			if ev.Effect == domain.PolicyEffectDeny && strings.Contains(ev.Evidence, `"result":"validation_denied"`) && strings.Contains(ev.Evidence, `whoami id`) {
				sawExecValidationDeny = true
			}
		}
	}
	if !sawKubeExport || !sawExecAllow || !sawExecDeny || !sawExecValidationDeny {
		t.Fatalf("missing expected audit events: kubeconfig=%v execAllow=%v execDeny=%v execValidationDeny=%v",
			sawKubeExport, sawExecAllow, sawExecDeny, sawExecValidationDeny)
	}
	for _, ev := range audits {
		if ev.Seq <= 0 || ev.ID == "" {
			t.Fatalf("expected immutable audit sequence & id on %#v", ev)
		}
	}

	// 4. Verify CLI `opencube cluster kubeconfig <id-or-name> [-o file.yaml]`
	// Pre-create target file with world-readable 0644 permissions to prove atomic replacement tightens it to 0600.
	kubeFile := filepath.Join(tmp, "exported-alpha.kubeconfig")
	if err := os.WriteFile(kubeFile, []byte("stale-content"), 0o644); err != nil {
		t.Fatalf("seed pre-existing 0644 kubeconfig file: %v", err)
	}
	if err := os.Chmod(kubeFile, 0o644); err != nil {
		t.Fatalf("chmod 0644: %v", err)
	}
	cliCmd := exec.Command(
		"go", "run", "../../cmd/opencube",
		"--hub-url", ts.URL,
		"--token", opAlphaTok,
		"cluster", "kubeconfig", "alpha-rke2-prod",
		"-o", kubeFile,
	)
	cliCmd.Env = append(os.Environ(), "OPENCUBE_CONFIG="+filepath.Join(tmp, "cli-cfg.json"))
	cliOut, err := cliCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("CLI `opencube cluster kubeconfig -o` failed: %v\noutput: %s", err, string(cliOut))
	}

	info, err := os.Stat(kubeFile)
	if err != nil {
		t.Fatalf("stat exported kubeconfig file: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 permissions after overwriting 0644 kubeconfig file, got %o", info.Mode().Perm())
	}
	writtenYAML, err := os.ReadFile(kubeFile)
	if err != nil {
		t.Fatalf("read exported kubeconfig: %v", err)
	}
	var kcDoc map[string]any
	if err := yaml.Unmarshal(writtenYAML, &kcDoc); err != nil || kcDoc["kind"] != "Config" {
		t.Fatalf("CLI exported invalid kubeconfig YAML: err=%v doc=%#v", err, kcDoc)
	}

	// Explicit empty -o "" must be rejected by CLI
	badCliCmd := exec.Command(
		"go", "run", "../../cmd/opencube",
		"--hub-url", ts.URL,
		"--token", opAlphaTok,
		"cluster", "kubeconfig", "alpha-rke2-prod",
		"-o", "",
	)
	badCliCmd.Env = append(os.Environ(), "OPENCUBE_CONFIG="+filepath.Join(tmp, "cli-cfg.json"))
	if out, err := badCliCmd.CombinedOutput(); err == nil {
		t.Fatalf("expected CLI `cluster kubeconfig -o \"\"` to fail, but succeeded: %s", string(out))
	}
}

func TestHubClusterKubeconfig_MultiIDPIssuerMatching(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()

	oktaRSA, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate okta RSA key: %v", err)
	}
	entraEC, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate entra EC key: %v", err)
	}

	rsaJWK := func(kid string, pub *rsa.PublicKey) map[string]any {
		return map[string]any{
			"kty": "RSA", "alg": "RS256", "use": "sig", "kid": kid,
			"n": base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
			"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
		}
	}
	ecJWK := func(kid string, pub *ecdsa.PublicKey) map[string]any {
		byteLen := (pub.Curve.Params().BitSize + 7) / 8
		return map[string]any{
			"kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig", "kid": kid,
			"x": base64.RawURLEncoding.EncodeToString(pub.X.FillBytes(make([]byte, byteLen))),
			"y": base64.RawURLEncoding.EncodeToString(pub.Y.FillBytes(make([]byte, byteLen))),
		}
	}

	var oktaURL, entraURL string
	oktaSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]any{"issuer": oktaURL, "jwks_uri": oktaURL + "/jwks"})
		case "/jwks":
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{rsaJWK("okta-1", &oktaRSA.PublicKey)}})
		}
	}))
	defer oktaSrv.Close()
	oktaURL = oktaSrv.URL

	entraSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]any{"issuer": entraURL, "jwks_uri": entraURL + "/jwks"})
		case "/jwks":
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{ecJWK("entra-1", &entraEC.PublicKey)}})
		}
	}))
	defer entraSrv.Close()
	entraURL = entraSrv.URL

	st, err := store.NewSQLiteStore(filepath.Join(tmp, "multi-idp.db"))
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	defer st.Close()

	authn, err := auth.NewAuthenticator(auth.Config{
		SigningSecret: []byte("0123456789abcdef0123456789abcdef"),
		EnableDevOIDC: true,
		OIDCProviders: []auth.OIDCProviderConfig{
			{
				Name:           "okta-primary",
				IssuerURL:      oktaURL,
				ClientID:       "client-okta-111",
				GroupsClaim:    "groups",
				OperatorGroups: []string{"sre-okta"},
			},
			{
				Name:           "entra-secondary",
				IssuerURL:      entraURL,
				ClientID:       "client-entra-222",
				GroupsClaim:    "groups",
				OperatorGroups: []string{"sre-entra"},
			},
		},
	})
	if err != nil {
		t.Fatalf("NewAuthenticator: %v", err)
	}

	srv := hub.NewServer(hub.Config{
		HubMode:      domain.HubModeMulti,
		PublicHubURL: "https://hub.opencube.local:8443",
		Store:        st,
		Auth:         authn,
		Guardrails:   guardrails.NewEngine(),
		Rules:        rules.NewEngine(),
		GitBridge:    gitbridge.NewBridge(gitbridge.Config{LocalReposDir: filepath.Join(tmp, "repos")}),
		ArgoAdapter:  argocd.NewAdapter(argocd.Config{}),
	})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	cls := &domain.Cluster{
		TenantID:     "default",
		Name:         "multi-idp-prod",
		Distribution: "rke2",
		APIServerURL: "https://multi-idp-prod.k8s.internal:6443",
		Status:       "active",
	}
	if err := st.CreateCluster(ctx, cls); err != nil {
		t.Fatalf("CreateCluster: %v", err)
	}

	// Authenticate as a user from the SECOND configured IdP (entra-secondary)
	entraTok := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{
		"iss":    entraURL,
		"sub":    "alice-entra@acme.io",
		"email":  "alice-entra@acme.io",
		"aud":    "client-entra-222",
		"groups": []string{"sre-entra"},
		"iat":    time.Now().Add(-10 * time.Second).Unix(),
		"exp":    time.Now().Add(10 * time.Minute).Unix(),
	})
	entraTok.Header["kid"] = "entra-1"
	signedEntra, err := entraTok.SignedString(entraEC)
	if err != nil {
		t.Fatalf("sign entra JWT: %v", err)
	}

	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/clusters/"+cls.ID+"/kubeconfig", nil)
	req.Header.Set("Authorization", "Bearer "+signedEntra)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET kubeconfig: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 kubeconfig export, got %d: %s", resp.StatusCode, string(body))
	}

	var kc explorer.KubeconfigExport
	if err := json.Unmarshal(body, &kc); err != nil {
		t.Fatalf("unmarshal kubeconfig response: %v", err)
	}
	if !strings.Contains(kc.KubeconfigYAML, "oidc-login") {
		t.Fatalf("expected oidc-login exec plugin in kubeconfig YAML, got:\n%s", kc.KubeconfigYAML)
	}
	if !strings.Contains(kc.KubeconfigYAML, "--oidc-issuer-url="+entraURL) {
		t.Fatalf("expected kubeconfig to match caller's Entra issuer %q, got:\n%s", entraURL, kc.KubeconfigYAML)
	}
	if !strings.Contains(kc.KubeconfigYAML, "--oidc-client-id=client-entra-222") {
		t.Fatalf("expected kubeconfig to match caller's Entra client_id, got:\n%s", kc.KubeconfigYAML)
	}
	if strings.Contains(kc.KubeconfigYAML, "client-okta-111") {
		t.Fatalf("kubeconfig unexpectedly used first IdP (Okta) instead of caller's Entra IdP:\n%s", kc.KubeconfigYAML)
	}
}
