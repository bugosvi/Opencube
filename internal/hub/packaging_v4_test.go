package hub_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bugosvi/Opencube/internal/argocd"
	"github.com/bugosvi/Opencube/internal/auth"
	"github.com/bugosvi/Opencube/internal/domain"
	"github.com/bugosvi/Opencube/internal/gitbridge"
	"github.com/bugosvi/Opencube/internal/hub"
	"github.com/bugosvi/Opencube/internal/store"
	"github.com/bugosvi/Opencube/internal/telemetry"
	"github.com/bugosvi/Opencube/internal/tunnel"
	"gopkg.in/yaml.v3"
)

func TestV4MetricsScrapeAndBearerProtection(t *testing.T) {
	tmp := t.TempDir()
	st, err := store.NewSQLiteStore(filepath.Join(tmp, "metrics.db"))
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	defer st.Close()

	authn, err := auth.NewAuthenticator(auth.Config{
		SigningSecret: []byte("metrics-test-signing-secret-123456"),
		EnableDevOIDC: true,
	})
	if err != nil {
		t.Fatalf("NewAuthenticator: %v", err)
	}

	broker := tunnel.NewBroker(tunnel.BrokerOptions{})
	const metricsToken = "prom-scrape-bearer-token-999"

	srv := hub.NewServer(hub.Config{
		HubMode:            domain.HubModeMulti,
		DBDriver:           "sqlite",
		Store:              st,
		Auth:               authn,
		TunnelBroker:       broker,
		MetricsBearerToken: metricsToken,
		GitBridge:          gitbridge.NewBridge(gitbridge.Config{LocalReposDir: filepath.Join(tmp, "repos")}),
		ArgoAdapter:        argocd.NewAdapter(argocd.Config{}),
	})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. /metrics without token -> 401
	unauthResp, err := http.Get(ts.URL + "/metrics")
	if err != nil {
		t.Fatalf("GET /metrics unauth: %v", err)
	}
	unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on protected /metrics without token, got %d", unauthResp.StatusCode)
	}

	// 2. Import cluster, connect a simulated tunnel session, and ingest a high OOMKilled signal
	adminTok, err := authn.IssueUserToken("admin@corp.io", "admin@corp.io", "Admin", auth.RoleAdmin, time.Hour)
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}

	impReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/clusters", strings.NewReader(`{"name":"metrics-cls","distribution":"rke2","environment":"prod","git_provider":"local","repo_url":"https://github.com/org/metrics-cls"}`))
	impReq.Header.Set("Authorization", "Bearer "+adminTok)
	impReq.Header.Set("Content-Type", "application/json")
	impResp, err := http.DefaultClient.Do(impReq)
	if err != nil {
		t.Fatalf("import cluster: %v", err)
	}
	var impOut struct {
		Cluster domain.Cluster `json:"cluster"`
	}
	_ = json.NewDecoder(impResp.Body).Decode(&impOut)
	impResp.Body.Close()
	if impResp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 importing cluster, got %d", impResp.StatusCode)
	}

	_, unregister := broker.RegisterSession(impOut.Cluster.ID, "agent-metrics-1")
	defer unregister()

	sigBody := `{"signal":{"cluster_id":"` + impOut.Cluster.ID + `","source":"k8s-events","type":"OOMKilled","severity":"high","namespace":"payments","kind":"Deployment","resource_name":"checkout-api","message":"OOMKilled exit 137"}}`
	sigReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/signals", strings.NewReader(sigBody))
	sigReq.Header.Set("Authorization", "Bearer "+adminTok)
	sigReq.Header.Set("Content-Type", "application/json")
	sigResp, err := http.DefaultClient.Do(sigReq)
	if err != nil {
		t.Fatalf("ingest signal: %v", err)
	}
	sigResp.Body.Close()
	if sigResp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 ingesting signal, got %d", sigResp.StatusCode)
	}

	// 3. Scrape /metrics with valid bearer token
	mReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/metrics", nil)
	mReq.Header.Set("Authorization", "Bearer "+metricsToken)
	mResp, err := http.DefaultClient.Do(mReq)
	if err != nil {
		t.Fatalf("GET /metrics authed: %v", err)
	}
	raw, _ := io.ReadAll(mResp.Body)
	mResp.Body.Close()
	if mResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /metrics, got %d", mResp.StatusCode)
	}
	if ct := mResp.Header.Get("Content-Type"); ct != telemetry.PrometheusContentType {
		t.Fatalf("unexpected metrics Content-Type: %q", ct)
	}

	metricsText := string(raw)
	expectedLines := []string{
		`opencube_build_info{db_driver="sqlite",hub_mode="multi",version="` + hub.Version + `"} 1`,
		`opencube_agent_tunnels_active 1`,
		`opencube_signals_ingested_total{severity="high",signal_type="OOMKilled",source="k8s-events"} 1`,
		`opencube_guardrail_decisions_total{effect="propose"} 1`,
		`opencube_proposals_total{outcome="opened"} 1`,
		`opencube_audit_events_total{action="proposal.pr_opened"} 1`,
		`opencube_http_requests_total{method="POST",route="/api/v1/signals",status="201"} 1`,
	}
	for _, want := range expectedLines {
		if !strings.Contains(metricsText, want) {
			t.Errorf("/metrics missing expected sample %q\nOutput:\n%s", want, metricsText)
		}
	}
}

func TestV4PackagingDockerHelmCRDsAndCI(t *testing.T) {
	root := filepath.Join("..", "..")

	// 1. Dockerfiles & .dockerignore
	hubDockerBytes, err := os.ReadFile(filepath.Join(root, "Dockerfile.hub"))
	if err != nil {
		t.Fatalf("read Dockerfile.hub: %v", err)
	}
	hubDocker := string(hubDockerBytes)
	for _, must := range []string{"FROM node:22-alpine", "FROM golang:1.22-alpine", "CGO_ENABLED=0", "USER 65532:65532", "HEALTHCHECK", "/api/v1/health"} {
		if !strings.Contains(hubDocker, must) {
			t.Errorf("Dockerfile.hub missing %q", must)
		}
	}

	agentDockerBytes, err := os.ReadFile(filepath.Join(root, "Dockerfile.agent"))
	if err != nil {
		t.Fatalf("read Dockerfile.agent: %v", err)
	}
	agentDocker := string(agentDockerBytes)
	for _, must := range []string{"FROM golang:1.22-alpine", "distroless/static-debian12:nonroot", "USER 65532:65532", "CGO_ENABLED=0"} {
		if !strings.Contains(agentDocker, must) {
			t.Errorf("Dockerfile.agent missing %q", must)
		}
	}

	ignoreBytes, err := os.ReadFile(filepath.Join(root, ".dockerignore"))
	if err != nil {
		t.Fatalf("read .dockerignore: %v", err)
	}
	if !strings.Contains(string(ignoreBytes), "node_modules") || !strings.Contains(string(ignoreBytes), "*.db") {
		t.Errorf(".dockerignore missing node_modules or *.db")
	}

	// 2. Helm chart structure & SQLite HA safety guard
	chartFiles := []string{
		"charts/opencube/Chart.yaml",
		"charts/opencube/values.yaml",
		"charts/opencube/crds/opencube-v1-crds.yaml",
		"charts/opencube/templates/_helpers.tpl",
		"charts/opencube/templates/hub-serviceaccount.yaml",
		"charts/opencube/templates/hub-secret.yaml",
		"charts/opencube/templates/hub-pvc.yaml",
		"charts/opencube/templates/hub-deployment.yaml",
		"charts/opencube/templates/hub-service.yaml",
		"charts/opencube/templates/hub-ingress.yaml",
		"charts/opencube/templates/hub-hpa.yaml",
		"charts/opencube/templates/hub-networkpolicy.yaml",
		"charts/opencube/templates/agent-serviceaccount.yaml",
		"charts/opencube/templates/agent-rbac.yaml",
		"charts/opencube/templates/agent-deployment.yaml",
	}
	for _, rel := range chartFiles {
		if _, err := os.Stat(filepath.Join(root, rel)); err != nil {
			t.Errorf("missing expected Helm chart file %s: %v", rel, err)
		}
	}

	var chartMeta map[string]any
	chartYAML, _ := os.ReadFile(filepath.Join(root, "charts/opencube/Chart.yaml"))
	if err := yaml.Unmarshal(chartYAML, &chartMeta); err != nil {
		t.Fatalf("parse Chart.yaml: %v", err)
	}
	if chartMeta["apiVersion"] != "v2" || chartMeta["appVersion"] != "v0.4.0" {
		t.Errorf("unexpected Chart.yaml metadata: %+v", chartMeta)
	}

	helpersTpl, _ := os.ReadFile(filepath.Join(root, "charts/opencube/templates/_helpers.tpl"))
	if !strings.Contains(string(helpersTpl), "opencube.validateStorageHA") || !strings.Contains(string(helpersTpl), "fail ") {
		t.Errorf("Helm _helpers.tpl missing SQLite multi-replica HA fail guard")
	}

	// 3. Verify Agent RBAC templates contain ZERO secrets access
	for _, rbacPath := range []string{"deploy/agent/opencube-agent-rbac.yaml", "charts/opencube/templates/agent-rbac.yaml"} {
		raw, err := os.ReadFile(filepath.Join(root, rbacPath))
		if err != nil {
			t.Fatalf("read %s: %v", rbacPath, err)
		}
		if strings.Contains(strings.ToLower(string(raw)), `"secrets"`) {
			t.Errorf("%s must NEVER grant access to Kubernetes secrets", rbacPath)
		}
	}

	// 4. Verify multi-doc CRD YAML parses cleanly and contains runbooks.opencube.io + rolled_back
	for _, crdPath := range []string{"deploy/crds/opencube-v1-crds.yaml", "charts/opencube/crds/opencube-v1-crds.yaml"} {
		raw, err := os.ReadFile(filepath.Join(root, crdPath))
		if err != nil {
			t.Fatalf("read %s: %v", crdPath, err)
		}
		dec := yaml.NewDecoder(bytes.NewReader(raw))
		docCount := 0
		for {
			var doc map[string]any
			if err := dec.Decode(&doc); err != nil {
				if err == io.EOF {
					break
				}
				t.Fatalf("invalid YAML document in %s: %v", crdPath, err)
			}
			if len(doc) > 0 {
				docCount++
			}
		}
		if docCount < 5 {
			t.Errorf("expected >=5 CRDs in %s, got %d", crdPath, docCount)
		}
		if !strings.Contains(string(raw), "runbooks.opencube.io") || !strings.Contains(string(raw), "rolled_back") {
			t.Errorf("%s missing runbooks.opencube.io or rolled_back enum", crdPath)
		}
	}

	// 5. Verify GitHub Actions CI workflow YAML
	ciBytes, err := os.ReadFile(filepath.Join(root, ".github/workflows/ci.yml"))
	if err != nil {
		t.Fatalf("read .github/workflows/ci.yml: %v", err)
	}
	var ciDoc map[string]any
	if err := yaml.Unmarshal(ciBytes, &ciDoc); err != nil {
		t.Fatalf("invalid YAML in .github/workflows/ci.yml: %v", err)
	}
	jobs, _ := ciDoc["jobs"].(map[string]any)
	for _, jobName := range []string{"build-and-test", "packaging-verify", "kind-smoke-e2e"} {
		if _, ok := jobs[jobName]; !ok {
			t.Errorf("CI workflow missing expected job %q", jobName)
		}
	}
}
