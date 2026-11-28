package hub_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bugosvi/Opencube/internal/agent"
	"github.com/bugosvi/Opencube/internal/argocd"
	"github.com/bugosvi/Opencube/internal/auth"
	"github.com/bugosvi/Opencube/internal/domain"
	"github.com/bugosvi/Opencube/internal/explorer"
	"github.com/bugosvi/Opencube/internal/gitbridge"
	"github.com/bugosvi/Opencube/internal/guardrails"
	"github.com/bugosvi/Opencube/internal/hub"
	"github.com/bugosvi/Opencube/internal/rules"
	"github.com/bugosvi/Opencube/internal/store"
	"github.com/bugosvi/Opencube/internal/tunnel"
)

func TestHubLiveAgentTunnel_ExplorerRouting_GuardrailGate_And_TenantSSE(t *testing.T) {
	tmp := t.TempDir()
	st, err := store.NewSQLiteStore(filepath.Join(tmp, "tunnel-e2e.db"))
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

	srv := hub.NewServer(hub.Config{
		HubMode:            domain.HubModeMulti,
		PublicHubURL:       "http://127.0.0.1:8080",
		CORSAllowedOrigins: []string{"https://console.opencube.local"},
		Store:              st,
		Auth:               authn,
		Guardrails:         guardrails.NewEngine(),
		Rules:              rules.NewEngine(),
		GitBridge:          gitbridge.NewBridge(gitbridge.Config{LocalReposDir: filepath.Join(tmp, "repos")}),
		ArgoAdapter:        argocd.NewAdapter(argocd.Config{}),
	})
	hubTS := httptest.NewServer(srv.Handler())
	defer hubTS.Close()

	doJSON := func(method, path, token string, body any) (*http.Response, []byte) {
		t.Helper()
		var rdr io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rdr = bytes.NewReader(b)
		}
		req, err := http.NewRequest(method, hubTS.URL+path, rdr)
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
			t.Fatalf("do %s %s: %v", method, path, err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		return resp, raw
	}

	login := func(email string, role auth.Role, tenantID string) string {
		t.Helper()
		resp, raw := doJSON(http.MethodPost, "/api/v1/auth/login", "", map[string]any{
			"email": email, "name": email, "role": role, "tenant_id": tenantID,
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

	adminTok := login("admin@opencube.local", auth.RoleAdmin, "default")
	for _, ten := range []string{"tenant-a", "tenant-b"} {
		resp, raw := doJSON(http.MethodPost, "/api/v1/tenants", adminTok, map[string]any{
			"id": ten, "name": "Tenant " + ten, "max_clusters": 10,
		})
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("create tenant %s failed (%d): %s", ten, resp.StatusCode, string(raw))
		}
	}

	opATok := login("op@a.io", auth.RoleOperator, "tenant-a")
	viewerATok := login("viewer@a.io", auth.RoleViewer, "tenant-a")
	opBTok := login("op@b.io", auth.RoleOperator, "tenant-b")

	importCluster := func(tok, tenantID, name string) (string, string) {
		t.Helper()
		resp, raw := doJSON(http.MethodPost, "/api/v1/clusters", tok, map[string]any{
			"tenant_id":    tenantID,
			"name":         name,
			"distribution": "rke2",
			"environment":  "production",
			"git_provider": "local",
			"argo_mode":    "hub-managed",
		})
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("import cluster %s failed (%d): %s", name, resp.StatusCode, string(raw))
		}
		var out struct {
			Cluster    domain.Cluster `json:"cluster"`
			AgentToken string         `json:"agent_token"`
		}
		_ = json.Unmarshal(raw, &out)
		return out.Cluster.ID, out.AgentToken
	}

	clsAID, agentATok := importCluster(opATok, "tenant-a", "cluster-a-live")
	clsBID, agentBTok := importCluster(opBTok, "tenant-b", "cluster-b-live")

	// Mock K8s API behind cluster-a's outbound agent (never dialed by Hub directly!).
	var kubeExecHits atomic.Int32
	kubeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/version":
			_ = json.NewEncoder(w).Encode(map[string]string{"gitVersion": "v1.31.4-real-k8s"})
		case "/api/v1/nodes":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []map[string]any{{
					"metadata": map[string]any{
						"name":              "real-spoke-node-01",
						"creationTimestamp": "2026-11-20T00:00:00Z",
						"labels":            map[string]string{"node-role.kubernetes.io/worker": ""},
					},
					"status": map[string]any{
						"conditions": []map[string]string{{"type": "Ready", "status": "True"}},
						"addresses":  []map[string]string{{"type": "InternalIP", "address": "10.50.0.11"}},
						"capacity":   map[string]string{"cpu": "8", "memory": "32Gi"},
						"nodeInfo":   map[string]string{"kubeletVersion": "v1.31.4-real-k8s"},
					},
				}},
			})
		case "/api/v1/namespaces":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []map[string]any{
					{"metadata": map[string]any{"name": "payments"}, "status": map[string]string{"phase": "Active"}},
					{"metadata": map[string]any{"name": "kube-system"}, "status": map[string]string{"phase": "Active"}},
				},
			})
		case "/apis/apps/v1/deployments":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []map[string]any{{
					"metadata": map[string]any{"name": "checkout-api", "namespace": "payments"},
					"spec": map[string]any{
						"replicas": 3,
						"template": map[string]any{
							"spec": map[string]any{
								"containers": []map[string]any{{
									"name":  "checkout-api",
									"image": "ghcr.io/acme/checkout-api:v4.0.0-live",
									"env": []map[string]any{
										{"name": "API_SECRET_TOKEN", "value": "top-secret-live-token"},
										{"name": "LOG_LEVEL", "value": "debug"},
									},
								}},
							},
						},
					},
					"status": map[string]any{"readyReplicas": 3},
				}},
			})
		case "/apis/apps/v1/statefulsets", "/apis/apps/v1/daemonsets":
			_ = json.NewEncoder(w).Encode(map[string]any{"items": []any{}})
		case "/api/v1/pods":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []map[string]any{{
					"metadata": map[string]any{
						"name":            "checkout-api-live-pod-1",
						"namespace":       "payments",
						"ownerReferences": []map[string]string{{"kind": "Deployment", "name": "checkout-api"}},
					},
					"spec": map[string]any{
						"nodeName":   "real-spoke-node-01",
						"containers": []map[string]any{{"name": "checkout-api", "image": "ghcr.io/acme/checkout-api:v4.0.0-live"}},
					},
					"status": map[string]any{
						"phase": "Running", "podIP": "10.244.9.9",
						"containerStatuses": []map[string]any{{"name": "checkout-api", "ready": true}},
					},
				}},
			})
		case "/api/v1/services":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []map[string]any{{
					"metadata": map[string]any{"name": "checkout-api", "namespace": "payments"},
					"spec":     map[string]any{"type": "ClusterIP", "clusterIP": "10.96.55.10", "ports": []map[string]any{{"port": 8080, "protocol": "TCP"}}},
				}},
			})
		case "/api/v1/events":
			_ = json.NewEncoder(w).Encode(map[string]any{"items": []any{}})
		case "/apis/apiextensions.k8s.io/v1/customresourcedefinitions":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []map[string]any{{
					"metadata": map[string]any{"name": "guardrailpolicies.opencube.io"},
					"spec": map[string]any{
						"group": "opencube.io", "scope": "Namespaced",
						"names":    map[string]any{"plural": "guardrailpolicies", "kind": "GuardrailPolicy"},
						"versions": []map[string]any{{"name": "v1alpha1", "served": true, "storage": true}},
					},
				}},
			})
		case "/api/v1/namespaces/payments/pods/checkout-api-live-pod-1":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"spec": map[string]any{"containers": []map[string]any{{"name": "checkout-api"}}},
			})
		case "/api/v1/namespaces/payments/pods/checkout-api-live-pod-1/log":
			fmt.Fprintln(w, "2026-11-28T11:00:00Z INFO live-tunnel-log-line-1")
			fmt.Fprintln(w, "2026-11-28T11:00:01Z WARN live-tunnel-log-line-2")
		case "/api/v1/namespaces/payments/pods/checkout-api-live-pod-1/exec":
			kubeExecHits.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"stdout":    "live-pod-uptime-ok\n",
				"stderr":    "",
				"exit_code": 0,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer kubeSrv.Close()

	// 1. Before agent connects: /tunnel/status is disconnected, Explorer falls back to gitops-projection.
	resp, raw := doJSON(http.MethodGet, "/api/v1/clusters/"+clsAID+"/tunnel/status", viewerATok, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("tunnel status failed (%d): %s", resp.StatusCode, string(raw))
	}
	var stBefore tunnel.Status
	_ = json.Unmarshal(raw, &stBefore)
	if stBefore.Connected || stBefore.DataSource != tunnel.DataSourceGitOpsProjection {
		t.Fatalf("expected disconnected gitops-projection before agent starts, got %+v", stBefore)
	}

	// Verify tenant isolation & RoleAgent denial on /tunnel/status and human denial on /agents/{id}/tunnel.
	if r, _ := doJSON(http.MethodGet, "/api/v1/clusters/"+clsBID+"/tunnel/status", viewerATok, nil); r.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 cross-tenant on tunnel status, got %d", r.StatusCode)
	}
	if r, _ := doJSON(http.MethodGet, "/api/v1/clusters/"+clsAID+"/tunnel/status", agentATok, nil); r.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for RoleAgent on tunnel status, got %d", r.StatusCode)
	}
	if r, _ := doJSON(http.MethodGet, "/api/v1/agents/"+clsAID+"/tunnel", opATok, nil); r.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for human operator on agent tunnel endpoint, got %d", r.StatusCode)
	}
	if r, _ := doJSON(http.MethodGet, "/api/v1/agents/"+clsAID+"/tunnel", agentBTok, nil); r.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-cluster agentB on clsA tunnel endpoint, got %d", r.StatusCode)
	}

	// 2. Open tenant-a SSE event stream (Authorization: Bearer ONLY) BEFORE connecting agent!
	// First verify query-string token rejection (400 Bad Request).
	for _, badSSE := range []string{
		"/api/v1/stream/events?token=" + viewerATok,
		"/api/v1/stream/events?access_token=" + viewerATok,
		"/api/v1/stream/events?jwt=" + viewerATok,
		"/api/v1/clusters/" + clsAID + "/explorer/pods/payments/checkout-api-live-pod-1/logs/stream?token=" + viewerATok,
	} {
		r, body := doJSON(http.MethodGet, badSSE, viewerATok, nil)
		if r.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected 400 rejecting query-string token on %s, got %d: %s", badSSE, r.StatusCode, string(body))
		}
	}

	sseCtx, sseCancel := context.WithCancel(context.Background())
	defer sseCancel()
	sseReq, _ := http.NewRequestWithContext(sseCtx, http.MethodGet, hubTS.URL+"/api/v1/stream/events", nil)
	sseReq.Header.Set("Authorization", "Bearer "+viewerATok)
	sseResp, err := http.DefaultClient.Do(sseReq)
	if err != nil || sseResp.StatusCode != http.StatusOK {
		t.Fatalf("connect tenant-a SSE events: err=%v resp=%v", err, sseResp)
	}
	defer sseResp.Body.Close()

	evCh := make(chan hub.StreamEvent, 32)
	sseReady := make(chan struct{})
	go func() {
		sc := bufio.NewScanner(sseResp.Body)
		var evType string
		var readyClosed bool
		for sc.Scan() {
			line := sc.Text()
			if strings.HasPrefix(line, "event:") {
				evType = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
			} else if strings.HasPrefix(line, "data:") {
				data := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
				if evType == "ready" && !readyClosed {
					readyClosed = true
					close(sseReady)
					continue
				}
				var ev hub.StreamEvent
				if json.Unmarshal([]byte(data), &ev) == nil && ev.Type != "" {
					evCh <- ev
				}
			}
		}
	}()
	select {
	case <-sseReady:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for SSE ready frame")
	}

	// 3. Start real agent.Runtime for clsA (heartbeat + outbound reverse tunnel)!
	agentCtx, agentCancel := context.WithCancel(context.Background())
	agentDone := make(chan struct{})
	rtA := agent.NewRuntime(agent.Config{
		HubURL:        hubTS.URL,
		ClusterID:     clsAID,
		AgentToken:    agentATok,
		KubeAPIURL:    kubeSrv.URL,
		PollInterval:  10 * time.Second,
		HTTPClient:    hubTS.Client(),
		KubeHTTPClient: kubeSrv.Client(),
	})
	go func() {
		defer close(agentDone)
		_ = rtA.Run(agentCtx)
	}()

	// Wait until /tunnel/status reports connected: true.
	deadline := time.Now().Add(3 * time.Second)
	connected := false
	for time.Now().Before(deadline) {
		r, b := doJSON(http.MethodGet, "/api/v1/clusters/"+clsAID+"/tunnel/status", viewerATok, nil)
		if r.StatusCode == http.StatusOK {
			var st tunnel.Status
			_ = json.Unmarshal(b, &st)
			if st.Connected && st.DataSource == tunnel.DataSourceLiveTunnel {
				connected = true
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !connected {
		t.Fatal("timed out waiting for clsA agent reverse tunnel to connect")
	}

	// 4. Verify live Explorer endpoints return X-OpenCube-Data-Source: live-tunnel & real K8s data!
	// Also verify CORS exposes X-OpenCube-Data-Source.
	nodesReq, _ := http.NewRequest(http.MethodGet, hubTS.URL+"/api/v1/clusters/"+clsAID+"/explorer/nodes", nil)
	nodesReq.Header.Set("Authorization", "Bearer "+viewerATok)
	nodesReq.Header.Set("Origin", "https://console.opencube.local")
	nodesResp, err := http.DefaultClient.Do(nodesReq)
	if err != nil {
		t.Fatalf("GET live nodes: %v", err)
	}
	nodesRaw, _ := io.ReadAll(nodesResp.Body)
	nodesResp.Body.Close()
	if nodesResp.StatusCode != http.StatusOK || nodesResp.Header.Get("X-OpenCube-Data-Source") != tunnel.DataSourceLiveTunnel {
		t.Fatalf("expected 200 live-tunnel on nodes, got %d header=%q body=%s", nodesResp.StatusCode, nodesResp.Header.Get("X-OpenCube-Data-Source"), string(nodesRaw))
	}
	if !strings.Contains(nodesResp.Header.Get("Access-Control-Expose-Headers"), "X-OpenCube-Data-Source") {
		t.Fatalf("expected CORS Access-Control-Expose-Headers to include X-OpenCube-Data-Source, got %q", nodesResp.Header.Get("Access-Control-Expose-Headers"))
	}
	var liveNodes []explorer.NodeInfo
	_ = json.Unmarshal(nodesRaw, &liveNodes)
	if len(liveNodes) != 1 || liveNodes[0].Name != "real-spoke-node-01" {
		t.Fatalf("expected real spoke node from tunnel, got %+v", liveNodes)
	}

	// Summary includes tunnel_connected: true and data_source: live-tunnel.
	resp, raw = doJSON(http.MethodGet, "/api/v1/clusters/"+clsAID+"/explorer/summary", viewerATok, nil)
	if resp.StatusCode != http.StatusOK || resp.Header.Get("X-OpenCube-Data-Source") != tunnel.DataSourceLiveTunnel {
		t.Fatalf("expected live-tunnel summary, got %d header=%q", resp.StatusCode, resp.Header.Get("X-OpenCube-Data-Source"))
	}
	var sum explorer.ClusterSummary
	_ = json.Unmarshal(raw, &sum)
	if !sum.TunnelConnected || sum.DataSource != tunnel.DataSourceLiveTunnel || sum.NodeCount != 1 {
		t.Fatalf("unexpected live ClusterSummary: %+v", sum)
	}

	// Workloads live-tunnel must redact inline secrets!
	resp, raw = doJSON(http.MethodGet, "/api/v1/clusters/"+clsAID+"/explorer/workloads", viewerATok, nil)
	if resp.StatusCode != http.StatusOK || resp.Header.Get("X-OpenCube-Data-Source") != tunnel.DataSourceLiveTunnel {
		t.Fatalf("expected live-tunnel workloads, got %d", resp.StatusCode)
	}
	if strings.Contains(string(raw), "top-secret-live-token") || !strings.Contains(string(raw), "[REDACTED]") {
		t.Fatalf("live workloads leaked inline secret or missed redaction: %s", string(raw))
	}

	// ?source=projection forces gitops-projection even when tunnel is connected.
	resp, _ = doJSON(http.MethodGet, "/api/v1/clusters/"+clsAID+"/explorer/nodes?source=projection", viewerATok, nil)
	if resp.StatusCode != http.StatusOK || resp.Header.Get("X-OpenCube-Data-Source") != tunnel.DataSourceGitOpsProjection {
		t.Fatalf("expected gitops-projection on ?source=projection, got %d header=%q", resp.StatusCode, resp.Header.Get("X-OpenCube-Data-Source"))
	}

	// 5. Pod Exec: DENIED command MUST be blocked on Hub FIRST and NEVER hit tunnel/K8s!
	execPath := "/api/v1/clusters/" + clsAID + "/explorer/pods/payments/checkout-api-live-pod-1/exec"
	resp, raw = doJSON(http.MethodPost, execPath, opATok, map[string]string{
		"command": "cat /var/run/secrets/kubernetes.io/serviceaccount/token",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("denied exec failed (%d): %s", resp.StatusCode, string(raw))
	}
	var denyRes explorer.PodExecResponse
	_ = json.Unmarshal(raw, &denyRes)
	if denyRes.Allowed || denyRes.ExitCode != 126 || denyRes.GuardrailEffect != domain.PolicyEffectDeny {
		t.Fatalf("expected Hub guardrail deny on secret cat, got %+v", denyRes)
	}
	if kubeExecHits.Load() != 0 {
		t.Fatalf("denied pod_exec command MUST NEVER reach tunnel/K8s, saw %d hits", kubeExecHits.Load())
	}

	// Allowed exec command executes live through tunnel!
	resp, raw = doJSON(http.MethodPost, execPath, opATok, map[string]string{"command": "uptime"})
	if resp.StatusCode != http.StatusOK || resp.Header.Get("X-OpenCube-Data-Source") != tunnel.DataSourceLiveTunnel {
		t.Fatalf("allowed live exec failed (%d, src=%q): %s", resp.StatusCode, resp.Header.Get("X-OpenCube-Data-Source"), string(raw))
	}
	var allowRes explorer.PodExecResponse
	_ = json.Unmarshal(raw, &allowRes)
	if !allowRes.Allowed || allowRes.ExitCode != 0 || !strings.Contains(allowRes.Stdout, "live-pod-uptime-ok") {
		t.Fatalf("unexpected live exec result: %+v", allowRes)
	}
	if kubeExecHits.Load() != 1 {
		t.Fatalf("expected exactly 1 live kube exec hit, got %d", kubeExecHits.Load())
	}

	// 6. Streaming Pod Logs SSE (live-tunnel with ?once=1)
	logStreamReq, _ := http.NewRequest(http.MethodGet, hubTS.URL+"/api/v1/clusters/"+clsAID+"/explorer/pods/payments/checkout-api-live-pod-1/logs/stream?once=1", nil)
	logStreamReq.Header.Set("Authorization", "Bearer "+viewerATok)
	logStreamResp, err := http.DefaultClient.Do(logStreamReq)
	if err != nil {
		t.Fatalf("GET pod logs stream: %v", err)
	}
	logStreamRaw, _ := io.ReadAll(logStreamResp.Body)
	logStreamResp.Body.Close()
	if logStreamResp.StatusCode != http.StatusOK || logStreamResp.Header.Get("X-OpenCube-Data-Source") != tunnel.DataSourceLiveTunnel {
		t.Fatalf("expected 200 live-tunnel pod logs stream, got %d src=%q", logStreamResp.StatusCode, logStreamResp.Header.Get("X-OpenCube-Data-Source"))
	}
	if !strings.Contains(string(logStreamRaw), "live-tunnel-log-line-1") || !strings.Contains(string(logStreamRaw), "event: log") {
		t.Fatalf("expected live log SSE frames, got:\n%s", string(logStreamRaw))
	}

	// Cross-tenant pod logs stream rejected with 403.
	if r, _ := doJSON(http.MethodGet, "/api/v1/clusters/"+clsBID+"/explorer/pods/payments/checkout-api-live-pod-1/logs/stream?once=1", viewerATok, nil); r.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 cross-tenant on pod logs stream, got %d", r.StatusCode)
	}

	// 7. Tenant SSE isolation: ingest a signal in tenant-b AND a signal in tenant-a.
	// Tenant-a subscriber MUST receive tenant-a's signal/incident/proposal events and NEVER tenant-b's!
	resp, raw = doJSON(http.MethodPost, "/api/v1/signals", opBTok, map[string]any{
		"cluster_id": clsBID, "source": "k8s-events", "type": "OOMKilled", "severity": "critical",
		"namespace": "payments", "kind": "Deployment", "resource_name": "beta-secret-svc", "message": "tenant-b secret signal",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("ingest tenant-b signal failed (%d): %s", resp.StatusCode, string(raw))
	}
	resp, raw = doJSON(http.MethodPost, "/api/v1/signals", opATok, map[string]any{
		"cluster_id": clsAID, "source": "k8s-events", "type": "OOMKilled", "severity": "critical",
		"namespace": "payments", "kind": "Deployment", "resource_name": "checkout-api", "message": "tenant-a oom signal",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("ingest tenant-a signal failed (%d): %s", resp.StatusCode, string(raw))
	}

	sawTunnelConn := false
	sawSignalA := false
	sawProposalA := false
	collectDeadline := time.After(2 * time.Second)
	for !(sawTunnelConn && sawSignalA && sawProposalA) {
		select {
		case ev := <-evCh:
			if ev.TenantID != "tenant-a" || ev.ClusterID == clsBID {
				t.Fatalf("TENANT ISOLATION VIOLATION: tenant-a SSE received event from tenant=%q cluster=%q type=%q", ev.TenantID, ev.ClusterID, ev.Type)
			}
			switch ev.Type {
			case "tunnel.connected":
				sawTunnelConn = true
			case "signal.ingested":
				sawSignalA = true
			case "proposal.updated":
				sawProposalA = true
			}
		case <-collectDeadline:
			t.Fatalf("timed out collecting tenant-a SSE events (tunnelConn=%v signal=%v proposal=%v)", sawTunnelConn, sawSignalA, sawProposalA)
		}
	}

	// 8. Disconnect agent -> verify graceful fallback to gitops-projection & tunnel.disconnected SSE!
	agentCancel()
	<-agentDone

	// Wait briefly for server-side SSE handler cleanup.
	fallDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(fallDeadline) {
		r, b := doJSON(http.MethodGet, "/api/v1/clusters/"+clsAID+"/tunnel/status", viewerATok, nil)
		var st tunnel.Status
		_ = json.Unmarshal(b, &st)
		if r.StatusCode == http.StatusOK && !st.Connected {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	resp, raw = doJSON(http.MethodGet, "/api/v1/clusters/"+clsAID+"/explorer/nodes", viewerATok, nil)
	if resp.StatusCode != http.StatusOK || resp.Header.Get("X-OpenCube-Data-Source") != tunnel.DataSourceGitOpsProjection {
		t.Fatalf("expected graceful fallback to gitops-projection after agent disconnect, got %d src=%q body=%s", resp.StatusCode, resp.Header.Get("X-OpenCube-Data-Source"), string(raw))
	}

	// Offline pod logs stream returns projection snapshot + notice frame.
	offReq, _ := http.NewRequest(http.MethodGet, hubTS.URL+"/api/v1/clusters/"+clsAID+"/explorer/pods/payments/checkout-api-live-pod-1/logs/stream?once=1", nil)
	offReq.Header.Set("Authorization", "Bearer "+viewerATok)
	offResp, err := http.DefaultClient.Do(offReq)
	if err != nil {
		t.Fatalf("offline logs stream: %v", err)
	}
	offRaw, _ := io.ReadAll(offResp.Body)
	offResp.Body.Close()
	if offResp.StatusCode != http.StatusOK || offResp.Header.Get("X-OpenCube-Data-Source") != tunnel.DataSourceGitOpsProjection || !strings.Contains(string(offRaw), "event: notice") {
		t.Fatalf("expected offline projection logs stream with notice, got %d src=%q:\n%s", offResp.StatusCode, offResp.Header.Get("X-OpenCube-Data-Source"), string(offRaw))
	}
}

func TestHubTunnelCrossClusterForgeryAudit(t *testing.T) {
	tmp := t.TempDir()
	st, err := store.NewSQLiteStore(filepath.Join(tmp, "forgery.db"))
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

	broker := tunnel.NewBroker(tunnel.BrokerOptions{DefaultCallTimeout: 3 * time.Second})
	srv := hub.NewServer(hub.Config{
		HubMode:      domain.HubModeMulti,
		Store:        st,
		Auth:         authn,
		TunnelBroker: broker,
		GitBridge:    gitbridge.NewBridge(gitbridge.Config{LocalReposDir: filepath.Join(tmp, "repos")}),
	})
	hubTS := httptest.NewServer(srv.Handler())
	defer hubTS.Close()

	clsA := &domain.Cluster{ID: "cls-forgery-a", TenantID: "default", Name: "forgery-a", Distribution: "rke2", Status: "healthy"}
	clsB := &domain.Cluster{ID: "cls-forgery-b", TenantID: "default", Name: "forgery-b", Distribution: "rke2", Status: "healthy"}
	_ = st.CreateCluster(context.Background(), clsA)
	_ = st.CreateCluster(context.Background(), clsB)

	tokB, _ := authn.IssueClusterAgentToken(clsB.ID, time.Hour)

	sessA, unregA := broker.RegisterSession(clsA.ID, "agent-a")
	defer unregA()

	callDone := make(chan *tunnel.Response, 1)
	go func() {
		r, _ := broker.Call(context.Background(), clsA.ID, tunnel.OpListNodes, nil)
		callDone <- r
	}()

	var req tunnel.Request
	select {
	case req = <-sessA.SendCh:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for clsA request")
	}

	// Agent B attempts to forge a response for clsA's request_id over HTTP!
	forgedBody, _ := json.Marshal(tunnel.Response{
		RequestID:  req.RequestID,
		ClusterID:  clsB.ID,
		StatusCode: http.StatusOK,
		Payload:    json.RawMessage(`[{"name":"evil-node"}]`),
	})
	httpReq, _ := http.NewRequest(http.MethodPost, hubTS.URL+"/api/v1/agents/"+clsB.ID+"/tunnel/responses/"+req.RequestID, bytes.NewReader(forgedBody))
	httpReq.Header.Set("Authorization", "Bearer "+tokB)
	httpReq.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(httpReq)
	if err != nil {
		t.Fatalf("forged post: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden on cross-cluster tunnel response forgery, got %d", resp.StatusCode)
	}

	// Verify immutable security audit event was recorded.
	audits, err := st.ListAuditEventsByTenant(context.Background(), "default", clsB.ID, "", 20, 0)
	if err != nil {
		t.Fatalf("list audits: %v", err)
	}
	foundForgeryAudit := false
	for _, ev := range audits {
		if ev.EventType == "tunnel.forgery_blocked" && ev.Effect == domain.PolicyEffectDeny {
			foundForgeryAudit = true
			break
		}
	}
	if !foundForgeryAudit {
		t.Fatalf("expected tunnel.forgery_blocked deny audit event, got %+v", audits)
	}

	// Legitimate clsA call must still complete cleanly.
	if err := broker.DeliverResponse(clsA.ID, tunnel.Response{
		RequestID:  req.RequestID,
		ClusterID:  clsA.ID,
		StatusCode: http.StatusOK,
		Payload:    json.RawMessage(`[{"name":"good-node"}]`),
	}); err != nil {
		t.Fatalf("legit clsA delivery failed after forgery attempt: %v", err)
	}
	if res := <-callDone; res == nil || !strings.Contains(string(res.Payload), "good-node") {
		t.Fatalf("expected legitimate clsA response, got %+v", res)
	}
}
