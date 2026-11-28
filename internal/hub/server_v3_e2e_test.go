package hub_test

import (
	"bytes"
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
	"github.com/bugosvi/Opencube/internal/rancher"
	"github.com/bugosvi/Opencube/internal/rules"
	"github.com/bugosvi/Opencube/internal/store"
	"github.com/golang-jwt/jwt/v5"
)

func rsaJWKMap(kid string, pub *rsa.PublicKey) map[string]any {
	return map[string]any{
		"kty": "RSA",
		"alg": "RS256",
		"use": "sig",
		"kid": kid,
		"n":   base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
		"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
	}
}

func ecJWKMap(kid string, pub *ecdsa.PublicKey) map[string]any {
	byteLen := (pub.Curve.Params().BitSize + 7) / 8
	xBytes := pub.X.FillBytes(make([]byte, byteLen))
	yBytes := pub.Y.FillBytes(make([]byte, byteLen))
	return map[string]any{
		"kty": "EC",
		"crv": "P-256",
		"alg": "ES256",
		"use": "sig",
		"kid": kid,
		"x":   base64.RawURLEncoding.EncodeToString(xBytes),
		"y":   base64.RawURLEncoding.EncodeToString(yBytes),
	}
}

func TestOpenCubeV3PlatformHardeningAndEcosystemE2E(t *testing.T) {
	tmp := t.TempDir()

	st, err := store.NewSQLiteStore(filepath.Join(tmp, "hub-v3.db"))
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	defer st.Close()

	// 1. Setup Mock Multi-IdP OIDC Servers (Okta RS256 + Entra ES256) and SPIRE JWKS Server
	oktaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	entraKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	spireKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	var oktaURL, entraURL string
	oktaSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/.well-known/openid-configuration" {
			_ = json.NewEncoder(w).Encode(map[string]any{"issuer": oktaURL, "jwks_uri": oktaURL + "/jwks"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{rsaJWKMap("okta-1", &oktaKey.PublicKey)}})
	}))
	defer oktaSrv.Close()
	oktaURL = oktaSrv.URL

	entraSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/.well-known/openid-configuration" {
			_ = json.NewEncoder(w).Encode(map[string]any{"issuer": entraURL, "jwks_uri": entraURL + "/jwks"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{ecJWKMap("entra-1", &entraKey.PublicKey)}})
	}))
	defer entraSrv.Close()
	entraURL = entraSrv.URL

	spireSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{ecJWKMap("spire-1", &spireKey.PublicKey)}})
	}))
	defer spireSrv.Close()

	// 2. Setup Mock Rancher /v3/clusters Server
	const rancherBearer = "token-rancher-v3-inventory"
	rancherSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+rancherBearer {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": []map[string]any{
				{
					"id":          "c-m-payeu1",
					"name":        "payments-eu-rke2",
					"displayName": "payments-eu-rke2",
					"provider":    "rke2",
					"state":       "active",
					"nodeCount":   5,
					"version":     map[string]any{"gitVersion": "v1.31.3+rke2r1"},
					"labels":      map[string]string{"tier": "payments", "region": "eu"},
				},
				{
					"id":          "c-m-payus1",
					"name":        "payments-us-rke2",
					"displayName": "payments-us-rke2",
					"provider":    "rke2",
					"state":       "active",
					"nodeCount":   5,
					"version":     map[string]any{"gitVersion": "v1.31.3+rke2r1"},
					"labels":      map[string]string{"tier": "payments", "region": "us"},
				},
			},
		})
	}))
	defer rancherSrv.Close()

	// 3. Setup Mock Argo CD Server
	argoSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": map[string]any{
				"sync":   map[string]any{"status": "Synced", "revision": "v3-gitops-sha-999"},
				"health": map[string]any{"status": "Healthy"},
			},
		})
	}))
	defer argoSrv.Close()

	authn, err := auth.NewAuthenticator(auth.Config{
		SigningSecret: []byte("v3-signing-secret-0123456789abcdef"),
		EnableDevOIDC: true,
		OIDCProviders: []auth.OIDCProviderConfig{
			{
				Name:           "okta-platform",
				IssuerURL:      oktaURL,
				ClientID:       "opencube-hub",
				GroupsClaim:    "groups",
				AdminGroups:    []string{"global-platform-admins"},
				OperatorGroups: []string{"sre-operators"},
				TenantClaim:    "tenant",
			},
			{
				Name:           "entra-tenants",
				IssuerURL:      entraURL,
				ClientID:       "opencube-entra",
				GroupsClaim:    "groups",
				OperatorGroups: []string{"team-operators"},
				TenantClaim:    "tenant",
			},
		},
		SPIFFETrustDomain: "opencube.enterprise",
		SPIFFEJWKSURL:     spireSrv.URL + "/keys",
	})
	if err != nil {
		t.Fatalf("NewAuthenticator: %v", err)
	}

	rancherAdp, err := rancher.NewAdapter(rancher.Config{
		ServerURL:   rancherSrv.URL,
		BearerToken: rancherBearer,
	})
	if err != nil {
		t.Fatalf("rancher.NewAdapter: %v", err)
	}

	hubSrv := hub.NewServer(hub.Config{
		HubMode:        domain.HubModeMulti,
		Store:          st,
		Auth:           authn,
		Guardrails:     guardrails.NewEngine(),
		Rules:          rules.NewEngine(),
		RancherAdapter: rancherAdp,
		GitBridge:      gitbridge.NewBridge(gitbridge.Config{LocalReposDir: filepath.Join(tmp, "repos")}),
		ArgoAdapter: argocd.NewAdapter(argocd.Config{
			AllowedServerURLs: []string{argoSrv.URL},
			HTTPClient:        argoSrv.Client(),
		}),
	})
	ts := httptest.NewServer(hubSrv.Handler())
	defer ts.Close()

	doReq := func(method, path, bearer string, body any, out any) int {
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
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		resp, err := ts.Client().Do(req)
		if err != nil {
			t.Fatalf("do request %s %s: %v", method, path, err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		if out != nil && len(raw) > 0 {
			_ = json.Unmarshal(raw, out)
		}
		return resp.StatusCode
	}

	// Mint Multi-IdP OIDC tokens:
	// - Okta global admin
	oktaAdminJWT := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"iss":    oktaURL,
		"sub":    "admin-okta",
		"email":  "admin@opencube.enterprise",
		"aud":    "opencube-hub",
		"groups": []string{"global-platform-admins"},
		"tenant": "default",
		"exp":    time.Now().Add(30 * time.Minute).Unix(),
	})
	oktaAdminJWT.Header["kid"] = "okta-1"
	adminTok, _ := oktaAdminJWT.SignedString(oktaKey)

	// - Entra operator in 'payments' tenant
	entraPayJWT := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{
		"iss":    entraURL,
		"sub":    "op-payments",
		"email":  "ops@payments.enterprise",
		"aud":    "opencube-entra",
		"groups": []string{"team-operators"},
		"tenant": "payments",
		"exp":    time.Now().Add(30 * time.Minute).Unix(),
	})
	entraPayJWT.Header["kid"] = "entra-1"
	paymentsOpTok, _ := entraPayJWT.SignedString(entraKey)

	// - Entra operator in 'retail' tenant
	entraRetailJWT := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{
		"iss":    entraURL,
		"sub":    "op-retail",
		"email":  "ops@retail.enterprise",
		"aud":    "opencube-entra",
		"groups": []string{"team-operators"},
		"tenant": "retail",
		"exp":    time.Now().Add(30 * time.Minute).Unix(),
	})
	entraRetailJWT.Header["kid"] = "entra-1"
	retailOpTok, _ := entraRetailJWT.SignedString(entraKey)

	// --- Step 1: Health & Provider Registry ---
	var health map[string]any
	if code := doReq(http.MethodGet, "/api/v1/health", "", nil, &health); code != http.StatusOK || health["version"] != hub.Version {
		t.Fatalf("expected health %s, got code=%d body=%+v", hub.Version, code, health)
	}
	var provCat map[string]any
	if code := doReq(http.MethodGet, "/api/v1/providers", adminTok, nil, &provCat); code != http.StatusOK || provCat["hub_version"] != hub.Version {
		t.Fatalf("expected provider registry %s, got code=%d body=%+v", hub.Version, code, provCat)
	}

	// --- Step 2: Tenants & Hub-of-Hubs Git Org Boundary Enforcement ---
	// Block deleting 'default' tenant
	if code := doReq(http.MethodDelete, "/api/v1/tenants/default", adminTok, nil, nil); code != http.StatusBadRequest {
		t.Fatalf("expected 400 blocking deletion of default tenant, got %d", code)
	}
	// Non-admin cannot create tenants
	if code := doReq(http.MethodPost, "/api/v1/tenants", paymentsOpTok, map[string]any{"slug": "rogue", "name": "Rogue"}, nil); code != http.StatusForbidden {
		t.Fatalf("expected 403 when non-admin creates tenant, got %d", code)
	}

	var payTenant domain.Tenant
	if code := doReq(http.MethodPost, "/api/v1/tenants", adminTok, map[string]any{
		"id":                     "payments",
		"slug":                   "payments",
		"name":                   "Payments BU",
		"global_policy_repo_url": "https://github.com/payments-org/platform-policies",
		"allowed_git_orgs":       []string{"payments-org"},
		"max_clusters":           5,
	}, &payTenant); code != http.StatusCreated {
		t.Fatalf("create payments tenant failed with %d", code)
	}
	if code := doReq(http.MethodPost, "/api/v1/tenants", adminTok, map[string]any{
		"id":               "retail",
		"slug":             "retail",
		"name":             "Retail BU",
		"allowed_git_orgs": []string{"retail-org"},
	}, nil); code != http.StatusCreated {
		t.Fatalf("create retail tenant failed with %d", code)
	}
	if code := doReq(http.MethodPost, "/api/v1/tenants", adminTok, map[string]any{
		"id":   "temp-tenant",
		"slug": "temp-tenant",
		"name": "Temporary Tenant",
	}, nil); code != http.StatusCreated {
		t.Fatalf("create temp tenant failed with %d", code)
	}
	if code := doReq(http.MethodDelete, "/api/v1/tenants/temp-tenant", adminTok, nil, nil); code != http.StatusOK {
		t.Fatalf("delete empty temp-tenant failed with %d", code)
	}

	// Reject cluster import into 'payments' when repo_url belongs to 'rogue-org' (not in allowed_git_orgs)
	if code := doReq(http.MethodPost, "/api/v1/clusters", paymentsOpTok, map[string]any{
		"name":          "pay-rogue-eks",
		"distribution":  "eks",
		"environment":   "production",
		"git_provider":  "local",
		"git_topology":  "hub-of-hubs",
		"repo_url":      "https://github.com/rogue-org/pay-rogue-gitops",
		"argo_mode":     "byo",
		"argo_server_url": argoSrv.URL,
	}, nil); code != http.StatusForbidden {
		t.Fatalf("expected 403 when repo_url violates tenant allowed_git_orgs, got %d", code)
	}

	// Import a retail cluster as retail operator -> allowed under retail-org
	var retailImport hub.ImportClusterResponse
	if code := doReq(http.MethodPost, "/api/v1/clusters", retailOpTok, map[string]any{
		"name":          "retail-eks-01",
		"distribution":  "eks",
		"environment":   "production",
		"git_provider":  "local",
		"git_topology":  "repo-per-cluster",
		"repo_url":      "https://github.com/retail-org/retail-eks-01-gitops",
		"argo_mode":     "byo",
		"argo_server_url": argoSrv.URL,
	}, &retailImport); code != http.StatusCreated {
		t.Fatalf("expected 201 importing retail cluster, got %d", code)
	}

	// --- Step 3: Rancher Inventory Preview & Sync (Admin-only; Argo CD only; Fleet rejected) ---
	// Non-admin tenant operator MUST be denied access to Hub-global Rancher inventory/sync
	if code := doReq(http.MethodGet, "/api/v1/rancher/clusters", paymentsOpTok, nil, nil); code != http.StatusForbidden {
		t.Fatalf("expected 403 when non-admin operator accesses GET /api/v1/rancher/clusters, got %d", code)
	}
	if code := doReq(http.MethodPost, "/api/v1/rancher/sync", paymentsOpTok, map[string]any{
		"tenant_id": "payments",
	}, nil); code != http.StatusForbidden {
		t.Fatalf("expected 403 when non-admin operator calls POST /api/v1/rancher/sync, got %d", code)
	}

	var rancherPreview struct {
		RancherURL string                      `json:"rancher_url"`
		Clusters   []rancher.DiscoveredCluster `json:"clusters"`
	}
	if code := doReq(http.MethodGet, "/api/v1/rancher/clusters", adminTok, nil, &rancherPreview); code != http.StatusOK || len(rancherPreview.Clusters) != 2 {
		t.Fatalf("expected 2 discoverable Rancher clusters for admin, got code=%d body=%+v", code, rancherPreview)
	}

	// Explicitly reject Rancher Fleet and non-allowlisted delivery engines / argo modes
	if code := doReq(http.MethodPost, "/api/v1/rancher/sync", adminTok, map[string]any{
		"tenant_id": "payments",
		"argo_mode": "fleet",
	}, nil); code != http.StatusBadRequest {
		t.Fatalf("expected 400 rejecting Rancher Fleet mode, got %d", code)
	}
	if code := doReq(http.MethodPost, "/api/v1/rancher/sync", adminTok, map[string]any{
		"tenant_id":       "payments",
		"delivery_engine": "flux",
	}, nil); code != http.StatusBadRequest {
		t.Fatalf("expected 400 rejecting unsupported delivery_engine='flux', got %d", code)
	}

	// Sync both Rancher clusters into 'payments' tenant as admin with hub-of-hubs topology (inheriting GlobalPolicyRepoURL!)
	var syncResp struct {
		Synced  []hub.ImportClusterResponse `json:"synced"`
		Skipped []string                    `json:"skipped"`
	}
	if code := doReq(http.MethodPost, "/api/v1/rancher/sync", adminTok, map[string]any{
		"tenant_id":         "payments",
		"git_provider":      "local",
		"git_topology":      "hub-of-hubs",
		"repo_url_template": "https://github.com/payments-org/%s-gitops",
		"argo_mode":         "byo",
		"argo_server_url":   argoSrv.URL,
	}, &syncResp); code != http.StatusCreated || len(syncResp.Synced) != 2 {
		t.Fatalf("expected 2 synced Rancher clusters, got code=%d synced=%d", code, len(syncResp.Synced))
	}

	payCls1 := syncResp.Synced[0].Cluster
	payCls2 := syncResp.Synced[1].Cluster
	if payCls1.OnboardingPath != "rancher" || !strings.HasSuffix(payCls1.RancherUIURL, "/dashboard/c/c-m-payeu1/explorer") {
		t.Fatalf("expected Rancher onboarding_path & deep link, got %+v", payCls1)
	}
	if payCls1.GitBinding == nil || payCls1.GitBinding.PolicyRepoURL != "https://github.com/payments-org/platform-policies" {
		t.Fatalf("expected hub-of-hubs cluster to inherit tenant GlobalPolicyRepoURL, got %+v", payCls1.GitBinding)
	}
	if !strings.Contains(syncResp.Synced[0].ArgoManifestYAML, "https://github.com/payments-org/platform-policies") {
		t.Fatalf("expected Argo AppProject sourceRepos to include inherited PolicyRepoURL:\n%s", syncResp.Synced[0].ArgoManifestYAML)
	}

	// Re-checking Rancher preview shows Linked=true
	if code := doReq(http.MethodGet, "/api/v1/rancher/clusters", adminTok, nil, &rancherPreview); code != http.StatusOK || !rancherPreview.Clusters[0].Linked {
		t.Fatalf("expected Rancher preview to flag synced cluster as linked=true, got %+v", rancherPreview.Clusters)
	}

	// --- Step 4: Verify Soft Multi-Tenant Isolation ---
	// Payments operator sees ONLY the 2 payments clusters (never retail-eks-01)
	var payVisibleClusters []domain.Cluster
	if code := doReq(http.MethodGet, "/api/v1/clusters", paymentsOpTok, nil, &payVisibleClusters); code != http.StatusOK || len(payVisibleClusters) != 2 {
		t.Fatalf("expected payments operator to see 2 clusters, got code=%d count=%d", code, len(payVisibleClusters))
	}
	// Payments operator is forbidden from reading or deleting retail cluster
	if code := doReq(http.MethodGet, "/api/v1/clusters/"+retailImport.Cluster.ID, paymentsOpTok, nil, nil); code != http.StatusForbidden {
		t.Fatalf("expected 403 when payments operator reads retail cluster, got %d", code)
	}
	if code := doReq(http.MethodGet, "/api/v1/clusters?tenant_id=retail", paymentsOpTok, nil, nil); code != http.StatusForbidden {
		t.Fatalf("expected 403 when payments operator queries ?tenant_id=retail, got %d", code)
	}
	// Global admin sees all 3 clusters and can filter via ?tenant_id=retail
	var adminAllClusters []domain.Cluster
	if code := doReq(http.MethodGet, "/api/v1/clusters", adminTok, nil, &adminAllClusters); code != http.StatusOK || len(adminAllClusters) != 3 {
		t.Fatalf("expected admin to see all 3 clusters, got code=%d count=%d", code, len(adminAllClusters))
	}
	var adminRetailClusters []domain.Cluster
	if code := doReq(http.MethodGet, "/api/v1/clusters?tenant_id=retail", adminTok, nil, &adminRetailClusters); code != http.StatusOK || len(adminRetailClusters) != 1 {
		t.Fatalf("expected admin ?tenant_id=retail to return 1 cluster, got code=%d count=%d", code, len(adminRetailClusters))
	}

	// --- Step 5: SPIFFE/SPIRE Agent Attestation & Cluster Scoping ---
	spiffeURI := "spiffe://opencube.enterprise/ns/opencube-system/sa/opencube-agent/cluster/" + payCls1.ID
	svidJWT := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{
		"sub": spiffeURI,
		"aud": []string{"opencube-hub"},
		"exp": time.Now().Add(5 * time.Minute).Unix(),
	})
	svidJWT.Header["kid"] = "spire-1"
	spiffeAgentTok, _ := svidJWT.SignedString(spireKey)

	var hbResp domain.AgentStatus
	if code := doReq(http.MethodPost, "/api/v1/agents/heartbeat", spiffeAgentTok, map[string]any{
		"status":      "healthy",
		"k8s_version": "v1.31.3+rke2r1",
		"node_count":  5,
	}, &hbResp); code != http.StatusOK || hbResp.SPIFFEID != spiffeURI {
		t.Fatalf("expected SPIFFE heartbeat to persist attested spiffe_id=%q, got code=%d hb=%+v", spiffeURI, code, hbResp)
	}

	// SPIFFE agent scoped to payCls1 MUST be blocked from sending heartbeat or signals for payCls2
	if code := doReq(http.MethodPost, "/api/v1/agents/heartbeat", spiffeAgentTok, map[string]any{
		"cluster_id": payCls2.ID,
		"status":     "healthy",
	}, nil); code != http.StatusForbidden {
		t.Fatalf("expected 403 when SPIFFE agent attempts cross-cluster heartbeat, got %d", code)
	}
	// SPIFFE agent MUST be blocked from human control-plane endpoints
	if code := doReq(http.MethodGet, "/api/v1/clusters", spiffeAgentTok, nil, nil); code != http.StatusForbidden {
		t.Fatalf("expected 403 when SPIFFE agent calls human endpoint, got %d", code)
	}

	// --- Step 6: Cloud Signal Adapters (Datadog & CloudWatch) ---
	var ddResp map[string]any
	if code := doReq(http.MethodPost, "/api/v1/signals/datadog", spiffeAgentTok, map[string]any{
		"alert_title":      "[Kubernetes] High CPU Saturation on ledger-worker",
		"alert_type":       "error",
		"alert_transition": "Triggered",
		"priority":         "P2",
		"tags":             []string{"kube_namespace:payments", "kube_deployment:ledger-worker"},
	}, &ddResp); code != http.StatusCreated || ddResp["ingested"] != float64(1) {
		t.Fatalf("expected Datadog webhook signal ingested, got code=%d resp=%+v", code, ddResp)
	}

	snsAlarmJSON, _ := json.Marshal(map[string]any{
		"AlarmName":      "eks-probe-unhealthy",
		"NewStateValue":  "ALARM",
		"NewStateReason": "Readiness probe unhealthy on retail-frontend",
		"Trigger": map[string]any{
			"MetricName": "pod_probe_unhealthy",
			"Dimensions": []map[string]string{
				{"Name": "Namespace", "Value": "storefront"},
				{"Name": "Deployment", "Value": "retail-frontend"},
			},
		},
	})
	var cwResp map[string]any
	if code := doReq(http.MethodPost, "/api/v1/signals/cloudwatch?cluster_id="+retailImport.Cluster.ID, retailOpTok, map[string]any{
		"Type":    "Notification",
		"Message": string(snsAlarmJSON),
	}, &cwResp); code != http.StatusCreated || cwResp["ingested"] != float64(1) {
		t.Fatalf("expected CloudWatch SNS signal ingested, got code=%d resp=%+v", code, cwResp)
	}

	// --- Step 7: Guarded Cross-Cluster Policies & Canary-First Coordinated Rollouts ---
	// 7a. Reject cross-cluster auto-git policy lacking V3 CrossCluster constraints
	if code := doReq(http.MethodPost, "/api/v1/policies", paymentsOpTok, map[string]any{
		"name":     "unsafe-cross-cluster-autogit",
		"scope":    "label-selector",
		"priority": 500,
		"effect":   "auto-git",
		"match":    map[string]any{"labels": map[string]string{"tier": "payments"}},
		"constraints": map[string]any{
			"allowlisted_runbooks":   []string{"rightsize-memory"},
			"require_signed_runbook": true,
			"min_confidence":         0.92,
		},
	}, nil); code != http.StatusBadRequest {
		t.Fatalf("expected 400 rejecting unguarded cross-cluster auto-git policy, got %d", code)
	}

	// 7b. Apply policy with MaxClusters=1 first to verify blast-radius gate blocks a 2-cluster rollout
	var capOnePol domain.GuardrailPolicy
	if code := doReq(http.MethodPost, "/api/v1/policies", paymentsOpTok, map[string]any{
		"name":     "payments-fleet-cap-1",
		"scope":    "label-selector",
		"priority": 600,
		"effect":   "propose",
		"match":    map[string]any{"labels": map[string]string{"tier": "payments"}},
		"constraints": map[string]any{
			"cross_cluster": map[string]any{
				"enabled":                   true,
				"max_clusters":              1,
				"canary_first":              true,
				"required_quorum_reviewers": 2,
			},
		},
	}, &capOnePol); code != http.StatusCreated {
		t.Fatalf("create cap-1 cross-cluster policy failed with %d", code)
	}

	if code := doReq(http.MethodPost, "/api/v1/proposals/cross-cluster", paymentsOpTok, map[string]any{
		"label_selector": map[string]string{"tier": "payments"},
		"signal_type":    "OOMKilled",
		"severity":       "high",
		"namespace":      "payments",
		"resource_name":  "checkout-api",
	}, nil); code != http.StatusForbidden {
		t.Fatalf("expected 403 when coordinated rollout (2 clusters) exceeds max_clusters=1, got %d", code)
	}

	// 7c. Update policy to guarded CanaryFirst cross-cluster auto-git with MaxClusters=3 & Quorum=2
	if code := doReq(http.MethodPost, "/api/v1/policies", paymentsOpTok, map[string]any{
		"id":       capOnePol.ID,
		"name":     "payments-fleet-cap-1",
		"scope":    "label-selector",
		"priority": 600,
		"effect":   "auto-git",
		"match":    map[string]any{"labels": map[string]string{"tier": "payments"}},
		"constraints": map[string]any{
			"allowlisted_runbooks":   []string{"rightsize-memory"},
			"require_signed_runbook": true,
			"min_confidence":         0.90,
			"cross_cluster": map[string]any{
				"enabled":                      true,
				"max_clusters":                 3,
				"canary_first":                 true,
				"allow_cross_cluster_auto_git": true,
				"required_quorum_reviewers":    2,
			},
		},
	}, nil); code != http.StatusCreated {
		t.Fatalf("update to guarded canary-first cross-cluster auto-git policy failed with %d", code)
	}

	var coordResp hub.CrossClusterProposalResponse
	if code := doReq(http.MethodPost, "/api/v1/proposals/cross-cluster", paymentsOpTok, map[string]any{
		"label_selector": map[string]string{"tier": "payments"},
		"signal_type":    "OOMKilled",
		"severity":       "high",
		"namespace":      "payments",
		"resource_name":  "checkout-api",
	}, &coordResp); code != http.StatusCreated || coordResp.AffectedClusters != 2 || len(coordResp.Proposals) != 2 {
		t.Fatalf("expected 201 with 2 coordinated proposals, got code=%d resp=%+v", code, coordResp)
	}

	canaryProp := coordResp.Proposals[0]
	followerProp := coordResp.Proposals[1]
	if !canaryProp.IsCanary || canaryProp.CoordinationID == "" || canaryProp.CoordinationID != followerProp.CoordinationID {
		t.Fatalf("expected matching coordination_id and first proposal marked is_canary=true: canary=%+v follower=%+v", canaryProp, followerProp)
	}
	if canaryProp.Effect != domain.PolicyEffectAutoGit || canaryProp.Status != domain.ProposalStatusSynced {
		t.Fatalf("expected canary cluster proposal to auto-merge and sync via Argo CD, got %+v", canaryProp)
	}
	if followerProp.IsCanary || followerProp.Effect != domain.PolicyEffectPropose || followerProp.Status != domain.ProposalStatusProposed || followerProp.RequiredReviewers < 2 {
		t.Fatalf("expected follower cluster proposal to remain staged in 'proposed' state with >=2 quorum reviewers, got %+v", followerProp)
	}

	// Verify audit trail records both cluster.rancher_linked and proposal.cross_cluster_coordinated
	var audits []domain.AuditEvent
	if code := doReq(http.MethodGet, "/api/v1/audit-events", paymentsOpTok, nil, &audits); code != http.StatusOK {
		t.Fatalf("list audit events failed with %d", code)
	}
	var sawRancherLinked, sawCrossClusterCoordinated bool
	for _, ev := range audits {
		if ev.TenantID != "payments" {
			t.Fatalf("payments operator received leaked audit event from tenant %q: %+v", ev.TenantID, ev)
		}
		if ev.EventType == "cluster.rancher_linked" {
			sawRancherLinked = true
		}
		if ev.EventType == "proposal.cross_cluster_coordinated" {
			sawCrossClusterCoordinated = true
		}
	}
	if !sawRancherLinked || !sawCrossClusterCoordinated {
		t.Fatalf("expected both cluster.rancher_linked and proposal.cross_cluster_coordinated in audit trail, got sawRancher=%v sawCoord=%v", sawRancherLinked, sawCrossClusterCoordinated)
	}

	// --- Step 8: V3 Security & Cross-Tenant Isolation Negative Tests ---
	// 8a. C1 — Fake-id + colliding-name cross-tenant policy overwrite MUST return 403 and leave retail policy intact
	var retailPol domain.GuardrailPolicy
	if code := doReq(http.MethodPost, "/api/v1/policies", retailOpTok, map[string]any{
		"name":        "retail-protected-policy",
		"scope":       "cluster",
		"cluster_id":  retailImport.Cluster.ID,
		"priority":    300,
		"effect":      "propose",
		"description": "original retail policy",
	}, &retailPol); code != http.StatusCreated {
		t.Fatalf("create retail policy failed: %d", code)
	}
	if code := doReq(http.MethodPost, "/api/v1/policies", paymentsOpTok, map[string]any{
		"id":          "pol-fake-nonexistent-id",
		"name":        "retail-protected-policy",
		"scope":       "cluster",
		"cluster_id":  payCls1.ID,
		"priority":    999,
		"effect":      "deny",
		"description": "hijacked by payments",
	}, nil); code != http.StatusForbidden {
		t.Fatalf("expected 403 on cross-tenant fake-id + colliding-name policy overwrite, got %d", code)
	}
	var verifiedRetailPol domain.GuardrailPolicy
	if code := doReq(http.MethodGet, "/api/v1/policies/"+retailPol.ID, retailOpTok, nil, &verifiedRetailPol); code != http.StatusOK || verifiedRetailPol.TenantID != "retail" || verifiedRetailPol.Description != "original retail policy" {
		t.Fatalf("retail policy was modified or reassigned after rejected hijack: code=%d pol=%+v", code, verifiedRetailPol)
	}

	// 8b. C3 — Non-admin default-tenant operator CANNOT create or delete platform-global policies in 'default' tenant
	defaultOpTok, err := authn.IssueUserTokenWithTenant("def-op", "def-op@corp.example", "Default Op", auth.RoleOperator, domain.DefaultTenantID, time.Hour)
	if err != nil {
		t.Fatalf("mint default-op token: %v", err)
	}
	if code := doReq(http.MethodPost, "/api/v1/policies", defaultOpTok, map[string]any{
		"name":     "default-op-global-escalation",
		"scope":    "global",
		"priority": 900,
		"effect":   "propose",
	}, nil); code != http.StatusForbidden {
		t.Fatalf("expected 403 when non-admin default-tenant operator creates global policy, got %d", code)
	}
	var adminGlobalPol domain.GuardrailPolicy
	if code := doReq(http.MethodPost, "/api/v1/policies", adminTok, map[string]any{
		"name":     "platform-admin-global-policy",
		"scope":    "global",
		"priority": 150,
		"effect":   "propose",
	}, &adminGlobalPol); code != http.StatusCreated {
		t.Fatalf("expected admin to create platform-global policy, got %d", code)
	}
	if code := doReq(http.MethodDelete, "/api/v1/policies/"+adminGlobalPol.ID, defaultOpTok, nil, nil); code != http.StatusForbidden {
		t.Fatalf("expected 403 when non-admin default-tenant operator deletes platform-global policy, got %d", code)
	}

	// 8c. H1 — policy_repo_url org boundary violation rejected with 403
	if code := doReq(http.MethodPost, "/api/v1/clusters", paymentsOpTok, map[string]any{
		"name":            "pay-bad-policy-repo",
		"distribution":    "eks",
		"environment":     "production",
		"git_provider":    "local",
		"git_topology":    "hub-of-hubs",
		"repo_url":        "https://github.com/payments-org/pay-bad-policy-repo",
		"policy_repo_url": "https://github.com/rogue-org/evil-policies",
		"argo_mode":       "byo",
	}, nil); code != http.StatusForbidden {
		t.Fatalf("expected 403 when policy_repo_url violates tenant allowed_git_orgs, got %d", code)
	}

	// 8d. H3 — CloudWatch SNS embedded Message cluster conflict & top-level Labels conflict rejected
	conflictSNS, _ := json.Marshal(map[string]any{
		"AlarmName":      "eks-conflict-alarm",
		"NewStateValue":  "ALARM",
		"NewStateReason": "Pod OOMKilled",
		"Trigger": map[string]any{
			"MetricName": "pod_memory_oom",
			"Dimensions": []map[string]string{
				{"Name": "ClusterName", "Value": payCls2.ID}, // conflicts with payCls1 target!
				{"Name": "Namespace", "Value": "payments"},
				{"Name": "Deployment", "Value": "ledger-worker"},
			},
		},
	})
	if code := doReq(http.MethodPost, "/api/v1/signals/cloudwatch?cluster_id="+payCls1.ID, paymentsOpTok, map[string]any{
		"Type":    "Notification",
		"Message": string(conflictSNS),
	}, nil); code != http.StatusBadRequest {
		t.Fatalf("expected 400 when CloudWatch SNS Message ClusterName conflicts with query cluster_id, got %d", code)
	}
	if code := doReq(http.MethodPost, "/api/v1/signals/cloudwatch", spiffeAgentTok, map[string]any{
		"Type":    "Notification",
		"Message": string(conflictSNS),
	}, nil); code != http.StatusForbidden {
		t.Fatalf("expected 403 when SPIFFE agent sends conflicting CloudWatch SNS Message cluster, got %d", code)
	}
	if code := doReq(http.MethodPost, "/api/v1/signals/cloudwatch?cluster_id="+payCls1.ID, paymentsOpTok, map[string]any{
		"AlarmName":      "top-level-label-conflict",
		"NewStateValue":  "ALARM",
		"NewStateReason": "OOM",
		"Labels": map[string]string{
			"cluster_id": payCls2.ID,
			"Namespace":  "payments",
			"Deployment": "ledger-worker",
		},
	}, nil); code != http.StatusBadRequest {
		t.Fatalf("expected 400 when CloudWatch top-level Labels.cluster_id conflicts with query cluster_id, got %d", code)
	}

	// 8e. Datadog batch limit > 50 rejected with 400
	tooManyEvents := make([]map[string]any, 51)
	for i := range tooManyEvents {
		tooManyEvents[i] = map[string]any{
			"alert_title":      "CPU High",
			"alert_transition": "Triggered",
			"tags":             []string{"kube_namespace:payments", "kube_deployment:ledger-worker"},
		}
	}
	if code := doReq(http.MethodPost, "/api/v1/signals/datadog?cluster_id="+payCls1.ID, paymentsOpTok, map[string]any{
		"events": tooManyEvents,
	}, nil); code != http.StatusBadRequest {
		t.Fatalf("expected 400 when Datadog batch size exceeds 50 events, got %d", code)
	}

	// 8f. H7 — Server-side cross-cluster canary gate enforcement on follower approval
	// Trigger a propose-only cross-cluster rollout (HighSaturation is NOT in allowlisted_runbooks, so canary stays 'proposed')
	var gatedCoord hub.CrossClusterProposalResponse
	if code := doReq(http.MethodPost, "/api/v1/proposals/cross-cluster", paymentsOpTok, map[string]any{
		"label_selector": map[string]string{"tier": "payments"},
		"signal_type":    "HighSaturation",
		"severity":       "high",
		"namespace":      "payments",
		"resource_name":  "settlement-svc",
	}, &gatedCoord); code != http.StatusCreated || len(gatedCoord.Proposals) != 2 {
		t.Fatalf("expected 201 for propose-only cross-cluster rollout, got code=%d resp=%+v", code, gatedCoord)
	}
	gatedCanary := gatedCoord.Proposals[0]
	gatedFollower := gatedCoord.Proposals[1]
	if gatedCanary.Status != domain.ProposalStatusProposed || gatedFollower.Status != domain.ProposalStatusProposed {
		t.Fatalf("expected both canary and follower to start in proposed state: canary=%s follower=%s", gatedCanary.Status, gatedFollower.Status)
	}

	// Attempting to approve the follower BEFORE the canary is synced MUST fail with 409 Conflict!
	if code := doReq(http.MethodPost, "/api/v1/proposals/"+gatedFollower.ID+"/approve", paymentsOpTok, nil, nil); code != http.StatusConflict {
		t.Fatalf("expected 409 Conflict from canary gate when approving follower before canary sync, got %d", code)
	}

	// Approve canary (needs 2 quorum reviewers since cross-cluster quorum=2)
	paymentsOp2Tok, _ := authn.IssueUserTokenWithTenant("pay-op-2", "pay-op-2@corp.example", "Payments Op 2", auth.RoleOperator, "payments", time.Hour)
	if code := doReq(http.MethodPost, "/api/v1/proposals/"+gatedCanary.ID+"/approve", paymentsOpTok, nil, nil); code != http.StatusOK {
		t.Fatalf("canary approval 1 failed: %d", code)
	}
	var syncedCanary domain.Proposal
	if code := doReq(http.MethodPost, "/api/v1/proposals/"+gatedCanary.ID+"/approve", paymentsOp2Tok, nil, &syncedCanary); code != http.StatusOK || syncedCanary.Status != domain.ProposalStatusSynced {
		t.Fatalf("canary approval 2 should merge & sync canary, got code=%d status=%s", code, syncedCanary.Status)
	}

	// Now that canary is 'synced', approving follower MUST succeed!
	if code := doReq(http.MethodPost, "/api/v1/proposals/"+gatedFollower.ID+"/approve", paymentsOpTok, nil, nil); code != http.StatusOK {
		t.Fatalf("expected follower approval 1 to succeed after canary synced, got %d", code)
	}
	var syncedFollower domain.Proposal
	if code := doReq(http.MethodPost, "/api/v1/proposals/"+gatedFollower.ID+"/approve", paymentsOp2Tok, nil, &syncedFollower); code != http.StatusOK || syncedFollower.Status != domain.ProposalStatusSynced {
		t.Fatalf("expected follower approval 2 to merge & sync after canary synced, got code=%d status=%s", code, syncedFollower.Status)
	}

	// 8g. L3 — Dev login with nonexistent tenant_id rejected with 404
	if code := doReq(http.MethodPost, "/api/v1/auth/login", "", map[string]any{
		"email":     "ghost@corp.example",
		"role":      "operator",
		"tenant_id": "does-not-exist",
	}, nil); code != http.StatusNotFound {
		t.Fatalf("expected 404 when logging in to nonexistent tenant_id, got %d", code)
	}

	// 8h. M5 — RenderLeastPrivilegeAgentManifest honors custom air-gap agent image
	customManifest := hub.RenderLeastPrivilegeAgentManifest(payCls1, "https://hub.airgap.internal", "tok", "registry.airgap.internal/opencube/opencube-agent:v0.3.0")
	if !strings.Contains(customManifest, "registry.airgap.internal/opencube/opencube-agent:v0.3.0") {
		t.Fatalf("expected custom agent image in rendered manifest:\n%s", customManifest)
	}
}
