package hub_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/bugosvi/Opencube/internal/argocd"
	"github.com/bugosvi/Opencube/internal/auth"
	"github.com/bugosvi/Opencube/internal/domain"
	"github.com/bugosvi/Opencube/internal/gitbridge"
	"github.com/bugosvi/Opencube/internal/guardrails"
	"github.com/bugosvi/Opencube/internal/hub"
	"github.com/bugosvi/Opencube/internal/llm"
	"github.com/bugosvi/Opencube/internal/rules"
	"github.com/bugosvi/Opencube/internal/sidecar"
	"github.com/bugosvi/Opencube/internal/store"
)

func TestOpenCubeV2AutonomyIntelligenceSidecarsAndCAPI(t *testing.T) {
	tmp := t.TempDir()

	st, err := store.NewSQLiteStore(filepath.Join(tmp, "hub-v2.db"))
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	defer st.Close()

	authn, err := auth.NewAuthenticator(auth.Config{
		SigningSecret: []byte("v2-signing-secret-0123456789abcd"),
		EnableDevOIDC: true,
	})
	if err != nil {
		t.Fatalf("NewAuthenticator: %v", err)
	}

	// Mock live BYO Argo CD server
	argoSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": map[string]any{
				"sync":   map[string]any{"status": "Synced", "revision": "v2-autogit-rev-777"},
				"health": map[string]any{"status": "Healthy"},
			},
		})
	}))
	defer argoSrv.Close()

	// Mock Hub-scoped BYO OpenAI-compatible LLM server
	var llmCalls atomic.Int32
	llmSecret := "sk-hub-only-super-secret-llm-key"
	llmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		llmCalls.Add(1)
		if r.Header.Get("Authorization") != "Bearer "+llmSecret {
			http.Error(w, "unauthorized llm key", http.StatusUnauthorized)
			return
		}
		rawReq, _ := io.ReadAll(r.Body)
		reqText := string(rawReq)

		// High-confidence (0.94) RCA for deterministic OOMKilled on checkout-api -> allows auto-git!
		if strings.Contains(reqText, "OOMKilled") || strings.Contains(reqText, "checkout-api") {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"model": "gpt-4o-sre",
				"choices": []map[string]any{
					{
						"message": map[string]string{
							"role":    "assistant",
							"content": `{"root_cause":"Memory cgroup exhaustion in checkout-api container","confidence":0.94,"recommended_action":"rightsize-memory","summary":"Confirmed OOMKilled with 0.94 confidence; safe for allowlisted rightsize-memory auto-git."}`,
						},
					},
				},
			})
			return
		}

		// Moderate-confidence (0.72) RCA for unmatched OTel anomaly on ledger-api -> triggers Guardrail downgrade to 'propose'!
		_ = json.NewEncoder(w).Encode(map[string]any{
			"model": "gpt-4o-sre",
			"choices": []map[string]any{
				{
					"message": map[string]string{
						"role":    "assistant",
						"content": `{"root_cause":"Upstream DB connection pool saturation under burst traffic","confidence":0.72,"recommended_action":"scale-replicas","summary":"Scale replicas via Git PR, but require human review due to 0.72 confidence."}`,
					},
				},
			},
		})
	}))
	defer llmSrv.Close()

	inv, err := llm.NewInvestigator(llm.Config{
		Endpoint:   llmSrv.URL + "/v1/chat/completions",
		APIKey:     llmSecret,
		Model:      "gpt-4o-sre",
		HTTPClient: llmSrv.Client(),
	})
	if err != nil {
		t.Fatalf("NewInvestigator: %v", err)
	}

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
		Investigator: inv,
	})
	ts := httptest.NewServer(hubSrv.Handler())
	defer ts.Close()

	adminTok, _ := authn.IssueUserToken("admin@opencube.io", "admin@opencube.io", "Admin", auth.RoleAdmin, 0)
	opTok, _ := authn.IssueUserToken("sre@opencube.io", "sre@opencube.io", "SRE", auth.RoleOperator, 0)
	viewerTok, _ := authn.IssueUserToken("viewer@opencube.io", "viewer@opencube.io", "Viewer", auth.RoleViewer, 0)

	// -------------------------------------------------------------------------
	// 1. CAPI Provisioning with Default Hardened RKE2 ClusterClass
	// -------------------------------------------------------------------------
	doReq(t, ts.URL, viewerTok, http.MethodPost, "/api/v1/clusters/provision", map[string]any{
		"name":           "rke2-forbidden",
		"infra_provider": "docker",
	}, http.StatusForbidden, nil)

	var provisioned hub.ProvisionClusterResponse
	doReq(t, ts.URL, adminTok, http.MethodPost, "/api/v1/clusters/provision", map[string]any{
		"name":                "rke2-prod-eu",
		"environment":         "production",
		"infra_provider":      "docker",
		"kubernetes_version":  "v1.31.4+rke2r1",
		"control_plane_nodes": 3,
		"worker_nodes":        3,
		"git_provider":        "local",
		"git_topology":        "repo-per-cluster",
		"argo_mode":           "byo",
		"argo_server_url":     argoSrv.URL,
		"monitoring_url":      "https://grafana.acme.io/d/rke2",
	}, http.StatusCreated, &provisioned)

	if provisioned.Cluster.OnboardingPath != "capi" || provisioned.Cluster.Distribution != "rke2" {
		t.Fatalf("expected CAPI RKE2 cluster, got %+v", provisioned.Cluster)
	}
	if !strings.Contains(provisioned.CAPIManifestYAML, "rke2-hardened-default") || !strings.Contains(provisioned.CAPIManifestYAML, "RKE2ConfigTemplate") {
		t.Fatalf("expected CAPI RKE2 ClusterClass & RKE2ConfigTemplate YAML, got:\n%s", provisioned.CAPIManifestYAML)
	}
	if strings.Contains(provisioned.CAPIManifestYAML, "kind: MachineDeployment") {
		t.Fatalf("must NOT emit conflicting standalone MachineDeployment alongside Cluster.spec.topology.workers")
	}
	// Security invariant: Agent manifest MUST NEVER contain LLM credentials or Git secrets!
	if strings.Contains(provisioned.AgentManifestYAML, llmSecret) {
		t.Fatalf("CRITICAL: LLM secret leaked into Cluster Agent manifest!")
	}

	var capiManifestRes struct {
		Manifest string `json:"manifest"`
	}
	doReq(t, ts.URL, viewerTok, http.MethodGet, "/api/v1/clusters/"+provisioned.Cluster.ID+"/capi-manifest", nil, http.StatusOK, &capiManifestRes)
	if !strings.Contains(capiManifestRes.Manifest, "RKE2ControlPlaneTemplate") {
		t.Fatalf("expected RKE2ControlPlaneTemplate in capi-manifest endpoint")
	}

	// Provision a second cluster to verify cross-cluster agent token isolation on V2 endpoints
	var secondCluster hub.ImportClusterResponse
	doReq(t, ts.URL, adminTok, http.MethodPost, "/api/v1/clusters", map[string]any{
		"name":         "eks-other",
		"distribution": "eks",
		"git_provider": "local",
	}, http.StatusCreated, &secondCluster)

	// -------------------------------------------------------------------------
	// 2. Opt-In Workload Sidecars + Mutating Webhook + Actor Chain Observations
	// -------------------------------------------------------------------------
	// Unannotated pod before sidecar binding -> webhook performs ZERO mutation
	unoptedPodRaw, _ := json.Marshal(map[string]any{
		"metadata": map[string]any{
			"name":      "checkout-api-pod-1",
			"namespace": "payments",
			"labels":    map[string]string{"app": "checkout-api"},
		},
		"spec": map[string]any{
			"containers": []any{map[string]any{"name": "checkout-api", "image": "ghcr.io/acme/checkout-api:v1"}},
		},
	})
	var whNoOpt sidecar.AdmissionReviewResponse
	doReq(t, ts.URL, opTok, http.MethodPost, "/api/v1/sidecars/webhook/mutate?cluster_id="+provisioned.Cluster.ID, map[string]any{
		"apiVersion": "admission.k8s.io/v1",
		"kind":       "AdmissionReview",
		"request": map[string]any{
			"uid":       "uid-no-opt",
			"namespace": "payments",
			"object":    json.RawMessage(unoptedPodRaw),
		},
	}, http.StatusOK, &whNoOpt)
	if whNoOpt.Response.Patch != "" {
		t.Fatalf("expected zero JSONPatch before opt-in sidecar is enabled, got %+v", whNoOpt)
	}

	// Enable opt-in sidecar for payments/checkout-api
	var scBinding domain.SidecarBinding
	doReq(t, ts.URL, opTok, http.MethodPost, "/api/v1/sidecars", map[string]any{
		"cluster_id":     provisioned.Cluster.ID,
		"namespace":      "payments",
		"workload_kind":  "Deployment",
		"workload_name":  "checkout-api",
		"metrics_port":   9090,
		"log_tail_lines": 250,
	}, http.StatusCreated, &scBinding)
	if !scBinding.Enabled || scBinding.ID == "" {
		t.Fatalf("expected enabled sidecar binding, got %+v", scBinding)
	}

	// Webhook now mutates matching payments/checkout-api pod cleanly (still zero Git/LLM secrets)
	var whOptIn sidecar.AdmissionReviewResponse
	doReq(t, ts.URL, opTok, http.MethodPost, "/api/v1/sidecars/webhook/mutate?cluster_id="+provisioned.Cluster.ID, map[string]any{
		"apiVersion": "admission.k8s.io/v1",
		"kind":       "AdmissionReview",
		"request": map[string]any{
			"uid":       "uid-opt-in",
			"namespace": "payments",
			"object":    json.RawMessage(unoptedPodRaw),
		},
	}, http.StatusOK, &whOptIn)
	if !whOptIn.Response.Allowed || whOptIn.Response.Patch == "" {
		t.Fatalf("expected JSONPatch for opted-in workload, got %+v", whOptIn)
	}

	// Cross-cluster agent token MUST be rejected when forwarding sidecar observations for provisioned.Cluster.ID
	doReq(t, ts.URL, secondCluster.AgentToken, http.MethodPost, "/api/v1/sidecars/observations", map[string]any{
		"cluster_id":    provisioned.Cluster.ID,
		"namespace":     "payments",
		"workload_name": "checkout-api",
		"anomaly_hint":  "ProbeUnhealthy",
	}, http.StatusForbidden, nil)

	// Scoped cluster agent forwards sidecar observation for bound checkout-api -> creates Proposal under default 'propose' guardrail with honest actor_id chain!
	var obsResp hub.SignalProcessResult
	doReq(t, ts.URL, provisioned.AgentToken, http.MethodPost, "/api/v1/sidecars/observations", map[string]any{
		"cluster_id":    provisioned.Cluster.ID,
		"namespace":     "payments",
		"workload_kind": "Deployment",
		"workload_name": "checkout-api",
		"anomaly_hint":  "ProbeUnhealthy",
		"severity":      "medium",
		"message":       "Sidecar observed HTTP 500 on /healthz for 3 consecutive probes",
	}, http.StatusCreated, &obsResp)
	if obsResp.Signal == nil || !strings.HasPrefix(obsResp.Signal.ActorID, "sidecar:payments/checkout-api->agent:") || !strings.HasSuffix(obsResp.Signal.ActorID, "->hub") {
		t.Fatalf("expected honest actor_id chain 'sidecar:payments/checkout-api->agent:...->hub', got %+v", obsResp.Signal)
	}
	if obsResp.Proposal == nil || obsResp.Proposal.Status != domain.ProposalStatusProposed || obsResp.Proposal.ActorID != obsResp.Signal.ActorID {
		t.Fatalf("expected sidecar observation to open 'proposed' PR preserving actor chain, got %+v", obsResp.Proposal)
	}

	// Verify GET /api/v1/sidecars resolves cluster name as well as cluster ID
	var scByName []domain.SidecarBinding
	doReq(t, ts.URL, viewerTok, http.MethodGet, "/api/v1/sidecars?cluster_id="+provisioned.Cluster.Name, nil, http.StatusOK, &scByName)
	if len(scByName) != 1 || scByName[0].ID != scBinding.ID {
		t.Fatalf("expected cluster name filter on /api/v1/sidecars to resolve %s, got %+v", provisioned.Cluster.Name, scByName)
	}

	// Disable sidecar and verify it lists as disabled
	doReq(t, ts.URL, opTok, http.MethodDelete, "/api/v1/sidecars/"+scBinding.ID, nil, http.StatusOK, nil)
	var scList []domain.SidecarBinding
	doReq(t, ts.URL, viewerTok, http.MethodGet, "/api/v1/sidecars?cluster_id="+provisioned.Cluster.ID, nil, http.StatusOK, &scList)
	if len(scList) != 1 || scList[0].Enabled {
		t.Fatalf("expected 1 disabled sidecar binding after DELETE, got %+v", scList)
	}

	// -------------------------------------------------------------------------
	// 3. V2 Guardrails `auto-git` Safety Boundary + Allowlisted Autonomous Merge
	// -------------------------------------------------------------------------
	// Cross-cluster global auto-git MUST be rejected (Spec §14.2 — deferred to V3)
	doReq(t, ts.URL, adminTok, http.MethodPost, "/api/v1/policies", map[string]any{
		"name":   "forbidden-global-autogit",
		"scope":  "global",
		"effect": "auto-git",
		"constraints": map[string]any{
			"allowlisted_runbooks": []string{"rightsize-memory"},
		},
	}, http.StatusBadRequest, nil)

	// Namespace-scoped auto-git with explicit allowlisted_runbooks & min_confidence=0.85 succeeds
	var autoPol domain.GuardrailPolicy
	doReq(t, ts.URL, adminTok, http.MethodPost, "/api/v1/policies", map[string]any{
		"name":       "payments-allowlisted-autogit",
		"scope":      "namespace",
		"cluster_id": provisioned.Cluster.ID,
		"namespace":  "payments",
		"priority":   400,
		"effect":     "auto-git",
		"constraints": map[string]any{
			"max_replica_delta":      3,
			"max_namespaces":         1,
			"allowlisted_runbooks":   []string{"rightsize-memory", "scale-replicas"},
			"min_confidence":         0.85,
			"require_signed_runbook": false,
		},
	}, http.StatusCreated, &autoPol)

	// -------------------------------------------------------------------------
	// 4. Alertmanager Signal Adapter -> High Confidence (>= 0.85) -> Auto-Git Merge & Argo Sync!
	// -------------------------------------------------------------------------
	// Viewer and wrong-cluster Agent MUST be forbidden on Alertmanager webhook
	doReq(t, ts.URL, viewerTok, http.MethodPost, "/api/v1/signals/alertmanager?cluster_id="+provisioned.Cluster.ID, map[string]any{}, http.StatusForbidden, nil)
	doReq(t, ts.URL, secondCluster.AgentToken, http.MethodPost, "/api/v1/signals/alertmanager?cluster_id="+provisioned.Cluster.ID, map[string]any{}, http.StatusForbidden, nil)

	var amResp struct {
		Ingested int                      `json:"ingested"`
		Results  []map[string]interface{} `json:"results"`
	}
	doReq(t, ts.URL, provisioned.AgentToken, http.MethodPost, "/api/v1/signals/alertmanager?cluster_id="+provisioned.Cluster.ID, map[string]any{
		"status": "firing",
		"alerts": []map[string]any{
			{
				"status": "firing",
				"labels": map[string]string{
					"alertname":  "KubeContainerOOMKilled",
					"namespace":  "payments",
					"deployment": "checkout-api",
					"severity":   "high",
				},
				"annotations": map[string]string{
					"summary": "Container checkout-api OOMKilled (exit code 137)",
				},
			},
		},
	}, http.StatusCreated, &amResp)
	if amResp.Ingested != 1 {
		t.Fatalf("expected 1 ingested Alertmanager alert, got %+v", amResp)
	}

	// Inspect proposals: checkout-api OOMKilled matched allowlisted 'rightsize-memory' with high confidence >= 0.85 -> auto-merged & Argo Synced!
	var allProps []domain.Proposal
	doReq(t, ts.URL, adminTok, http.MethodGet, "/api/v1/proposals?cluster_id="+provisioned.Cluster.ID, nil, http.StatusOK, &allProps)
	var autoMergedProp *domain.Proposal
	for i := range allProps {
		if allProps[i].ResourceName == "checkout-api" && allProps[i].Action == "rightsize-memory" {
			autoMergedProp = &allProps[i]
		}
	}
	if autoMergedProp == nil {
		t.Fatalf("expected auto-git proposal for checkout-api, got %+v", allProps)
	}
	if autoMergedProp.Effect != domain.PolicyEffectAutoGit || autoMergedProp.Status != domain.ProposalStatusSynced {
		t.Fatalf("expected checkout-api proposal to be auto-git merged and Argo 'synced', got %+v", autoMergedProp)
	}
	if !strings.HasPrefix(autoMergedProp.ApprovedBy, "guardrails:auto-git:"+autoPol.ID) {
		t.Fatalf("expected ApprovedBy='guardrails:auto-git:%s', got %q", autoPol.ID, autoMergedProp.ApprovedBy)
	}

	// -------------------------------------------------------------------------
	// 5. OpenTelemetry Signal Adapter + Hybrid BYO LLM RCA + Low-Confidence Downgrade to 'propose'
	// -------------------------------------------------------------------------
	doReq(t, ts.URL, viewerTok, http.MethodPost, "/api/v1/signals/otel", map[string]any{"cluster_id": provisioned.Cluster.ID}, http.StatusForbidden, nil)
	doReq(t, ts.URL, secondCluster.AgentToken, http.MethodPost, "/api/v1/signals/otel", map[string]any{"cluster_id": provisioned.Cluster.ID}, http.StatusForbidden, nil)

	var otelResp struct {
		Ingested int `json:"ingested"`
	}
	doReq(t, ts.URL, provisioned.AgentToken, http.MethodPost, "/api/v1/signals/otel", map[string]any{
		"cluster_id": provisioned.Cluster.ID,
		"resource_attributes": map[string]string{
			"k8s.namespace.name":  "payments",
			"k8s.deployment.name": "ledger-api",
		},
		"records": []map[string]any{
			{
				"name":          "db.pool.exhausted",
				"severity_text": "ERROR",
				"body":          "Upstream Postgres pool exhausted on ledger-api",
			},
		},
	}, http.StatusCreated, &otelResp)
	if otelResp.Ingested != 1 || llmCalls.Load() == 0 {
		t.Fatalf("expected OTel anomaly to invoke Hub-scoped BYO LLM investigator, got ingested=%d llmCalls=%d", otelResp.Ingested, llmCalls.Load())
	}

	// Because LLM returned confidence=0.72 (< min_confidence=0.85), Guardrails MUST downgrade 'scale-replicas' from auto-git to 'propose'!
	doReq(t, ts.URL, adminTok, http.MethodGet, "/api/v1/proposals?cluster_id="+provisioned.Cluster.ID, nil, http.StatusOK, &allProps)
	var downgradedProp *domain.Proposal
	for i := range allProps {
		if allProps[i].ResourceName == "ledger-api" {
			downgradedProp = &allProps[i]
		}
	}
	if downgradedProp == nil {
		t.Fatalf("expected LLM-assisted proposal for ledger-api, got %+v", allProps)
	}
	if downgradedProp.Effect != domain.PolicyEffectPropose || downgradedProp.Status != domain.ProposalStatusProposed {
		t.Fatalf("expected 0.72 LLM confidence to downgrade auto-git to 'propose', got %+v", downgradedProp)
	}
	if downgradedProp.Confidence != 0.72 || downgradedProp.RCASummary == "" {
		t.Fatalf("expected proposal confidence=0.72 and RCA summary persisted, got %+v", downgradedProp)
	}

	// Verify explicit operator on-demand RCA endpoint: POST /api/v1/incidents/{id}/investigate
	doReq(t, ts.URL, viewerTok, http.MethodPost, "/api/v1/incidents/"+downgradedProp.IncidentID+"/investigate", map[string]any{}, http.StatusForbidden, nil)
	var investigatedInc domain.Incident
	doReq(t, ts.URL, opTok, http.MethodPost, "/api/v1/incidents/"+downgradedProp.IncidentID+"/investigate", map[string]any{}, http.StatusOK, &investigatedInc)
	if investigatedInc.RCA == nil || investigatedInc.RCA.Provider != llm.ProviderOpenAICompat {
		t.Fatalf("expected persisted BYO LLM RCA on incident, got %+v", investigatedInc)
	}

	// -------------------------------------------------------------------------
	// 6. Verify Immutable Audit Chain Records All V2 Events
	// -------------------------------------------------------------------------
	var audits []domain.AuditEvent
	doReq(t, ts.URL, adminTok, http.MethodGet, "/api/v1/audit-events?cluster_id="+provisioned.Cluster.ID, nil, http.StatusOK, &audits)

	wantAuditTypes := map[string]bool{
		"cluster.capi_provisioned":      false,
		"sidecar.enabled":               false,
		"sidecar.observation_forwarded": false,
		"sidecar.disabled":              false,
		"proposal.auto_git_applied":     false,
		"incident.investigated":         false,
	}
	for _, ev := range audits {
		if _, ok := wantAuditTypes[ev.EventType]; ok {
			wantAuditTypes[ev.EventType] = true
		}
	}
	for evType, found := range wantAuditTypes {
		if !found {
			t.Fatalf("missing expected V2 immutable audit event %q in audit trail", evType)
		}
	}
}

func TestV2HardeningAutoGitFallbackCooldownLLMDisagreementAndWebhooks(t *testing.T) {
	tmp := t.TempDir()
	st, err := store.NewSQLiteStore(filepath.Join(tmp, "hub-hardening.db"))
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	defer st.Close()

	authn, err := auth.NewAuthenticator(auth.Config{
		SigningSecret: []byte("v2-hardening-secret-0123456789abcd"),
		EnableDevOIDC: true,
	})
	if err != nil {
		t.Fatalf("NewAuthenticator: %v", err)
	}

	// Mock GitHub API where first PR merge FAILS (simulating transient branch protection / merge conflict),
	// and subsequent human-approved PR merge SUCCEEDS.
	var failFirstMerge atomic.Bool
	failFirstMerge.Store(true)
	var prCounter atomic.Int32
	ghSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/git/ref/heads/"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"object": map[string]string{"sha": "base-sha-0001"},
			})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/git/refs"):
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"ref": "refs/heads/opencube/pr"})
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/contents/"):
			http.NotFound(w, r)
		case r.Method == http.MethodPut && strings.Contains(r.URL.Path, "/contents/"):
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"commit": map[string]string{"sha": "commit-sha-0002"},
			})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/pulls"):
			num := prCounter.Add(1)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"number":   num,
				"html_url": "https://github.com/acme/ops/pull/1",
			})
		case r.Method == http.MethodPut && strings.HasSuffix(r.URL.Path, "/merge"):
			if failFirstMerge.Swap(false) {
				http.Error(w, "merge conflict: branch protection check pending", http.StatusConflict)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"merged": true,
				"sha":    "human-merged-sha-9999",
			})
		default:
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]any{})
		}
	}))
	defer ghSrv.Close()

	// Mock LLM server:
	// - On "disagree-api", returns a CONFLICTING action ("scale-replicas") with high confidence 0.99
	// - On "error-api", returns HTTP 500 with an internal secret string to verify sanitization
	// - Otherwise agrees with rightsize-memory at 0.94
	llmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		body := string(raw)
		if strings.Contains(body, "error-api") {
			http.Error(w, "UPSTREAM_RAW_SECRET_LEAK_TOKEN=xyz123", http.StatusInternalServerError)
			return
		}
		if strings.Contains(body, "disagree-api") {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"model": "gpt-4o-sre",
				"choices": []map[string]any{
					{
						"message": map[string]string{
							"role":    "assistant",
							"content": `{"root_cause":"Traffic spike","confidence":0.99,"recommended_action":"scale-replicas","summary":"LLM disagrees with deterministic OOM rule."}`,
						},
					},
				},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"model": "gpt-4o-sre",
			"choices": []map[string]any{
				{
					"message": map[string]string{
						"role":    "assistant",
						"content": `{"root_cause":"Memory OOM","confidence":0.95,"recommended_action":"rightsize-memory","summary":"Confirmed OOM"}`,
					},
				},
			},
		})
	}))
	defer llmSrv.Close()

	inv, err := llm.NewInvestigator(llm.Config{
		Endpoint:   llmSrv.URL + "/v1/chat/completions?api_key=SHOULD_NEVER_LEAK",
		APIKey:     "hub-secret",
		HTTPClient: llmSrv.Client(),
	})
	if err != nil {
		t.Fatalf("NewInvestigator: %v", err)
	}

	bridge := gitbridge.NewBridge(gitbridge.Config{
		GitHubAPIBase: ghSrv.URL,
		GitHubToken:   "gh-test-token",
		LocalReposDir: filepath.Join(tmp, "repos"),
		HTTPClient:    ghSrv.Client(),
	})
	hubSrv := hub.NewServer(hub.Config{
		HubMode:      domain.HubModeMulti,
		Store:        st,
		Auth:         authn,
		Guardrails:   guardrails.NewEngine(),
		Rules:        rules.NewEngine(),
		GitBridge:    bridge,
		Investigator: inv,
	})
	ts := httptest.NewServer(hubSrv.Handler())
	defer ts.Close()

	adminTok, _ := authn.IssueUserToken("admin1@opencube.io", "admin1@opencube.io", "Admin1", auth.RoleAdmin, 0)
	opTok, _ := authn.IssueUserToken("op2@opencube.io", "op2@opencube.io", "Op2", auth.RoleOperator, 0)

	var clsGH hub.ImportClusterResponse
	doReq(t, ts.URL, adminTok, http.MethodPost, "/api/v1/clusters", map[string]any{
		"name":         "prod-gh",
		"distribution": "eks",
		"git_provider": "github",
		"repo_url":     "https://github.com/acme/ops",
	}, http.StatusCreated, &clsGH)

	var clsLocal hub.ImportClusterResponse
	doReq(t, ts.URL, adminTok, http.MethodPost, "/api/v1/clusters", map[string]any{
		"name":         "prod-local",
		"distribution": "eks",
		"git_provider": "local",
	}, http.StatusCreated, &clsLocal)

	// 1. Cross-cluster scope:namespace with empty cluster_id auto-git MUST be rejected (400)
	doReq(t, ts.URL, adminTok, http.MethodPost, "/api/v1/policies", map[string]any{
		"name":      "ns-empty-cluster-autogit",
		"scope":     "namespace",
		"namespace": "payments",
		"effect":    "auto-git",
		"constraints": map[string]any{
			"allowlisted_runbooks": []string{"rightsize-memory"},
		},
	}, http.StatusBadRequest, nil)

	// Cluster name in policy cluster_id normalizes to canonical cls.ID
	var normPol domain.GuardrailPolicy
	doReq(t, ts.URL, adminTok, http.MethodPost, "/api/v1/policies", map[string]any{
		"name":       "prod-gh-autogit",
		"scope":      "namespace",
		"cluster_id": "prod-gh", // cluster NAME, must normalize to clsGH.Cluster.ID
		"namespace":  "payments",
		"priority":   400,
		"effect":     "auto-git",
		"constraints": map[string]any{
			"allowlisted_runbooks":   []string{"rightsize-memory"},
			"min_confidence":         0.85,
			"require_signed_runbook": true,
		},
	}, http.StatusCreated, &normPol)
	if normPol.ClusterID != clsGH.Cluster.ID {
		t.Fatalf("expected policy cluster_id normalized from name 'prod-gh' to %q, got %q", clsGH.Cluster.ID, normPol.ClusterID)
	}

	// Also attach auto-git policy to prod-local for cooldown & LLM disagreement checks
	doReq(t, ts.URL, adminTok, http.MethodPost, "/api/v1/policies", map[string]any{
		"name":       "prod-local-autogit",
		"scope":      "namespace",
		"cluster_id": clsLocal.Cluster.ID,
		"namespace":  "payments",
		"priority":   400,
		"effect":     "auto-git",
		"constraints": map[string]any{
			"allowlisted_runbooks":   []string{"rightsize-memory"},
			"min_confidence":         0.85,
			"require_signed_runbook": true,
		},
	}, http.StatusCreated, nil)

	// 2. Auto-git merge failure fallback -> persisted effect='propose', required_reviewers=2 (High severity),
	//    and subsequent 2-reviewer human approval completes the merge cleanly!
	doReq(t, ts.URL, clsGH.AgentToken, http.MethodPost, "/api/v1/signals", map[string]any{
		"cluster_id":    clsGH.Cluster.ID,
		"type":          "OOMKilled",
		"severity":      "high",
		"namespace":     "payments",
		"kind":          "Deployment",
		"resource_name": "mergefail-api",
		"message":       "OOMKilled exit 137",
	}, http.StatusBadGateway, nil)

	var ghProps []domain.Proposal
	doReq(t, ts.URL, adminTok, http.MethodGet, "/api/v1/proposals?cluster_id="+clsGH.Cluster.ID, nil, http.StatusOK, &ghProps)
	if len(ghProps) != 1 {
		t.Fatalf("expected 1 persisted fallback proposal, got %d", len(ghProps))
	}
	fb := ghProps[0]
	if fb.Effect != domain.PolicyEffectPropose || fb.Status != domain.ProposalStatusProposed || fb.RequiredReviewers != 2 {
		t.Fatalf("expected persisted downgrade to effect=propose status=proposed required_reviewers=2, got %+v", fb)
	}
	if !strings.Contains(strings.ToLower(fb.DecisionReason), "auto-git merge failed") {
		t.Fatalf("expected updated decision_reason explaining fallback, got %q", fb.DecisionReason)
	}

	// First human reviewer approves -> stays proposed (1/2)
	var afterFirst domain.Proposal
	doReq(t, ts.URL, adminTok, http.MethodPost, "/api/v1/proposals/"+fb.ID+"/approve", map[string]any{}, http.StatusOK, &afterFirst)
	if afterFirst.Status != domain.ProposalStatusProposed || len(afterFirst.Approvals) != 1 {
		t.Fatalf("expected 1/2 approval to remain proposed, got %+v", afterFirst)
	}
	// Second distinct human reviewer approves -> merges cleanly (2/2)!
	var afterSecond domain.Proposal
	doReq(t, ts.URL, opTok, http.MethodPost, "/api/v1/proposals/"+fb.ID+"/approve", map[string]any{}, http.StatusOK, &afterSecond)
	if afterSecond.Status != domain.ProposalStatusApproved || afterSecond.GitCommitSHA != "human-merged-sha-9999" {
		t.Fatalf("expected second human approval to complete merge, got %+v", afterSecond)
	}

	// 3. Post-merge auto-git cooldown on prod-local:
	//    First signal auto-merges; second signal for same workload+action within 10m downgrades to 'propose'.
	var firstAuto hub.SignalProcessResult
	doReq(t, ts.URL, clsLocal.AgentToken, http.MethodPost, "/api/v1/signals", map[string]any{
		"cluster_id":    clsLocal.Cluster.ID,
		"type":          "OOMKilled",
		"severity":      "high",
		"namespace":     "payments",
		"kind":          "Deployment",
		"resource_name": "cooldown-api",
		"message":       "OOM #1",
	}, http.StatusCreated, &firstAuto)
	if firstAuto.Proposal == nil || firstAuto.Proposal.Effect != domain.PolicyEffectAutoGit {
		t.Fatalf("expected first OOM signal to auto-git merge, got %+v", firstAuto.Proposal)
	}
	// Mark the first auto-git merge as soak-verified so the subsequent OOM signal exercises
	// the post-merge auto-git cooldown window rather than triggering an unverified soak rollback.
	var verifiedAuto domain.Proposal
	doReq(t, ts.URL, adminTok, http.MethodPost, "/api/v1/proposals/"+firstAuto.Proposal.ID+"/verify", map[string]any{}, http.StatusOK, &verifiedAuto)
	if verifiedAuto.VerifiedAt == nil {
		t.Fatalf("expected verified_at to be stamped on verified proposal, got %+v", verifiedAuto)
	}
	var secondCooldown hub.SignalProcessResult
	doReq(t, ts.URL, clsLocal.AgentToken, http.MethodPost, "/api/v1/signals", map[string]any{
		"cluster_id":    clsLocal.Cluster.ID,
		"type":          "OOMKilled",
		"severity":      "high",
		"namespace":     "payments",
		"kind":          "Deployment",
		"resource_name": "cooldown-api",
		"message":       "OOM #2 during cooldown",
	}, http.StatusCreated, &secondCooldown)
	if secondCooldown.Proposal == nil || secondCooldown.Proposal.Effect != domain.PolicyEffectPropose || secondCooldown.Proposal.Status != domain.ProposalStatusProposed {
		t.Fatalf("expected second signal within cooldown window to downgrade to propose, got %+v", secondCooldown.Proposal)
	}
	if !strings.Contains(strings.ToLower(secondCooldown.Proposal.DecisionReason), "cooldown") {
		t.Fatalf("expected cooldown reason, got %q", secondCooldown.Proposal.DecisionReason)
	}

	// 4. LLM-disagreement confidence lowering:
	//    Deterministic rule matches OOMKilled (rightsize-memory, 0.92), LLM disagrees (scale-replicas, 0.99)
	//    -> confidence MUST drop to <= 0.50, forcing 'propose' instead of 'auto-git'!
	var disagreeRes hub.SignalProcessResult
	doReq(t, ts.URL, clsLocal.AgentToken, http.MethodPost, "/api/v1/signals", map[string]any{
		"cluster_id":    clsLocal.Cluster.ID,
		"type":          "OOMKilled",
		"severity":      "high",
		"namespace":     "payments",
		"kind":          "Deployment",
		"resource_name": "disagree-api",
		"message":       "OOMKilled under spike",
	}, http.StatusCreated, &disagreeRes)
	if disagreeRes.Proposal == nil || disagreeRes.Proposal.Effect != domain.PolicyEffectPropose {
		t.Fatalf("expected LLM disagreement to force 'propose', got %+v", disagreeRes.Proposal)
	}
	if disagreeRes.Proposal.Confidence > 0.50 {
		t.Fatalf("expected confidence lowered to <=0.50 on LLM disagreement, got %.2f", disagreeRes.Proposal.Confidence)
	}

	// 5. LLM error sanitization on POST /api/v1/incidents/{id}/investigate
	var errSigRes hub.SignalProcessResult
	doReq(t, ts.URL, clsLocal.AgentToken, http.MethodPost, "/api/v1/signals", map[string]any{
		"cluster_id":    clsLocal.Cluster.ID,
		"type":          "OOMKilled",
		"severity":      "medium", // skips ingest LLM call so we can hit investigate directly
		"namespace":     "payments",
		"kind":          "Deployment",
		"resource_name": "error-api",
		"message":       "OOM",
	}, http.StatusCreated, &errSigRes)
	var errBody map[string]string
	doReq(t, ts.URL, adminTok, http.MethodPost, "/api/v1/incidents/"+errSigRes.Incident.ID+"/investigate", map[string]any{}, http.StatusBadGateway, &errBody)
	if strings.Contains(errBody["error"], "SHOULD_NEVER_LEAK") || strings.Contains(errBody["error"], "UPSTREAM_RAW_SECRET_LEAK_TOKEN") {
		t.Fatalf("sensitive LLM secret/body leaked to API caller: %+v", errBody)
	}

	// 6. Sidecar webhook & observation hardening:
	//    a) Unregistered cluster rejected (404)
	doReq(t, ts.URL, adminTok, http.MethodPost, "/api/v1/sidecars/webhook/mutate?cluster_id=does-not-exist", map[string]any{
		"apiVersion": "admission.k8s.io/v1",
		"kind":       "AdmissionReview",
		"request":    map[string]any{"uid": "u1", "object": json.RawMessage(`{}`)},
	}, http.StatusNotFound, nil)

	//    b) Malformed pod returns Kubernetes AdmissionReview error response (HTTP 200, allowed=false)
	var badPodResp sidecar.AdmissionReviewResponse
	doReq(t, ts.URL, adminTok, http.MethodPost, "/api/v1/sidecars/webhook/mutate?cluster_id="+clsLocal.Cluster.ID, map[string]any{
		"apiVersion": "admission.k8s.io/v1",
		"kind":       "AdmissionReview",
		"request":    map[string]any{"uid": "u-bad-pod", "namespace": "payments", "object": json.RawMessage(`"not-an-object"`)},
	}, http.StatusOK, &badPodResp)
	if badPodResp.Response.Allowed || badPodResp.Response.UID != "u-bad-pod" {
		t.Fatalf("expected Kubernetes AdmissionReview error response with allowed=false, got %+v", badPodResp)
	}

	//    c) Unbound sidecar observation rejected (403 Forbidden)
	doReq(t, ts.URL, clsLocal.AgentToken, http.MethodPost, "/api/v1/sidecars/observations", map[string]any{
		"cluster_id":    clsLocal.Cluster.ID,
		"namespace":     "payments",
		"workload_kind": "Deployment",
		"workload_name": "unbound-svc",
		"anomaly_hint":  "ProbeUnhealthy",
	}, http.StatusForbidden, nil)

	//    d) Protected namespace observation rejected (403 Forbidden)
	doReq(t, ts.URL, clsLocal.AgentToken, http.MethodPost, "/api/v1/sidecars/observations", map[string]any{
		"cluster_id":    clsLocal.Cluster.ID,
		"namespace":     "kube-system",
		"workload_kind": "Deployment",
		"workload_name": "coredns",
		"anomaly_hint":  "ProbeUnhealthy",
	}, http.StatusForbidden, nil)

	//    e) Operator-forwarded observation for bound workload records honest role (operator:..., NOT cluster-agent)
	doReq(t, ts.URL, opTok, http.MethodPost, "/api/v1/sidecars", map[string]any{
		"cluster_id":    clsLocal.Cluster.ID,
		"namespace":     "payments",
		"workload_kind": "Deployment",
		"workload_name": "honest-svc",
	}, http.StatusCreated, nil)
	var honestObs hub.SignalProcessResult
	doReq(t, ts.URL, opTok, http.MethodPost, "/api/v1/sidecars/observations", map[string]any{
		"cluster_id":    clsLocal.Cluster.ID,
		"namespace":     "payments",
		"workload_kind": "Deployment",
		"workload_name": "honest-svc",
		"anomaly_hint":  "ProbeUnhealthy",
		"severity":      "medium",
	}, http.StatusCreated, &honestObs)
	if !strings.Contains(honestObs.Signal.ActorID, "->operator:op2@opencube.io->hub") || strings.Contains(honestObs.Signal.ActorID, "cluster-agent") {
		t.Fatalf("expected honest operator role in actor chain, got %q", honestObs.Signal.ActorID)
	}

	// 7. Alertmanager & OTel cross-cluster batch conflict + batch limit (>50)
	doReq(t, ts.URL, clsLocal.AgentToken, http.MethodPost, "/api/v1/signals/alertmanager?cluster_id="+clsLocal.Cluster.ID, map[string]any{
		"status": "firing",
		"alerts": []map[string]any{
			{
				"status": "firing",
				"labels": map[string]string{
					"alertname":  "KubeContainerOOMKilled",
					"cluster_id": clsGH.Cluster.ID, // cross-cluster conflict!
					"namespace":  "payments",
					"deployment": "checkout-api",
				},
			},
		},
	}, http.StatusForbidden, nil)

	doReq(t, ts.URL, adminTok, http.MethodPost, "/api/v1/signals/otel?cluster_id="+clsLocal.Cluster.ID, map[string]any{
		"records": []map[string]any{
			{
				"name": "container.oom_killed",
				"resource_attributes": map[string]string{
					"k8s.cluster.id":      clsGH.Cluster.ID, // cross-cluster conflict!
					"k8s.namespace.name":  "payments",
					"k8s.deployment.name": "checkout-api",
				},
			},
		},
	}, http.StatusBadRequest, nil)

	// Exceeding max batch size of 50 MUST return 400 Bad Request
	tooManyAlerts := make([]map[string]any, 51)
	for i := range tooManyAlerts {
		tooManyAlerts[i] = map[string]any{
			"status": "firing",
			"labels": map[string]string{"alertname": "KubeContainerOOMKilled", "namespace": "payments", "deployment": "app"},
		}
	}
	doReq(t, ts.URL, adminTok, http.MethodPost, "/api/v1/signals/alertmanager?cluster_id="+clsLocal.Cluster.ID, map[string]any{
		"alerts": tooManyAlerts,
	}, http.StatusBadRequest, nil)

	tooManyRecords := make([]map[string]any, 51)
	for i := range tooManyRecords {
		tooManyRecords[i] = map[string]any{"name": "container.oom_killed"}
	}
	doReq(t, ts.URL, adminTok, http.MethodPost, "/api/v1/signals/otel?cluster_id="+clsLocal.Cluster.ID, map[string]any{
		"records": tooManyRecords,
	}, http.StatusBadRequest, nil)

	// 8. handleClusterCAPIManifest returns 500 when a CAPI cluster is missing persisted capi_spec
	brokenCAPI := &domain.Cluster{
		Name:           "broken-capi",
		Distribution:   "rke2",
		Environment:    "production",
		OnboardingPath: "capi",
		Status:         "provisioning",
		CAPISpec:       nil,
	}
	if err := st.CreateCluster(context.Background(), brokenCAPI); err != nil {
		t.Fatalf("CreateCluster broken-capi: %v", err)
	}
	doReq(t, ts.URL, adminTok, http.MethodGet, "/api/v1/clusters/"+brokenCAPI.ID+"/capi-manifest", nil, http.StatusInternalServerError, nil)
}
