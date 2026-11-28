package hub

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/bugosvi/Opencube/internal/argocd"
	"github.com/bugosvi/Opencube/internal/auth"
	"github.com/bugosvi/Opencube/internal/capi"
	"github.com/bugosvi/Opencube/internal/domain"
	"github.com/bugosvi/Opencube/internal/gitbridge"
	"github.com/bugosvi/Opencube/internal/guardrails"
	"github.com/bugosvi/Opencube/internal/llm"
	"github.com/bugosvi/Opencube/internal/notify"
	"github.com/bugosvi/Opencube/internal/providers"
	"github.com/bugosvi/Opencube/internal/rancher"
	"github.com/bugosvi/Opencube/internal/rules"
	"github.com/bugosvi/Opencube/internal/sidecar"
	"github.com/bugosvi/Opencube/internal/signals"
	"github.com/bugosvi/Opencube/internal/store"
	"github.com/bugosvi/Opencube/internal/telemetry"
	"github.com/bugosvi/Opencube/internal/tunnel"
	"gopkg.in/yaml.v3"
)

const (
	Version                     = "v0.4.0"
	maxRequestBytes             = 1 << 20 // 1 MiB
	deterministicRuleConfidence = 0.92
	maxWebhookBatchSize         = 50
	autoGitCooldownWindow       = 10 * time.Minute
	signalIngestLLMTimeout      = 5 * time.Second
)

var (
	rolesHumanAll   = []auth.Role{auth.RoleAdmin, auth.RoleOperator, auth.RoleViewer}
	rolesHumanRead  = rolesHumanAll
	rolesHumanWrite = []auth.Role{auth.RoleAdmin, auth.RoleOperator}
	rolesAdminOnly  = []auth.Role{auth.RoleAdmin}
	rolesAgentOnly  = []auth.Role{auth.RoleAgent}
	rolesHeartbeat  = []auth.Role{auth.RoleAgent, auth.RoleAdmin}
	rolesSignal     = []auth.Role{auth.RoleAgent, auth.RoleOperator, auth.RoleAdmin}
)

type Config struct {
	HubMode              domain.HubMode
	DBDriver             string
	PublicHubURL         string
	AgentImage           string
	CORSAllowedOrigins   []string
	Store                store.Store
	Auth                 *auth.Authenticator
	Guardrails           *guardrails.Engine
	Rules                *rules.Engine
	Investigator         *llm.Investigator
	SidecarInjector      *sidecar.Injector
	CAPIProvisioner      *capi.Provisioner
	RancherAdapter       *rancher.Adapter
	ProviderRegistry     *providers.Registry
	GitBridge            *gitbridge.Bridge
	ArgoAdapter          *argocd.Adapter
	TunnelBroker         *tunnel.Broker
	EventBroker          *EventBroker
	Notifier             *notify.Dispatcher
	Metrics              *telemetry.Registry
	MetricsBearerToken   string
	SoakDuration         time.Duration
	RunbookSigningSecret []byte
	UIFS                 fs.FS // optional embedded or disk SPA filesystem
}

type Server struct {
	cfg            Config
	mux            *http.ServeMux
	allowedOrigins map[string]struct{}
	tunnel         *tunnel.Broker
	events         *EventBroker
	metrics        *telemetry.Registry
	runbookSecret  []byte
}

func NewServer(cfg Config) *Server {
	if cfg.HubMode == "" {
		cfg.HubMode = domain.HubModeMulti
	}
	if cfg.Guardrails == nil {
		cfg.Guardrails = guardrails.NewEngine()
	}
	if cfg.Rules == nil {
		cfg.Rules = rules.NewEngine()
	}
	if cfg.Investigator == nil {
		cfg.Investigator, _ = llm.NewInvestigator(llm.Config{})
	}
	if cfg.SidecarInjector == nil {
		cfg.SidecarInjector = sidecar.NewInjector(sidecar.Config{})
	}
	if cfg.CAPIProvisioner == nil {
		cfg.CAPIProvisioner = capi.NewProvisioner()
	}
	if cfg.ProviderRegistry == nil {
		var oidcNames []string
		var spiffeDomain string
		var spiffeActive, devOIDC bool
		if cfg.Auth != nil {
			for _, idp := range cfg.Auth.ConfiguredOIDCProviders() {
				oidcNames = append(oidcNames, firstNonEmpty(idp.Name, idp.IssuerURL))
			}
			spiffeActive, spiffeDomain, _ = cfg.Auth.SPIFFEInfo()
			devOIDC = cfg.Auth.DevOIDCEnabled()
		}
		var llmActive bool
		var llmModel, llmProv string
		if cfg.Investigator != nil && cfg.Investigator.HasRemoteEndpoint() {
			llmActive = true
			llmModel = cfg.Investigator.Model()
			llmProv = llm.ProviderOpenAICompat
		}
		var rancherActive bool
		var rancherURL string
		if cfg.RancherAdapter != nil && cfg.RancherAdapter.IsConfigured() {
			rancherActive = true
			rancherURL = cfg.RancherAdapter.SanitizedServerURL()
		}
		cfg.ProviderRegistry = providers.NewRegistry(providers.Config{
			HubVersion:        Version,
			LLMConfigured:     llmActive,
			LLMProviderName:   llmProv,
			LLMModel:          llmModel,
			RancherConfigured: rancherActive,
			RancherServerURL:  rancherURL,
			OIDCProviders:     oidcNames,
			SPIFFEConfigured:  spiffeActive,
			SPIFFETrustDomain: spiffeDomain,
			DevOIDCEnabled:    devOIDC,
			GitHubTokenSet:    cfg.GitBridge != nil && cfg.GitBridge.HasGitHubToken(),
			GitLabTokenSet:    cfg.GitBridge != nil && cfg.GitBridge.HasGitLabToken(),
		})
	}
	allowed := make(map[string]struct{})
	for _, o := range cfg.CORSAllowedOrigins {
		o = strings.TrimSpace(o)
		if o != "" && o != "*" {
			allowed[o] = struct{}{}
		}
	}
	evBroker := cfg.EventBroker
	if evBroker == nil {
		evBroker = NewEventBroker()
	}
	metricsReg := cfg.Metrics
	if metricsReg == nil {
		metricsReg = telemetry.NewRegistry()
	}
	metricsReg.SetBuildInfo(Version, string(cfg.HubMode), firstNonEmpty(cfg.DBDriver, "sqlite"))
	s := &Server{
		cfg:            cfg,
		mux:            http.NewServeMux(),
		allowedOrigins: allowed,
		events:         evBroker,
		metrics:        metricsReg,
	}
	if cfg.TunnelBroker != nil {
		s.tunnel = cfg.TunnelBroker
	} else {
		s.tunnel = tunnel.NewBroker(tunnel.BrokerOptions{
			OnSessionChange: func(clusterID string, connected bool) {
				if s.cfg.Store == nil {
					return
				}
				lookupCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				cls, err := s.cfg.Store.GetCluster(lookupCtx, clusterID)
				cancel()
				if err != nil || cls == nil {
					// Never fall back to DefaultTenantID: avoids leaking deleted/unknown tenant cluster IDs to default subscribers.
					return
				}
				tenantID := firstNonEmpty(cls.TenantID, domain.DefaultTenantID)
				evType := "tunnel.disconnected"
				if connected {
					evType = "tunnel.connected"
				}
				s.publishEvent(evType, tenantID, clusterID, map[string]any{
					"cluster_id": clusterID,
					"connected":  connected,
				})
			},
		})
	}
	s.metrics.SetTunnelCountFunc(s.tunnel.ConnectedClusterCount)
	if len(cfg.RunbookSigningSecret) > 0 {
		s.runbookSecret = append([]byte(nil), cfg.RunbookSigningSecret...)
	} else {
		buf := make([]byte, 32)
		_, _ = rand.Read(buf)
		s.runbookSecret = buf
	}
	s.registerRoutes()
	return s
}

func (s *Server) Handler() http.Handler {
	return s.withSecurityAndCORS(s.metrics.HTTPMiddleware(s.mux))
}

func (s *Server) registerRoutes() {
	// Public & observability endpoints
	s.mux.HandleFunc("GET /metrics", s.metrics.Handler(s.cfg.MetricsBearerToken))
	s.mux.HandleFunc("GET /api/v1/health", s.handleHealth)
	s.mux.HandleFunc("POST /api/v1/auth/login", s.handleLogin)
	s.mux.HandleFunc("GET /api/v1/auth/oidc/config", s.handleOIDCConfig)
	s.mux.HandleFunc("GET /api/v1/auth/oidc/login", s.handleOIDCLogin)
	s.mux.HandleFunc("GET /api/v1/auth/oidc/callback", s.handleOIDCCallback)
	s.mux.HandleFunc("POST /api/v1/auth/oidc/exchange", s.handleOIDCExchange)

	// Identity introspection (allowed for all authenticated principals, including scoped agents)
	s.mux.Handle("GET /api/v1/auth/me", s.requireAuth(s.handleMe))

	// Human Control Plane Read & Write API (/api/v1) — RoleAgent is explicitly rejected on all human endpoints
	s.mux.Handle("GET /api/v1/overview", s.requireRole(rolesHumanAll, s.handleOverview))
	s.mux.Handle("GET /api/v1/providers", s.requireRole(rolesHumanAll, s.handleGetProviders))
	s.mux.Handle("GET /api/v1/notifications/config", s.requireRole(rolesHumanRead, s.handleGetNotificationConfig))
	s.mux.Handle("POST /api/v1/notifications/test", s.requireRole(rolesAdminOnly, s.handleTestNotification))

	s.mux.Handle("GET /api/v1/tenants", s.requireRole(rolesHumanAll, s.handleListTenants))
	s.mux.Handle("POST /api/v1/tenants", s.requireRole(rolesAdminOnly, s.handleCreateTenant))
	s.mux.Handle("DELETE /api/v1/tenants/{id}", s.requireRole(rolesAdminOnly, s.handleDeleteTenant))

	s.mux.Handle("GET /api/v1/rancher/clusters", s.requireRole(rolesAdminOnly, s.handleListRancherClusters))
	s.mux.Handle("POST /api/v1/rancher/sync", s.requireRole(rolesAdminOnly, s.handleSyncRancherClusters))

	s.mux.Handle("GET /api/v1/clusters", s.requireRole(rolesHumanAll, s.handleListClusters))
	s.mux.Handle("POST /api/v1/clusters", s.requireRole(rolesHumanWrite, s.handleImportCluster))
	s.mux.Handle("POST /api/v1/clusters/provision", s.requireRole(rolesHumanWrite, s.handleProvisionCAPICluster))
	s.mux.Handle("GET /api/v1/clusters/{id}", s.requireRole(rolesHumanAll, s.handleGetCluster))
	s.mux.Handle("DELETE /api/v1/clusters/{id}", s.requireRole(rolesHumanWrite, s.handleDeleteCluster))
	s.mux.Handle("GET /api/v1/clusters/{id}/agent-manifest", s.requireRole(rolesHumanWrite, s.handleClusterAgentManifest))
	s.mux.Handle("GET /api/v1/clusters/{id}/argo-manifest", s.requireRole(rolesHumanAll, s.handleClusterArgoManifest))
	s.mux.Handle("GET /api/v1/clusters/{id}/capi-manifest", s.requireRole(rolesHumanAll, s.handleClusterCAPIManifest))
	s.mux.Handle("GET /api/v1/clusters/{id}/kubeconfig", s.requireRole(rolesHumanRead, s.handleExportClusterKubeconfig))

	// Cluster Explorer endpoints (human read + guarded pod exec)
	s.mux.Handle("GET /api/v1/clusters/{id}/tunnel/status", s.requireRole(rolesHumanRead, s.handleClusterTunnelStatus))
	s.mux.Handle("GET /api/v1/clusters/{id}/explorer/summary", s.requireRole(rolesHumanRead, s.handleExplorerSummary))
	s.mux.Handle("GET /api/v1/clusters/{id}/explorer/nodes", s.requireRole(rolesHumanRead, s.handleExplorerNodes))
	s.mux.Handle("GET /api/v1/clusters/{id}/explorer/namespaces", s.requireRole(rolesHumanRead, s.handleExplorerNamespaces))
	s.mux.Handle("GET /api/v1/clusters/{id}/explorer/workloads", s.requireRole(rolesHumanRead, s.handleExplorerWorkloads))
	s.mux.Handle("GET /api/v1/clusters/{id}/explorer/services", s.requireRole(rolesHumanRead, s.handleExplorerServices))
	s.mux.Handle("GET /api/v1/clusters/{id}/explorer/events", s.requireRole(rolesHumanRead, s.handleExplorerEvents))
	s.mux.Handle("GET /api/v1/clusters/{id}/explorer/crds", s.requireRole(rolesHumanRead, s.handleExplorerCRDs))
	s.mux.Handle("GET /api/v1/clusters/{id}/explorer/crds/{crd_name}/instances", s.requireRole(rolesHumanRead, s.handleExplorerCRDInstances))
	s.mux.Handle("GET /api/v1/clusters/{id}/explorer/pods/{namespace}/{pod}/logs", s.requireRole(rolesHumanRead, s.handleExplorerPodLogs))
	s.mux.Handle("GET /api/v1/clusters/{id}/explorer/pods/{namespace}/{pod}/logs/stream", s.rejectQueryToken(s.requireRole(rolesHumanRead, s.handleStreamPodLogs)))
	s.mux.Handle("POST /api/v1/clusters/{id}/explorer/pods/{namespace}/{pod}/exec", s.requireRole(rolesHumanWrite, s.handleExplorerPodExec))

	// Tenant-scoped control-plane SSE event stream (Authorization: Bearer header strictly required)
	s.mux.Handle("GET /api/v1/stream/events", s.rejectQueryToken(s.requireRole(rolesHumanRead, s.handleStreamEvents)))

	s.mux.Handle("GET /api/v1/policies", s.requireRole(rolesHumanAll, s.handleListPolicies))
	s.mux.Handle("POST /api/v1/policies", s.requireRole(rolesHumanWrite, s.handleUpsertPolicy))
	s.mux.Handle("GET /api/v1/policies/{id}", s.requireRole(rolesHumanAll, s.handleGetPolicy))
	s.mux.Handle("DELETE /api/v1/policies/{id}", s.requireRole(rolesHumanWrite, s.handleDeletePolicy))

	s.mux.Handle("GET /api/v1/runbooks", s.requireRole(rolesHumanAll, s.handleListRunbooks))
	s.mux.Handle("POST /api/v1/runbooks", s.requireRole(rolesHumanWrite, s.handleUpsertRunbook))
	s.mux.Handle("GET /api/v1/runbooks/{id}", s.requireRole(rolesHumanAll, s.handleGetRunbook))
	s.mux.Handle("DELETE /api/v1/runbooks/{id}", s.requireRole(rolesAdminOnly, s.handleDeleteRunbook))

	s.mux.Handle("GET /api/v1/agents", s.requireRole(rolesHumanAll, s.handleListAgents))
	s.mux.Handle("POST /api/v1/agents/heartbeat", s.requireRole(rolesHeartbeat, s.handleAgentHeartbeat))
	s.mux.Handle("GET /api/v1/agents/{id}/tunnel", s.requireRole(rolesAgentOnly, s.handleAgentTunnelStream))
	s.mux.Handle("POST /api/v1/agents/{id}/tunnel/responses/{req_id}", s.requireRole(rolesAgentOnly, s.handleAgentTunnelResponse))
	s.mux.Handle("GET /api/v1/agents/tunnel/stream", s.requireRole(rolesAgentOnly, s.handleAgentTunnelStream))
	s.mux.Handle("POST /api/v1/agents/tunnel/respond", s.requireRole(rolesAgentOnly, s.handleAgentTunnelResponse))

	s.mux.Handle("GET /api/v1/signals", s.requireRole(rolesHumanAll, s.handleListSignals))
	s.mux.Handle("POST /api/v1/signals", s.requireRole(rolesSignal, s.handleIngestSignal))
	s.mux.Handle("POST /api/v1/signals/alertmanager", s.requireRole(rolesSignal, s.handleIngestAlertmanager))
	s.mux.Handle("POST /api/v1/signals/otel", s.requireRole(rolesSignal, s.handleIngestOTel))
	s.mux.Handle("POST /api/v1/signals/datadog", s.requireRole(rolesSignal, s.handleIngestDatadog))
	s.mux.Handle("POST /api/v1/signals/cloudwatch", s.requireRole(rolesSignal, s.handleIngestCloudWatch))

	s.mux.Handle("GET /api/v1/incidents", s.requireRole(rolesHumanAll, s.handleListIncidents))
	s.mux.Handle("GET /api/v1/incidents/{id}", s.requireRole(rolesHumanAll, s.handleGetIncident))
	s.mux.Handle("POST /api/v1/incidents/{id}/investigate", s.requireRole(rolesHumanWrite, s.handleInvestigateIncident))

	s.mux.Handle("GET /api/v1/proposals", s.requireRole(rolesHumanAll, s.handleListProposals))
	s.mux.Handle("POST /api/v1/proposals/cross-cluster", s.requireRole(rolesHumanWrite, s.handleCrossClusterProposal))
	s.mux.Handle("GET /api/v1/proposals/{id}", s.requireRole(rolesHumanAll, s.handleGetProposal))
	s.mux.Handle("POST /api/v1/proposals/{id}/approve", s.requireRole(rolesHumanWrite, s.handleApproveProposal))
	s.mux.Handle("POST /api/v1/proposals/{id}/reject", s.requireRole(rolesHumanWrite, s.handleRejectProposal))
	s.mux.Handle("POST /api/v1/proposals/{id}/verify", s.requireRole(rolesHumanWrite, s.handleVerifyProposal))
	s.mux.Handle("POST /api/v1/proposals/{id}/rollback", s.requireRole(rolesHumanWrite, s.handleRollbackProposal))

	s.mux.Handle("GET /api/v1/sidecars", s.requireRole(rolesHumanAll, s.handleListSidecars))
	s.mux.Handle("POST /api/v1/sidecars", s.requireRole(rolesHumanWrite, s.handleEnableSidecar))
	s.mux.Handle("GET /api/v1/sidecars/{id}/manifest", s.requireRole(rolesHumanAll, s.handleSidecarManifest))
	s.mux.Handle("DELETE /api/v1/sidecars/{id}", s.requireRole(rolesHumanWrite, s.handleDisableSidecar))
	s.mux.Handle("POST /api/v1/sidecars/webhook/mutate", s.requireRole(rolesSignal, s.handleMutateSidecarWebhook))
	s.mux.Handle("POST /api/v1/sidecars/observations", s.requireRole(rolesSignal, s.handleIngestSidecarObservation))

	s.mux.Handle("GET /api/v1/git-bindings", s.requireRole(rolesHumanAll, s.handleListGitBindings))
	s.mux.Handle("GET /api/v1/argo-bindings", s.requireRole(rolesHumanAll, s.handleListArgoBindings))
	s.mux.Handle("POST /api/v1/argo-bindings/{cluster_id}/refresh", s.requireRole(rolesHumanWrite, s.handleRefreshArgoBinding))

	s.mux.Handle("GET /api/v1/audit-events", s.requireRole(rolesHumanAll, s.handleListAuditEvents))

	if s.cfg.UIFS != nil {
		fileSrv := http.FileServer(http.FS(s.cfg.UIFS))
		s.mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			if strings.HasPrefix(r.URL.Path, "/api/") {
				writeError(w, http.StatusNotFound, "api endpoint not found")
				return
			}
			p := strings.TrimPrefix(r.URL.Path, "/")
			if p == "" {
				p = "index.html"
			}
			if _, err := fs.Stat(s.cfg.UIFS, p); err != nil {
				// SPA client-side route fallback
				indexBytes, rerr := fs.ReadFile(s.cfg.UIFS, "index.html")
				if rerr == nil {
					w.Header().Set("Content-Type", "text/html; charset=utf-8")
					_, _ = w.Write(indexBytes)
					return
				}
			}
			fileSrv.ServeHTTP(w, r)
		})
	}
}

func (s *Server) requireAuth(next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok := auth.ExtractBearer(r)
		p, err := s.cfg.Auth.VerifyBearerToken(r.Context(), tok)
		if err != nil {
			writeError(w, http.StatusUnauthorized, err.Error())
			return
		}
		next(w, r.WithContext(auth.WithPrincipal(r.Context(), p)))
	})
}

func (s *Server) requireRole(allowed []auth.Role, next http.HandlerFunc) http.Handler {
	return s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		p, _ := auth.PrincipalFromContext(r.Context())
		for _, role := range allowed {
			if p.Role == role {
				next(w, r)
				return
			}
		}
		writeError(w, http.StatusForbidden, fmt.Sprintf("role %q is not authorized for this action", p.Role))
	})
}

func (s *Server) appendAudit(ctx context.Context, ev *domain.AuditEvent) {
	if strings.TrimSpace(ev.TenantID) == "" && strings.TrimSpace(ev.ClusterID) != "" {
		if cls, err := s.cfg.Store.GetCluster(ctx, ev.ClusterID); err == nil && cls != nil && strings.TrimSpace(cls.TenantID) != "" {
			ev.TenantID = cls.TenantID
		}
	}
	if err := s.cfg.Store.AppendAuditEvent(ctx, ev); err != nil {
		log.Printf("opencube-hub: failed to append audit event %q: %v", ev.EventType, err)
		return
	}
	s.metrics.RecordAuditEvent(ev.EventType)
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBytes)
	return json.NewDecoder(r.Body).Decode(dst)
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":   "ok",
		"hub_mode": s.cfg.HubMode,
		"version":  Version,
	})
}

type LoginRequest struct {
	Email    string    `json:"email"`
	Name     string    `json:"name"`
	Role     auth.Role `json:"role"`
	TenantID string    `json:"tenant_id,omitempty"`
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if !s.cfg.Auth.DevOIDCEnabled() {
		writeError(w, http.StatusForbidden, "local dev OIDC issuer is disabled; authenticate against configured corporate OIDC IdP")
		return
	}
	var req LoginRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json body")
		return
	}
	email := strings.TrimSpace(req.Email)
	if email == "" {
		email = "operator@opencube.local"
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = "Platform Operator"
	}
	role := req.Role
	if role == "" {
		role = auth.RoleOperator
	}
	tenantID := strings.ToLower(strings.TrimSpace(req.TenantID))
	if tenantID == "" {
		tenantID = domain.DefaultTenantID
	}
	if err := domain.ValidateDNS1123Label(tenantID); err != nil {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("invalid tenant_id: %v", err))
		return
	}
	if _, err := s.cfg.Store.GetTenant(r.Context(), tenantID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, fmt.Sprintf("tenant %q not found", tenantID))
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	tok, err := s.cfg.Auth.IssueUserTokenWithTenant(email, email, name, role, tenantID, 12*time.Hour)
	if err != nil {
		writeError(w, http.StatusForbidden, err.Error())
		return
	}
	s.appendAudit(r.Context(), &domain.AuditEvent{
		TenantID:  tenantID,
		ActorID:   email,
		ActorType: string(role),
		EventType: "auth.login",
		Evidence:  fmt.Sprintf("Dev OIDC token issued for %s (role=%s, tenant=%s)", email, role, tenantID),
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"token":      tok,
		"token_type": "Bearer",
		"actor_id":   email,
		"name":       name,
		"role":       role,
		"tenant_id":  tenantID,
	})
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	writeJSON(w, http.StatusOK, p)
}

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	tenantFilter, errStatus, errMsg := s.resolveTenantScope(p, r)
	if errStatus != 0 {
		writeError(w, errStatus, errMsg)
		return
	}
	ov, err := s.cfg.Store.ComputeOverviewForTenant(r.Context(), s.cfg.HubMode, Version, tenantFilter)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, ov)
}

type ImportClusterRequest struct {
	TenantID        string                 `json:"tenant_id,omitempty"`
	Name            string                 `json:"name"`
	Distribution    string                 `json:"distribution"`
	Environment     string                 `json:"environment"`
	APIServerURL    string                 `json:"api_server_url"`
	Labels          map[string]string      `json:"labels"`
	MonitoringURL   string                 `json:"monitoring_url"`
	PrometheusURL   string                 `json:"prometheus_url"`
	GitProvider     domain.GitProviderType `json:"git_provider"`
	GitTopology     domain.GitTopology     `json:"git_topology"`
	RepoURL         string                 `json:"repo_url"`
	LocalRepoPath   string                 `json:"local_repo_path"`
	BaseBranch      string                 `json:"base_branch"`
	ManifestRoot    string                 `json:"manifest_root"`
	PolicyRepoURL   string                 `json:"policy_repo_url"`
	ArgoMode        string                 `json:"argo_mode"` // byo or hub-managed
	ArgoServerURL   string                 `json:"argo_server_url"`
	ArgoApplication string                 `json:"argo_application"`
	ArgoProject     string                 `json:"argo_project"`
	ArgoUIURL       string                 `json:"argo_ui_url"`
	DeliveryEngine  string                 `json:"delivery_engine,omitempty"`
}

type ImportClusterResponse struct {
	Cluster           *domain.Cluster         `json:"cluster"`
	DefaultPolicy     *domain.GuardrailPolicy `json:"default_policy"`
	AgentToken        string                  `json:"agent_token"`
	AgentManifestYAML string                  `json:"agent_manifest_yaml"`
	ArgoManifestYAML  string                  `json:"argo_manifest_yaml"`
}

func (s *Server) onboardClusterAndBindings(ctx context.Context, princ *auth.Principal, cls *domain.Cluster, req ImportClusterRequest) (*domain.Cluster, *domain.GuardrailPolicy, string, *domain.GitBinding, *domain.ArgoBinding, int, string) {
	if strings.TrimSpace(req.LocalRepoPath) != "" {
		return nil, nil, "", nil, nil, http.StatusBadRequest, "client-supplied local_repo_path is disallowed; local repositories are strictly managed under the Hub repos directory"
	}

	targetTenantID, tStatus, tErr := s.resolveWriteTenantID(princ, req.TenantID)
	if tStatus != 0 {
		return nil, nil, "", nil, nil, tStatus, tErr
	}
	tenant, err := s.cfg.Store.GetTenant(ctx, targetTenantID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, nil, "", nil, nil, http.StatusNotFound, fmt.Sprintf("tenant %q not found", targetTenantID)
		}
		return nil, nil, "", nil, nil, http.StatusInternalServerError, err.Error()
	}
	cls.TenantID = tenant.ID

	if err := cls.Validate(); err != nil {
		return nil, nil, "", nil, nil, http.StatusBadRequest, err.Error()
	}

	provider := req.GitProvider
	if provider == "" {
		provider = domain.GitProviderLocal
	}
	topology := req.GitTopology
	if topology == "" {
		topology = domain.GitTopologyRepoPerCluster
	}
	repoURL := strings.TrimSpace(req.RepoURL)
	if repoURL == "" && provider == domain.GitProviderLocal {
		repoURL = fmt.Sprintf("https://git.opencube.local/gitops/%s", cls.Name)
	}
	policyRepoURL := strings.TrimSpace(req.PolicyRepoURL)
	if topology == domain.GitTopologyHubOfHubs && policyRepoURL == "" && strings.TrimSpace(tenant.GlobalPolicyRepoURL) != "" {
		policyRepoURL = strings.TrimSpace(tenant.GlobalPolicyRepoURL)
	}
	if err := tenant.ValidateRepoOrgBoundaryForProvider(repoURL, provider); err != nil {
		return nil, nil, "", nil, nil, http.StatusForbidden, err.Error()
	}
	if policyRepoURL != "" {
		if err := tenant.ValidateRepoOrgBoundaryForProvider(policyRepoURL, provider); err != nil {
			return nil, nil, "", nil, nil, http.StatusForbidden, fmt.Sprintf("policy_repo_url: %v", err)
		}
	}

	gb := &domain.GitBinding{
		ClusterID:     cls.ID,
		Provider:      provider,
		Topology:      topology,
		RepoURL:       repoURL,
		BaseBranch:    firstNonEmpty(req.BaseBranch, "main"),
		ManifestRoot:  firstNonEmpty(req.ManifestRoot, "workloads"),
		PolicyRepoURL: policyRepoURL,
		AppIdentity:   fmt.Sprintf("opencube-git-bridge:%s", cls.Name),
	}
	if err := gb.Validate(); err != nil {
		return nil, nil, "", nil, nil, http.StatusBadRequest, err.Error()
	}
	if provider == domain.GitProviderLocal {
		if s.cfg.GitBridge == nil {
			return nil, nil, "", nil, nil, http.StatusServiceUnavailable, "git bridge is not configured"
		}
		localDir, err := s.cfg.GitBridge.LocalRepoPath(gb)
		if err != nil {
			return nil, nil, "", nil, nil, http.StatusBadRequest, err.Error()
		}
		gb.LocalPath = localDir
	}

	deliveryEngine := strings.ToLower(strings.TrimSpace(req.DeliveryEngine))
	if deliveryEngine != "" && deliveryEngine != "argocd" {
		if deliveryEngine == "fleet" {
			return nil, nil, "", nil, nil, http.StatusBadRequest, "Rancher Fleet is not supported; OpenCube exclusively uses Argo CD for GitOps delivery"
		}
		return nil, nil, "", nil, nil, http.StatusBadRequest, fmt.Sprintf("unsupported delivery_engine %q: OpenCube exclusively uses Argo CD ('argocd') for GitOps delivery", req.DeliveryEngine)
	}
	argoMode := strings.ToLower(strings.TrimSpace(firstNonEmpty(req.ArgoMode, "byo")))
	if argoMode != "byo" && argoMode != "hub-managed" {
		if argoMode == "fleet" {
			return nil, nil, "", nil, nil, http.StatusBadRequest, "Rancher Fleet is not supported; OpenCube exclusively uses Argo CD for GitOps delivery"
		}
		return nil, nil, "", nil, nil, http.StatusBadRequest, fmt.Sprintf("unsupported argo_mode %q: only 'byo' and 'hub-managed' are permitted", req.ArgoMode)
	}
	appName := firstNonEmpty(req.ArgoApplication, cls.Name+"-workloads")
	argoServerURL := strings.TrimSpace(req.ArgoServerURL)
	argoUI := strings.TrimSpace(req.ArgoUIURL)
	if argoUI == "" && argoServerURL != "" {
		argoUI = strings.TrimRight(argoServerURL, "/") + "/applications/" + appName
	}
	ab := &domain.ArgoBinding{
		ClusterID:       cls.ID,
		Mode:            argoMode,
		ServerURL:       argoServerURL,
		ApplicationName: appName,
		AppProject:      firstNonEmpty(req.ArgoProject, "opencube-managed"),
		SyncStatus:      "Pending",
		HealthStatus:    "Unknown",
		ArgoUIURL:       argoUI,
	}
	if err := ab.Validate(); err != nil {
		return nil, nil, "", nil, nil, http.StatusBadRequest, err.Error()
	}
	if s.cfg.ArgoAdapter != nil && ab.ServerURL != "" {
		if snap, err := s.cfg.ArgoAdapter.RefreshStatus(ctx, ab, ""); err == nil {
			ab.SyncStatus = snap.SyncStatus
			ab.HealthStatus = snap.HealthStatus
			ab.LastSyncedRev = snap.LastSyncedRev
		}
	}

	defPol := guardrails.DefaultClusterPolicy(cls.ID, cls.Name)
	defPol.TenantID = tenant.ID

	if err := s.cfg.Store.ImportClusterTx(ctx, s.cfg.HubMode == domain.HubModeSingle, cls, gb, ab, defPol); err != nil {
		if errors.Is(err, store.ErrSingleClusterLimit) {
			return nil, nil, "", nil, nil, http.StatusConflict, "hub is running in single-cluster mode and already manages a cluster; switch --hub-mode=multi to register additional spokes"
		}
		if errors.Is(err, store.ErrTenantClusterQuota) {
			return nil, nil, "", nil, nil, http.StatusConflict, err.Error()
		}
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return nil, nil, "", nil, nil, http.StatusConflict, fmt.Sprintf("create cluster: %v", err)
		}
		return nil, nil, "", nil, nil, http.StatusInternalServerError, fmt.Sprintf("register cluster: %v", err)
	}

	if provider == domain.GitProviderLocal {
		if _, err := s.cfg.GitBridge.EnsureLocalRepo(ctx, gb); err != nil {
			_ = s.cfg.Store.DeleteCluster(ctx, cls.ID)
			return nil, nil, "", nil, nil, http.StatusInternalServerError, fmt.Sprintf("initialize local gitops repo: %v", err)
		}
	}

	agentToken, err := s.cfg.Auth.IssueClusterAgentToken(cls.ID, 30*24*time.Hour)
	if err != nil {
		return nil, nil, "", nil, nil, http.StatusInternalServerError, err.Error()
	}

	fullCls, err := s.cfg.Store.GetCluster(ctx, cls.ID)
	if err != nil {
		return nil, nil, "", nil, nil, http.StatusInternalServerError, err.Error()
	}
	return fullCls, defPol, agentToken, gb, ab, 0, ""
}

func (s *Server) handleImportCluster(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	var req ImportClusterRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json body")
		return
	}

	cls := &domain.Cluster{
		ID:             store.NewID("cls"),
		Name:           strings.TrimSpace(req.Name),
		Distribution:   req.Distribution,
		Environment:    req.Environment,
		APIServerURL:   strings.TrimSpace(req.APIServerURL),
		Labels:         req.Labels,
		OnboardingPath: "import",
		MonitoringURL:  strings.TrimSpace(req.MonitoringURL),
		PrometheusURL:  strings.TrimSpace(req.PrometheusURL),
		Status:         "pending-agent",
	}

	fullCls, defPol, agentToken, gb, ab, errStatus, errMsg := s.onboardClusterAndBindings(r.Context(), p, cls, req)
	if errStatus != 0 {
		writeError(w, errStatus, errMsg)
		return
	}

	s.appendAudit(r.Context(), &domain.AuditEvent{
		TenantID:       fullCls.TenantID,
		ActorID:        p.ActorID,
		ActorType:      string(p.Role),
		EventType:      "cluster.imported",
		ClusterID:      fullCls.ID,
		PolicyID:       defPol.ID,
		Effect:         domain.PolicyEffectPropose,
		Evidence:       fmt.Sprintf("Imported existing %s cluster %q (tenant=%s, topology=%s, argo=%s) with default propose-only Guardrails", fullCls.Distribution, fullCls.Name, fullCls.TenantID, gb.Topology, ab.Mode),
		GitRef:         gb.RepoURL + "@" + gb.BaseBranch,
		ArgoSyncResult: fmt.Sprintf("%s/%s", ab.SyncStatus, ab.HealthStatus),
	})

	hubURL := firstNonEmpty(s.cfg.PublicHubURL, "http://opencube-hub.opencube-system.svc:8080")
	writeJSON(w, http.StatusCreated, ImportClusterResponse{
		Cluster:           fullCls,
		DefaultPolicy:     defPol,
		AgentToken:        agentToken,
		AgentManifestYAML: RenderLeastPrivilegeAgentManifest(fullCls, hubURL, agentToken, s.cfg.AgentImage),
		ArgoManifestYAML:  argocd.RenderOnboardingManifests(fullCls, gb, ab),
	})
}

type ProvisionClusterRequest struct {
	TenantID          string                 `json:"tenant_id,omitempty"`
	Name              string                 `json:"name"`
	Environment       string                 `json:"environment"`
	InfraProvider     capi.InfraProvider     `json:"infra_provider"`
	KubernetesVersion string                 `json:"kubernetes_version"`
	ControlPlaneNodes *int                   `json:"control_plane_nodes,omitempty"`
	WorkerNodes       *int                   `json:"worker_nodes,omitempty"`
	Region            string                 `json:"region,omitempty"`
	InstanceType      string                 `json:"instance_type,omitempty"`
	ClusterClassName  string                 `json:"cluster_class_name,omitempty"`
	CAPINamespace     string                 `json:"capi_namespace,omitempty"`
	Labels            map[string]string      `json:"labels,omitempty"`
	MonitoringURL     string                 `json:"monitoring_url,omitempty"`
	PrometheusURL     string                 `json:"prometheus_url,omitempty"`
	GitProvider       domain.GitProviderType `json:"git_provider,omitempty"`
	GitTopology       domain.GitTopology     `json:"git_topology,omitempty"`
	RepoURL           string                 `json:"repo_url,omitempty"`
	LocalRepoPath     string                 `json:"local_repo_path,omitempty"`
	BaseBranch        string                 `json:"base_branch,omitempty"`
	ManifestRoot      string                 `json:"manifest_root,omitempty"`
	PolicyRepoURL     string                 `json:"policy_repo_url,omitempty"`
	ArgoMode          string                 `json:"argo_mode,omitempty"`
	ArgoServerURL     string                 `json:"argo_server_url,omitempty"`
	ArgoApplication   string                 `json:"argo_application,omitempty"`
	ArgoProject       string                 `json:"argo_project,omitempty"`
	ArgoUIURL         string                 `json:"argo_ui_url,omitempty"`
	DeliveryEngine    string                 `json:"delivery_engine,omitempty"`
}

type ProvisionClusterResponse struct {
	Cluster           *domain.Cluster         `json:"cluster"`
	DefaultPolicy     *domain.GuardrailPolicy `json:"default_policy"`
	AgentToken        string                  `json:"agent_token"`
	CAPIManifestYAML  string                  `json:"capi_manifest_yaml"`
	AgentManifestYAML string                  `json:"agent_manifest_yaml"`
	ArgoManifestYAML  string                  `json:"argo_manifest_yaml"`
}

func (s *Server) handleProvisionCAPICluster(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	var req ProvisionClusterRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json body")
		return
	}

	cpNodes := 3
	if req.ControlPlaneNodes != nil {
		cpNodes = *req.ControlPlaneNodes
		if cpNodes <= 0 {
			writeError(w, http.StatusBadRequest, "control_plane_nodes must be a positive odd integer")
			return
		}
	}
	workers := 3
	if req.WorkerNodes != nil {
		workers = *req.WorkerNodes
		if workers <= 0 {
			writeError(w, http.StatusBadRequest, "worker_nodes must be >= 1")
			return
		}
	}

	spec := capi.ProvisionSpec{
		ClusterName:       strings.TrimSpace(req.Name),
		Namespace:         strings.TrimSpace(req.CAPINamespace),
		InfraProvider:     req.InfraProvider,
		KubernetesVersion: strings.TrimSpace(req.KubernetesVersion),
		ControlPlaneNodes: cpNodes,
		WorkerNodes:       workers,
		Region:            strings.TrimSpace(req.Region),
		InstanceType:      strings.TrimSpace(req.InstanceType),
		ClusterClassName:  strings.TrimSpace(req.ClusterClassName),
		Labels:            req.Labels,
	}
	spec.ApplyDefaults()
	if req.InfraProvider != "" {
		spec.InfraProvider = req.InfraProvider
	}
	capiYAML, err := s.cfg.CAPIProvisioner.RenderClusterManifests(spec)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	cls := &domain.Cluster{
		ID:             store.NewID("cls"),
		Name:           spec.ClusterName,
		Distribution:   "rke2",
		Environment:    firstNonEmpty(req.Environment, "production"),
		Labels:         req.Labels,
		OnboardingPath: "capi",
		MonitoringURL:  strings.TrimSpace(req.MonitoringURL),
		PrometheusURL:  strings.TrimSpace(req.PrometheusURL),
		Status:         "provisioning",
		CAPISpec:       spec.ToDomainCAPISpec(),
	}

	importReq := ImportClusterRequest{
		TenantID:        req.TenantID,
		Name:            spec.ClusterName,
		Distribution:    "rke2",
		Environment:     cls.Environment,
		Labels:          req.Labels,
		MonitoringURL:   req.MonitoringURL,
		PrometheusURL:   req.PrometheusURL,
		GitProvider:     req.GitProvider,
		GitTopology:     req.GitTopology,
		RepoURL:         req.RepoURL,
		LocalRepoPath:   req.LocalRepoPath,
		BaseBranch:      req.BaseBranch,
		ManifestRoot:    req.ManifestRoot,
		PolicyRepoURL:   req.PolicyRepoURL,
		ArgoMode:        req.ArgoMode,
		ArgoServerURL:   req.ArgoServerURL,
		ArgoApplication: req.ArgoApplication,
		ArgoProject:     req.ArgoProject,
		ArgoUIURL:       req.ArgoUIURL,
		DeliveryEngine:  req.DeliveryEngine,
	}

	fullCls, defPol, agentToken, gb, ab, errStatus, errMsg := s.onboardClusterAndBindings(r.Context(), p, cls, importReq)
	if errStatus != 0 {
		writeError(w, errStatus, errMsg)
		return
	}

	s.appendAudit(r.Context(), &domain.AuditEvent{
		TenantID:       fullCls.TenantID,
		ActorID:        p.ActorID,
		ActorType:      string(p.Role),
		EventType:      "cluster.capi_provisioned",
		ClusterID:      fullCls.ID,
		PolicyID:       defPol.ID,
		Effect:         domain.PolicyEffectPropose,
		Evidence:       fmt.Sprintf("Provisioned CAPI RKE2 cluster %q (tenant=%s, class=%s, infra=%s, k8s=%s, cp=%d, workers=%d) with default propose-only Guardrails", fullCls.Name, fullCls.TenantID, spec.ClusterClassName, spec.InfraProvider, spec.KubernetesVersion, spec.ControlPlaneNodes, spec.WorkerNodes),
		GitRef:         gb.RepoURL + "@" + gb.BaseBranch,
		ArgoSyncResult: fmt.Sprintf("%s/%s", ab.SyncStatus, ab.HealthStatus),
	})

	hubURL := firstNonEmpty(s.cfg.PublicHubURL, "http://opencube-hub.opencube-system.svc:8080")
	writeJSON(w, http.StatusCreated, ProvisionClusterResponse{
		Cluster:           fullCls,
		DefaultPolicy:     defPol,
		AgentToken:        agentToken,
		CAPIManifestYAML:  capiYAML,
		AgentManifestYAML: RenderLeastPrivilegeAgentManifest(fullCls, hubURL, agentToken, s.cfg.AgentImage),
		ArgoManifestYAML:  argocd.RenderOnboardingManifests(fullCls, gb, ab),
	})
}

func (s *Server) handleClusterCAPIManifest(w http.ResponseWriter, r *http.Request) {
	princ, _ := auth.PrincipalFromContext(r.Context())
	cls, err := s.cfg.Store.GetCluster(r.Context(), r.PathValue("id"))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "cluster not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := s.verifyClusterTenantAccess(princ, cls); err != nil {
		writeError(w, http.StatusForbidden, err.Error())
		return
	}
	if cls.OnboardingPath != "capi" {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("cluster %q uses onboarding_path=%q (not CAPI-provisioned)", cls.Name, cls.OnboardingPath))
		return
	}
	if cls.CAPISpec == nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("cluster %q is missing persisted capi_spec metadata", cls.Name))
		return
	}
	spec := capi.SpecFromDomain(cls.Name, cls.Labels, cls.CAPISpec)
	manifest, err := s.cfg.CAPIProvisioner.RenderClusterManifests(spec)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if r.URL.Query().Get("format") == "yaml" {
		w.Header().Set("Content-Type", "application/yaml")
		_, _ = w.Write([]byte(manifest))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"cluster_id":   cls.ID,
		"cluster_name": cls.Name,
		"capi_spec":    cls.CAPISpec,
		"manifest":     manifest,
	})
}

func (s *Server) handleListClusters(w http.ResponseWriter, r *http.Request) {
	princ, _ := auth.PrincipalFromContext(r.Context())
	tenantFilter, errStatus, errMsg := s.resolveTenantScope(princ, r)
	if errStatus != 0 {
		writeError(w, errStatus, errMsg)
		return
	}
	list, err := s.cfg.Store.ListClustersByTenant(r.Context(), tenantFilter)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if list == nil {
		list = []domain.Cluster{}
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) handleGetCluster(w http.ResponseWriter, r *http.Request) {
	princ, _ := auth.PrincipalFromContext(r.Context())
	cls, err := s.cfg.Store.GetCluster(r.Context(), r.PathValue("id"))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "cluster not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := s.verifyClusterTenantAccess(princ, cls); err != nil {
		writeError(w, http.StatusForbidden, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, cls)
}

func (s *Server) handleDeleteCluster(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	id := r.PathValue("id")
	cls, err := s.cfg.Store.GetCluster(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "cluster not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := s.verifyClusterTenantAccess(p, cls); err != nil {
		writeError(w, http.StatusForbidden, err.Error())
		return
	}
	if err := s.cfg.Store.DeleteCluster(r.Context(), cls.ID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "cluster not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.appendAudit(r.Context(), &domain.AuditEvent{
		TenantID:  cls.TenantID,
		ActorID:   p.ActorID,
		ActorType: string(p.Role),
		EventType: "cluster.removed",
		ClusterID: cls.ID,
		Evidence:  fmt.Sprintf("Removed cluster %q and its cluster-scoped policies from Hub registry", cls.Name),
	})
	writeJSON(w, http.StatusOK, map[string]any{"deleted": cls.ID})
}

func (s *Server) handleClusterAgentManifest(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	cls, err := s.cfg.Store.GetCluster(r.Context(), r.PathValue("id"))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "cluster not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := s.verifyClusterTenantAccess(p, cls); err != nil {
		writeError(w, http.StatusForbidden, err.Error())
		return
	}
	tok, err := s.cfg.Auth.IssueClusterAgentToken(cls.ID, 30*24*time.Hour)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.appendAudit(r.Context(), &domain.AuditEvent{
		TenantID:  cls.TenantID,
		ActorID:   p.ActorID,
		ActorType: string(p.Role),
		EventType: "agent.token_minted",
		ClusterID: cls.ID,
		Evidence:  fmt.Sprintf("Minted scoped agent enrollment token & manifest for cluster %q (%s)", cls.Name, cls.ID),
	})
	hubURL := firstNonEmpty(s.cfg.PublicHubURL, "http://opencube-hub.opencube-system.svc:8080")
	manifest := RenderLeastPrivilegeAgentManifest(cls, hubURL, tok, s.cfg.AgentImage)
	if r.URL.Query().Get("format") == "yaml" {
		w.Header().Set("Content-Type", "application/yaml")
		_, _ = w.Write([]byte(manifest))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"cluster_id":   cls.ID,
		"cluster_name": cls.Name,
		"agent_token":  tok,
		"manifest":     manifest,
	})
}

func (s *Server) handleClusterArgoManifest(w http.ResponseWriter, r *http.Request) {
	princ, _ := auth.PrincipalFromContext(r.Context())
	cls, err := s.cfg.Store.GetCluster(r.Context(), r.PathValue("id"))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "cluster not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := s.verifyClusterTenantAccess(princ, cls); err != nil {
		writeError(w, http.StatusForbidden, err.Error())
		return
	}
	if cls.GitBinding == nil || cls.ArgoBinding == nil {
		writeError(w, http.StatusNotFound, "cluster bindings not found")
		return
	}
	manifest := argocd.RenderOnboardingManifests(cls, cls.GitBinding, cls.ArgoBinding)
	writeJSON(w, http.StatusOK, map[string]any{
		"cluster_id": cls.ID,
		"manifest":   manifest,
	})
}

func (s *Server) resolveOptionalClusterFilter(ctx context.Context, raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if cls, err := s.cfg.Store.GetCluster(ctx, raw); err == nil {
		return cls.ID
	}
	return raw
}

func (s *Server) handleListPolicies(w http.ResponseWriter, r *http.Request) {
	princ, _ := auth.PrincipalFromContext(r.Context())
	tenantFilter, errStatus, errMsg := s.resolveTenantScope(princ, r)
	if errStatus != 0 {
		writeError(w, errStatus, errMsg)
		return
	}
	clusterFilter, cStatus, cErr := s.resolveClusterFilterForPrincipal(r.Context(), princ, r.URL.Query().Get("cluster_id"))
	if cStatus != 0 {
		writeError(w, cStatus, cErr)
		return
	}
	list, err := s.cfg.Store.ListPoliciesByTenant(r.Context(), tenantFilter, clusterFilter, true)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if list == nil {
		list = []domain.GuardrailPolicy{}
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) handleUpsertPolicy(w http.ResponseWriter, r *http.Request) {
	princ, _ := auth.PrincipalFromContext(r.Context())
	var pol domain.GuardrailPolicy
	if err := decodeJSON(w, r, &pol); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json body")
		return
	}
	var boundCluster *domain.Cluster
	if cid := strings.TrimSpace(pol.ClusterID); cid != "" {
		cls, err := s.cfg.Store.GetCluster(r.Context(), cid)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeError(w, http.StatusNotFound, fmt.Sprintf("cluster %q not found", cid))
				return
			}
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if err := s.verifyClusterTenantAccess(princ, cls); err != nil {
			writeError(w, http.StatusForbidden, err.Error())
			return
		}
		pol.ClusterID = cls.ID
		boundCluster = cls
	}

	reqTenant := strings.TrimSpace(pol.TenantID)
	if reqTenant == "" && boundCluster != nil {
		reqTenant = boundCluster.TenantID
	}
	targetTenant, tStatus, tErr := s.resolveWriteTenantID(princ, reqTenant)
	if tStatus != 0 {
		writeError(w, tStatus, tErr)
		return
	}
	if boundCluster != nil && firstNonEmpty(boundCluster.TenantID, domain.DefaultTenantID) != targetTenant {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("policy tenant_id %q does not match cluster %q tenant %q", targetTenant, boundCluster.ID, boundCluster.TenantID))
		return
	}
	if _, err := s.cfg.Store.GetTenant(r.Context(), targetTenant); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, fmt.Sprintf("tenant %q not found", targetTenant))
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	pol.TenantID = targetTenant

	if err := pol.ValidateV3(); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if princ.Role != auth.RoleAdmin && pol.Scope == domain.PolicyScopeGlobal && pol.TenantID == domain.DefaultTenantID {
		writeError(w, http.StatusForbidden, "only platform admins may create or modify platform-global policies in the default tenant")
		return
	}
	if err := s.cfg.Store.UpsertPolicyChecked(r.Context(), &pol, principalTenant(princ), princ.Role == auth.RoleAdmin); err != nil {
		if errors.Is(err, store.ErrPolicyOwnershipConflict) {
			writeError(w, http.StatusForbidden, err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.appendAudit(r.Context(), &domain.AuditEvent{
		TenantID:  pol.TenantID,
		ActorID:   princ.ActorID,
		ActorType: string(princ.Role),
		EventType: "policy.applied",
		ClusterID: pol.ClusterID,
		PolicyID:  pol.ID,
		Effect:    pol.Effect,
		Evidence:  fmt.Sprintf("Applied GuardrailPolicy %q (tenant=%s, scope=%s, effect=%s, priority=%d)", pol.Name, pol.TenantID, pol.Scope, pol.Effect, pol.Priority),
	})
	writeJSON(w, http.StatusCreated, pol)
}

func (s *Server) handleGetPolicy(w http.ResponseWriter, r *http.Request) {
	princ, _ := auth.PrincipalFromContext(r.Context())
	pol, err := s.cfg.Store.GetPolicy(r.Context(), r.PathValue("id"))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "policy not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	polTenant := firstNonEmpty(pol.TenantID, domain.DefaultTenantID)
	if princ.Role != auth.RoleAdmin && polTenant != principalTenant(princ) && !(polTenant == domain.DefaultTenantID && pol.Scope == domain.PolicyScopeGlobal) {
		writeError(w, http.StatusForbidden, fmt.Sprintf("tenant scope violation: policy %q belongs to tenant %q", pol.ID, polTenant))
		return
	}
	writeJSON(w, http.StatusOK, pol)
}

func (s *Server) handleDeletePolicy(w http.ResponseWriter, r *http.Request) {
	princ, _ := auth.PrincipalFromContext(r.Context())
	id := r.PathValue("id")
	pol, err := s.cfg.Store.GetPolicy(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "policy not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	polTenant := firstNonEmpty(pol.TenantID, domain.DefaultTenantID)
	if princ.Role != auth.RoleAdmin {
		if polTenant != principalTenant(princ) {
			writeError(w, http.StatusForbidden, fmt.Sprintf("tenant scope violation: cannot delete policy %q owned by tenant %q", pol.ID, polTenant))
			return
		}
		if pol.Scope == domain.PolicyScopeGlobal && polTenant == domain.DefaultTenantID {
			writeError(w, http.StatusForbidden, fmt.Sprintf("only platform admins may delete platform-global policy %q", pol.ID))
			return
		}
	}
	if err := s.cfg.Store.DeletePolicy(r.Context(), id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "policy not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.appendAudit(r.Context(), &domain.AuditEvent{
		TenantID:  polTenant,
		ActorID:   princ.ActorID,
		ActorType: string(princ.Role),
		EventType: "policy.deleted",
		ClusterID: pol.ClusterID,
		PolicyID:  pol.ID,
		Evidence:  fmt.Sprintf("Deleted GuardrailPolicy %q", pol.Name),
	})
	writeJSON(w, http.StatusOK, map[string]any{"deleted": pol.ID})
}

func (s *Server) handleListAgents(w http.ResponseWriter, r *http.Request) {
	princ, _ := auth.PrincipalFromContext(r.Context())
	tenantFilter, errStatus, errMsg := s.resolveTenantScope(princ, r)
	if errStatus != 0 {
		writeError(w, errStatus, errMsg)
		return
	}
	list, err := s.cfg.Store.ListAgentStatusesByTenant(r.Context(), tenantFilter)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if list == nil {
		list = []domain.AgentStatus{}
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) handleAgentHeartbeat(w http.ResponseWriter, r *http.Request) {
	princ, _ := auth.PrincipalFromContext(r.Context())
	var hb domain.AgentStatus
	if err := decodeJSON(w, r, &hb); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json body")
		return
	}
	if hb.ClusterID == "" && princ.ClusterID != "" {
		hb.ClusterID = princ.ClusterID
	}
	cls, err := s.cfg.Store.GetCluster(r.Context(), hb.ClusterID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			if scopeErr := auth.VerifyClusterScope(princ, hb.ClusterID); scopeErr != nil {
				writeError(w, http.StatusForbidden, scopeErr.Error())
				return
			}
			writeError(w, http.StatusNotFound, "cluster not registered")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := auth.VerifyClusterScope(princ, cls.ID); err != nil {
		writeError(w, http.StatusForbidden, err.Error())
		return
	}
	hb.ClusterID = cls.ID
	if princ.AuthMethod == "spiffe" {
		hb.SPIFFEID = princ.ActorID
	} else {
		hb.SPIFFEID = ""
	}
	if hb.AgentID == "" {
		hb.AgentID = "agent-" + cls.ID
	}
	if hb.ServiceAccount == "" {
		hb.ServiceAccount = "system:serviceaccount:opencube-system:opencube-agent"
	}
	if hb.Version == "" {
		hb.Version = Version
	}
	hb.LastHeartbeatAt = time.Now().UTC()
	if err := s.cfg.Store.UpsertAgentStatus(r.Context(), &hb); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, hb)
}

func (s *Server) resolveAndAuthorizeCluster(ctx context.Context, princ *auth.Principal, requestedClusterID string) (*domain.Cluster, int, string) {
	clusterID := strings.TrimSpace(requestedClusterID)
	if clusterID == "" && princ.ClusterID != "" {
		clusterID = princ.ClusterID
	}
	cls, err := s.cfg.Store.GetCluster(ctx, clusterID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			if scopeErr := auth.VerifyClusterScope(princ, clusterID); scopeErr != nil {
				return nil, http.StatusForbidden, scopeErr.Error()
			}
			return nil, http.StatusNotFound, "cluster not found"
		}
		return nil, http.StatusInternalServerError, err.Error()
	}
	if err := auth.VerifyClusterScope(princ, cls.ID); err != nil {
		return nil, http.StatusForbidden, err.Error()
	}
	if err := s.verifyClusterTenantAccess(princ, cls); err != nil {
		return nil, http.StatusForbidden, err.Error()
	}
	return cls, 0, ""
}

type SignalProcessResult struct {
	Signal       *domain.Signal   `json:"signal"`
	Incident     *domain.Incident `json:"incident"`
	Proposal     *domain.Proposal `json:"proposal"`
	Deduplicated bool             `json:"deduplicated,omitempty"`
}

type WebhookItemResult struct {
	Index        int              `json:"index"`
	Status       int              `json:"status"`
	Signal       *domain.Signal   `json:"signal,omitempty"`
	Incident     *domain.Incident `json:"incident,omitempty"`
	Proposal     *domain.Proposal `json:"proposal,omitempty"`
	Deduplicated bool             `json:"deduplicated,omitempty"`
	Error        string           `json:"error,omitempty"`
}

func validateSignalWorkloadKind(kind string) error {
	switch kind {
	case "Deployment", "StatefulSet", "DaemonSet", "Pod":
		return nil
	default:
		return fmt.Errorf("unsupported workload kind %q: must be Deployment, StatefulSet, DaemonSet, or Pod", kind)
	}
}

func validateSignalSeverity(sev domain.Severity) error {
	if domain.SeverityRank(sev) == 0 {
		return fmt.Errorf("invalid severity %q: must be one of info, low, medium, high, critical", sev)
	}
	return nil
}

func validateSignalType(sigType string) error {
	if sigType == "" {
		return errors.New("signal type is required")
	}
	if len(sigType) > 128 {
		return fmt.Errorf("signal type exceeds maximum length of 128 characters")
	}
	for _, r := range sigType {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("signal type %q contains control characters", sigType)
		}
	}
	return nil
}

func minFloat(vals ...float64) float64 {
	if len(vals) == 0 {
		return 0
	}
	m := vals[0]
	for _, v := range vals[1:] {
		if v < m {
			m = v
		}
	}
	return m
}

// processIngestedSignal executes the unified OpenCube V2 pipeline:
// Signal validation -> Incident correlation -> Hybrid Rules + LLM RCA -> Guardrails (deny | propose | auto-git) -> Git Bridge + Argo CD + Audit.
func (s *Server) processIngestedSignal(ctx context.Context, princ *auth.Principal, cls *domain.Cluster, sig *domain.Signal) (*SignalProcessResult, int, string) {
	sig.ClusterID = cls.ID
	if strings.TrimSpace(sig.ActorID) == "" {
		sig.ActorID = princ.ActorID
	}
	sig.Type = strings.TrimSpace(sig.Type)
	sig.Namespace = strings.TrimSpace(sig.Namespace)
	sig.Kind = strings.TrimSpace(sig.Kind)
	sig.ResourceName = strings.TrimSpace(sig.ResourceName)
	sig.ContainerName = strings.TrimSpace(sig.ContainerName)
	if sig.Namespace == "" {
		sig.Namespace = "default"
	}
	if sig.Kind == "" {
		sig.Kind = "Deployment"
	}
	if sig.Severity == "" {
		sig.Severity = domain.SeverityHigh
	}
	if sig.MonitoringURL == "" {
		sig.MonitoringURL = cls.MonitoringURL
	}
	if sig.Type == "" || sig.ResourceName == "" {
		return nil, http.StatusBadRequest, "signal type and resource_name are required"
	}
	if err := validateSignalType(sig.Type); err != nil {
		return nil, http.StatusBadRequest, err.Error()
	}
	if err := validateSignalWorkloadKind(sig.Kind); err != nil {
		return nil, http.StatusBadRequest, err.Error()
	}
	if err := validateSignalSeverity(sig.Severity); err != nil {
		return nil, http.StatusBadRequest, err.Error()
	}
	if err := domain.ValidateDNS1123Label(sig.Namespace); err != nil {
		return nil, http.StatusBadRequest, fmt.Sprintf("invalid namespace: %v", err)
	}
	if err := domain.ValidateDNS1123Subdomain(sig.ResourceName); err != nil {
		return nil, http.StatusBadRequest, fmt.Sprintf("invalid resource_name: %v", err)
	}
	if sig.ContainerName != "" {
		if err := domain.ValidateDNS1123Label(sig.ContainerName); err != nil {
			return nil, http.StatusBadRequest, fmt.Sprintf("invalid container_name: %v", err)
		}
	}
	if err := domain.ValidateHTTPURL(sig.MonitoringURL); err != nil {
		return nil, http.StatusBadRequest, fmt.Sprintf("invalid monitoring_url: %v", err)
	}

	if err := s.cfg.Store.CreateSignal(ctx, sig); err != nil {
		return nil, http.StatusInternalServerError, err.Error()
	}
	s.metrics.RecordSignalIngested(sig.Source, sig.Type, string(sig.Severity))
	s.publishEvent("signal.ingested", cls.TenantID, cls.ID, map[string]any{
		"signal_id":     sig.ID,
		"type":          sig.Type,
		"severity":      sig.Severity,
		"namespace":     sig.Namespace,
		"resource_name": sig.ResourceName,
	})

	inc, err := s.cfg.Store.CorrelateOrCreateIncident(ctx, sig)
	if err != nil {
		return nil, http.StatusInternalServerError, err.Error()
	}
	s.publishEvent("incident.updated", cls.TenantID, cls.ID, map[string]any{
		"incident_id":   inc.ID,
		"signal_type":   inc.SignalType,
		"severity":      inc.Severity,
		"status":        inc.Status,
		"namespace":     inc.Namespace,
		"resource_name": inc.ResourceName,
	})
	if inc.SignalCount == 1 && (inc.Severity == domain.SeverityHigh || inc.Severity == domain.SeverityCritical) {
		s.notifyChatOps(notify.Event{
			EventType:   "incident.created",
			Severity:    string(inc.Severity),
			Title:       fmt.Sprintf("[%s] %s on %s/%s", strings.ToUpper(string(inc.Severity)), inc.SignalType, inc.Namespace, inc.ResourceName),
			Summary:     inc.Summary,
			TenantID:    cls.TenantID,
			ClusterID:   cls.ID,
			ClusterName: cls.Name,
			Namespace:   inc.Namespace,
			Resource:    fmt.Sprintf("%s/%s", inc.ResourceKind, inc.ResourceName),
			IncidentID:  inc.ID,
			LinkURL:     firstNonEmpty(inc.MonitoringURL, s.cfg.PublicHubURL),
			LinkLabel:   "Inspect Incident",
		})
	}

	// Post-merge soak regression check: if a high/critical signal recurs for a workload with an
	// unverified auto-git proposal inside its active soak window, automatically git revert it
	// instead of opening a cascading remediation PR.
	if rolledBack, triggered := s.checkAndTriggerAutoRollback(ctx, cls, sig, inc); triggered {
		return &SignalProcessResult{
			Signal:   sig,
			Incident: inc,
			Proposal: rolledBack,
		}, http.StatusCreated, ""
	}

	var manifestRoot string
	if cls.GitBinding != nil {
		manifestRoot = cls.GitBinding.ManifestRoot
	}
	customRunbooks, _ := s.cfg.Store.ListEnabledRunbooksForTenant(ctx, cls.TenantID, cls.ID)
	readManifestFn := func(relPath string) (string, bool) {
		if s.cfg.GitBridge == nil {
			return "", false
		}
		return s.cfg.GitBridge.ReadManifest(ctx, cls.GitBinding, relPath)
	}
	plan, matchedRule := s.cfg.Rules.EvaluateWithRunbooks(*sig, manifestRoot, readManifestFn, customRunbooks, s.runbookSigningKey())

	confidence := deterministicRuleConfidence
	signedRunbook := false
	if matchedRule && plan != nil {
		signedRunbook = plan.SignedRunbook
		if plan.Confidence > 0 {
			confidence = plan.Confidence
		}
	}
	var rcaSummary string

	// Hybrid Intelligence: run RCA investigation automatically on unmatched signals or high/critical incidents.
	// Cap synchronous ingest timeout so agent/CLI callers never stall on a slow upstream LLM.
	if !matchedRule || inc.Severity == domain.SeverityHigh || inc.Severity == domain.SeverityCritical {
		if s.cfg.Investigator != nil {
			rcaStart := time.Now()
			llmCtx, llmCancel := context.WithTimeout(ctx, signalIngestLLMTimeout)
			rca, invErr := s.cfg.Investigator.Investigate(llmCtx, llm.InvestigationInput{
				Cluster:      cls,
				Incident:     inc,
				Signals:      []domain.Signal{*sig},
				ToolExecutor: s.newRCAToolExecutor(cls, inc),
			})
			llmCancel()
			rcaDur := time.Since(rcaStart)
			if invErr != nil {
				s.metrics.RecordLLMRCA(llm.ProviderOpenAICompat, "tool-loop", "fallback", rcaDur)
				log.Printf("opencube-hub: BYO LLM investigation failed during signal ingest for %s (%v); using deterministic RCA fallback", inc.ID, invErr)
				rca = llm.AnalyzeDeterministic(llm.InvestigationInput{
					Cluster:  cls,
					Incident: inc,
					Signals:  []domain.Signal{*sig},
				})
			} else if rca != nil {
				rcaMode := "deterministic"
				if rca.Provider == llm.ProviderOpenAICompat {
					if len(rca.ToolTrace) > 0 {
						rcaMode = "tool-loop"
					} else {
						rcaMode = "single-shot"
					}
				}
				s.metrics.RecordLLMRCA(rca.Provider, rcaMode, "ok", rcaDur)
			}
			if rca != nil {
				inc.RCA = rca
				_ = s.cfg.Store.UpdateIncidentRCA(ctx, inc.ID, rca)
				rcaSummary = rca.Summary
				if s.cfg.Investigator.HasRemoteEndpoint() && rca.Provider == llm.ProviderOpenAICompat {
					if matchedRule {
						if rca.RecommendedAction != "" && rca.RecommendedAction != plan.Action {
							// Disagreement between deterministic rule and LLM lowers confidence to force human review.
							confidence = minFloat(confidence, rca.Confidence, 0.50)
						} else if rca.Confidence < confidence {
							confidence = rca.Confidence
						}
					} else {
						confidence = rca.Confidence
						// If deterministic rules did not match, allow LLM's recommended declarative action to synthesize a GitOps proposal.
						if mappedSigType := mapRecommendedActionToSignalType(rca.RecommendedAction); mappedSigType != "" {
							synthSig := *sig
							synthSig.Type = mappedSigType
							if synthPlan, ok := s.cfg.Rules.Evaluate(synthSig, manifestRoot, readManifestFn); ok {
								plan = synthPlan
								matchedRule = true
								signedRunbook = false
								confidence = rca.Confidence
							}
						}
					}
				}
			}
		}
	}

	if !matchedRule {
		return &SignalProcessResult{
			Signal:   sig,
			Incident: inc,
			Proposal: nil,
		}, http.StatusCreated, ""
	}

	// Deduplicate open proposals for the same (cluster, namespace, resource, action) so repeated signals don't spam PRs.
	if existingProp, err := s.cfg.Store.FindOpenProposal(ctx, cls.ID, sig.Namespace, sig.ResourceName, plan.Action); err == nil {
		if inc.ProposalID == "" {
			_ = s.cfg.Store.UpdateIncidentProposalAndStatus(ctx, inc.ID, existingProp.ID, "proposed")
			inc.ProposalID = existingProp.ID
			inc.Status = "proposed"
		}
		return &SignalProcessResult{
			Signal:       sig,
			Incident:     inc,
			Proposal:     existingProp,
			Deduplicated: true,
		}, http.StatusCreated, ""
	}

	policies, err := s.cfg.Store.ListPoliciesForCluster(ctx, cls.TenantID, cls.ID)
	if err != nil {
		return nil, http.StatusInternalServerError, err.Error()
	}
	dec := s.cfg.Guardrails.Evaluate(policies, guardrails.CandidateAction{
		ClusterID:      cls.ID,
		ClusterLabels:  cls.Labels,
		SignalType:     sig.Type,
		RuleID:         plan.RuleID,
		Action:         plan.Action,
		Namespace:      sig.Namespace,
		NamespaceCount: 1,
		ResourceKind:   sig.Kind,
		ResourceName:   sig.ResourceName,
		Severity:       sig.Severity,
		ReplicaDelta:   plan.ReplicaDelta,
		Confidence:     confidence,
		SignedRunbook:  signedRunbook,
	}, time.Now().UTC())

	// Post-merge cooldown for auto-git: prevent cascading memory bumps or replica scale-outs
	// if an identical (cluster, namespace, resource, action) auto-git merge ran recently.
	if dec.Effect == domain.PolicyEffectAutoGit {
		cooldownSince := time.Now().UTC().Add(-autoGitCooldownWindow)
		if recent, rerr := s.cfg.Store.FindRecentAutoGitProposal(ctx, cls.ID, sig.Namespace, sig.ResourceName, plan.Action, cooldownSince); rerr == nil && recent != nil {
			reqRev := guardrails.DefaultReviewersForSeverity(sig.Severity, 1)
			dec.Effect = domain.PolicyEffectPropose
			dec.RequiredReviewers = reqRev
			dec.Reason = fmt.Sprintf("auto-git cooldown active for %s/%s (%s): recent autonomous merge %s completed within %s; downgraded to 'propose' requiring %d human reviewer(s)", sig.Namespace, sig.ResourceName, plan.Action, recent.ID, autoGitCooldownWindow, reqRev)
		}
	}
	s.metrics.RecordGuardrailDecision(string(dec.Effect))

	var argoUI string
	if cls.ArgoBinding != nil {
		argoUI = cls.ArgoBinding.ArgoUIURL
	}
	proposal := &domain.Proposal{
		TenantID:          firstNonEmpty(cls.TenantID, domain.DefaultTenantID),
		ClusterID:         cls.ID,
		IncidentID:        inc.ID,
		SignalID:          sig.ID,
		RuleID:            plan.RuleID,
		Action:            plan.Action,
		Title:             plan.Title,
		Rationale:         plan.Rationale,
		Namespace:         sig.Namespace,
		ResourceKind:      sig.Kind,
		ResourceName:      sig.ResourceName,
		Severity:          sig.Severity,
		ReplicaDelta:      plan.ReplicaDelta,
		Confidence:        confidence,
		RCASummary:        rcaSummary,
		FilePath:          plan.FilePath,
		ProposedManifest:  plan.ProposedManifest,
		UnifiedDiff:       plan.UnifiedDiff,
		PolicyID:          dec.PolicyID,
		PolicyName:        dec.PolicyName,
		Effect:            dec.Effect,
		DecisionReason:    dec.Reason,
		RequiredReviewers: dec.RequiredReviewers,
		MonitoringURL:     sig.MonitoringURL,
		ArgoUIURL:         argoUI,
		ActorID:           sig.ActorID,
	}

	if dec.Effect == domain.PolicyEffectDeny {
		proposal.Status = domain.ProposalStatusDenied
		if err := s.cfg.Store.CreateProposal(ctx, proposal); err != nil {
			return nil, http.StatusInternalServerError, err.Error()
		}
		s.metrics.RecordProposalOutcome("denied")
		s.appendAudit(ctx, &domain.AuditEvent{
			TenantID:   proposal.TenantID,
			ActorID:    sig.ActorID,
			ActorType:  string(princ.Role),
			EventType:  "guardrails.evaluated",
			ClusterID:  cls.ID,
			ProposalID: proposal.ID,
			PolicyID:   dec.PolicyID,
			Effect:     domain.PolicyEffectDeny,
			Evidence:   fmt.Sprintf("Blocked %s on %s/%s: %s", plan.Action, sig.Namespace, sig.ResourceName, dec.Reason),
		})
		s.publishEvent("proposal.updated", proposal.TenantID, cls.ID, map[string]any{
			"proposal_id": proposal.ID,
			"status":      proposal.Status,
			"effect":      proposal.Effect,
			"action":      proposal.Action,
		})
		return &SignalProcessResult{
			Signal:   sig,
			Incident: inc,
			Proposal: proposal,
		}, http.StatusCreated, ""
	}

	if s.cfg.GitBridge == nil {
		return nil, http.StatusServiceUnavailable, "git bridge is not configured"
	}

	if dec.Effect == domain.PolicyEffectAutoGit {
		proposal.Status = domain.ProposalStatusMerging
		if err := s.cfg.Store.CreateProposal(ctx, proposal); err != nil {
			if errors.Is(err, store.ErrDuplicateOpenProposal) {
				if existingProp, findErr := s.cfg.Store.FindOpenProposal(ctx, cls.ID, sig.Namespace, sig.ResourceName, plan.Action); findErr == nil {
					if inc.ProposalID == "" {
						_ = s.cfg.Store.UpdateIncidentProposalAndStatus(ctx, inc.ID, existingProp.ID, "proposed")
						inc.ProposalID = existingProp.ID
						inc.Status = "proposed"
					}
					return &SignalProcessResult{
						Signal:       sig,
						Incident:     inc,
						Proposal:     existingProp,
						Deduplicated: true,
					}, http.StatusCreated, ""
				}
			}
			return nil, http.StatusInternalServerError, err.Error()
		}

		prRes, err := s.cfg.GitBridge.OpenProposalPR(ctx, cls.GitBinding, proposal)
		if err != nil {
			proposal.Status = domain.ProposalStatusFailed
			proposal.ArgoSyncResult = "Git Bridge PR error: " + err.Error()
			_ = s.cfg.Store.UpdateProposal(ctx, proposal)
			s.appendAudit(ctx, &domain.AuditEvent{
				TenantID:   proposal.TenantID,
				ActorID:    sig.ActorID,
				ActorType:  string(princ.Role),
				EventType:  "proposal.pr_failed",
				ClusterID:  cls.ID,
				ProposalID: proposal.ID,
				PolicyID:   dec.PolicyID,
				Effect:     domain.PolicyEffectAutoGit,
				Evidence:   fmt.Sprintf("Failed to open auto-git PR for %s/%s: %v", sig.Namespace, sig.ResourceName, err),
			})
			return nil, http.StatusBadGateway, fmt.Sprintf("open git PR: %v", err)
		}

		proposal.GitBranch = prRes.Branch
		proposal.GitCommitSHA = prRes.CommitSHA
		proposal.PRNumber = prRes.PRNumber
		proposal.PRURL = prRes.PRURL

		approvedBy := "guardrails:auto-git:" + dec.PolicyID
		mergeSHA, err := s.cfg.GitBridge.MergeProposalPR(ctx, cls.GitBinding, proposal, approvedBy)
		if err != nil {
			reqRev := guardrails.DefaultReviewersForSeverity(proposal.Severity, 1)
			proposal.Status = domain.ProposalStatusProposed
			proposal.Effect = domain.PolicyEffectPropose
			proposal.RequiredReviewers = reqRev
			proposal.DecisionReason = fmt.Sprintf("auto-git merge failed; downgraded to 'propose' requiring %d human reviewer(s): %v", reqRev, err)
			proposal.ArgoSyncResult = "Auto-git merge failed; left PR open for human review: " + err.Error()
			_ = s.cfg.Store.UpdateProposal(ctx, proposal)
			_ = s.cfg.Store.UpdateIncidentProposalAndStatus(ctx, inc.ID, proposal.ID, "proposed")
			inc.ProposalID = proposal.ID
			inc.Status = "proposed"
			s.appendAudit(ctx, &domain.AuditEvent{
				TenantID:   proposal.TenantID,
				ActorID:    approvedBy,
				ActorType:  "guardrails",
				EventType:  "proposal.merge_failed",
				ClusterID:  cls.ID,
				ProposalID: proposal.ID,
				PolicyID:   dec.PolicyID,
				Effect:     domain.PolicyEffectPropose,
				PRURL:      proposal.PRURL,
				Evidence:   fmt.Sprintf("Auto-git merge failed for PR #%d (%s/%s); downgraded to 'propose' (%d reviewer(s) required): %v", proposal.PRNumber, sig.Namespace, sig.ResourceName, reqRev, err),
			})
			return nil, http.StatusBadGateway, fmt.Sprintf("auto-git merge PR: %v", err)
		}

		proposal.ApprovedBy = approvedBy
		proposal.Approvals = []string{approvedBy}
		proposal.GitCommitSHA = mergeSHA
		proposal.Status = domain.ProposalStatusApproved
		s.stampProposalMergeSoak(proposal, time.Now().UTC())

		argoSummary := "Auto-merged to Git; Argo CD sync pending"
		if cls.ArgoBinding != nil && s.cfg.ArgoAdapter != nil {
			snap, rerr := s.cfg.ArgoAdapter.RefreshStatus(ctx, cls.ArgoBinding, mergeSHA)
			if rerr == nil {
				cls.ArgoBinding.SyncStatus = snap.SyncStatus
				cls.ArgoBinding.HealthStatus = snap.HealthStatus
				cls.ArgoBinding.LastSyncedRev = snap.LastSyncedRev
				_ = s.cfg.Store.UpsertArgoBinding(ctx, cls.ArgoBinding)
				argoSummary = snap.Summary
				if snap.SyncStatus == "Synced" {
					proposal.Status = domain.ProposalStatusSynced
				}
			} else {
				argoSummary = fmt.Sprintf("Auto-merged to Git; Argo CD status check failed: %v", rerr)
			}
		}
		proposal.ArgoSyncResult = argoSummary
		if err := s.cfg.Store.UpdateProposal(ctx, proposal); err != nil {
			return nil, http.StatusInternalServerError, err.Error()
		}
		_ = s.cfg.Store.UpdateIncidentProposalAndStatus(ctx, inc.ID, proposal.ID, "resolved")
		inc.ProposalID = proposal.ID
		inc.Status = "resolved"

		baseBranch := "main"
		if cls.GitBinding != nil && cls.GitBinding.BaseBranch != "" {
			baseBranch = cls.GitBinding.BaseBranch
		}
		s.metrics.RecordProposalOutcome("auto_merged")
		s.appendAudit(ctx, &domain.AuditEvent{
			TenantID:       proposal.TenantID,
			ActorID:        approvedBy,
			ActorType:      "guardrails",
			EventType:      "proposal.auto_git_applied",
			ClusterID:      cls.ID,
			ProposalID:     proposal.ID,
			PolicyID:       dec.PolicyID,
			Effect:         domain.PolicyEffectAutoGit,
			Evidence:       fmt.Sprintf("GuardrailPolicy %q auto-merged allowlisted runbook %s/%s (PR #%d, confidence=%.2f, initiated by %s) to %s", dec.PolicyName, plan.RuleID, plan.Action, proposal.PRNumber, confidence, sig.ActorID, baseBranch),
			GitRef:         fmt.Sprintf("%s@%s", baseBranch, shortSHA(mergeSHA)),
			PRURL:          proposal.PRURL,
			ArgoSyncResult: argoSummary,
		})
		s.publishEvent("proposal.updated", proposal.TenantID, cls.ID, map[string]any{
			"proposal_id": proposal.ID,
			"status":      proposal.Status,
			"effect":      proposal.Effect,
			"action":      proposal.Action,
		})
		s.notifyChatOps(notify.Event{
			EventType:   "proposal.auto_git_applied",
			Severity:    string(proposal.Severity),
			Title:       fmt.Sprintf("Auto-Git Merged: %s", proposal.Title),
			Summary:     fmt.Sprintf("GuardrailPolicy %q auto-merged %s on %s/%s (soak monitoring active)", dec.PolicyName, proposal.Action, proposal.Namespace, proposal.ResourceName),
			TenantID:    proposal.TenantID,
			ClusterID:   cls.ID,
			ClusterName: cls.Name,
			Namespace:   proposal.Namespace,
			Resource:    fmt.Sprintf("%s/%s", proposal.ResourceKind, proposal.ResourceName),
			ProposalID:  proposal.ID,
			Action:      proposal.Action,
			Effect:      string(domain.PolicyEffectAutoGit),
			LinkURL:     firstNonEmpty(proposal.PRURL, s.cfg.PublicHubURL),
			LinkLabel:   "Inspect Auto-Merged PR",
		})

		return &SignalProcessResult{
			Signal:   sig,
			Incident: inc,
			Proposal: proposal,
		}, http.StatusCreated, ""
	}

	// Effect == propose: open Git PR via Git Bridge (never mutate live cluster)
	proposal.Status = domain.ProposalStatusProposed
	if err := s.cfg.Store.CreateProposal(ctx, proposal); err != nil {
		if errors.Is(err, store.ErrDuplicateOpenProposal) {
			if existingProp, findErr := s.cfg.Store.FindOpenProposal(ctx, cls.ID, sig.Namespace, sig.ResourceName, plan.Action); findErr == nil {
				if inc.ProposalID == "" {
					_ = s.cfg.Store.UpdateIncidentProposalAndStatus(ctx, inc.ID, existingProp.ID, "proposed")
					inc.ProposalID = existingProp.ID
					inc.Status = "proposed"
				}
				return &SignalProcessResult{
					Signal:       sig,
					Incident:     inc,
					Proposal:     existingProp,
					Deduplicated: true,
				}, http.StatusCreated, ""
			}
		}
		return nil, http.StatusInternalServerError, err.Error()
	}

	prRes, err := s.cfg.GitBridge.OpenProposalPR(ctx, cls.GitBinding, proposal)
	if err != nil {
		proposal.Status = domain.ProposalStatusFailed
		proposal.ArgoSyncResult = "Git Bridge PR error: " + err.Error()
		_ = s.cfg.Store.UpdateProposal(ctx, proposal)
		s.metrics.RecordProposalOutcome("failed")
		s.appendAudit(ctx, &domain.AuditEvent{
			TenantID:   proposal.TenantID,
			ActorID:    sig.ActorID,
			ActorType:  string(princ.Role),
			EventType:  "proposal.pr_failed",
			ClusterID:  cls.ID,
			ProposalID: proposal.ID,
			PolicyID:   dec.PolicyID,
			Effect:     domain.PolicyEffectPropose,
			Evidence:   fmt.Sprintf("Failed to open Git PR for %s/%s: %v", sig.Namespace, sig.ResourceName, err),
		})
		return nil, http.StatusBadGateway, fmt.Sprintf("open git PR: %v", err)
	}

	proposal.GitBranch = prRes.Branch
	proposal.GitCommitSHA = prRes.CommitSHA
	proposal.PRNumber = prRes.PRNumber
	proposal.PRURL = prRes.PRURL
	proposal.ArgoSyncResult = "Pending PR review & merge (Argo CD awaits desired-state commit)"
	_ = s.cfg.Store.UpdateProposal(ctx, proposal)
	_ = s.cfg.Store.UpdateIncidentProposalAndStatus(ctx, inc.ID, proposal.ID, "proposed")
	inc.ProposalID = proposal.ID
	inc.Status = "proposed"
	s.metrics.RecordProposalOutcome("opened")

	s.appendAudit(ctx, &domain.AuditEvent{
		TenantID:       proposal.TenantID,
		ActorID:        sig.ActorID,
		ActorType:      string(princ.Role),
		EventType:      "proposal.pr_opened",
		ClusterID:      cls.ID,
		ProposalID:     proposal.ID,
		PolicyID:       dec.PolicyID,
		Effect:         domain.PolicyEffectPropose,
		Evidence:       fmt.Sprintf("Rule %s proposed %q; Guardrail %q allowed PR (%d reviewer(s) required)", plan.RuleID, proposal.Title, dec.PolicyName, dec.RequiredReviewers),
		GitRef:         fmt.Sprintf("%s@%s", prRes.Branch, shortSHA(prRes.CommitSHA)),
		PRURL:          prRes.PRURL,
		ArgoSyncResult: proposal.ArgoSyncResult,
	})
	s.publishEvent("proposal.updated", proposal.TenantID, cls.ID, map[string]any{
		"proposal_id": proposal.ID,
		"status":      proposal.Status,
		"effect":      proposal.Effect,
		"action":      proposal.Action,
	})
	s.notifyChatOps(notify.Event{
		EventType:   "proposal.pr_opened",
		Severity:    string(proposal.Severity),
		Title:       fmt.Sprintf("PR Opened (Review Required): %s", proposal.Title),
		Summary:     fmt.Sprintf("GuardrailPolicy %q opened PR #%d for %s on %s/%s (%d reviewer(s) required)", dec.PolicyName, proposal.PRNumber, proposal.Action, proposal.Namespace, proposal.ResourceName, dec.RequiredReviewers),
		TenantID:    proposal.TenantID,
		ClusterID:   cls.ID,
		ClusterName: cls.Name,
		Namespace:   proposal.Namespace,
		Resource:    fmt.Sprintf("%s/%s", proposal.ResourceKind, proposal.ResourceName),
		ProposalID:  proposal.ID,
		Action:      proposal.Action,
		Effect:      string(domain.PolicyEffectPropose),
		LinkURL:     firstNonEmpty(prRes.PRURL, s.cfg.PublicHubURL),
		LinkLabel:   "Review GitOps PR",
	})

	return &SignalProcessResult{
		Signal:   sig,
		Incident: inc,
		Proposal: proposal,
	}, http.StatusCreated, ""
}

type SignalIngestRequest struct {
	Signal   *domain.Signal       `json:"signal,omitempty"`
	K8sEvent *signals.K8sRawEvent `json:"k8s_event,omitempty"`
	// Direct fields supported for ergonomic CLI/API usage
	ClusterID     string             `json:"cluster_id,omitempty"`
	Source        string             `json:"source,omitempty"`
	Type          string             `json:"type,omitempty"`
	Severity      domain.Severity    `json:"severity,omitempty"`
	Namespace     string             `json:"namespace,omitempty"`
	Kind          string             `json:"kind,omitempty"`
	ResourceName  string             `json:"resource_name,omitempty"`
	ContainerName string             `json:"container_name,omitempty"`
	Message       string             `json:"message,omitempty"`
	Metrics       map[string]float64 `json:"metrics,omitempty"`
	MonitoringURL string             `json:"monitoring_url,omitempty"`
}

func (s *Server) handleIngestSignal(w http.ResponseWriter, r *http.Request) {
	princ, _ := auth.PrincipalFromContext(r.Context())
	var req SignalIngestRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json body")
		return
	}

	clusterID := req.ClusterID
	if req.Signal != nil && req.Signal.ClusterID != "" {
		clusterID = req.Signal.ClusterID
	}
	cls, errStatus, errMsg := s.resolveAndAuthorizeCluster(r.Context(), princ, clusterID)
	if errStatus != 0 {
		writeError(w, errStatus, errMsg)
		return
	}

	var sig *domain.Signal
	if req.K8sEvent != nil {
		normalized, ok := signals.NormalizeK8sEvent(cls.ID, princ.ActorID, cls.MonitoringURL, *req.K8sEvent)
		if !ok {
			writeJSON(w, http.StatusAccepted, map[string]any{"ignored": true, "reason": "k8s event did not match actionable warning pattern"})
			return
		}
		sig = normalized
	} else if req.Signal != nil {
		sig = req.Signal
		sig.ActorID = princ.ActorID
	} else {
		sig = &domain.Signal{
			ClusterID:     cls.ID,
			Source:        firstNonEmpty(req.Source, "k8s-events"),
			Type:          req.Type,
			Severity:      req.Severity,
			Namespace:     firstNonEmpty(req.Namespace, "default"),
			Kind:          firstNonEmpty(req.Kind, "Deployment"),
			ResourceName:  req.ResourceName,
			ContainerName: req.ContainerName,
			Message:       req.Message,
			Metrics:       req.Metrics,
			MonitoringURL: firstNonEmpty(req.MonitoringURL, cls.MonitoringURL),
			ActorID:       princ.ActorID,
		}
	}

	res, status, procErr := s.processIngestedSignal(r.Context(), princ, cls, sig)
	if procErr != "" {
		writeError(w, status, procErr)
		return
	}
	writeJSON(w, status, res)
}

func clusterMatchesTarget(cls *domain.Cluster, candidate string) bool {
	c := strings.TrimSpace(candidate)
	if c == "" {
		return true
	}
	return c == cls.ID || c == cls.Name
}

func (s *Server) processWebhookBatch(w http.ResponseWriter, r *http.Request, princ *auth.Principal, cls *domain.Cluster, normalized []domain.Signal) {
	results := make([]WebhookItemResult, 0, len(normalized))
	ingestedCount := 0
	failedCount := 0
	var firstSuccess *SignalProcessResult
	firstErrStatus := 0
	firstErrMsg := ""

	for i := range normalized {
		res, status, procErr := s.processIngestedSignal(r.Context(), princ, cls, &normalized[i])
		if procErr != "" {
			failedCount++
			if firstErrStatus == 0 {
				firstErrStatus = status
				firstErrMsg = procErr
			}
			results = append(results, WebhookItemResult{
				Index:  i,
				Status: status,
				Error:  procErr,
			})
			continue
		}
		ingestedCount++
		if firstSuccess == nil {
			firstSuccess = res
		}
		results = append(results, WebhookItemResult{
			Index:        i,
			Status:       status,
			Signal:       res.Signal,
			Incident:     res.Incident,
			Proposal:     res.Proposal,
			Deduplicated: res.Deduplicated,
		})
	}

	resp := map[string]any{
		"ingested": ingestedCount,
		"failed":   failedCount,
		"results":  results,
	}
	if firstSuccess != nil {
		resp["signal"] = firstSuccess.Signal
		resp["incident"] = firstSuccess.Incident
		resp["proposal"] = firstSuccess.Proposal
	}
	if failedCount == 0 {
		writeJSON(w, http.StatusCreated, resp)
		return
	}
	if ingestedCount > 0 {
		writeJSON(w, http.StatusMultiStatus, resp)
		return
	}
	resp["error"] = firstErrMsg
	if firstErrStatus == 0 {
		firstErrStatus = http.StatusBadRequest
	}
	writeJSON(w, firstErrStatus, resp)
}

func (s *Server) handleIngestAlertmanager(w http.ResponseWriter, r *http.Request) {
	princ, _ := auth.PrincipalFromContext(r.Context())
	var payload signals.AlertmanagerPayload
	if err := decodeJSON(w, r, &payload); err != nil {
		writeError(w, http.StatusBadRequest, "invalid alertmanager json payload")
		return
	}
	if len(payload.Alerts) > maxWebhookBatchSize {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("alertmanager batch size %d exceeds maximum allowed %d alerts per request", len(payload.Alerts), maxWebhookBatchSize))
		return
	}

	clusterID := firstNonEmpty(
		r.URL.Query().Get("cluster_id"),
		r.Header.Get("X-OpenCube-Cluster-ID"),
		payload.CommonLabels["cluster_id"],
		payload.CommonLabels["cluster"],
	)
	if clusterID == "" && len(payload.Alerts) > 0 {
		clusterID = firstNonEmpty(payload.Alerts[0].Labels["cluster_id"], payload.Alerts[0].Labels["cluster"])
	}

	cls, errStatus, errMsg := s.resolveAndAuthorizeCluster(r.Context(), princ, clusterID)
	if errStatus != 0 {
		writeError(w, errStatus, errMsg)
		return
	}

	conflictStatus := http.StatusBadRequest
	if princ.Role == auth.RoleAgent {
		conflictStatus = http.StatusForbidden
	}
	for _, key := range []string{"cluster_id", "cluster"} {
		if val := strings.TrimSpace(payload.CommonLabels[key]); !clusterMatchesTarget(cls, val) {
			writeError(w, conflictStatus, fmt.Sprintf("alertmanager commonLabels.%s=%q conflicts with resolved cluster %q (%s)", key, val, cls.Name, cls.ID))
			return
		}
	}
	for idx, alert := range payload.Alerts {
		for _, key := range []string{"cluster_id", "cluster"} {
			if val := strings.TrimSpace(alert.Labels[key]); !clusterMatchesTarget(cls, val) {
				writeError(w, conflictStatus, fmt.Sprintf("alertmanager alert[%d] label %s=%q conflicts with resolved cluster %q (%s)", idx, key, val, cls.Name, cls.ID))
				return
			}
		}
	}

	normalized, err := signals.NormalizeAlertmanagerWebhook(cls.ID, princ.ActorID, cls.MonitoringURL, payload)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if len(normalized) == 0 {
		writeJSON(w, http.StatusAccepted, map[string]any{
			"ingested": 0,
			"results":  []WebhookItemResult{},
			"ignored":  true,
			"reason":   "no firing actionable alerts in webhook payload",
		})
		return
	}

	s.processWebhookBatch(w, r, princ, cls, normalized)
}

func (s *Server) handleIngestOTel(w http.ResponseWriter, r *http.Request) {
	princ, _ := auth.PrincipalFromContext(r.Context())
	var payload signals.OTelSignalPayload
	if err := decodeJSON(w, r, &payload); err != nil {
		writeError(w, http.StatusBadRequest, "invalid otel json payload")
		return
	}
	if len(payload.Records) > maxWebhookBatchSize {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("otel batch size %d exceeds maximum allowed %d records per request", len(payload.Records), maxWebhookBatchSize))
		return
	}

	clusterID := firstNonEmpty(
		r.URL.Query().Get("cluster_id"),
		r.Header.Get("X-OpenCube-Cluster-ID"),
		payload.ClusterID,
		payload.ResourceAttributes["k8s.cluster.id"],
		payload.ResourceAttributes["k8s.cluster.name"],
	)
	if clusterID == "" && len(payload.Records) > 0 {
		clusterID = firstNonEmpty(
			payload.Records[0].ResourceAttributes["k8s.cluster.id"],
			payload.Records[0].ResourceAttributes["k8s.cluster.name"],
		)
	}

	cls, errStatus, errMsg := s.resolveAndAuthorizeCluster(r.Context(), princ, clusterID)
	if errStatus != 0 {
		writeError(w, errStatus, errMsg)
		return
	}

	conflictStatus := http.StatusBadRequest
	if princ.Role == auth.RoleAgent {
		conflictStatus = http.StatusForbidden
	}
	if !clusterMatchesTarget(cls, payload.ClusterID) {
		writeError(w, conflictStatus, fmt.Sprintf("otel payload cluster_id=%q conflicts with resolved cluster %q (%s)", payload.ClusterID, cls.Name, cls.ID))
		return
	}
	for _, key := range []string{"k8s.cluster.id", "k8s.cluster.name"} {
		if val := strings.TrimSpace(payload.ResourceAttributes[key]); !clusterMatchesTarget(cls, val) {
			writeError(w, conflictStatus, fmt.Sprintf("otel resource_attributes.%s=%q conflicts with resolved cluster %q (%s)", key, val, cls.Name, cls.ID))
			return
		}
	}
	for idx, rec := range payload.Records {
		for _, key := range []string{"k8s.cluster.id", "k8s.cluster.name"} {
			if val := strings.TrimSpace(rec.ResourceAttributes[key]); !clusterMatchesTarget(cls, val) {
				writeError(w, conflictStatus, fmt.Sprintf("otel record[%d] resource_attributes.%s=%q conflicts with resolved cluster %q (%s)", idx, key, val, cls.Name, cls.ID))
				return
			}
			if val := strings.TrimSpace(rec.Attributes[key]); !clusterMatchesTarget(cls, val) {
				writeError(w, conflictStatus, fmt.Sprintf("otel record[%d] attributes.%s=%q conflicts with resolved cluster %q (%s)", idx, key, val, cls.Name, cls.ID))
				return
			}
		}
	}

	normalized, err := signals.NormalizeOTelPayload(cls.ID, princ.ActorID, cls.MonitoringURL, payload)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if len(normalized) == 0 {
		writeJSON(w, http.StatusAccepted, map[string]any{
			"ingested": 0,
			"results":  []WebhookItemResult{},
			"ignored":  true,
			"reason":   "no actionable OpenTelemetry records in payload",
		})
		return
	}

	s.processWebhookBatch(w, r, princ, cls, normalized)
}

func (s *Server) handleListSignals(w http.ResponseWriter, r *http.Request) {
	princ, _ := auth.PrincipalFromContext(r.Context())
	tenantFilter, errStatus, errMsg := s.resolveTenantScope(princ, r)
	if errStatus != 0 {
		writeError(w, errStatus, errMsg)
		return
	}
	clusterFilter, cStatus, cErr := s.resolveClusterFilterForPrincipal(r.Context(), princ, r.URL.Query().Get("cluster_id"))
	if cStatus != 0 {
		writeError(w, cStatus, cErr)
		return
	}
	list, err := s.cfg.Store.ListSignalsByTenant(r.Context(), tenantFilter, clusterFilter)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if list == nil {
		list = []domain.Signal{}
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) handleListIncidents(w http.ResponseWriter, r *http.Request) {
	princ, _ := auth.PrincipalFromContext(r.Context())
	tenantFilter, errStatus, errMsg := s.resolveTenantScope(princ, r)
	if errStatus != 0 {
		writeError(w, errStatus, errMsg)
		return
	}
	clusterFilter, cStatus, cErr := s.resolveClusterFilterForPrincipal(r.Context(), princ, r.URL.Query().Get("cluster_id"))
	if cStatus != 0 {
		writeError(w, cStatus, cErr)
		return
	}
	list, err := s.cfg.Store.ListIncidentsByTenant(r.Context(), tenantFilter, clusterFilter)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if list == nil {
		list = []domain.Incident{}
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) handleGetIncident(w http.ResponseWriter, r *http.Request) {
	princ, _ := auth.PrincipalFromContext(r.Context())
	inc, err := s.cfg.Store.GetIncident(r.Context(), r.PathValue("id"))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "incident not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	cls, cerr := s.cfg.Store.GetCluster(r.Context(), inc.ClusterID)
	if cerr != nil {
		if errors.Is(cerr, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "incident cluster not found")
			return
		}
		writeError(w, http.StatusInternalServerError, cerr.Error())
		return
	}
	if err := s.verifyClusterTenantAccess(princ, cls); err != nil {
		writeError(w, http.StatusForbidden, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, inc)
}

func (s *Server) handleInvestigateIncident(w http.ResponseWriter, r *http.Request) {
	princ, _ := auth.PrincipalFromContext(r.Context())
	inc, err := s.cfg.Store.GetIncident(r.Context(), r.PathValue("id"))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "incident not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	cls, cerr := s.cfg.Store.GetCluster(r.Context(), inc.ClusterID)
	if cerr != nil {
		if errors.Is(cerr, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "incident cluster not found")
			return
		}
		writeError(w, http.StatusInternalServerError, cerr.Error())
		return
	}
	if err := s.verifyClusterTenantAccess(princ, cls); err != nil {
		writeError(w, http.StatusForbidden, err.Error())
		return
	}
	sigs, _ := s.cfg.Store.ListSignalsForWorkload(r.Context(), inc.ClusterID, inc.Namespace, inc.ResourceName, 20)

	rcaStart := time.Now()
	rca, err := s.cfg.Investigator.Investigate(r.Context(), llm.InvestigationInput{
		Cluster:      cls,
		Incident:     inc,
		Signals:      sigs,
		ToolExecutor: s.newRCAToolExecutor(cls, inc),
	})
	rcaDur := time.Since(rcaStart)
	if err != nil {
		s.metrics.RecordLLMRCA(llm.ProviderOpenAICompat, "tool-loop", "error", rcaDur)
		log.Printf("opencube-hub: on-demand LLM investigation failed for incident %s: %v", inc.ID, err)
		writeError(w, http.StatusBadGateway, "upstream LLM investigation failed")
		return
	}
	rcaMode := "deterministic"
	if rca.Provider == llm.ProviderOpenAICompat {
		if len(rca.ToolTrace) > 0 {
			rcaMode = "tool-loop"
		} else {
			rcaMode = "single-shot"
		}
	}
	s.metrics.RecordLLMRCA(rca.Provider, rcaMode, "ok", rcaDur)
	if err := s.cfg.Store.UpdateIncidentRCA(r.Context(), inc.ID, rca); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	inc.RCA = rca

	if inc.ProposalID != "" {
		if prop, perr := s.cfg.Store.GetProposal(r.Context(), inc.ProposalID); perr == nil {
			prop.RCASummary = rca.Summary
			if prop.Confidence == 0 {
				prop.Confidence = rca.Confidence
			}
			_ = s.cfg.Store.UpdateProposal(r.Context(), prop)
		}
	}

	var incTenant string
	if cls != nil {
		incTenant = cls.TenantID
	}
	s.appendAudit(r.Context(), &domain.AuditEvent{
		TenantID:   incTenant,
		ActorID:    princ.ActorID,
		ActorType:  string(princ.Role),
		EventType:  "incident.investigated",
		ClusterID:  inc.ClusterID,
		ProposalID: inc.ProposalID,
		Evidence:   fmt.Sprintf("Executed RCA investigation on incident %s (%s/%s) via %s/%s: confidence=%.2f recommended=%s", inc.ID, inc.Namespace, inc.ResourceName, rca.Provider, rca.Model, rca.Confidence, rca.RecommendedAction),
	})

	writeJSON(w, http.StatusOK, inc)
}

func (s *Server) handleListSidecars(w http.ResponseWriter, r *http.Request) {
	princ, _ := auth.PrincipalFromContext(r.Context())
	tenantFilter, errStatus, errMsg := s.resolveTenantScope(princ, r)
	if errStatus != 0 {
		writeError(w, errStatus, errMsg)
		return
	}
	clusterFilter, cStatus, cErr := s.resolveClusterFilterForPrincipal(r.Context(), princ, r.URL.Query().Get("cluster_id"))
	if cStatus != 0 {
		writeError(w, cStatus, cErr)
		return
	}
	list, err := s.cfg.Store.ListSidecarBindingsByTenant(r.Context(), tenantFilter, clusterFilter)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if list == nil {
		list = []domain.SidecarBinding{}
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) handleEnableSidecar(w http.ResponseWriter, r *http.Request) {
	princ, _ := auth.PrincipalFromContext(r.Context())
	var sb domain.SidecarBinding
	if err := decodeJSON(w, r, &sb); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json body")
		return
	}
	cls, err := s.cfg.Store.GetCluster(r.Context(), sb.ClusterID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "cluster not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := s.verifyClusterTenantAccess(princ, cls); err != nil {
		writeError(w, http.StatusForbidden, err.Error())
		return
	}
	sb.ClusterID = cls.ID
	sb.Enabled = true
	if err := sb.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if guardrails.DefaultProtectedNamespaces[sb.Namespace] {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("sidecar injection into protected system namespace %q is forbidden", sb.Namespace))
		return
	}
	crdYAML, err := sidecar.RenderSidecarInjectCRD(&sb)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.cfg.Store.UpsertSidecarBinding(r.Context(), &sb); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	sb.ManifestYAML = crdYAML

	s.appendAudit(r.Context(), &domain.AuditEvent{
		TenantID:  cls.TenantID,
		ActorID:   princ.ActorID,
		ActorType: string(princ.Role),
		EventType: "sidecar.enabled",
		ClusterID: sb.ClusterID,
		Evidence:  fmt.Sprintf("Enabled opt-in observer sidecar %s for %s %s/%s (metrics_port=%d, log_tail_lines=%d, zero Git/LLM credentials)", sb.ID, sb.WorkloadKind, sb.Namespace, sb.WorkloadName, sb.MetricsPort, sb.LogTailLines),
	})
	writeJSON(w, http.StatusCreated, sb)
}

func (s *Server) handleSidecarManifest(w http.ResponseWriter, r *http.Request) {
	princ, _ := auth.PrincipalFromContext(r.Context())
	sb, err := s.cfg.Store.GetSidecarBinding(r.Context(), r.PathValue("id"))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "sidecar binding not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	cls, cerr := s.cfg.Store.GetCluster(r.Context(), sb.ClusterID)
	if cerr != nil {
		if errors.Is(cerr, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "sidecar cluster not found")
			return
		}
		writeError(w, http.StatusInternalServerError, cerr.Error())
		return
	}
	if err := s.verifyClusterTenantAccess(princ, cls); err != nil {
		writeError(w, http.StatusForbidden, err.Error())
		return
	}
	crdYAML, err := sidecar.RenderSidecarInjectCRD(sb)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if r.URL.Query().Get("format") == "yaml" {
		w.Header().Set("Content-Type", "application/yaml")
		_, _ = w.Write([]byte(crdYAML))
		return
	}
	sb.ManifestYAML = crdYAML
	writeJSON(w, http.StatusOK, map[string]any{
		"sidecar":  sb,
		"manifest": crdYAML,
	})
}

func (s *Server) handleDisableSidecar(w http.ResponseWriter, r *http.Request) {
	princ, _ := auth.PrincipalFromContext(r.Context())
	id := r.PathValue("id")
	existing, err := s.cfg.Store.GetSidecarBinding(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "sidecar binding not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	cls, cerr := s.cfg.Store.GetCluster(r.Context(), existing.ClusterID)
	if cerr != nil {
		if errors.Is(cerr, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "sidecar cluster not found")
			return
		}
		writeError(w, http.StatusInternalServerError, cerr.Error())
		return
	}
	if err := s.verifyClusterTenantAccess(princ, cls); err != nil {
		writeError(w, http.StatusForbidden, err.Error())
		return
	}
	clsTenant := cls.TenantID
	sb, err := s.cfg.Store.DisableSidecarBinding(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "sidecar binding not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.appendAudit(r.Context(), &domain.AuditEvent{
		TenantID:  clsTenant,
		ActorID:   princ.ActorID,
		ActorType: string(princ.Role),
		EventType: "sidecar.disabled",
		ClusterID: sb.ClusterID,
		Evidence:  fmt.Sprintf("Disabled opt-in observer sidecar %s for %s %s/%s", sb.ID, sb.WorkloadKind, sb.Namespace, sb.WorkloadName),
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"disabled": sb.ID,
		"deleted":  sb.ID,
		"sidecar":  sb,
	})
}

func (s *Server) handleMutateSidecarWebhook(w http.ResponseWriter, r *http.Request) {
	princ, _ := auth.PrincipalFromContext(r.Context())
	var review sidecar.AdmissionReviewRequest
	if err := decodeJSON(w, r, &review); err != nil {
		writeJSON(w, http.StatusOK, sidecar.AdmissionReviewError("admission.k8s.io/v1", "", http.StatusBadRequest, "invalid admission review json"))
		return
	}

	clusterID := firstNonEmpty(
		r.URL.Query().Get("cluster_id"),
		r.Header.Get("X-OpenCube-Cluster-ID"),
	)
	cls, errStatus, errMsg := s.resolveAndAuthorizeCluster(r.Context(), princ, clusterID)
	if errStatus != 0 {
		writeError(w, errStatus, errMsg)
		return
	}

	bindings, err := s.cfg.Store.ListSidecarBindings(r.Context(), cls.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	resp, err := s.cfg.SidecarInjector.MutateAdmissionReview(cls.ID, review, bindings)
	if err != nil {
		uid := ""
		if review.Request != nil {
			uid = review.Request.UID
		}
		writeJSON(w, http.StatusOK, sidecar.AdmissionReviewError(review.APIVersion, uid, http.StatusBadRequest, err.Error()))
		return
	}
	if resp.Response.Patch != "" {
		s.appendAudit(r.Context(), &domain.AuditEvent{
			TenantID:  cls.TenantID,
			ActorID:   princ.ActorID,
			ActorType: string(princ.Role),
			EventType: "sidecar.pod_mutated",
			ClusterID: cls.ID,
			Evidence:  fmt.Sprintf("Injected least-privilege observer sidecar into opt-in pod (uid=%s): %s", resp.Response.UID, resp.Response.Status.Message),
		})
	}
	writeJSON(w, http.StatusOK, resp)
}

type SidecarObservationRequest struct {
	ClusterID     string             `json:"cluster_id"`
	Namespace     string             `json:"namespace"`
	WorkloadKind  string             `json:"workload_kind,omitempty"`
	WorkloadName  string             `json:"workload_name"`
	ContainerName string             `json:"container_name,omitempty"`
	SidecarID     string             `json:"sidecar_id,omitempty"`
	AnomalyHint   string             `json:"anomaly_hint"`
	Severity      domain.Severity    `json:"severity,omitempty"`
	Message       string             `json:"message"`
	LogSnippet    string             `json:"log_snippet,omitempty"`
	Metrics       map[string]float64 `json:"metrics,omitempty"`
}

func (s *Server) handleIngestSidecarObservation(w http.ResponseWriter, r *http.Request) {
	princ, _ := auth.PrincipalFromContext(r.Context())
	var obs SidecarObservationRequest
	if err := decodeJSON(w, r, &obs); err != nil {
		writeError(w, http.StatusBadRequest, "invalid sidecar observation json")
		return
	}

	cls, errStatus, errMsg := s.resolveAndAuthorizeCluster(r.Context(), princ, obs.ClusterID)
	if errStatus != 0 {
		writeError(w, errStatus, errMsg)
		return
	}

	ns := firstNonEmpty(obs.Namespace, "default")
	if err := domain.ValidateDNS1123Label(ns); err != nil {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("invalid namespace: %v", err))
		return
	}
	if guardrails.DefaultProtectedNamespaces[ns] {
		writeError(w, http.StatusForbidden, fmt.Sprintf("sidecar observations from protected system namespace %q are forbidden", ns))
		return
	}

	kind := firstNonEmpty(obs.WorkloadKind, "Deployment")
	if err := validateSignalWorkloadKind(kind); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	workload := strings.TrimSpace(obs.WorkloadName)
	if err := domain.ValidateDNS1123Subdomain(workload); err != nil {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("invalid workload_name: %v", err))
		return
	}

	sev := firstSeverity(obs.Severity, domain.SeverityHigh)
	if err := validateSignalSeverity(sev); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	hint := strings.TrimSpace(obs.AnomalyHint)
	if err := validateSignalType(hint); err != nil {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("invalid anomaly_hint: %v", err))
		return
	}

	// Verify an enabled SidecarBinding exists for this workload on the resolved cluster.
	bindings, err := s.cfg.Store.ListSidecarBindings(r.Context(), cls.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	matchedBinding := false
	reqSidecarID := strings.TrimSpace(obs.SidecarID)
	for _, b := range bindings {
		if !b.Enabled {
			continue
		}
		if b.Namespace == ns && b.WorkloadKind == kind && b.WorkloadName == workload {
			if reqSidecarID == "" || b.ID == reqSidecarID {
				matchedBinding = true
				break
			}
		}
	}
	if !matchedBinding {
		writeError(w, http.StatusForbidden, fmt.Sprintf("no enabled SidecarBinding found for %s %s/%s on cluster %s", kind, ns, workload, cls.ID))
		return
	}

	// Preserve verifiable, honest actor chain: sidecar -> <role>:<actor> -> hub (Spec §7)
	sidecarPrincipal := fmt.Sprintf("sidecar:%s/%s", ns, workload)
	forwarder := fmt.Sprintf("%s:%s", princ.Role, princ.ActorID)
	chainedActorID := fmt.Sprintf("%s->%s->hub", sidecarPrincipal, forwarder)

	msg := strings.TrimSpace(obs.Message)
	if msg == "" {
		msg = fmt.Sprintf("Sidecar observer detected %s on %s/%s", hint, ns, workload)
	}
	if snippet := strings.TrimSpace(obs.LogSnippet); snippet != "" {
		if len(snippet) > 300 {
			snippet = snippet[:300]
		}
		msg = fmt.Sprintf("%s | log_tail: %s", msg, snippet)
	}

	s.appendAudit(r.Context(), &domain.AuditEvent{
		TenantID:  cls.TenantID,
		ActorID:   chainedActorID,
		ActorType: string(princ.Role),
		EventType: "sidecar.observation_forwarded",
		ClusterID: cls.ID,
		Evidence:  fmt.Sprintf("Sidecar observation %q forwarded for %s %s/%s via %s (%s)", hint, kind, ns, workload, princ.ActorID, princ.Role),
	})

	sig := &domain.Signal{
		ClusterID:     cls.ID,
		Source:        "sidecar",
		Type:          hint,
		Severity:      sev,
		Namespace:     ns,
		Kind:          kind,
		ResourceName:  workload,
		ContainerName: obs.ContainerName,
		Message:       msg,
		Metrics:       obs.Metrics,
		MonitoringURL: cls.MonitoringURL,
		ActorID:       chainedActorID,
	}

	res, status, procErr := s.processIngestedSignal(r.Context(), princ, cls, sig)
	if procErr != "" {
		writeError(w, status, procErr)
		return
	}
	writeJSON(w, status, res)
}

func firstSeverity(s domain.Severity, fallback domain.Severity) domain.Severity {
	if s != "" {
		return s
	}
	return fallback
}

func mapRecommendedActionToSignalType(action string) string {
	switch strings.ToLower(strings.TrimSpace(action)) {
	case "rightsize-memory":
		return "OOMKilled"
	case "scale-replicas":
		return "HighSaturation"
	case "rollback-image":
		return "CrashLoopBackOff"
	case "tune-probe", "tune-liveness-probe":
		return "ProbeUnhealthy"
	default:
		return ""
	}
}

func (s *Server) handleListProposals(w http.ResponseWriter, r *http.Request) {
	princ, _ := auth.PrincipalFromContext(r.Context())
	tenantFilter, errStatus, errMsg := s.resolveTenantScope(princ, r)
	if errStatus != 0 {
		writeError(w, errStatus, errMsg)
		return
	}
	clusterFilter, cStatus, cErr := s.resolveClusterFilterForPrincipal(r.Context(), princ, r.URL.Query().Get("cluster_id"))
	if cStatus != 0 {
		writeError(w, cStatus, cErr)
		return
	}
	list, err := s.cfg.Store.ListProposalsByTenant(r.Context(), tenantFilter, clusterFilter, r.URL.Query().Get("status"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if list == nil {
		list = []domain.Proposal{}
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) handleGetProposal(w http.ResponseWriter, r *http.Request) {
	princ, _ := auth.PrincipalFromContext(r.Context())
	prop, err := s.cfg.Store.GetProposal(r.Context(), r.PathValue("id"))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "proposal not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := s.verifyProposalTenantAccess(princ, prop); err != nil {
		writeError(w, http.StatusForbidden, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, prop)
}

func (s *Server) handleApproveProposal(w http.ResponseWriter, r *http.Request) {
	princ, _ := auth.PrincipalFromContext(r.Context())
	id := r.PathValue("id")

	existing, err := s.cfg.Store.GetProposal(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "proposal not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := s.verifyProposalTenantAccess(princ, existing); err != nil {
		writeError(w, http.StatusForbidden, err.Error())
		return
	}

	// Server-side canary gate for coordinated cross-cluster rollouts: followers cannot
	// be approved/merged until the sibling canary proposal has reached synced (or approved
	// when no live Argo CD server is attached to the canary cluster).
	if existing.CoordinationID != "" && !existing.IsCanary {
		siblings, serr := s.cfg.Store.ListProposalsByCoordinationID(r.Context(), existing.CoordinationID)
		if serr != nil {
			writeError(w, http.StatusInternalServerError, serr.Error())
			return
		}
		var canary *domain.Proposal
		for i := range siblings {
			if siblings[i].IsCanary {
				canary = &siblings[i]
				break
			}
		}
		if canary == nil {
			writeError(w, http.StatusConflict, fmt.Sprintf("canary gate: no canary proposal found for coordination %q", existing.CoordinationID))
			return
		}
		canaryReady := canary.Status == domain.ProposalStatusSynced
		if !canaryReady && canary.Status == domain.ProposalStatusApproved {
			canaryCls, cerr := s.cfg.Store.GetCluster(r.Context(), canary.ClusterID)
			if cerr == nil && canaryCls != nil && (canaryCls.ArgoBinding == nil || strings.TrimSpace(canaryCls.ArgoBinding.ServerURL) == "") {
				canaryReady = true
			}
		}
		if !canaryReady {
			writeError(w, http.StatusConflict, fmt.Sprintf("canary gate: follower proposal %s cannot be merged until canary proposal %s (cluster %s) reaches 'synced' (current status: %s)", existing.ID, canary.ID, canary.ClusterID, canary.Status))
			return
		}
	}

	prop, claimedForMerge, err := s.cfg.Store.RecordApprovalAndMaybeClaimMerge(r.Context(), id, princ.ActorID)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrNotFound):
			writeError(w, http.StatusNotFound, "proposal not found")
		case errors.Is(err, store.ErrDuplicateApproval):
			writeError(w, http.StatusConflict, fmt.Sprintf("operator %q has already approved proposal %s", princ.ActorID, id))
		case errors.Is(err, store.ErrInvalidProposalState):
			writeError(w, http.StatusConflict, err.Error())
		default:
			writeError(w, http.StatusInternalServerError, err.Error())
		}
		return
	}

	required := prop.RequiredReviewers
	if required < 1 {
		required = 1
	}

	if !claimedForMerge {
		s.appendAudit(r.Context(), &domain.AuditEvent{
			TenantID:   prop.TenantID,
			ActorID:    princ.ActorID,
			ActorType:  string(princ.Role),
			EventType:  "proposal.approval_recorded",
			ClusterID:  prop.ClusterID,
			ProposalID: prop.ID,
			PolicyID:   prop.PolicyID,
			Effect:     prop.Effect,
			Evidence:   fmt.Sprintf("Recorded human approval from %s (%d/%d approvals required before PR #%d merge)", princ.ActorID, len(prop.Approvals), required, prop.PRNumber),
			PRURL:      prop.PRURL,
		})
		writeJSON(w, http.StatusOK, prop)
		return
	}

	previousApprovals := make([]string, 0, len(prop.Approvals)-1)
	for _, a := range prop.Approvals {
		if a != princ.ActorID {
			previousApprovals = append(previousApprovals, a)
		}
	}

	cls, err := s.cfg.Store.GetCluster(r.Context(), prop.ClusterID)
	if err != nil || cls.GitBinding == nil {
		_ = s.cfg.Store.RevertProposalMergeClaim(r.Context(), prop.ID, previousApprovals)
		writeError(w, http.StatusInternalServerError, "cluster git binding missing")
		return
	}
	if s.cfg.GitBridge == nil {
		_ = s.cfg.Store.RevertProposalMergeClaim(r.Context(), prop.ID, previousApprovals)
		writeError(w, http.StatusServiceUnavailable, "git bridge is not configured")
		return
	}

	approversSummary := strings.Join(prop.Approvals, ", ")
	mergeSHA, err := s.cfg.GitBridge.MergeProposalPR(r.Context(), cls.GitBinding, prop, approversSummary)
	if err != nil {
		_ = s.cfg.Store.RevertProposalMergeClaim(r.Context(), prop.ID, previousApprovals)
		s.appendAudit(r.Context(), &domain.AuditEvent{
			TenantID:   prop.TenantID,
			ActorID:    princ.ActorID,
			ActorType:  string(princ.Role),
			EventType:  "proposal.merge_failed",
			ClusterID:  prop.ClusterID,
			ProposalID: prop.ID,
			PolicyID:   prop.PolicyID,
			Effect:     prop.Effect,
			Evidence:   fmt.Sprintf("Failed to merge PR #%d after %d/%d approvals: %v", prop.PRNumber, len(prop.Approvals), required, err),
			PRURL:      prop.PRURL,
		})
		writeError(w, http.StatusBadGateway, fmt.Sprintf("merge PR via git bridge: %v", err))
		return
	}

	prop.ApprovedBy = approversSummary
	prop.GitCommitSHA = mergeSHA
	prop.Status = domain.ProposalStatusApproved
	s.stampProposalMergeSoak(prop, time.Now().UTC())

	eventType := "proposal.approved"
	argoSummary := "Merged to Git; Argo CD sync pending"
	if cls.ArgoBinding != nil && s.cfg.ArgoAdapter != nil {
		snap, rerr := s.cfg.ArgoAdapter.RefreshStatus(r.Context(), cls.ArgoBinding, mergeSHA)
		if rerr == nil {
			cls.ArgoBinding.SyncStatus = snap.SyncStatus
			cls.ArgoBinding.HealthStatus = snap.HealthStatus
			cls.ArgoBinding.LastSyncedRev = snap.LastSyncedRev
			_ = s.cfg.Store.UpsertArgoBinding(r.Context(), cls.ArgoBinding)
			argoSummary = snap.Summary
			if snap.SyncStatus == "Synced" {
				prop.Status = domain.ProposalStatusSynced
				eventType = "proposal.approved_and_synced"
			}
		} else {
			argoSummary = fmt.Sprintf("Merged to Git; Argo CD status check failed: %v", rerr)
		}
	}
	prop.ArgoSyncResult = argoSummary
	if err := s.cfg.Store.UpdateProposal(r.Context(), prop); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if prop.IncidentID != "" {
		_ = s.cfg.Store.UpdateIncidentProposalAndStatus(r.Context(), prop.IncidentID, prop.ID, "resolved")
	}

	s.metrics.RecordProposalOutcome("merged")
	evidence := fmt.Sprintf("Human operator(s) [%s] approved PR #%d (%s); merged to %s", approversSummary, prop.PRNumber, prop.Title, cls.GitBinding.BaseBranch)
	if eventType == "proposal.approved_and_synced" {
		evidence += " and verified Synced via Argo CD"
	}
	s.appendAudit(r.Context(), &domain.AuditEvent{
		TenantID:       prop.TenantID,
		ActorID:        princ.ActorID,
		ActorType:      string(princ.Role),
		EventType:      eventType,
		ClusterID:      prop.ClusterID,
		ProposalID:     prop.ID,
		PolicyID:       prop.PolicyID,
		Effect:         prop.Effect,
		Evidence:       evidence,
		GitRef:         fmt.Sprintf("%s@%s", cls.GitBinding.BaseBranch, shortSHA(mergeSHA)),
		PRURL:          prop.PRURL,
		ArgoSyncResult: argoSummary,
	})
	s.publishEvent("proposal.updated", prop.TenantID, prop.ClusterID, map[string]any{
		"proposal_id": prop.ID,
		"status":      prop.Status,
		"effect":      prop.Effect,
		"action":      prop.Action,
	})

	writeJSON(w, http.StatusOK, prop)
}

func (s *Server) handleRejectProposal(w http.ResponseWriter, r *http.Request) {
	princ, _ := auth.PrincipalFromContext(r.Context())
	prop, err := s.cfg.Store.GetProposal(r.Context(), r.PathValue("id"))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "proposal not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := s.verifyProposalTenantAccess(princ, prop); err != nil {
		writeError(w, http.StatusForbidden, err.Error())
		return
	}
	if prop.Status != domain.ProposalStatusProposed {
		writeError(w, http.StatusConflict, fmt.Sprintf("proposal is in state %q; only 'proposed' items can be rejected", prop.Status))
		return
	}
	cls, err := s.cfg.Store.GetCluster(r.Context(), prop.ClusterID)
	if err == nil && cls.GitBinding != nil && s.cfg.GitBridge != nil {
		_ = s.cfg.GitBridge.CloseProposalPR(r.Context(), cls.GitBinding, prop, princ.ActorID)
	}
	prop.Status = domain.ProposalStatusRejected
	prop.ArgoSyncResult = "PR closed without merge (desired state unchanged)"
	if err := s.cfg.Store.UpdateProposal(r.Context(), prop); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if prop.IncidentID != "" {
		_ = s.cfg.Store.UpdateIncidentProposalAndStatus(r.Context(), prop.IncidentID, "", "open")
	}
	s.metrics.RecordProposalOutcome("rejected")

	s.appendAudit(r.Context(), &domain.AuditEvent{
		TenantID:       prop.TenantID,
		ActorID:        princ.ActorID,
		ActorType:      string(princ.Role),
		EventType:      "proposal.rejected",
		ClusterID:      prop.ClusterID,
		ProposalID:     prop.ID,
		PolicyID:       prop.PolicyID,
		Effect:         prop.Effect,
		Evidence:       fmt.Sprintf("Human operator %s rejected PR #%d (%s)", princ.ActorID, prop.PRNumber, prop.Title),
		PRURL:          prop.PRURL,
		ArgoSyncResult: prop.ArgoSyncResult,
	})
	s.publishEvent("proposal.updated", prop.TenantID, prop.ClusterID, map[string]any{
		"proposal_id": prop.ID,
		"status":      prop.Status,
		"effect":      prop.Effect,
		"action":      prop.Action,
	})
	writeJSON(w, http.StatusOK, prop)
}

func (s *Server) handleListGitBindings(w http.ResponseWriter, r *http.Request) {
	princ, _ := auth.PrincipalFromContext(r.Context())
	tenantFilter, errStatus, errMsg := s.resolveTenantScope(princ, r)
	if errStatus != 0 {
		writeError(w, errStatus, errMsg)
		return
	}
	list, err := s.cfg.Store.ListGitBindingsByTenant(r.Context(), tenantFilter)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if list == nil {
		list = []domain.GitBinding{}
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) handleListArgoBindings(w http.ResponseWriter, r *http.Request) {
	princ, _ := auth.PrincipalFromContext(r.Context())
	tenantFilter, errStatus, errMsg := s.resolveTenantScope(princ, r)
	if errStatus != 0 {
		writeError(w, errStatus, errMsg)
		return
	}
	list, err := s.cfg.Store.ListArgoBindingsByTenant(r.Context(), tenantFilter)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if list == nil {
		list = []domain.ArgoBinding{}
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) handleRefreshArgoBinding(w http.ResponseWriter, r *http.Request) {
	princ, _ := auth.PrincipalFromContext(r.Context())
	if s.cfg.ArgoAdapter == nil {
		writeError(w, http.StatusServiceUnavailable, "argo cd adapter is not configured")
		return
	}
	clusterID := r.PathValue("cluster_id")
	cls, err := s.cfg.Store.GetCluster(r.Context(), clusterID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "argo binding not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := s.verifyClusterTenantAccess(princ, cls); err != nil {
		writeError(w, http.StatusForbidden, err.Error())
		return
	}
	ab, err := s.cfg.Store.GetArgoBindingByCluster(r.Context(), cls.ID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "argo binding not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	snap, err := s.cfg.ArgoAdapter.RefreshStatus(r.Context(), ab, ab.LastSyncedRev)
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	ab.SyncStatus = snap.SyncStatus
	ab.HealthStatus = snap.HealthStatus
	ab.LastSyncedRev = snap.LastSyncedRev
	if err := s.cfg.Store.UpsertArgoBinding(r.Context(), ab); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.appendAudit(r.Context(), &domain.AuditEvent{
		TenantID:       cls.TenantID,
		ActorID:        princ.ActorID,
		ActorType:      string(princ.Role),
		EventType:      "argo.refreshed",
		ClusterID:      ab.ClusterID,
		Evidence:       snap.Summary,
		ArgoSyncResult: fmt.Sprintf("%s/%s", ab.SyncStatus, ab.HealthStatus),
	})
	writeJSON(w, http.StatusOK, ab)
}

func (s *Server) handleListAuditEvents(w http.ResponseWriter, r *http.Request) {
	princ, _ := auth.PrincipalFromContext(r.Context())
	tenantFilter, errStatus, errMsg := s.resolveTenantScope(princ, r)
	if errStatus != 0 {
		writeError(w, errStatus, errMsg)
		return
	}
	q := r.URL.Query()
	var limit int
	if rawLimit := q.Get("limit"); rawLimit != "" {
		v, err := strconv.Atoi(rawLimit)
		if err != nil || v <= 0 {
			writeError(w, http.StatusBadRequest, "invalid limit query parameter")
			return
		}
		limit = v
	}
	var beforeSeq int64
	if rawBefore := q.Get("before_seq"); rawBefore != "" {
		v, err := strconv.ParseInt(rawBefore, 10, 64)
		if err != nil || v <= 0 {
			writeError(w, http.StatusBadRequest, "invalid before_seq query parameter")
			return
		}
		beforeSeq = v
	}
	clusterFilter, cStatus, cErr := s.resolveClusterFilterForPrincipal(r.Context(), princ, q.Get("cluster_id"))
	if cStatus != 0 {
		writeError(w, cStatus, cErr)
		return
	}
	list, err := s.cfg.Store.ListAuditEventsByTenant(r.Context(), tenantFilter, clusterFilter, q.Get("proposal_id"), limit, beforeSeq)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if list == nil {
		list = []domain.AuditEvent{}
	}
	writeJSON(w, http.StatusOK, list)
}

// RenderLeastPrivilegeAgentManifest renders the Cluster Agent manifest using structured YAML marshaling:
// read-only RBAC on core/apps workloads, guardrailpolicies & sidecarinjects; write ONLY on opencube.io proposals;
// ZERO Git credentials and ZERO LLM keys.
func RenderLeastPrivilegeAgentManifest(cls *domain.Cluster, hubURL, scopedAgentToken string, agentImage ...string) string {
	resolvedImage := fmt.Sprintf("ghcr.io/bugosvi/opencube-agent:%s", Version)
	if len(agentImage) > 0 && strings.TrimSpace(agentImage[0]) != "" {
		resolvedImage = strings.TrimSpace(agentImage[0])
	}
	nsDoc := map[string]any{
		"apiVersion": "v1",
		"kind":       "Namespace",
		"metadata": map[string]any{
			"name": "opencube-system",
		},
	}

	saDoc := map[string]any{
		"apiVersion": "v1",
		"kind":       "ServiceAccount",
		"metadata": map[string]any{
			"name":      "opencube-agent",
			"namespace": "opencube-system",
		},
	}

	crDoc := map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1",
		"kind":       "ClusterRole",
		"metadata": map[string]any{
			"name": "opencube-agent-least-privilege",
		},
		"rules": []map[string]any{
			{
				"apiGroups": []string{""},
				"resources": []string{"nodes", "namespaces", "pods", "events", "services"},
				"verbs":     []string{"get", "list", "watch"},
			},
			{
				"apiGroups": []string{""},
				"resources": []string{"pods/log"},
				"verbs":     []string{"get"},
			},
			{
				"apiGroups": []string{""},
				"resources": []string{"pods/exec"},
				"verbs":     []string{"create"},
			},
			{
				"apiGroups": []string{"apps"},
				"resources": []string{"deployments", "statefulsets", "daemonsets", "replicasets"},
				"verbs":     []string{"get", "list", "watch"},
			},
			{
				"apiGroups": []string{"apiextensions.k8s.io"},
				"resources": []string{"customresourcedefinitions"},
				"verbs":     []string{"get", "list", "watch"},
			},
			{
				"apiGroups": []string{"argoproj.io", "cluster.x-k8s.io"},
				"resources": []string{"applications", "appprojects", "clusters", "machines"},
				"verbs":     []string{"get", "list", "watch"},
			},
			{
				"apiGroups": []string{"opencube.io"},
				"resources": []string{"guardrailpolicies", "sidecarinjects", "runbooks"},
				"verbs":     []string{"get", "list", "watch"},
			},
			{
				"apiGroups": []string{"opencube.io"},
				"resources": []string{"proposals"},
				"verbs":     []string{"get", "list", "watch", "create", "update", "patch"},
			},
		},
	}

	crbDoc := map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1",
		"kind":       "ClusterRoleBinding",
		"metadata": map[string]any{
			"name": "opencube-agent-least-privilege",
		},
		"roleRef": map[string]any{
			"apiGroup": "rbac.authorization.k8s.io",
			"kind":     "ClusterRole",
			"name":     "opencube-agent-least-privilege",
		},
		"subjects": []map[string]any{
			{
				"kind":      "ServiceAccount",
				"name":      "opencube-agent",
				"namespace": "opencube-system",
			},
		},
	}

	secretDoc := map[string]any{
		"apiVersion": "v1",
		"kind":       "Secret",
		"metadata": map[string]any{
			"name":      "opencube-agent-hub-credentials",
			"namespace": "opencube-system",
		},
		"type": "Opaque",
		"stringData": map[string]string{
			"OPENCUBE_AGENT_TOKEN": scopedAgentToken,
		},
	}

	deployDoc := map[string]any{
		"apiVersion": "apps/v1",
		"kind":       "Deployment",
		"metadata": map[string]any{
			"name":      "opencube-agent",
			"namespace": "opencube-system",
			"labels": map[string]string{
				"app.kubernetes.io/name": "opencube-agent",
				"opencube.io/cluster-id": cls.ID,
			},
		},
		"spec": map[string]any{
			"replicas": 1,
			"selector": map[string]any{
				"matchLabels": map[string]string{
					"app.kubernetes.io/name": "opencube-agent",
				},
			},
			"template": map[string]any{
				"metadata": map[string]any{
					"labels": map[string]string{
						"app.kubernetes.io/name": "opencube-agent",
					},
				},
				"spec": map[string]any{
					"serviceAccountName": "opencube-agent",
					"securityContext": map[string]any{
						"runAsNonRoot": true,
						"seccompProfile": map[string]any{
							"type": "RuntimeDefault",
						},
					},
					"containers": []map[string]any{
						{
							"name":  "agent",
							"image": resolvedImage,
							"args": []string{
								"--hub-url=" + hubURL,
								"--cluster-id=" + cls.ID,
								"--prometheus-url=" + cls.PrometheusURL,
								"--monitoring-url=" + cls.MonitoringURL,
							},
							"env": []map[string]any{
								{
									"name": "OPENCUBE_AGENT_TOKEN",
									"valueFrom": map[string]any{
										"secretKeyRef": map[string]any{
											"name": "opencube-agent-hub-credentials",
											"key":  "OPENCUBE_AGENT_TOKEN",
										},
									},
								},
							},
							"securityContext": map[string]any{
								"allowPrivilegeEscalation": false,
								"readOnlyRootFilesystem":   true,
								"capabilities": map[string]any{
									"drop": []string{"ALL"},
								},
							},
						},
					},
				},
			},
		},
	}

	return marshalMultiDocYAML(nsDoc, saDoc, crDoc, crbDoc, secretDoc, deployDoc)
}

func marshalMultiDocYAML(docs ...any) string {
	var parts []string
	for _, doc := range docs {
		var sb strings.Builder
		enc := yaml.NewEncoder(&sb)
		enc.SetIndent(2)
		if err := enc.Encode(doc); err == nil {
			_ = enc.Close()
			parts = append(parts, strings.TrimRight(sb.String(), "\n"))
		}
	}
	return strings.Join(parts, "\n---\n") + "\n"
}

func (s *Server) withSecurityAndCORS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'")

		if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
			if _, ok := s.allowedOrigins[origin]; ok {
				w.Header().Set("Access-Control-Allow-Origin", origin)
				w.Header().Add("Vary", "Origin")
				w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
				w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
				w.Header().Set("Access-Control-Expose-Headers", "X-OpenCube-Data-Source")
			}
		}
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(payload)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func shortSHA(sha string) string {
	if len(sha) > 10 {
		return sha[:10]
	}
	return sha
}

func (s *Server) Close() error {
	if s.cfg.Store != nil {
		return s.cfg.Store.Close()
	}
	return nil
}
