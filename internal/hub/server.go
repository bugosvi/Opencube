package hub

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"strings"
	"time"

	"github.com/bugosvi/Opencube/internal/argocd"
	"github.com/bugosvi/Opencube/internal/auth"
	"github.com/bugosvi/Opencube/internal/domain"
	"github.com/bugosvi/Opencube/internal/gitbridge"
	"github.com/bugosvi/Opencube/internal/guardrails"
	"github.com/bugosvi/Opencube/internal/rules"
	"github.com/bugosvi/Opencube/internal/signals"
	"github.com/bugosvi/Opencube/internal/store"
)

const Version = "v0.1.0"

type Config struct {
	HubMode      domain.HubMode
	PublicHubURL string
	Store        *store.Store
	Auth         *auth.Authenticator
	Guardrails   *guardrails.Engine
	Rules        *rules.Engine
	GitBridge    *gitbridge.Bridge
	ArgoAdapter  *argocd.Adapter
	UIFS         fs.FS // optional embedded or disk SPA filesystem
}

type Server struct {
	cfg Config
	mux *http.ServeMux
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
	s := &Server{
		cfg: cfg,
		mux: http.NewServeMux(),
	}
	s.registerRoutes()
	return s
}

func (s *Server) Handler() http.Handler {
	return withCORS(s.mux)
}

func (s *Server) registerRoutes() {
	// Public endpoints
	s.mux.HandleFunc("GET /api/v1/health", s.handleHealth)
	s.mux.HandleFunc("POST /api/v1/auth/login", s.handleLogin)

	// Authenticated Control Plane API (/api/v1)
	s.mux.Handle("GET /api/v1/auth/me", s.requireAuth(s.handleMe))
	s.mux.Handle("GET /api/v1/overview", s.requireAuth(s.handleOverview))

	s.mux.Handle("GET /api/v1/clusters", s.requireAuth(s.handleListClusters))
	s.mux.Handle("POST /api/v1/clusters", s.requireRole([]auth.Role{auth.RoleAdmin, auth.RoleOperator}, s.handleImportCluster))
	s.mux.Handle("GET /api/v1/clusters/{id}", s.requireAuth(s.handleGetCluster))
	s.mux.Handle("DELETE /api/v1/clusters/{id}", s.requireRole([]auth.Role{auth.RoleAdmin, auth.RoleOperator}, s.handleDeleteCluster))
	s.mux.Handle("GET /api/v1/clusters/{id}/agent-manifest", s.requireRole([]auth.Role{auth.RoleAdmin, auth.RoleOperator}, s.handleClusterAgentManifest))
	s.mux.Handle("GET /api/v1/clusters/{id}/argo-manifest", s.requireAuth(s.handleClusterArgoManifest))

	s.mux.Handle("GET /api/v1/policies", s.requireAuth(s.handleListPolicies))
	s.mux.Handle("POST /api/v1/policies", s.requireRole([]auth.Role{auth.RoleAdmin, auth.RoleOperator}, s.handleUpsertPolicy))
	s.mux.Handle("GET /api/v1/policies/{id}", s.requireAuth(s.handleGetPolicy))
	s.mux.Handle("DELETE /api/v1/policies/{id}", s.requireRole([]auth.Role{auth.RoleAdmin, auth.RoleOperator}, s.handleDeletePolicy))

	s.mux.Handle("GET /api/v1/agents", s.requireAuth(s.handleListAgents))
	s.mux.Handle("POST /api/v1/agents/heartbeat", s.requireAuth(s.handleAgentHeartbeat))

	s.mux.Handle("GET /api/v1/signals", s.requireAuth(s.handleListSignals))
	s.mux.Handle("POST /api/v1/signals", s.requireAuth(s.handleIngestSignal))

	s.mux.Handle("GET /api/v1/incidents", s.requireAuth(s.handleListIncidents))
	s.mux.Handle("GET /api/v1/incidents/{id}", s.requireAuth(s.handleGetIncident))

	s.mux.Handle("GET /api/v1/proposals", s.requireAuth(s.handleListProposals))
	s.mux.Handle("GET /api/v1/proposals/{id}", s.requireAuth(s.handleGetProposal))
	s.mux.Handle("POST /api/v1/proposals/{id}/approve", s.requireRole([]auth.Role{auth.RoleAdmin, auth.RoleOperator}, s.handleApproveProposal))
	s.mux.Handle("POST /api/v1/proposals/{id}/reject", s.requireRole([]auth.Role{auth.RoleAdmin, auth.RoleOperator}, s.handleRejectProposal))

	s.mux.Handle("GET /api/v1/git-bindings", s.requireAuth(s.handleListGitBindings))
	s.mux.Handle("GET /api/v1/argo-bindings", s.requireAuth(s.handleListArgoBindings))
	s.mux.Handle("POST /api/v1/argo-bindings/{cluster_id}/refresh", s.requireRole([]auth.Role{auth.RoleAdmin, auth.RoleOperator}, s.handleRefreshArgoBinding))

	s.mux.Handle("GET /api/v1/audit-events", s.requireAuth(s.handleListAuditEvents))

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

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":   "ok",
		"hub_mode": s.cfg.HubMode,
		"version":  Version,
	})
}

type LoginRequest struct {
	Email string    `json:"email"`
	Name  string    `json:"name"`
	Role  auth.Role `json:"role"`
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req LoginRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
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
	tok, err := s.cfg.Auth.IssueUserToken(email, email, name, role, 12*time.Hour)
	if err != nil {
		writeError(w, http.StatusForbidden, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"token":      tok,
		"token_type": "Bearer",
		"actor_id":   email,
		"name":       name,
		"role":       role,
	})
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	writeJSON(w, http.StatusOK, p)
}

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request) {
	ov, err := s.cfg.Store.ComputeOverview(r.Context(), s.cfg.HubMode, Version)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, ov)
}

type ImportClusterRequest struct {
	Name            string                `json:"name"`
	Distribution    string                `json:"distribution"`
	Environment     string                `json:"environment"`
	APIServerURL    string                `json:"api_server_url"`
	Labels          map[string]string     `json:"labels"`
	MonitoringURL   string                `json:"monitoring_url"`
	PrometheusURL   string                `json:"prometheus_url"`
	GitProvider     domain.GitProviderType `json:"git_provider"`
	GitTopology     domain.GitTopology     `json:"git_topology"`
	RepoURL         string                `json:"repo_url"`
	LocalRepoPath   string                `json:"local_repo_path"`
	BaseBranch      string                `json:"base_branch"`
	ManifestRoot    string                `json:"manifest_root"`
	PolicyRepoURL   string                `json:"policy_repo_url"`
	ArgoMode        string                `json:"argo_mode"` // byo or hub-managed
	ArgoServerURL   string                `json:"argo_server_url"`
	ArgoApplication string                `json:"argo_application"`
	ArgoProject     string                `json:"argo_project"`
	ArgoUIURL       string                `json:"argo_ui_url"`
}

type ImportClusterResponse struct {
	Cluster           *domain.Cluster         `json:"cluster"`
	DefaultPolicy     *domain.GuardrailPolicy `json:"default_policy"`
	AgentToken        string                  `json:"agent_token"`
	AgentManifestYAML string                  `json:"agent_manifest_yaml"`
	ArgoManifestYAML  string                  `json:"argo_manifest_yaml"`
}

func (s *Server) handleImportCluster(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	var req ImportClusterRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json body")
		return
	}

	if s.cfg.HubMode == domain.HubModeSingle {
		existing, _ := s.cfg.Store.ListClusters(r.Context())
		if len(existing) >= 1 {
			writeError(w, http.StatusConflict, "hub is running in single-cluster mode and already manages a cluster; switch --hub-mode=multi to import additional spokes")
			return
		}
	}

	cls := &domain.Cluster{
		Name:           strings.TrimSpace(req.Name),
		Distribution:   req.Distribution,
		Environment:    req.Environment,
		APIServerURL:   req.APIServerURL,
		Labels:         req.Labels,
		OnboardingPath: "import",
		MonitoringURL:  req.MonitoringURL,
		PrometheusURL:  req.PrometheusURL,
		Status:         "pending-agent",
	}
	if err := cls.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.cfg.Store.CreateCluster(r.Context(), cls); err != nil {
		writeError(w, http.StatusConflict, fmt.Sprintf("create cluster: %v", err))
		return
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
	gb := &domain.GitBinding{
		ClusterID:     cls.ID,
		Provider:      provider,
		Topology:      topology,
		RepoURL:       repoURL,
		LocalPath:     req.LocalRepoPath,
		BaseBranch:    firstNonEmpty(req.BaseBranch, "main"),
		ManifestRoot:  firstNonEmpty(req.ManifestRoot, "workloads"),
		PolicyRepoURL: req.PolicyRepoURL,
		AppIdentity:   fmt.Sprintf("opencube-git-bridge:%s", cls.Name),
	}
	if err := gb.Validate(); err != nil {
		_ = s.cfg.Store.DeleteCluster(r.Context(), cls.ID)
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if provider == domain.GitProviderLocal {
		localDir, err := s.cfg.GitBridge.EnsureLocalRepo(r.Context(), gb)
		if err != nil {
			_ = s.cfg.Store.DeleteCluster(r.Context(), cls.ID)
			writeError(w, http.StatusInternalServerError, fmt.Sprintf("initialize local gitops repo: %v", err))
			return
		}
		gb.LocalPath = localDir
	}
	if err := s.cfg.Store.UpsertGitBinding(r.Context(), gb); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	argoMode := firstNonEmpty(req.ArgoMode, "byo")
	appName := firstNonEmpty(req.ArgoApplication, cls.Name+"-workloads")
	argoUI := req.ArgoUIURL
	if argoUI == "" && req.ArgoServerURL != "" {
		argoUI = strings.TrimRight(req.ArgoServerURL, "/") + "/applications/" + appName
	}
	ab := &domain.ArgoBinding{
		ClusterID:       cls.ID,
		Mode:            argoMode,
		ServerURL:       req.ArgoServerURL,
		ApplicationName: appName,
		AppProject:      firstNonEmpty(req.ArgoProject, "opencube-managed"),
		SyncStatus:      "Synced",
		HealthStatus:    "Healthy",
		ArgoUIURL:       argoUI,
	}
	if s.cfg.ArgoAdapter != nil && ab.ServerURL != "" {
		if snap, err := s.cfg.ArgoAdapter.RefreshStatus(r.Context(), ab, ""); err == nil {
			ab.SyncStatus = snap.SyncStatus
			ab.HealthStatus = snap.HealthStatus
			ab.LastSyncedRev = snap.LastSyncedRev
		}
	}
	if err := s.cfg.Store.UpsertArgoBinding(r.Context(), ab); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	defPol := guardrails.DefaultClusterPolicy(cls.ID, cls.Name)
	if err := s.cfg.Store.UpsertPolicy(r.Context(), defPol); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	agentToken, err := s.cfg.Auth.IssueClusterAgentToken(cls.ID, 30*24*time.Hour)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	_ = s.cfg.Store.AppendAuditEvent(r.Context(), &domain.AuditEvent{
		ActorID:        p.ActorID,
		ActorType:      string(p.Role),
		EventType:      "cluster.imported",
		ClusterID:      cls.ID,
		PolicyID:       defPol.ID,
		Effect:         domain.PolicyEffectPropose,
		Evidence:       fmt.Sprintf("Imported existing %s cluster %q (topology=%s, argo=%s) with default propose-only Guardrails", cls.Distribution, cls.Name, gb.Topology, ab.Mode),
		GitRef:         gb.RepoURL + "@" + gb.BaseBranch,
		ArgoSyncResult: fmt.Sprintf("%s/%s", ab.SyncStatus, ab.HealthStatus),
	})

	fullCls, _ := s.cfg.Store.GetCluster(r.Context(), cls.ID)
	hubURL := firstNonEmpty(s.cfg.PublicHubURL, "http://opencube-hub.opencube-system.svc:8080")
	writeJSON(w, http.StatusCreated, ImportClusterResponse{
		Cluster:           fullCls,
		DefaultPolicy:     defPol,
		AgentToken:        agentToken,
		AgentManifestYAML: RenderLeastPrivilegeAgentManifest(fullCls, hubURL, agentToken),
		ArgoManifestYAML:  argocd.RenderOnboardingManifests(fullCls, gb, ab),
	})
}

func (s *Server) handleListClusters(w http.ResponseWriter, r *http.Request) {
	list, err := s.cfg.Store.ListClusters(r.Context())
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
	cls, err := s.cfg.Store.GetCluster(r.Context(), r.PathValue("id"))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "cluster not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, cls)
}

func (s *Server) handleDeleteCluster(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	id := r.PathValue("id")
	cls, err := s.cfg.Store.GetCluster(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusNotFound, "cluster not found")
		return
	}
	if err := s.cfg.Store.DeleteCluster(r.Context(), cls.ID); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = s.cfg.Store.AppendAuditEvent(r.Context(), &domain.AuditEvent{
		ActorID:   p.ActorID,
		ActorType: string(p.Role),
		EventType: "cluster.removed",
		ClusterID: cls.ID,
		Evidence:  fmt.Sprintf("Removed cluster %q from Hub registry", cls.Name),
	})
	writeJSON(w, http.StatusOK, map[string]any{"deleted": cls.ID})
}

func (s *Server) handleClusterAgentManifest(w http.ResponseWriter, r *http.Request) {
	cls, err := s.cfg.Store.GetCluster(r.Context(), r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "cluster not found")
		return
	}
	tok, err := s.cfg.Auth.IssueClusterAgentToken(cls.ID, 30*24*time.Hour)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	hubURL := firstNonEmpty(s.cfg.PublicHubURL, "http://opencube-hub.opencube-system.svc:8080")
	manifest := RenderLeastPrivilegeAgentManifest(cls, hubURL, tok)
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
	cls, err := s.cfg.Store.GetCluster(r.Context(), r.PathValue("id"))
	if err != nil || cls.GitBinding == nil || cls.ArgoBinding == nil {
		writeError(w, http.StatusNotFound, "cluster or bindings not found")
		return
	}
	manifest := argocd.RenderOnboardingManifests(cls, cls.GitBinding, cls.ArgoBinding)
	writeJSON(w, http.StatusOK, map[string]any{
		"cluster_id": cls.ID,
		"manifest":   manifest,
	})
}

func (s *Server) handleListPolicies(w http.ResponseWriter, r *http.Request) {
	list, err := s.cfg.Store.ListPolicies(r.Context(), r.URL.Query().Get("cluster_id"))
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
	if err := json.NewDecoder(r.Body).Decode(&pol); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json body")
		return
	}
	if err := pol.ValidateV1(); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.cfg.Store.UpsertPolicy(r.Context(), &pol); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = s.cfg.Store.AppendAuditEvent(r.Context(), &domain.AuditEvent{
		ActorID:   princ.ActorID,
		ActorType: string(princ.Role),
		EventType: "policy.applied",
		ClusterID: pol.ClusterID,
		PolicyID:  pol.ID,
		Effect:    pol.Effect,
		Evidence:  fmt.Sprintf("Applied GuardrailPolicy %q (scope=%s, effect=%s, priority=%d)", pol.Name, pol.Scope, pol.Effect, pol.Priority),
	})
	writeJSON(w, http.StatusCreated, pol)
}

func (s *Server) handleGetPolicy(w http.ResponseWriter, r *http.Request) {
	pol, err := s.cfg.Store.GetPolicy(r.Context(), r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "policy not found")
		return
	}
	writeJSON(w, http.StatusOK, pol)
}

func (s *Server) handleDeletePolicy(w http.ResponseWriter, r *http.Request) {
	princ, _ := auth.PrincipalFromContext(r.Context())
	id := r.PathValue("id")
	pol, err := s.cfg.Store.GetPolicy(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusNotFound, "policy not found")
		return
	}
	if err := s.cfg.Store.DeletePolicy(r.Context(), id); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = s.cfg.Store.AppendAuditEvent(r.Context(), &domain.AuditEvent{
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
	list, err := s.cfg.Store.ListAgentStatuses(r.Context())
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
	if err := json.NewDecoder(r.Body).Decode(&hb); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json body")
		return
	}
	if hb.ClusterID == "" && princ.ClusterID != "" {
		hb.ClusterID = princ.ClusterID
	}
	if err := auth.VerifyClusterScope(princ, hb.ClusterID); err != nil {
		writeError(w, http.StatusForbidden, err.Error())
		return
	}
	if _, err := s.cfg.Store.GetCluster(r.Context(), hb.ClusterID); err != nil {
		writeError(w, http.StatusNotFound, "cluster not registered")
		return
	}
	if hb.AgentID == "" {
		hb.AgentID = "agent-" + hb.ClusterID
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
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json body")
		return
	}

	var sig *domain.Signal
	clusterID := req.ClusterID
	if req.Signal != nil && req.Signal.ClusterID != "" {
		clusterID = req.Signal.ClusterID
	}
	if clusterID == "" && princ.ClusterID != "" {
		clusterID = princ.ClusterID
	}
	if err := auth.VerifyClusterScope(princ, clusterID); err != nil {
		writeError(w, http.StatusForbidden, err.Error())
		return
	}

	cls, err := s.cfg.Store.GetCluster(r.Context(), clusterID)
	if err != nil {
		writeError(w, http.StatusNotFound, "cluster not found")
		return
	}

	if req.K8sEvent != nil {
		normalized, ok := signals.NormalizeK8sEvent(cls.ID, princ.ActorID, cls.MonitoringURL, *req.K8sEvent)
		if !ok {
			writeJSON(w, http.StatusAccepted, map[string]any{"ignored": true, "reason": "k8s event did not match actionable warning pattern"})
			return
		}
		sig = normalized
	} else if req.Signal != nil {
		sig = req.Signal
		sig.ClusterID = cls.ID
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

	if sig.Severity == "" {
		sig.Severity = domain.SeverityHigh
	}
	if sig.Type == "" || sig.ResourceName == "" {
		writeError(w, http.StatusBadRequest, "signal type and resource_name are required")
		return
	}

	if err := s.cfg.Store.CreateSignal(r.Context(), sig); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	inc, err := s.cfg.Store.CorrelateOrCreateIncident(r.Context(), sig)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	var manifestRoot string
	if cls.GitBinding != nil {
		manifestRoot = cls.GitBinding.ManifestRoot
	}
	plan, matchedRule := s.cfg.Rules.Evaluate(*sig, manifestRoot, func(relPath string) (string, bool) {
		return s.cfg.GitBridge.ReadManifest(r.Context(), cls.GitBinding, relPath)
	})
	if !matchedRule {
		writeJSON(w, http.StatusCreated, map[string]any{
			"signal":   sig,
			"incident": inc,
			"proposal": nil,
		})
		return
	}

	policies, err := s.cfg.Store.ListPolicies(r.Context(), cls.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	dec := s.cfg.Guardrails.Evaluate(policies, guardrails.CandidateAction{
		ClusterID:     cls.ID,
		ClusterLabels: cls.Labels,
		SignalType:    sig.Type,
		Action:        plan.Action,
		Namespace:     sig.Namespace,
		ResourceKind:  sig.Kind,
		ResourceName:  sig.ResourceName,
		Severity:      sig.Severity,
		ReplicaDelta:  plan.ReplicaDelta,
	}, time.Now().UTC())

	var argoUI string
	if cls.ArgoBinding != nil {
		argoUI = cls.ArgoBinding.ArgoUIURL
	}
	proposal := &domain.Proposal{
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
		ActorID:           princ.ActorID,
	}

	if dec.Effect == domain.PolicyEffectDeny {
		proposal.Status = domain.ProposalStatusDenied
		if err := s.cfg.Store.CreateProposal(r.Context(), proposal); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		_ = s.cfg.Store.AppendAuditEvent(r.Context(), &domain.AuditEvent{
			ActorID:    princ.ActorID,
			ActorType:  string(princ.Role),
			EventType:  "guardrails.evaluated",
			ClusterID:  cls.ID,
			ProposalID: proposal.ID,
			PolicyID:   dec.PolicyID,
			Effect:     domain.PolicyEffectDeny,
			Evidence:   fmt.Sprintf("Blocked %s on %s/%s: %s", plan.Action, sig.Namespace, sig.ResourceName, dec.Reason),
		})
		writeJSON(w, http.StatusCreated, map[string]any{
			"signal":   sig,
			"incident": inc,
			"proposal": proposal,
		})
		return
	}

	// Effect == propose: open Git PR via Git Bridge (never mutate live cluster)
	proposal.Status = domain.ProposalStatusProposed
	if err := s.cfg.Store.CreateProposal(r.Context(), proposal); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	prRes, err := s.cfg.GitBridge.OpenProposalPR(r.Context(), cls.GitBinding, proposal)
	if err != nil {
		proposal.Status = domain.ProposalStatusFailed
		proposal.ArgoSyncResult = "Git Bridge PR error: " + err.Error()
		_ = s.cfg.Store.UpdateProposal(r.Context(), proposal)
		writeError(w, http.StatusBadGateway, fmt.Sprintf("open git PR: %v", err))
		return
	}

	proposal.GitBranch = prRes.Branch
	proposal.GitCommitSHA = prRes.CommitSHA
	proposal.PRNumber = prRes.PRNumber
	proposal.PRURL = prRes.PRURL
	proposal.ArgoSyncResult = "Pending PR review & merge (Argo CD awaits desired-state commit)"
	_ = s.cfg.Store.UpdateProposal(r.Context(), proposal)
	_ = s.cfg.Store.UpdateIncidentProposalAndStatus(r.Context(), inc.ID, proposal.ID, "proposed")
	inc.ProposalID = proposal.ID
	inc.Status = "proposed"

	_ = s.cfg.Store.AppendAuditEvent(r.Context(), &domain.AuditEvent{
		ActorID:        princ.ActorID,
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

	writeJSON(w, http.StatusCreated, map[string]any{
		"signal":   sig,
		"incident": inc,
		"proposal": proposal,
	})
}

func (s *Server) handleListSignals(w http.ResponseWriter, r *http.Request) {
	list, err := s.cfg.Store.ListSignals(r.Context(), r.URL.Query().Get("cluster_id"))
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
	list, err := s.cfg.Store.ListIncidents(r.Context(), r.URL.Query().Get("cluster_id"))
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
	inc, err := s.cfg.Store.GetIncident(r.Context(), r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "incident not found")
		return
	}
	writeJSON(w, http.StatusOK, inc)
}

func (s *Server) handleListProposals(w http.ResponseWriter, r *http.Request) {
	list, err := s.cfg.Store.ListProposals(r.Context(), r.URL.Query().Get("cluster_id"), r.URL.Query().Get("status"))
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
	prop, err := s.cfg.Store.GetProposal(r.Context(), r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "proposal not found")
		return
	}
	writeJSON(w, http.StatusOK, prop)
}

func (s *Server) handleApproveProposal(w http.ResponseWriter, r *http.Request) {
	princ, _ := auth.PrincipalFromContext(r.Context())
	prop, err := s.cfg.Store.GetProposal(r.Context(), r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "proposal not found")
		return
	}
	if prop.Status != domain.ProposalStatusProposed {
		writeError(w, http.StatusConflict, fmt.Sprintf("proposal is in state %q; only 'proposed' items can be approved", prop.Status))
		return
	}
	cls, err := s.cfg.Store.GetCluster(r.Context(), prop.ClusterID)
	if err != nil || cls.GitBinding == nil {
		writeError(w, http.StatusInternalServerError, "cluster git binding missing")
		return
	}

	mergeSHA, err := s.cfg.GitBridge.MergeProposalPR(r.Context(), cls.GitBinding, prop, princ.ActorID)
	if err != nil {
		writeError(w, http.StatusBadGateway, fmt.Sprintf("merge PR via git bridge: %v", err))
		return
	}

	prop.ApprovedBy = princ.ActorID
	prop.GitCommitSHA = mergeSHA
	prop.Status = domain.ProposalStatusApproved

	argoSummary := "Argo CD sync scheduled"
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
			}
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

	_ = s.cfg.Store.AppendAuditEvent(r.Context(), &domain.AuditEvent{
		ActorID:        princ.ActorID,
		ActorType:      string(princ.Role),
		EventType:      "proposal.approved_and_synced",
		ClusterID:      prop.ClusterID,
		ProposalID:     prop.ID,
		PolicyID:       prop.PolicyID,
		Effect:         prop.Effect,
		Evidence:       fmt.Sprintf("Human operator %s approved PR #%d (%s); merged to %s and reconciled via Argo CD", princ.ActorID, prop.PRNumber, prop.Title, cls.GitBinding.BaseBranch),
		GitRef:         fmt.Sprintf("%s@%s", cls.GitBinding.BaseBranch, shortSHA(mergeSHA)),
		PRURL:          prop.PRURL,
		ArgoSyncResult: argoSummary,
	})

	writeJSON(w, http.StatusOK, prop)
}

func (s *Server) handleRejectProposal(w http.ResponseWriter, r *http.Request) {
	princ, _ := auth.PrincipalFromContext(r.Context())
	prop, err := s.cfg.Store.GetProposal(r.Context(), r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "proposal not found")
		return
	}
	if prop.Status != domain.ProposalStatusProposed {
		writeError(w, http.StatusConflict, fmt.Sprintf("proposal is in state %q; only 'proposed' items can be rejected", prop.Status))
		return
	}
	cls, err := s.cfg.Store.GetCluster(r.Context(), prop.ClusterID)
	if err == nil && cls.GitBinding != nil {
		_ = s.cfg.GitBridge.CloseProposalPR(r.Context(), cls.GitBinding, prop, princ.ActorID)
	}
	prop.Status = domain.ProposalStatusRejected
	prop.ArgoSyncResult = "PR closed without merge (desired state unchanged)"
	_ = s.cfg.Store.UpdateProposal(r.Context(), prop)

	_ = s.cfg.Store.AppendAuditEvent(r.Context(), &domain.AuditEvent{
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
	writeJSON(w, http.StatusOK, prop)
}

func (s *Server) handleListGitBindings(w http.ResponseWriter, r *http.Request) {
	list, err := s.cfg.Store.ListGitBindings(r.Context())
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
	list, err := s.cfg.Store.ListArgoBindings(r.Context())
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
	clusterID := r.PathValue("cluster_id")
	ab, err := s.cfg.Store.GetArgoBindingByCluster(r.Context(), clusterID)
	if err != nil {
		writeError(w, http.StatusNotFound, "argo binding not found")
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
	_ = s.cfg.Store.UpsertArgoBinding(r.Context(), ab)
	writeJSON(w, http.StatusOK, ab)
}

func (s *Server) handleListAuditEvents(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	list, err := s.cfg.Store.ListAuditEvents(r.Context(), q.Get("cluster_id"), q.Get("proposal_id"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if list == nil {
		list = []domain.AuditEvent{}
	}
	writeJSON(w, http.StatusOK, list)
}

// RenderLeastPrivilegeAgentManifest renders the V1 Cluster Agent manifest:
// read-only RBAC on core/apps workloads & events, write ONLY on local opencube.io CRDs, zero Git credentials.
func RenderLeastPrivilegeAgentManifest(cls *domain.Cluster, hubURL, scopedAgentToken string) string {
	return fmt.Sprintf(`apiVersion: v1
kind: Namespace
metadata:
  name: opencube-system
---
apiVersion: v1
kind: ServiceAccount
metadata:
  name: opencube-agent
  namespace: opencube-system
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: opencube-agent-least-privilege
rules:
  - apiGroups: [""]
    resources: ["nodes", "namespaces", "pods", "events", "services"]
    verbs: ["get", "list", "watch"]
  - apiGroups: ["apps"]
    resources: ["deployments", "statefulsets", "daemonsets", "replicasets"]
    verbs: ["get", "list", "watch"]
  - apiGroups: ["opencube.io"]
    resources: ["proposals", "Proposals", "guardrailpolicies"]
    verbs: ["get", "list", "watch", "create", "update", "patch"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: opencube-agent-least-privilege
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: opencube-agent-least-privilege
subjects:
  - kind: ServiceAccount
    name: opencube-agent
    namespace: opencube-system
---
apiVersion: v1
kind: Secret
metadata:
  name: opencube-agent-hub-credentials
  namespace: opencube-system
type: Opaque
stringData:
  OPENCUBE_AGENT_TOKEN: %q
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: opencube-agent
  namespace: opencube-system
  labels:
    app.kubernetes.io/name: opencube-agent
    opencube.io/cluster-id: %s
spec:
  replicas: 1
  selector:
    matchLabels:
      app.kubernetes.io/name: opencube-agent
  template:
    metadata:
      labels:
        app.kubernetes.io/name: opencube-agent
    spec:
      serviceAccountName: opencube-agent
      securityContext:
        runAsNonRoot: true
      containers:
        - name: agent
          image: ghcr.io/bugosvi/opencube-agent:%s
          args:
            - "--hub-url=%s"
            - "--cluster-id=%s"
            - "--prometheus-url=%s"
            - "--monitoring-url=%s"
          env:
            - name: OPENCUBE_AGENT_TOKEN
              valueFrom:
                secretKeyRef:
                  name: opencube-agent-hub-credentials
                  key: OPENCUBE_AGENT_TOKEN
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop: ["ALL"]
`, scopedAgentToken, cls.ID, Version, hubURL, cls.ID, cls.PrometheusURL, cls.MonitoringURL)
}

func withCORS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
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

// IngestSignalDirect allows programmatic/test callers with a context.
func (s *Server) Close() error {
	if s.cfg.Store != nil {
		return s.cfg.Store.Close()
	}
	return nil
}

var _ = context.Background
