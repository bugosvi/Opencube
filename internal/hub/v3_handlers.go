package hub

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/bugosvi/Opencube/internal/argocd"
	"github.com/bugosvi/Opencube/internal/auth"
	"github.com/bugosvi/Opencube/internal/domain"
	"github.com/bugosvi/Opencube/internal/guardrails"
	"github.com/bugosvi/Opencube/internal/rancher"
	"github.com/bugosvi/Opencube/internal/rules"
	"github.com/bugosvi/Opencube/internal/signals"
	"github.com/bugosvi/Opencube/internal/store"
)

func principalTenant(p *auth.Principal) string {
	if p == nil || strings.TrimSpace(p.TenantID) == "" {
		return domain.DefaultTenantID
	}
	return strings.TrimSpace(p.TenantID)
}

// resolveTenantScope enforces soft multi-tenancy on read queries:
//   - admin principals may query across all tenants ("") or filter via ?tenant_id=<id>.
//   - non-admin human principals (operator, viewer) are confined to their Principal.TenantID.
func (s *Server) resolveTenantScope(p *auth.Principal, r *http.Request) (string, int, string) {
	reqTenant := strings.TrimSpace(r.URL.Query().Get("tenant_id"))
	if p != nil && p.Role == auth.RoleAdmin {
		return reqTenant, 0, ""
	}
	own := principalTenant(p)
	if reqTenant != "" && reqTenant != own {
		return "", http.StatusForbidden, fmt.Sprintf("tenant scope violation: principal in tenant %q cannot query tenant %q", own, reqTenant)
	}
	return own, 0, ""
}

// resolveWriteTenantID resolves the target tenant_id for mutating requests.
func (s *Server) resolveWriteTenantID(p *auth.Principal, requestedTenantID string) (string, int, string) {
	req := strings.TrimSpace(requestedTenantID)
	own := principalTenant(p)
	if p != nil && p.Role == auth.RoleAdmin {
		return firstNonEmpty(req, own, domain.DefaultTenantID), 0, ""
	}
	if req != "" && req != own {
		return "", http.StatusForbidden, fmt.Sprintf("tenant scope violation: principal in tenant %q cannot mutate resources in tenant %q", own, req)
	}
	return own, 0, ""
}

func (s *Server) verifyClusterTenantAccess(p *auth.Principal, cls *domain.Cluster) error {
	if p == nil {
		return errors.New("unauthenticated")
	}
	if cls == nil {
		return errors.New("cluster is required for tenant authorization")
	}
	if p.Role == auth.RoleAdmin || p.Role == auth.RoleAgent {
		return nil
	}
	clsTenant := firstNonEmpty(cls.TenantID, domain.DefaultTenantID)
	own := principalTenant(p)
	if clsTenant != own {
		return fmt.Errorf("tenant scope violation: cluster %q belongs to tenant %q (principal tenant is %q)", cls.ID, clsTenant, own)
	}
	return nil
}

func (s *Server) verifyProposalTenantAccess(p *auth.Principal, prop *domain.Proposal) error {
	if p == nil {
		return errors.New("unauthenticated")
	}
	if prop == nil {
		return errors.New("proposal is required for tenant authorization")
	}
	if p.Role == auth.RoleAdmin {
		return nil
	}
	propTenant := firstNonEmpty(prop.TenantID, domain.DefaultTenantID)
	own := principalTenant(p)
	if propTenant != own {
		return fmt.Errorf("tenant scope violation: proposal %q belongs to tenant %q (principal tenant is %q)", prop.ID, propTenant, own)
	}
	return nil
}

func (s *Server) resolveClusterFilterForPrincipal(ctx context.Context, p *auth.Principal, raw string) (string, int, string) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", 0, ""
	}
	cls, err := s.cfg.Store.GetCluster(ctx, raw)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return raw, 0, ""
		}
		return "", http.StatusInternalServerError, err.Error()
	}
	if err := s.verifyClusterTenantAccess(p, cls); err != nil {
		return "", http.StatusForbidden, err.Error()
	}
	return cls.ID, 0, ""
}

// --- Provider Registry Endpoint ---

func (s *Server) handleGetProviders(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.cfg.ProviderRegistry.Snapshot())
}

// --- Tenant Management Endpoints ---

func (s *Server) handleListTenants(w http.ResponseWriter, r *http.Request) {
	princ, _ := auth.PrincipalFromContext(r.Context())
	if princ.Role == auth.RoleAdmin {
		filterID := strings.TrimSpace(r.URL.Query().Get("tenant_id"))
		if filterID != "" {
			ten, err := s.cfg.Store.GetTenant(r.Context(), filterID)
			if err != nil {
				if errors.Is(err, store.ErrNotFound) {
					writeError(w, http.StatusNotFound, "tenant not found")
					return
				}
				writeError(w, http.StatusInternalServerError, err.Error())
				return
			}
			writeJSON(w, http.StatusOK, []domain.Tenant{*ten})
			return
		}
		list, err := s.cfg.Store.ListTenants(r.Context())
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if list == nil {
			list = []domain.Tenant{}
		}
		writeJSON(w, http.StatusOK, list)
		return
	}

	own := principalTenant(princ)
	ten, err := s.cfg.Store.GetTenant(r.Context(), own)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeJSON(w, http.StatusOK, []domain.Tenant{})
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, []domain.Tenant{*ten})
}

func (s *Server) handleCreateTenant(w http.ResponseWriter, r *http.Request) {
	princ, _ := auth.PrincipalFromContext(r.Context())
	var ten domain.Tenant
	if err := decodeJSON(w, r, &ten); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json body")
		return
	}
	ten.ID = strings.TrimSpace(ten.ID)
	ten.Slug = strings.TrimSpace(ten.Slug)
	ten.Name = strings.TrimSpace(ten.Name)
	if ten.Slug == "" && ten.ID != "" {
		ten.Slug = ten.ID
	}
	if ten.ID == "" && ten.Slug != "" {
		ten.ID = ten.Slug
	}
	if err := s.cfg.Store.CreateTenant(r.Context(), &ten); err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			writeError(w, http.StatusConflict, fmt.Sprintf("tenant already exists: %v", err))
			return
		}
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.appendAudit(r.Context(), &domain.AuditEvent{
		TenantID:  ten.ID,
		ActorID:   princ.ActorID,
		ActorType: string(princ.Role),
		EventType: "tenant.created",
		Evidence:  fmt.Sprintf("Created tenant %q (slug=%s, max_clusters=%d, allowed_git_orgs=%v)", ten.Name, ten.Slug, ten.MaxClusters, ten.AllowedGitOrgs),
	})
	writeJSON(w, http.StatusCreated, ten)
}

func (s *Server) handleDeleteTenant(w http.ResponseWriter, r *http.Request) {
	princ, _ := auth.PrincipalFromContext(r.Context())
	id := strings.TrimSpace(r.PathValue("id"))
	ten, err := s.cfg.Store.DeleteTenant(r.Context(), id)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrDefaultTenantProtected):
			writeError(w, http.StatusBadRequest, err.Error())
		case errors.Is(err, store.ErrTenantHasResources):
			writeError(w, http.StatusConflict, err.Error())
		case errors.Is(err, store.ErrNotFound):
			writeError(w, http.StatusNotFound, "tenant not found")
		default:
			writeError(w, http.StatusInternalServerError, err.Error())
		}
		return
	}
	s.appendAudit(r.Context(), &domain.AuditEvent{
		TenantID:  domain.DefaultTenantID,
		ActorID:   princ.ActorID,
		ActorType: string(princ.Role),
		EventType: "tenant.deleted",
		Evidence:  fmt.Sprintf("Deleted tenant %q (%s)", ten.Name, ten.ID),
	})
	writeJSON(w, http.StatusOK, map[string]any{"deleted": ten.ID})
}

// --- Rancher Soft Inventory & Sync Endpoints ---

type RancherSyncRequest struct {
	ClusterIDs      []string               `json:"cluster_ids,omitempty"`
	TenantID        string                 `json:"tenant_id,omitempty"`
	Environment     string                 `json:"environment,omitempty"`
	GitProvider     domain.GitProviderType `json:"git_provider,omitempty"`
	GitTopology     domain.GitTopology     `json:"git_topology,omitempty"`
	RepoURLTemplate string                 `json:"repo_url_template,omitempty"`
	RepoURL         string                 `json:"repo_url,omitempty"`
	PolicyRepoURL   string                 `json:"policy_repo_url,omitempty"`
	BaseBranch      string                 `json:"base_branch,omitempty"`
	ManifestRoot    string                 `json:"manifest_root,omitempty"`
	ArgoMode        string                 `json:"argo_mode,omitempty"`
	ArgoServerURL   string                 `json:"argo_server_url,omitempty"`
	ArgoProject     string                 `json:"argo_project,omitempty"`
	DeliveryEngine  string                 `json:"delivery_engine,omitempty"`
}

func (s *Server) handleListRancherClusters(w http.ResponseWriter, r *http.Request) {
	princ, _ := auth.PrincipalFromContext(r.Context())
	if s.cfg.RancherAdapter == nil || !s.cfg.RancherAdapter.IsConfigured() {
		writeError(w, http.StatusServiceUnavailable, "rancher inventory adapter is not configured (pass --rancher-url to enable optional Rancher discovery)")
		return
	}

	discovered, err := s.cfg.RancherAdapter.DiscoverClusters(r.Context())
	if err != nil {
		writeError(w, http.StatusBadGateway, fmt.Sprintf("rancher discovery failed: %v", err))
		return
	}

	existing, err := s.cfg.Store.ListClusters(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	byRancherID := make(map[string]domain.Cluster, len(existing))
	for _, c := range existing {
		if c.RancherClusterID != "" {
			byRancherID[c.RancherClusterID] = c
		}
	}

	own := principalTenant(princ)
	for i := range discovered {
		if linkedCls, ok := byRancherID[discovered[i].RancherID]; ok {
			discovered[i].Linked = true
			if princ.Role == auth.RoleAdmin || firstNonEmpty(linkedCls.TenantID, domain.DefaultTenantID) == own {
				discovered[i].OpenCubeClusterID = linkedCls.ID
				discovered[i].TenantID = linkedCls.TenantID
			}
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"rancher_url": s.cfg.RancherAdapter.SanitizedServerURL(),
		"clusters":    discovered,
	})
}

func (s *Server) handleSyncRancherClusters(w http.ResponseWriter, r *http.Request) {
	princ, _ := auth.PrincipalFromContext(r.Context())
	if s.cfg.RancherAdapter == nil || !s.cfg.RancherAdapter.IsConfigured() {
		writeError(w, http.StatusServiceUnavailable, "rancher inventory adapter is not configured (pass --rancher-url to enable optional Rancher sync)")
		return
	}

	var req RancherSyncRequest
	if r.ContentLength != 0 {
		if err := decodeJSON(w, r, &req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid json body")
			return
		}
	}

	deliveryEngine := strings.ToLower(strings.TrimSpace(req.DeliveryEngine))
	if deliveryEngine != "" && deliveryEngine != "argocd" {
		if deliveryEngine == "fleet" {
			writeError(w, http.StatusBadRequest, "Rancher Fleet is not supported; OpenCube exclusively uses Argo CD for GitOps delivery")
			return
		}
		writeError(w, http.StatusBadRequest, fmt.Sprintf("unsupported delivery_engine %q: OpenCube exclusively uses Argo CD ('argocd') for GitOps delivery", req.DeliveryEngine))
		return
	}
	argoMode := strings.ToLower(strings.TrimSpace(firstNonEmpty(req.ArgoMode, "byo")))
	if argoMode != "byo" && argoMode != "hub-managed" {
		if argoMode == "fleet" {
			writeError(w, http.StatusBadRequest, "Rancher Fleet is not supported; OpenCube exclusively uses Argo CD for GitOps delivery")
			return
		}
		writeError(w, http.StatusBadRequest, fmt.Sprintf("unsupported argo_mode %q: only 'byo' and 'hub-managed' are permitted", req.ArgoMode))
		return
	}

	targetTenant, tStatus, tErr := s.resolveWriteTenantID(princ, req.TenantID)
	if tStatus != 0 {
		writeError(w, tStatus, tErr)
		return
	}

	discovered, err := s.cfg.RancherAdapter.DiscoverClusters(r.Context())
	if err != nil {
		writeError(w, http.StatusBadGateway, fmt.Sprintf("rancher discovery failed: %v", err))
		return
	}

	discByID := make(map[string]rancher.DiscoveredCluster, len(discovered))
	for _, d := range discovered {
		discByID[d.RancherID] = d
	}

	var toSync []rancher.DiscoveredCluster
	if len(req.ClusterIDs) > 0 {
		seen := make(map[string]bool, len(req.ClusterIDs))
		for _, rawID := range req.ClusterIDs {
			rid := strings.TrimSpace(rawID)
			if rid == "" || seen[rid] {
				continue
			}
			seen[rid] = true
			d, ok := discByID[rid]
			if !ok {
				writeError(w, http.StatusNotFound, fmt.Sprintf("rancher cluster %q not found in /v3/clusters inventory", rid))
				return
			}
			toSync = append(toSync, d)
		}
	} else {
		toSync = discovered
	}

	existing, err := s.cfg.Store.ListClusters(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	linkedByRancherID := make(map[string]domain.Cluster, len(existing))
	usedNames := make(map[string]bool, len(existing))
	for _, c := range existing {
		usedNames[c.Name] = true
		if c.RancherClusterID != "" {
			linkedByRancherID[c.RancherClusterID] = c
		}
	}

	hubURL := firstNonEmpty(s.cfg.PublicHubURL, "http://opencube-hub.opencube-system.svc:8080")
	synced := make([]ImportClusterResponse, 0)
	skipped := make([]string, 0)

	for _, disc := range toSync {
		if _, already := linkedByRancherID[disc.RancherID]; already {
			skipped = append(skipped, disc.RancherID)
			continue
		}

		clsName := disc.Name
		if usedNames[clsName] {
			suffix := strings.ToLower(strings.TrimPrefix(disc.RancherID, "c-m-"))
			if len(suffix) > 8 {
				suffix = suffix[:8]
			}
			candidate := clsName
			if len(candidate) > 54 {
				candidate = strings.TrimRight(candidate[:54], "-")
			}
			clsName = candidate + "-" + suffix
			if domain.ValidateDNS1123Label(clsName) != nil {
				clsName = "rancher-" + store.NewID("c")[2:8]
			}
		}

		env := firstNonEmpty(req.Environment, disc.Labels["env"], disc.Labels["environment"], "production")
		topology := req.GitTopology
		if topology == "" {
			topology = domain.GitTopologyRepoPerCluster
		}

		repoURL := strings.TrimSpace(req.RepoURL)
		if tmpl := strings.TrimSpace(req.RepoURLTemplate); tmpl != "" {
			if strings.Contains(tmpl, "%s") {
				repoURL = strings.ReplaceAll(tmpl, "%s", clsName)
			} else {
				repoURL = strings.TrimRight(tmpl, "/") + "/" + clsName + "-gitops"
			}
		} else if repoURL != "" && len(toSync) > 1 && topology == domain.GitTopologyRepoPerCluster {
			repoURL = strings.TrimRight(repoURL, "/") + "-" + clsName
		}

		cls := &domain.Cluster{
			ID:               store.NewID("cls"),
			TenantID:         targetTenant,
			Name:             clsName,
			Distribution:     disc.Distribution,
			Environment:      env,
			APIServerURL:     disc.APIServerURL,
			Labels:           disc.Labels,
			OnboardingPath:   "rancher",
			RancherClusterID: disc.RancherID,
			RancherUIURL:     disc.RancherUIURL,
			Status:           "pending-agent",
		}

		impReq := ImportClusterRequest{
			TenantID:      targetTenant,
			Name:          clsName,
			Distribution:  disc.Distribution,
			Environment:   env,
			APIServerURL:  disc.APIServerURL,
			Labels:        disc.Labels,
			GitProvider:   req.GitProvider,
			GitTopology:   topology,
			RepoURL:       repoURL,
			PolicyRepoURL: req.PolicyRepoURL,
			BaseBranch:    req.BaseBranch,
			ManifestRoot:  req.ManifestRoot,
			ArgoMode:       argoMode,
			ArgoServerURL:  req.ArgoServerURL,
			ArgoProject:    req.ArgoProject,
			DeliveryEngine: deliveryEngine,
		}

		fullCls, defPol, agentToken, gb, ab, errStatus, errMsg := s.onboardClusterAndBindings(r.Context(), princ, cls, impReq)
		if errStatus != 0 {
			writeError(w, errStatus, errMsg)
			return
		}
		usedNames[fullCls.Name] = true

		s.appendAudit(r.Context(), &domain.AuditEvent{
			TenantID:       fullCls.TenantID,
			ActorID:        princ.ActorID,
			ActorType:      string(princ.Role),
			EventType:      "cluster.rancher_linked",
			ClusterID:      fullCls.ID,
			PolicyID:       defPol.ID,
			Effect:         domain.PolicyEffectPropose,
			Evidence:       fmt.Sprintf("Linked Rancher cluster %q (rancher_id=%s, distro=%s, deep_link=%s) with Argo CD (%s) and default propose-only Guardrails", fullCls.Name, disc.RancherID, fullCls.Distribution, fullCls.RancherUIURL, ab.Mode),
			GitRef:         gb.RepoURL + "@" + gb.BaseBranch,
			ArgoSyncResult: fmt.Sprintf("%s/%s", ab.SyncStatus, ab.HealthStatus),
		})

		synced = append(synced, ImportClusterResponse{
			Cluster:           fullCls,
			DefaultPolicy:     defPol,
			AgentToken:        agentToken,
			AgentManifestYAML: RenderLeastPrivilegeAgentManifest(fullCls, hubURL, agentToken, s.cfg.AgentImage),
			ArgoManifestYAML:  argocd.RenderOnboardingManifests(fullCls, gb, ab),
		})
	}

	status := http.StatusCreated
	if len(synced) == 0 {
		status = http.StatusOK
	}
	writeJSON(w, status, map[string]any{
		"rancher_url": s.cfg.RancherAdapter.SanitizedServerURL(),
		"synced":      synced,
		"skipped":     skipped,
	})
}

// --- Coordinated Cross-Cluster Proposals Endpoint ---

type CrossClusterProposalRequest struct {
	ClusterIDs    []string          `json:"cluster_ids,omitempty"`
	LabelSelector map[string]string `json:"label_selector,omitempty"`
	TenantID      string            `json:"tenant_id,omitempty"`
	SignalType    string            `json:"signal_type"`
	Severity      domain.Severity   `json:"severity,omitempty"`
	Namespace     string            `json:"namespace"`
	Kind          string            `json:"kind,omitempty"`
	ResourceName  string            `json:"resource_name"`
	ContainerName string            `json:"container_name,omitempty"`
	Message       string            `json:"message,omitempty"`
}

type CrossClusterProposalResponse struct {
	CoordinationID   string             `json:"coordination_id"`
	AffectedClusters int                `json:"affected_clusters"`
	CanaryClusterID  string             `json:"canary_cluster_id"`
	Proposals        []*domain.Proposal `json:"proposals"`
}

func (s *Server) handleCrossClusterProposal(w http.ResponseWriter, r *http.Request) {
	princ, _ := auth.PrincipalFromContext(r.Context())
	var req CrossClusterProposalRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json body")
		return
	}
	if len(req.ClusterIDs) == 0 && len(req.LabelSelector) == 0 {
		writeError(w, http.StatusBadRequest, "specify cluster_ids or label_selector to target clusters")
		return
	}

	sigType := strings.TrimSpace(req.SignalType)
	if err := validateSignalType(sigType); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	ns := firstNonEmpty(req.Namespace, "default")
	if err := domain.ValidateDNS1123Label(ns); err != nil {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("invalid namespace: %v", err))
		return
	}
	kind := firstNonEmpty(req.Kind, "Deployment")
	if err := validateSignalWorkloadKind(kind); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	resName := strings.TrimSpace(req.ResourceName)
	if err := domain.ValidateDNS1123Subdomain(resName); err != nil {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("invalid resource_name: %v", err))
		return
	}
	containerName := strings.TrimSpace(req.ContainerName)
	if containerName != "" {
		if err := domain.ValidateDNS1123Label(containerName); err != nil {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("invalid container_name: %v", err))
			return
		}
	}
	sev := firstSeverity(req.Severity, domain.SeverityHigh)
	if err := validateSignalSeverity(sev); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	var tenantScope string
	if princ.Role == auth.RoleAdmin {
		tenantScope = strings.TrimSpace(req.TenantID)
	} else {
		own := principalTenant(princ)
		if strings.TrimSpace(req.TenantID) != "" && strings.TrimSpace(req.TenantID) != own {
			writeError(w, http.StatusForbidden, fmt.Sprintf("tenant scope violation: principal in tenant %q cannot target tenant %q", own, req.TenantID))
			return
		}
		tenantScope = own
	}

	var targets []domain.Cluster
	seen := make(map[string]bool)
	if len(req.ClusterIDs) > 0 {
		for _, rawID := range req.ClusterIDs {
			cid := strings.TrimSpace(rawID)
			if cid == "" {
				continue
			}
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
			if tenantScope != "" && firstNonEmpty(cls.TenantID, domain.DefaultTenantID) != tenantScope {
				writeError(w, http.StatusForbidden, fmt.Sprintf("cluster %q belongs to tenant %q (requested tenant_id=%q)", cls.ID, cls.TenantID, tenantScope))
				return
			}
			if seen[cls.ID] {
				continue
			}
			if len(req.LabelSelector) > 0 && !clusterLabelsMatch(cls.Labels, req.LabelSelector) {
				continue
			}
			seen[cls.ID] = true
			targets = append(targets, *cls)
		}
	} else {
		allVisible, err := s.cfg.Store.ListClustersByTenant(r.Context(), tenantScope)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		for _, cls := range allVisible {
			if clusterLabelsMatch(cls.Labels, req.LabelSelector) {
				targets = append(targets, cls)
			}
		}
	}

	if len(targets) == 0 {
		writeError(w, http.StatusNotFound, "no clusters matched target selector")
		return
	}
	if s.cfg.GitBridge == nil {
		writeError(w, http.StatusServiceUnavailable, "git bridge is not configured")
		return
	}

	type evaluatedTarget struct {
		cls      domain.Cluster
		plan     *rules.RemediationPlan
		dec      guardrails.Decision
		isCanary bool
	}

	now := time.Now().UTC()
	affectedClusters := len(targets)
	evaluated := make([]evaluatedTarget, 0, affectedClusters)

	for idx, cls := range targets {
		isCanary := idx == 0
		var manifestRoot string
		if cls.GitBinding != nil {
			manifestRoot = cls.GitBinding.ManifestRoot
		}
		synthSig := domain.Signal{
			ClusterID:     cls.ID,
			Source:        "cross-cluster-coordinator",
			Type:          sigType,
			Severity:      sev,
			Namespace:     ns,
			Kind:          kind,
			ResourceName:  resName,
			ContainerName: containerName,
			Message:       firstNonEmpty(req.Message, fmt.Sprintf("Coordinated cross-cluster remediation (%s) for %s/%s", sigType, ns, resName)),
			ActorID:       princ.ActorID,
			ObservedAt:    now,
		}
		plan, matched := s.cfg.Rules.Evaluate(synthSig, manifestRoot, func(relPath string) (string, bool) {
			return s.cfg.GitBridge.ReadManifest(r.Context(), cls.GitBinding, relPath)
		})
		if !matched {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("signal_type %q did not match any deterministic remediation rule", sigType))
			return
		}

		policies, err := s.cfg.Store.ListPoliciesForCluster(r.Context(), cls.TenantID, cls.ID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		dec := s.cfg.Guardrails.Evaluate(policies, guardrails.CandidateAction{
			ClusterID:        cls.ID,
			ClusterLabels:    cls.Labels,
			SignalType:       sigType,
			RuleID:           plan.RuleID,
			Action:           plan.Action,
			Namespace:        ns,
			NamespaceCount:   1,
			AffectedClusters: affectedClusters,
			IsCanary:         isCanary,
			ResourceKind:     kind,
			ResourceName:     resName,
			Severity:         sev,
			ReplicaDelta:     plan.ReplicaDelta,
			Confidence:       deterministicRuleConfidence,
			SignedRunbook:    true,
		}, now)

		if dec.Effect == domain.PolicyEffectDeny {
			s.appendAudit(r.Context(), &domain.AuditEvent{
				TenantID:  firstNonEmpty(cls.TenantID, domain.DefaultTenantID),
				ActorID:   princ.ActorID,
				ActorType: string(princ.Role),
				EventType: "guardrails.evaluated",
				ClusterID: cls.ID,
				PolicyID:  dec.PolicyID,
				Effect:    domain.PolicyEffectDeny,
				Evidence:  fmt.Sprintf("Blocked coordinated cross-cluster rollout (%d clusters) on %s (%s/%s): %s", affectedClusters, cls.Name, ns, resName, dec.Reason),
			})
			writeJSON(w, http.StatusForbidden, map[string]any{
				"error":             dec.Reason,
				"effect":            dec.Effect,
				"policy_id":         dec.PolicyID,
				"policy_name":       dec.PolicyName,
				"affected_clusters": affectedClusters,
				"max_clusters":      dec.MaxClusters,
			})
			return
		}

		if dec.Effect == domain.PolicyEffectAutoGit {
			cooldownSince := now.Add(-autoGitCooldownWindow)
			if recent, rerr := s.cfg.Store.FindRecentAutoGitProposal(r.Context(), cls.ID, ns, resName, plan.Action, cooldownSince); rerr == nil && recent != nil {
				reqRev := maxIntVal(dec.RequiredReviewers, guardrails.DefaultReviewersForSeverity(sev, 2))
				dec.Effect = domain.PolicyEffectPropose
				dec.RequiredReviewers = reqRev
				dec.Reason = fmt.Sprintf("auto-git cooldown active for %s/%s (%s) on cluster %s: recent autonomous merge %s completed within %s; downgraded to 'propose' requiring %d human reviewer(s)", ns, resName, plan.Action, cls.Name, recent.ID, autoGitCooldownWindow, reqRev)
			}
		}

		// Pre-check open proposals so we never partially open PRs or mix unrelated CoordinationIDs.
		if existingProp, ferr := s.cfg.Store.FindOpenProposal(r.Context(), cls.ID, ns, resName, plan.Action); ferr == nil && existingProp != nil {
			writeError(w, http.StatusConflict, fmt.Sprintf("an open proposal (%s) already exists for %s/%s (%s) on cluster %q; resolve or deny it before starting a coordinated rollout", existingProp.ID, ns, resName, plan.Action, cls.Name))
			return
		}

		evaluated = append(evaluated, evaluatedTarget{
			cls:      cls,
			plan:     plan,
			dec:      dec,
			isCanary: isCanary,
		})
	}

	coordID := store.NewID("xcoord")
	createdProposals := make([]*domain.Proposal, 0, len(evaluated))
	propIDs := make([]string, 0, len(evaluated))

	for _, item := range evaluated {
		cls := item.cls
		clsTenant := firstNonEmpty(cls.TenantID, domain.DefaultTenantID)
		var argoUI string
		if cls.ArgoBinding != nil {
			argoUI = cls.ArgoBinding.ArgoUIURL
		}

		stageTag := "staged-follower"
		if item.isCanary {
			stageTag = "canary"
		}
		title := fmt.Sprintf("[%s] %s", stageTag, item.plan.Title)

		prop := &domain.Proposal{
			TenantID:          clsTenant,
			CoordinationID:    coordID,
			IsCanary:          item.isCanary,
			ClusterID:         cls.ID,
			RuleID:            item.plan.RuleID,
			Action:            item.plan.Action,
			Title:             title,
			Rationale:         item.plan.Rationale,
			Namespace:         ns,
			ResourceKind:      kind,
			ResourceName:      resName,
			Severity:          sev,
			ReplicaDelta:      item.plan.ReplicaDelta,
			Confidence:        deterministicRuleConfidence,
			FilePath:          item.plan.FilePath,
			ProposedManifest:  item.plan.ProposedManifest,
			UnifiedDiff:       item.plan.UnifiedDiff,
			PolicyID:          item.dec.PolicyID,
			PolicyName:        item.dec.PolicyName,
			Effect:            item.dec.Effect,
			DecisionReason:    item.dec.Reason,
			RequiredReviewers: item.dec.RequiredReviewers,
			MonitoringURL:     cls.MonitoringURL,
			ArgoUIURL:         argoUI,
			ActorID:           princ.ActorID,
		}

		if item.dec.Effect == domain.PolicyEffectAutoGit {
			prop.Status = domain.ProposalStatusMerging
		} else {
			prop.Status = domain.ProposalStatusProposed
		}

		if err := s.cfg.Store.CreateProposal(r.Context(), prop); err != nil {
			if errors.Is(err, store.ErrDuplicateOpenProposal) {
				writeError(w, http.StatusConflict, fmt.Sprintf("an open proposal already exists for %s/%s (%s) on cluster %q; cannot mix unrelated rollouts", ns, resName, item.plan.Action, cls.Name))
				return
			}
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}

		prRes, err := s.cfg.GitBridge.OpenProposalPR(r.Context(), cls.GitBinding, prop)
		if err != nil {
			prop.Status = domain.ProposalStatusFailed
			prop.ArgoSyncResult = "Git Bridge PR error: " + err.Error()
			_ = s.cfg.Store.UpdateProposal(r.Context(), prop)
			s.appendAudit(r.Context(), &domain.AuditEvent{
				TenantID:   clsTenant,
				ActorID:    princ.ActorID,
				ActorType:  string(princ.Role),
				EventType:  "proposal.pr_failed",
				ClusterID:  cls.ID,
				ProposalID: prop.ID,
				PolicyID:   item.dec.PolicyID,
				Effect:     item.dec.Effect,
				Evidence:   fmt.Sprintf("Coordinated rollout %s (%s) failed to open Git PR for %s/%s on cluster %s: %v", coordID, stageTag, ns, resName, cls.Name, err),
			})
			writeError(w, http.StatusBadGateway, fmt.Sprintf("open git PR for cluster %s: %v", cls.Name, err))
			return
		}

		prop.GitBranch = prRes.Branch
		prop.GitCommitSHA = prRes.CommitSHA
		prop.PRNumber = prRes.PRNumber
		prop.PRURL = prRes.PRURL

		if item.dec.Effect == domain.PolicyEffectAutoGit {
			approvedBy := "guardrails:auto-git:" + item.dec.PolicyID
			mergeSHA, merr := s.cfg.GitBridge.MergeProposalPR(r.Context(), cls.GitBinding, prop, approvedBy)
			if merr != nil {
				prop.Status = domain.ProposalStatusProposed
				prop.Effect = domain.PolicyEffectPropose
				prop.RequiredReviewers = maxIntVal(item.dec.RequiredReviewers, 2)
				prop.DecisionReason = fmt.Sprintf("cross-cluster auto-git merge failed; downgraded to 'propose': %v", merr)
				prop.ArgoSyncResult = "Pending PR review & merge"
				_ = s.cfg.Store.UpdateProposal(r.Context(), prop)
				s.appendAudit(r.Context(), &domain.AuditEvent{
					TenantID:   clsTenant,
					ActorID:    approvedBy,
					ActorType:  "guardrails",
					EventType:  "proposal.merge_failed",
					ClusterID:  cls.ID,
					ProposalID: prop.ID,
					PolicyID:   item.dec.PolicyID,
					Effect:     domain.PolicyEffectPropose,
					PRURL:      prop.PRURL,
					Evidence:   fmt.Sprintf("Coordinated rollout %s (%s) auto-git merge failed for PR #%d (%s/%s) on cluster %s: %v", coordID, stageTag, prop.PRNumber, ns, resName, cls.Name, merr),
				})
			} else {
				prop.ApprovedBy = approvedBy
				prop.Approvals = []string{approvedBy}
				prop.GitCommitSHA = mergeSHA
				prop.Status = domain.ProposalStatusApproved
				s.stampProposalMergeSoak(prop, time.Now().UTC())
				prop.ArgoSyncResult = "Auto-merged canary PR to Git; Argo CD sync pending"
				if cls.ArgoBinding != nil && s.cfg.ArgoAdapter != nil {
					if snap, rerr := s.cfg.ArgoAdapter.RefreshStatus(r.Context(), cls.ArgoBinding, mergeSHA); rerr == nil {
						cls.ArgoBinding.SyncStatus = snap.SyncStatus
						cls.ArgoBinding.HealthStatus = snap.HealthStatus
						cls.ArgoBinding.LastSyncedRev = snap.LastSyncedRev
						_ = s.cfg.Store.UpsertArgoBinding(r.Context(), cls.ArgoBinding)
						prop.ArgoSyncResult = snap.Summary
						if snap.SyncStatus == "Synced" {
							prop.Status = domain.ProposalStatusSynced
						}
					}
				}
				_ = s.cfg.Store.UpdateProposal(r.Context(), prop)
				baseBranch := "main"
				if cls.GitBinding != nil && cls.GitBinding.BaseBranch != "" {
					baseBranch = cls.GitBinding.BaseBranch
				}
				s.appendAudit(r.Context(), &domain.AuditEvent{
					TenantID:       clsTenant,
					ActorID:        approvedBy,
					ActorType:      "guardrails",
					EventType:      "proposal.auto_git_applied",
					ClusterID:      cls.ID,
					ProposalID:     prop.ID,
					PolicyID:       item.dec.PolicyID,
					Effect:         domain.PolicyEffectAutoGit,
					Evidence:       fmt.Sprintf("Coordinated rollout %s (%s) auto-merged allowlisted runbook %s/%s (PR #%d) on cluster %s", coordID, stageTag, item.plan.RuleID, item.plan.Action, prop.PRNumber, cls.Name),
					GitRef:         fmt.Sprintf("%s@%s", baseBranch, shortSHA(mergeSHA)),
					PRURL:          prop.PRURL,
					ArgoSyncResult: prop.ArgoSyncResult,
				})
			}
		} else {
			if item.isCanary {
				prop.ArgoSyncResult = "Canary PR open — merge & verify Argo CD health before promoting follower clusters"
			} else {
				prop.ArgoSyncResult = fmt.Sprintf("Staged follower PR open — awaits canary (%s) verification & quorum review", evaluated[0].cls.Name)
			}
			_ = s.cfg.Store.UpdateProposal(r.Context(), prop)
			s.appendAudit(r.Context(), &domain.AuditEvent{
				TenantID:       clsTenant,
				ActorID:        princ.ActorID,
				ActorType:      string(princ.Role),
				EventType:      "proposal.pr_opened",
				ClusterID:      cls.ID,
				ProposalID:     prop.ID,
				PolicyID:       item.dec.PolicyID,
				Effect:         prop.Effect,
				Evidence:       fmt.Sprintf("Coordinated rollout %s (%s) opened PR #%d for %s/%s on cluster %s", coordID, stageTag, prop.PRNumber, ns, resName, cls.Name),
				GitRef:         fmt.Sprintf("%s@%s", prop.GitBranch, shortSHA(prop.GitCommitSHA)),
				PRURL:          prop.PRURL,
				ArgoSyncResult: prop.ArgoSyncResult,
			})
		}

		createdProposals = append(createdProposals, prop)
		propIDs = append(propIDs, prop.ID)
	}

	canaryCluster := evaluated[0].cls
	s.appendAudit(r.Context(), &domain.AuditEvent{
		TenantID:   firstNonEmpty(canaryCluster.TenantID, domain.DefaultTenantID),
		ActorID:    princ.ActorID,
		ActorType:  string(princ.Role),
		EventType:  "proposal.cross_cluster_coordinated",
		ClusterID:  canaryCluster.ID,
		ProposalID: createdProposals[0].ID,
		PolicyID:   evaluated[0].dec.PolicyID,
		Effect:     evaluated[0].dec.Effect,
		Evidence:   fmt.Sprintf("Coordinated cross-cluster GitOps rollout %s across %d cluster(s) (canary=%s, proposals=[%s]) for %s/%s", coordID, affectedClusters, canaryCluster.Name, strings.Join(propIDs, ","), ns, resName),
		PRURL:      createdProposals[0].PRURL,
	})

	writeJSON(w, http.StatusCreated, CrossClusterProposalResponse{
		CoordinationID:   coordID,
		AffectedClusters: affectedClusters,
		CanaryClusterID:  canaryCluster.ID,
		Proposals:        createdProposals,
	})
}

func clusterLabelsMatch(clusterLabels, selector map[string]string) bool {
	for k, v := range selector {
		if clusterLabels[k] != v {
			return false
		}
	}
	return true
}

func maxIntVal(a, b int) int {
	if a > b {
		return a
	}
	return b
}

// --- Cloud Signal Adapters: Datadog & AWS CloudWatch ---

func (s *Server) handleIngestDatadog(w http.ResponseWriter, r *http.Request) {
	princ, _ := auth.PrincipalFromContext(r.Context())
	var payload signals.DatadogWebhookPayload
	if err := decodeJSON(w, r, &payload); err != nil {
		writeError(w, http.StatusBadRequest, "invalid datadog json payload")
		return
	}
	if len(payload.Events) > maxWebhookBatchSize {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("datadog batch size %d exceeds maximum allowed %d events per request", len(payload.Events), maxWebhookBatchSize))
		return
	}

	clusterID := firstNonEmpty(
		r.URL.Query().Get("cluster_id"),
		r.Header.Get("X-OpenCube-Cluster-ID"),
		payload.ClusterID,
		payload.Tags["cluster_id"],
		payload.Tags["kube_cluster_name"],
		payload.Tags["cluster"],
	)
	if clusterID == "" && len(payload.Events) > 0 {
		clusterID = firstNonEmpty(
			payload.Events[0].Tags["cluster_id"],
			payload.Events[0].Tags["kube_cluster_name"],
			payload.Events[0].Tags["cluster"],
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
		writeError(w, conflictStatus, fmt.Sprintf("datadog payload cluster_id=%q conflicts with resolved cluster %q (%s)", payload.ClusterID, cls.Name, cls.ID))
		return
	}
	for _, key := range []string{"cluster_id", "kube_cluster_name", "cluster"} {
		if val := strings.TrimSpace(payload.Tags[key]); !clusterMatchesTarget(cls, val) {
			writeError(w, conflictStatus, fmt.Sprintf("datadog tag %s=%q conflicts with resolved cluster %q (%s)", key, val, cls.Name, cls.ID))
			return
		}
	}
	for idx, ev := range payload.Events {
		for _, key := range []string{"cluster_id", "kube_cluster_name", "cluster"} {
			if val := strings.TrimSpace(ev.Tags[key]); !clusterMatchesTarget(cls, val) {
				writeError(w, conflictStatus, fmt.Sprintf("datadog event[%d] tag %s=%q conflicts with resolved cluster %q (%s)", idx, key, val, cls.Name, cls.ID))
				return
			}
		}
	}

	normalized, err := signals.NormalizeDatadogWebhook(cls.ID, princ.ActorID, cls.MonitoringURL, payload)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if len(normalized) == 0 {
		writeJSON(w, http.StatusAccepted, map[string]any{
			"ingested": 0,
			"results":  []WebhookItemResult{},
			"ignored":  true,
			"reason":   "no actionable triggered Datadog monitor events in payload",
		})
		return
	}

	s.processWebhookBatch(w, r, princ, cls, normalized)
}

func (s *Server) handleIngestCloudWatch(w http.ResponseWriter, r *http.Request) {
	princ, _ := auth.PrincipalFromContext(r.Context())
	var payload signals.CloudWatchAlarmPayload
	if err := decodeJSON(w, r, &payload); err != nil {
		writeError(w, http.StatusBadRequest, "invalid cloudwatch json payload")
		return
	}
	if len(payload.Alarms) > maxWebhookBatchSize {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("cloudwatch batch size %d exceeds maximum allowed %d alarms per request", len(payload.Alarms), maxWebhookBatchSize))
		return
	}

	unpackedAlarms, ignoredEnvelope, err := signals.UnpackCloudWatchAlarms(payload)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if ignoredEnvelope {
		writeJSON(w, http.StatusAccepted, map[string]any{
			"ingested": 0,
			"results":  []WebhookItemResult{},
			"ignored":  true,
			"reason":   "non-notification SNS CloudWatch envelope ignored",
		})
		return
	}
	if len(unpackedAlarms) > maxWebhookBatchSize {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("cloudwatch batch size %d exceeds maximum allowed %d alarms per request", len(unpackedAlarms), maxWebhookBatchSize))
		return
	}

	clusterID := firstNonEmpty(
		r.URL.Query().Get("cluster_id"),
		r.Header.Get("X-OpenCube-Cluster-ID"),
		payload.ClusterID,
		payload.Labels["cluster_id"],
		payload.Labels["cluster"],
		findCloudWatchClusterDim(payload.Trigger.Dimensions),
	)
	if clusterID == "" && len(unpackedAlarms) > 0 {
		clusterID = firstNonEmpty(
			unpackedAlarms[0].Labels["cluster_id"],
			unpackedAlarms[0].Labels["cluster"],
			findCloudWatchClusterDim(unpackedAlarms[0].Trigger.Dimensions),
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
		writeError(w, conflictStatus, fmt.Sprintf("cloudwatch payload cluster_id=%q conflicts with resolved cluster %q (%s)", payload.ClusterID, cls.Name, cls.ID))
		return
	}
	for _, key := range []string{"cluster_id", "cluster"} {
		if val := strings.TrimSpace(payload.Labels[key]); !clusterMatchesTarget(cls, val) {
			writeError(w, conflictStatus, fmt.Sprintf("cloudwatch label %s=%q conflicts with resolved cluster %q (%s)", key, val, cls.Name, cls.ID))
			return
		}
	}
	if dimCluster := findCloudWatchClusterDim(payload.Trigger.Dimensions); !clusterMatchesTarget(cls, dimCluster) {
		writeError(w, conflictStatus, fmt.Sprintf("cloudwatch dimension ClusterName=%q conflicts with resolved cluster %q (%s)", dimCluster, cls.Name, cls.ID))
		return
	}
	for idx, al := range unpackedAlarms {
		if dimCluster := findCloudWatchClusterDim(al.Trigger.Dimensions); !clusterMatchesTarget(cls, dimCluster) {
			writeError(w, conflictStatus, fmt.Sprintf("cloudwatch alarm[%d] dimension ClusterName=%q conflicts with resolved cluster %q (%s)", idx, dimCluster, cls.Name, cls.ID))
			return
		}
		for _, key := range []string{"cluster_id", "cluster"} {
			if val := strings.TrimSpace(al.Labels[key]); !clusterMatchesTarget(cls, val) {
				writeError(w, conflictStatus, fmt.Sprintf("cloudwatch alarm[%d] label %s=%q conflicts with resolved cluster %q (%s)", idx, key, val, cls.Name, cls.ID))
				return
			}
		}
	}

	normalized, err := signals.NormalizeCloudWatchAlarm(cls.ID, princ.ActorID, cls.MonitoringURL, payload)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if len(normalized) == 0 {
		writeJSON(w, http.StatusAccepted, map[string]any{
			"ingested": 0,
			"results":  []WebhookItemResult{},
			"ignored":  true,
			"reason":   "no actionable ALARM-state CloudWatch records in payload",
		})
		return
	}

	s.processWebhookBatch(w, r, princ, cls, normalized)
}

func findCloudWatchClusterDim(dims []signals.CloudWatchDimension) string {
	for _, d := range dims {
		switch strings.ToLower(strings.TrimSpace(d.Name)) {
		case "clustername", "cluster_name", "cluster_id", "cluster":
			if v := strings.TrimSpace(d.Value); v != "" {
				return v
			}
		}
	}
	return ""
}
