package hub

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/bugosvi/Opencube/internal/auth"
	"github.com/bugosvi/Opencube/internal/domain"
	"github.com/bugosvi/Opencube/internal/explorer"
	"github.com/bugosvi/Opencube/internal/guardrails"
	"github.com/bugosvi/Opencube/internal/store"
	"github.com/bugosvi/Opencube/internal/tunnel"
)

func (s *Server) shouldUseLiveTunnel(r *http.Request, clusterID string) bool {
	if s.tunnel == nil || !s.tunnel.IsConnected(clusterID) {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("source")), "projection") {
		return false
	}
	return true
}

// callTunnelJSON dispatches an Explorer query over the live agent tunnel.
// Returns (true, 200, "") on success, (false, 400|403|404, errMsg) for client/target errors that
// should be surfaced directly, or (false, 0, "") when the caller should fall back to GitOps projection.
func (s *Server) callTunnelJSON(ctx context.Context, clusterID, op string, params map[string]string, dst any) (bool, int, string) {
	if s.tunnel == nil {
		return false, 0, ""
	}
	resp, err := s.tunnel.Call(ctx, clusterID, op, params)
	if err != nil {
		return false, 0, ""
	}
	if resp.StatusCode >= 500 || resp.StatusCode == 0 {
		return false, 0, ""
	}
	if resp.StatusCode >= 400 {
		return false, resp.StatusCode, firstNonEmpty(resp.Error, http.StatusText(resp.StatusCode))
	}
	if dst != nil {
		if err := json.Unmarshal(resp.Payload, dst); err != nil {
			return false, 0, ""
		}
	}
	return true, resp.StatusCode, ""
}

func (s *Server) loadClusterForExplorer(w http.ResponseWriter, r *http.Request) (*auth.Principal, *domain.Cluster, bool) {
	princ, ok := auth.PrincipalFromContext(r.Context())
	if !ok || princ == nil {
		writeError(w, http.StatusUnauthorized, "missing principal")
		return nil, nil, false
	}
	if princ.Role == auth.RoleAgent {
		writeError(w, http.StatusForbidden, "cluster agents are not permitted on human explorer endpoints")
		return nil, nil, false
	}
	clusterID := strings.TrimSpace(r.PathValue("id"))
	if clusterID == "" {
		writeError(w, http.StatusBadRequest, "cluster id is required")
		return nil, nil, false
	}
	cls, err := s.cfg.Store.GetCluster(r.Context(), clusterID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "cluster not found")
			return nil, nil, false
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return nil, nil, false
	}
	if err := s.verifyClusterTenantAccess(princ, cls); err != nil {
		writeError(w, http.StatusForbidden, err.Error())
		return nil, nil, false
	}
	return princ, cls, true
}

func (s *Server) assembleClusterExplorerData(ctx context.Context, cls *domain.Cluster, includeManifests bool) (explorer.ClusterData, error) {
	tenantID := firstNonEmpty(cls.TenantID, domain.DefaultTenantID)
	policies, err := s.cfg.Store.ListPoliciesForCluster(ctx, tenantID, cls.ID)
	if err != nil {
		return explorer.ClusterData{}, fmt.Errorf("list cluster policies: %w", err)
	}
	runbooks, err := s.cfg.Store.ListRunbooks(ctx, tenantID, cls.ID)
	if err != nil {
		return explorer.ClusterData{}, fmt.Errorf("list cluster runbooks: %w", err)
	}
	for i := range runbooks {
		runbooks[i].SignatureVerified = domain.VerifyRunbookSignature(&runbooks[i], s.runbookSigningKey())
	}
	proposals, err := s.cfg.Store.ListProposals(ctx, cls.ID, "")
	if err != nil {
		return explorer.ClusterData{}, fmt.Errorf("list cluster proposals: %w", err)
	}
	incidents, err := s.cfg.Store.ListIncidents(ctx, cls.ID)
	if err != nil {
		return explorer.ClusterData{}, fmt.Errorf("list cluster incidents: %w", err)
	}
	sigs, err := s.cfg.Store.ListSignals(ctx, cls.ID)
	if err != nil {
		return explorer.ClusterData{}, fmt.Errorf("list cluster signals: %w", err)
	}
	sidecars, err := s.cfg.Store.ListSidecarBindings(ctx, cls.ID)
	if err != nil {
		return explorer.ClusterData{}, fmt.Errorf("list cluster sidecars: %w", err)
	}
	audits, err := s.cfg.Store.ListAuditEventsByTenant(ctx, tenantID, cls.ID, "", 100, 0)
	if err != nil {
		return explorer.ClusterData{}, fmt.Errorf("list cluster audit events: %w", err)
	}

	var manifests map[string]string
	if includeManifests && s.cfg.GitBridge != nil && cls.GitBinding != nil {
		manifests = s.cfg.GitBridge.ListClusterManifests(ctx, cls.GitBinding)
	}

	return explorer.ClusterData{
		Cluster:      cls,
		Policies:     policies,
		Runbooks:     runbooks,
		Proposals:    proposals,
		Incidents:    incidents,
		Signals:      sigs,
		Sidecars:     sidecars,
		AuditEvents:  audits,
		GitManifests: manifests,
		HubVersion:   Version,
	}, nil
}

func (s *Server) handleExportClusterKubeconfig(w http.ResponseWriter, r *http.Request) {
	princ, cls, ok := s.loadClusterForExplorer(w, r)
	if !ok {
		return
	}

	var oidcIssuer, oidcClientID string
	if s.cfg.Auth != nil {
		idps := s.cfg.Auth.ConfiguredOIDCProviders()
		princIssuer := strings.TrimRight(strings.TrimSpace(princ.Issuer), "/")
		matched := false
		if princIssuer != "" {
			for _, idp := range idps {
				if strings.TrimRight(strings.TrimSpace(idp.IssuerURL), "/") == princIssuer {
					oidcIssuer = idp.IssuerURL
					oidcClientID = idp.ClientID
					matched = true
					break
				}
			}
		}
		if !matched && len(idps) > 0 {
			oidcIssuer = idps[0].IssuerURL
			oidcClientID = idps[0].ClientID
		}
	}

	exp, err := explorer.BuildKubeconfig(cls, explorer.KubeconfigOptions{
		PublicHubURL:  s.cfg.PublicHubURL,
		OIDCIssuerURL: oidcIssuer,
		OIDCClientID:  oidcClientID,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	s.appendAudit(r.Context(), &domain.AuditEvent{
		TenantID:  firstNonEmpty(cls.TenantID, domain.DefaultTenantID),
		ActorID:   princ.ActorID,
		ActorType: string(princ.Role),
		EventType: "cluster.kubeconfig_exported",
		ClusterID: cls.ID,
		Evidence:  fmt.Sprintf("Exported OIDC kubeconfig %q for cluster %s (%s)", exp.Filename, cls.Name, cls.ID),
	})

	dl := strings.TrimSpace(r.URL.Query().Get("download"))
	if dl == "1" || strings.EqualFold(dl, "true") {
		w.Header().Set("Content-Type", "application/yaml")
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", exp.Filename))
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(exp.KubeconfigYAML))
		return
	}

	writeJSON(w, http.StatusOK, exp)
}

func (s *Server) handleExplorerSummary(w http.ResponseWriter, r *http.Request) {
	_, cls, ok := s.loadClusterForExplorer(w, r)
	if !ok {
		return
	}
	data, err := s.assembleClusterExplorerData(r.Context(), cls, true)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	sum := explorer.BuildSummary(data)
	sum.TunnelConnected = s.tunnel != nil && s.tunnel.IsConnected(cls.ID)
	sum.DataSource = tunnel.DataSourceGitOpsProjection

	if s.shouldUseLiveTunnel(r, cls.ID) {
		var liveNodes []explorer.NodeInfo
		nodesOK, _, _ := s.callTunnelJSON(r.Context(), cls.ID, tunnel.OpListNodes, nil, &liveNodes)
		var liveWV explorer.WorkloadsView
		wvOK, _, _ := s.callTunnelJSON(r.Context(), cls.ID, tunnel.OpListWorkloads, nil, &liveWV)

		if nodesOK || wvOK {
			sum.DataSource = tunnel.DataSourceLiveTunnel
			if nodesOK {
				sum.NodeCount = len(liveNodes)
				readyNodes, totalCPU, totalMem := 0, 0, 0
				for _, n := range liveNodes {
					if n.Status == "Ready" {
						readyNodes++
					}
					totalCPU += n.CPUCapacity
					totalMem += n.MemCapacityGiB
					if sum.KubernetesVersion == "" && n.Version != "" {
						sum.KubernetesVersion = n.Version
					}
				}
				sum.ReadyNodes = readyNodes
				sum.CPUCapacityCores = totalCPU
				sum.MemCapacityGiB = totalMem
				podCap := len(liveNodes) * 110
				if podCap == 0 {
					podCap = 110
				}
				sum.PodCapacity = podCap
			}
			if wvOK {
				sum.DeploymentCount = len(liveWV.Deployments)
				sum.PodCount = len(liveWV.Pods)
				running, degraded := 0, 0
				for _, p := range liveWV.Pods {
					if p.Status == "Running" {
						running++
					} else {
						degraded++
					}
				}
				sum.RunningPods = running
				sum.DegradedPods = degraded
				if sum.PodCapacity > 0 {
					sum.PodUsedPct = math.Round((float64(sum.PodCount)/float64(sum.PodCapacity))*1000) / 10
				}
			}
			var liveNS []explorer.NamespaceInfo
			if nsOK, _, _ := s.callTunnelJSON(r.Context(), cls.ID, tunnel.OpListNamespaces, nil, &liveNS); nsOK {
				sum.NamespaceCount = len(liveNS)
				prot := 0
				for _, ns := range liveNS {
					if ns.Protected || guardrails.DefaultProtectedNamespaces[ns.Name] {
						prot++
					}
				}
				sum.ProtectedNSCount = prot
			}
			var liveSvcs []explorer.ServiceInfo
			if svcOK, _, _ := s.callTunnelJSON(r.Context(), cls.ID, tunnel.OpListServices, nil, &liveSvcs); svcOK {
				sum.ServiceCount = len(liveSvcs)
			}
			var liveCRDs []explorer.CRDInfo
			if crdOK, _, _ := s.callTunnelJSON(r.Context(), cls.ID, tunnel.OpListCRDs, nil, &liveCRDs); crdOK {
				sum.CRDCount = len(liveCRDs)
			}
		}
	}

	w.Header().Set("X-OpenCube-Data-Source", sum.DataSource)
	writeJSON(w, http.StatusOK, sum)
}

func (s *Server) handleExplorerNodes(w http.ResponseWriter, r *http.Request) {
	_, cls, ok := s.loadClusterForExplorer(w, r)
	if !ok {
		return
	}
	if s.shouldUseLiveTunnel(r, cls.ID) {
		var nodes []explorer.NodeInfo
		if liveOK, _, _ := s.callTunnelJSON(r.Context(), cls.ID, tunnel.OpListNodes, nil, &nodes); liveOK {
			if nodes == nil {
				nodes = []explorer.NodeInfo{}
			}
			w.Header().Set("X-OpenCube-Data-Source", tunnel.DataSourceLiveTunnel)
			writeJSON(w, http.StatusOK, nodes)
			return
		}
	}
	data, err := s.assembleClusterExplorerData(r.Context(), cls, false)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.Header().Set("X-OpenCube-Data-Source", tunnel.DataSourceGitOpsProjection)
	writeJSON(w, http.StatusOK, explorer.BuildNodes(data))
}

func (s *Server) handleExplorerNamespaces(w http.ResponseWriter, r *http.Request) {
	_, cls, ok := s.loadClusterForExplorer(w, r)
	if !ok {
		return
	}
	if s.shouldUseLiveTunnel(r, cls.ID) {
		var nsList []explorer.NamespaceInfo
		if liveOK, _, _ := s.callTunnelJSON(r.Context(), cls.ID, tunnel.OpListNamespaces, nil, &nsList); liveOK {
			// Enrich live namespaces with Hub Guardrail deny policies, active incidents, and sidecars.
			tenantID := firstNonEmpty(cls.TenantID, domain.DefaultTenantID)
			policies, _ := s.cfg.Store.ListPoliciesForCluster(r.Context(), tenantID, cls.ID)
			sidecars, _ := s.cfg.Store.ListSidecarBindings(r.Context(), cls.ID)
			incidents, _ := s.cfg.Store.ListIncidents(r.Context(), cls.ID)

			denyByNS := make(map[string]string)
			for _, pol := range policies {
				if pol.Effect == domain.PolicyEffectDeny {
					if pol.Scope == domain.PolicyScopeNamespace && pol.Namespace != "" {
						denyByNS[pol.Namespace] = pol.Name
					}
					for _, mns := range pol.Match.Namespaces {
						denyByNS[mns] = pol.Name
					}
				}
			}
			scCount := make(map[string]int)
			for _, sb := range sidecars {
				if sb.Enabled {
					scCount[sb.Namespace]++
				}
			}
			incCount := make(map[string]int)
			for _, inc := range incidents {
				if inc.Status != "resolved" {
					incCount[inc.Namespace]++
				}
			}
			for i := range nsList {
				ns := &nsList[i]
				if polName, ok := denyByNS[ns.Name]; ok {
					ns.Protected = true
					ns.ProtectionReason = fmt.Sprintf("Protected by explicit deny GuardrailPolicy %q", polName)
				}
				ns.SidecarCount = scCount[ns.Name]
				ns.OpenIncidents = incCount[ns.Name]
			}
			if nsList == nil {
				nsList = []explorer.NamespaceInfo{}
			}
			w.Header().Set("X-OpenCube-Data-Source", tunnel.DataSourceLiveTunnel)
			writeJSON(w, http.StatusOK, nsList)
			return
		}
	}
	data, err := s.assembleClusterExplorerData(r.Context(), cls, true)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.Header().Set("X-OpenCube-Data-Source", tunnel.DataSourceGitOpsProjection)
	writeJSON(w, http.StatusOK, explorer.BuildNamespaces(data))
}

func (s *Server) handleExplorerWorkloads(w http.ResponseWriter, r *http.Request) {
	_, cls, ok := s.loadClusterForExplorer(w, r)
	if !ok {
		return
	}
	if s.shouldUseLiveTunnel(r, cls.ID) {
		var params map[string]string
		if ns := strings.TrimSpace(r.URL.Query().Get("namespace")); ns != "" {
			params = map[string]string{"namespace": ns}
		}
		var wv explorer.WorkloadsView
		if liveOK, errCode, errMsg := s.callTunnelJSON(r.Context(), cls.ID, tunnel.OpListWorkloads, params, &wv); liveOK {
			wv.ClusterID = cls.ID
			if wv.Deployments == nil {
				wv.Deployments = []explorer.WorkloadDeployment{}
			}
			if wv.Pods == nil {
				wv.Pods = []explorer.WorkloadPod{}
			}
			w.Header().Set("X-OpenCube-Data-Source", tunnel.DataSourceLiveTunnel)
			writeJSON(w, http.StatusOK, wv)
			return
		} else if errCode == http.StatusBadRequest {
			writeError(w, errCode, errMsg)
			return
		}
	}
	data, err := s.assembleClusterExplorerData(r.Context(), cls, true)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.Header().Set("X-OpenCube-Data-Source", tunnel.DataSourceGitOpsProjection)
	writeJSON(w, http.StatusOK, explorer.BuildWorkloads(data))
}

func (s *Server) handleExplorerServices(w http.ResponseWriter, r *http.Request) {
	_, cls, ok := s.loadClusterForExplorer(w, r)
	if !ok {
		return
	}
	if s.shouldUseLiveTunnel(r, cls.ID) {
		var svcs []explorer.ServiceInfo
		if liveOK, _, _ := s.callTunnelJSON(r.Context(), cls.ID, tunnel.OpListServices, nil, &svcs); liveOK {
			if svcs == nil {
				svcs = []explorer.ServiceInfo{}
			}
			w.Header().Set("X-OpenCube-Data-Source", tunnel.DataSourceLiveTunnel)
			writeJSON(w, http.StatusOK, svcs)
			return
		}
	}
	data, err := s.assembleClusterExplorerData(r.Context(), cls, true)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.Header().Set("X-OpenCube-Data-Source", tunnel.DataSourceGitOpsProjection)
	writeJSON(w, http.StatusOK, explorer.BuildServices(data))
}

func (s *Server) handleExplorerEvents(w http.ResponseWriter, r *http.Request) {
	_, cls, ok := s.loadClusterForExplorer(w, r)
	if !ok {
		return
	}
	if s.shouldUseLiveTunnel(r, cls.ID) {
		var evts []explorer.ClusterEvent
		if liveOK, _, _ := s.callTunnelJSON(r.Context(), cls.ID, tunnel.OpListEvents, nil, &evts); liveOK {
			if evts == nil {
				evts = []explorer.ClusterEvent{}
			}
			w.Header().Set("X-OpenCube-Data-Source", tunnel.DataSourceLiveTunnel)
			writeJSON(w, http.StatusOK, evts)
			return
		}
	}
	data, err := s.assembleClusterExplorerData(r.Context(), cls, false)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.Header().Set("X-OpenCube-Data-Source", tunnel.DataSourceGitOpsProjection)
	writeJSON(w, http.StatusOK, explorer.BuildEvents(data))
}

func (s *Server) handleExplorerCRDs(w http.ResponseWriter, r *http.Request) {
	_, cls, ok := s.loadClusterForExplorer(w, r)
	if !ok {
		return
	}
	if s.shouldUseLiveTunnel(r, cls.ID) {
		var crds []explorer.CRDInfo
		if liveOK, _, _ := s.callTunnelJSON(r.Context(), cls.ID, tunnel.OpListCRDs, nil, &crds); liveOK {
			if crds == nil {
				crds = []explorer.CRDInfo{}
			}
			w.Header().Set("X-OpenCube-Data-Source", tunnel.DataSourceLiveTunnel)
			writeJSON(w, http.StatusOK, crds)
			return
		}
	}
	data, err := s.assembleClusterExplorerData(r.Context(), cls, false)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.Header().Set("X-OpenCube-Data-Source", tunnel.DataSourceGitOpsProjection)
	writeJSON(w, http.StatusOK, explorer.BuildCRDs(data))
}

func (s *Server) handleExplorerCRDInstances(w http.ResponseWriter, r *http.Request) {
	_, cls, ok := s.loadClusterForExplorer(w, r)
	if !ok {
		return
	}
	crdName := strings.TrimSpace(r.PathValue("crd_name"))
	if err := domain.ValidateDNS1123Subdomain(crdName); err != nil {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("invalid crd_name: %v", err))
		return
	}
	if s.shouldUseLiveTunnel(r, cls.ID) {
		var liveRes explorer.CRDInstancesResponse
		liveOK, errCode, errMsg := s.callTunnelJSON(r.Context(), cls.ID, tunnel.OpListCRDInstances, map[string]string{
			"crd_name": crdName,
		}, &liveRes)
		if liveOK {
			liveRes.ClusterID = cls.ID
			w.Header().Set("X-OpenCube-Data-Source", tunnel.DataSourceLiveTunnel)
			writeJSON(w, http.StatusOK, liveRes)
			return
		}
		if errCode == http.StatusBadRequest || errCode == http.StatusForbidden || errCode == http.StatusNotFound {
			w.Header().Set("X-OpenCube-Data-Source", tunnel.DataSourceLiveTunnel)
			writeError(w, errCode, errMsg)
			return
		}
	}
	data, err := s.assembleClusterExplorerData(r.Context(), cls, false)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	res, err := explorer.BuildCRDInstances(data, crdName)
	if err != nil {
		if errors.Is(err, explorer.ErrCRDNotFound) {
			writeError(w, http.StatusNotFound, err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.Header().Set("X-OpenCube-Data-Source", tunnel.DataSourceGitOpsProjection)
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleExplorerPodLogs(w http.ResponseWriter, r *http.Request) {
	_, cls, ok := s.loadClusterForExplorer(w, r)
	if !ok {
		return
	}

	q := r.URL.Query()
	ns := strings.TrimSpace(r.PathValue("namespace"))
	pod := strings.TrimSpace(r.PathValue("pod"))
	container := strings.TrimSpace(q.Get("container"))
	if err := explorer.ValidatePodTarget(ns, pod, container); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	tail := explorer.DefaultLogTail
	tailWasSet := false
	if rawTail := strings.TrimSpace(q.Get("tail")); rawTail != "" {
		parsed, err := strconv.Atoi(rawTail)
		if err != nil {
			writeError(w, http.StatusBadRequest, "tail query parameter must be an integer")
			return
		}
		tail = parsed
		tailWasSet = true
	}

	timestamps := true
	if rawTS := strings.TrimSpace(q.Get("timestamps")); rawTS != "" {
		switch strings.ToLower(rawTS) {
		case "1", "true", "yes":
			timestamps = true
		case "0", "false", "no":
			timestamps = false
		default:
			writeError(w, http.StatusBadRequest, "timestamps query parameter must be a boolean")
			return
		}
	}

	if s.shouldUseLiveTunnel(r, cls.ID) {
		clamped := explorer.ClampTail(tail, tailWasSet)
		var liveLogs explorer.PodLogsResponse
		liveOK, errCode, errMsg := s.callTunnelJSON(r.Context(), cls.ID, tunnel.OpPodLogs, map[string]string{
			"namespace":  ns,
			"pod":        pod,
			"container":  container,
			"tail":       strconv.Itoa(clamped),
			"search":     q.Get("search"),
			"timestamps": strconv.FormatBool(timestamps),
		}, &liveLogs)
		if liveOK {
			liveLogs.ClusterID = cls.ID
			w.Header().Set("X-OpenCube-Data-Source", tunnel.DataSourceLiveTunnel)
			writeJSON(w, http.StatusOK, liveLogs)
			return
		}
		if errCode == http.StatusBadRequest || errCode == http.StatusNotFound || errCode == http.StatusForbidden {
			w.Header().Set("X-OpenCube-Data-Source", tunnel.DataSourceLiveTunnel)
			writeError(w, errCode, errMsg)
			return
		}
	}

	data, err := s.assembleClusterExplorerData(r.Context(), cls, true)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	res, err := explorer.BuildPodLogs(data, explorer.PodLogOptions{
		Namespace:  ns,
		Pod:        pod,
		Container:  container,
		Tail:       tail,
		TailWasSet: tailWasSet,
		Search:     q.Get("search"),
		Timestamps: timestamps,
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	w.Header().Set("X-OpenCube-Data-Source", tunnel.DataSourceGitOpsProjection)
	writeJSON(w, http.StatusOK, res)
}

func sanitizeAuditCommandSummary(raw string, maxLen int) string {
	var b strings.Builder
	b.Grow(len(raw))
	hadControl := false
	for _, r := range raw {
		if r < 0x20 || r == 0x7f {
			b.WriteByte(' ')
			hadControl = true
			continue
		}
		b.WriteRune(r)
	}
	cleaned := strings.Join(strings.Fields(b.String()), " ")
	if maxLen > 3 && len(cleaned) > maxLen {
		cleaned = cleaned[:maxLen-3] + "..."
	}
	if hadControl {
		cleaned = "[sanitized] " + cleaned
	}
	return cleaned
}

func (s *Server) handleExplorerPodExec(w http.ResponseWriter, r *http.Request) {
	princ, cls, ok := s.loadClusterForExplorer(w, r)
	if !ok {
		return
	}
	if princ.Role != auth.RoleAdmin && princ.Role != auth.RoleOperator {
		writeError(w, http.StatusForbidden, "insufficient role privileges for pod diagnostic shell")
		return
	}

	var req explorer.PodExecRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json body")
		return
	}

	ns := strings.TrimSpace(r.PathValue("namespace"))
	pod := strings.TrimSpace(r.PathValue("pod"))
	container := strings.TrimSpace(req.Container)

	// 1. Validate pod target & command syntax FIRST before touching tunnel or projection.
	if err := explorer.ValidateExecInput(ns, pod, container, req.Command); err != nil {
		evidenceBytes, _ := json.Marshal(map[string]any{
			"namespace": sanitizeAuditCommandSummary(ns, 64),
			"pod":       sanitizeAuditCommandSummary(pod, 128),
			"container": sanitizeAuditCommandSummary(container, 64),
			"command":   sanitizeAuditCommandSummary(req.Command, 120),
			"result":    "validation_denied",
			"allowed":   false,
			"reason":    err.Error(),
		})
		s.appendAudit(r.Context(), &domain.AuditEvent{
			TenantID:  firstNonEmpty(cls.TenantID, domain.DefaultTenantID),
			ActorID:   princ.ActorID,
			ActorType: string(princ.Role),
			EventType: "pod.exec_diagnostic",
			ClusterID: cls.ID,
			Effect:    domain.PolicyEffectDeny,
			Evidence:  string(evidenceBytes),
		})
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	// Resolve optional sidecar metrics port for this pod/namespace.
	sidecarPort := 0
	if sidecars, serr := s.cfg.Store.ListSidecarBindings(r.Context(), cls.ID); serr == nil {
		for _, sb := range sidecars {
			if sb.Enabled && sb.Namespace == ns && (pod == sb.WorkloadName || strings.HasPrefix(pod, sb.WorkloadName+"-")) && sb.MetricsPort > 0 {
				sidecarPort = sb.MetricsPort
				break
			}
		}
	}

	// 2. MANDATORY HUB PRE-TUNNEL GUARDRAIL GATE:
	// Evaluate Runtime-Allowlist policy on Hub FIRST. Denied commands are audited and returned
	// immediately and NEVER dispatched over the reverse control tunnel!
	_, denyReason, allowed := explorer.EvaluatePodExecCommand(req.Command, sidecarPort)
	if !allowed {
		trimmedCmd := strings.TrimSpace(req.Command)
		res := &explorer.PodExecResponse{
			ClusterID:       cls.ID,
			Namespace:       ns,
			Pod:             pod,
			Container:       container,
			Command:         trimmedCmd,
			Allowed:         false,
			GuardrailEffect: domain.PolicyEffectDeny,
			ExitCode:        126,
			Stderr:          "opencube-guardrails [DENY]: " + denyReason,
			Reason:          denyReason,
			ExecutedAt:      time.Now().UTC(),
		}
		evidenceBytes, _ := json.Marshal(map[string]any{
			"namespace": res.Namespace,
			"pod":       res.Pod,
			"container": res.Container,
			"command":   res.Command,
			"result":    "denied",
			"allowed":   false,
			"exit_code": res.ExitCode,
		})
		s.appendAudit(r.Context(), &domain.AuditEvent{
			TenantID:  firstNonEmpty(cls.TenantID, domain.DefaultTenantID),
			ActorID:   princ.ActorID,
			ActorType: string(princ.Role),
			EventType: "pod.exec_diagnostic",
			ClusterID: cls.ID,
			Effect:    domain.PolicyEffectDeny,
			Evidence:  string(evidenceBytes),
		})
		dataSrc := tunnel.DataSourceGitOpsProjection
		if s.shouldUseLiveTunnel(r, cls.ID) {
			dataSrc = tunnel.DataSourceLiveTunnel
		}
		w.Header().Set("X-OpenCube-Data-Source", dataSrc)
		writeJSON(w, http.StatusOK, res)
		return
	}

	// 3. Command is allowlisted: execute via live reverse tunnel when connected.
	if s.shouldUseLiveTunnel(r, cls.ID) {
		cleanCmd := strings.TrimSpace(req.Command)
		params := map[string]string{
			"namespace": ns,
			"pod":       pod,
			"container": container,
			"command":   cleanCmd,
		}
		var liveRes explorer.PodExecResponse
		liveOK, errCode, errMsg := s.callTunnelJSON(r.Context(), cls.ID, tunnel.OpPodExec, params, &liveRes)
		if !liveOK {
			if errCode < 400 || errCode > 599 {
				errCode = http.StatusBadGateway
			}
			if strings.TrimSpace(errMsg) == "" {
				errMsg = "live pod exec via agent reverse tunnel failed"
			}
			w.Header().Set("X-OpenCube-Data-Source", tunnel.DataSourceLiveTunnel)
			writeError(w, errCode, errMsg)
			return
		}
		// Enforce Hub-validated identity and guardrail metadata (never trust untrusted agent fields in audit).
		liveRes.ClusterID = cls.ID
		liveRes.Namespace = ns
		liveRes.Pod = pod
		liveRes.Container = container
		liveRes.Command = cleanCmd
		resultLabel := "denied"
		auditEffect := domain.PolicyEffectDeny
		if liveRes.Allowed {
			resultLabel = "allowed"
			auditEffect = domain.PolicyEffectRuntimeAllowlist
		}
		liveRes.GuardrailEffect = auditEffect
		evidenceBytes, _ := json.Marshal(map[string]any{
			"namespace":   ns,
			"pod":         pod,
			"container":   container,
			"command":     cleanCmd,
			"result":      resultLabel,
			"allowed":     liveRes.Allowed,
			"exit_code":   liveRes.ExitCode,
			"data_source": tunnel.DataSourceLiveTunnel,
		})
		s.appendAudit(r.Context(), &domain.AuditEvent{
			TenantID:  firstNonEmpty(cls.TenantID, domain.DefaultTenantID),
			ActorID:   princ.ActorID,
			ActorType: string(princ.Role),
			EventType: "pod.exec_diagnostic",
			ClusterID: cls.ID,
			Effect:    auditEffect,
			Evidence:  string(evidenceBytes),
		})
		w.Header().Set("X-OpenCube-Data-Source", tunnel.DataSourceLiveTunnel)
		writeJSON(w, http.StatusOK, liveRes)
		return
	}

	// 4. Fallback to GitOps projection diagnostic evaluator when tunnel is disconnected.
	data, err := s.assembleClusterExplorerData(r.Context(), cls, true)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	res, err := explorer.EvaluatePodExec(data, ns, pod, container, req.Command)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	resultLabel := "denied"
	if res.Allowed {
		resultLabel = "allowed"
	}
	evidenceBytes, _ := json.Marshal(map[string]any{
		"namespace": res.Namespace,
		"pod":       res.Pod,
		"container": res.Container,
		"command":   res.Command,
		"result":    resultLabel,
		"allowed":   res.Allowed,
		"exit_code": res.ExitCode,
	})
	s.appendAudit(r.Context(), &domain.AuditEvent{
		TenantID:  firstNonEmpty(cls.TenantID, domain.DefaultTenantID),
		ActorID:   princ.ActorID,
		ActorType: string(princ.Role),
		EventType: "pod.exec_diagnostic",
		ClusterID: cls.ID,
		Effect:    res.GuardrailEffect,
		Evidence:  string(evidenceBytes),
	})

	w.Header().Set("X-OpenCube-Data-Source", tunnel.DataSourceGitOpsProjection)
	writeJSON(w, http.StatusOK, res)
}
