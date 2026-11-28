package hub

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/bugosvi/Opencube/internal/auth"
	"github.com/bugosvi/Opencube/internal/domain"
	"github.com/bugosvi/Opencube/internal/explorer"
	"github.com/bugosvi/Opencube/internal/store"
)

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
	writeJSON(w, http.StatusOK, explorer.BuildSummary(data))
}

func (s *Server) handleExplorerNodes(w http.ResponseWriter, r *http.Request) {
	_, cls, ok := s.loadClusterForExplorer(w, r)
	if !ok {
		return
	}
	data, err := s.assembleClusterExplorerData(r.Context(), cls, false)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, explorer.BuildNodes(data))
}

func (s *Server) handleExplorerNamespaces(w http.ResponseWriter, r *http.Request) {
	_, cls, ok := s.loadClusterForExplorer(w, r)
	if !ok {
		return
	}
	data, err := s.assembleClusterExplorerData(r.Context(), cls, true)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, explorer.BuildNamespaces(data))
}

func (s *Server) handleExplorerWorkloads(w http.ResponseWriter, r *http.Request) {
	_, cls, ok := s.loadClusterForExplorer(w, r)
	if !ok {
		return
	}
	data, err := s.assembleClusterExplorerData(r.Context(), cls, true)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, explorer.BuildWorkloads(data))
}

func (s *Server) handleExplorerServices(w http.ResponseWriter, r *http.Request) {
	_, cls, ok := s.loadClusterForExplorer(w, r)
	if !ok {
		return
	}
	data, err := s.assembleClusterExplorerData(r.Context(), cls, true)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, explorer.BuildServices(data))
}

func (s *Server) handleExplorerEvents(w http.ResponseWriter, r *http.Request) {
	_, cls, ok := s.loadClusterForExplorer(w, r)
	if !ok {
		return
	}
	data, err := s.assembleClusterExplorerData(r.Context(), cls, false)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, explorer.BuildEvents(data))
}

func (s *Server) handleExplorerCRDs(w http.ResponseWriter, r *http.Request) {
	_, cls, ok := s.loadClusterForExplorer(w, r)
	if !ok {
		return
	}
	data, err := s.assembleClusterExplorerData(r.Context(), cls, false)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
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
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleExplorerPodLogs(w http.ResponseWriter, r *http.Request) {
	_, cls, ok := s.loadClusterForExplorer(w, r)
	if !ok {
		return
	}

	q := r.URL.Query()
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

	data, err := s.assembleClusterExplorerData(r.Context(), cls, true)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	res, err := explorer.BuildPodLogs(data, explorer.PodLogOptions{
		Namespace:  r.PathValue("namespace"),
		Pod:        r.PathValue("pod"),
		Container:  q.Get("container"),
		Tail:       tail,
		TailWasSet: tailWasSet,
		Search:     q.Get("search"),
		Timestamps: timestamps,
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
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

	ns := r.PathValue("namespace")
	pod := r.PathValue("pod")

	data, err := s.assembleClusterExplorerData(r.Context(), cls, true)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	res, err := explorer.EvaluatePodExec(
		data,
		ns,
		pod,
		req.Container,
		req.Command,
	)
	if err != nil {
		evidenceBytes, _ := json.Marshal(map[string]any{
			"namespace": sanitizeAuditCommandSummary(ns, 64),
			"pod":       sanitizeAuditCommandSummary(pod, 128),
			"container": sanitizeAuditCommandSummary(req.Container, 64),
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

	writeJSON(w, http.StatusOK, res)
}
