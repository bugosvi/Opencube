package hub

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/bugosvi/Opencube/internal/auth"
	"github.com/bugosvi/Opencube/internal/domain"
	"github.com/bugosvi/Opencube/internal/store"
	"gopkg.in/yaml.v3"
)

func (s *Server) runbookSigningKey() []byte {
	return s.runbookSecret
}

func (s *Server) handleListRunbooks(w http.ResponseWriter, r *http.Request) {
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
	list, err := s.cfg.Store.ListRunbooks(r.Context(), tenantFilter, clusterFilter)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	key := s.runbookSigningKey()
	for i := range list {
		list[i].SignatureVerified = domain.VerifyRunbookSignature(&list[i], key)
		if princ.Role != auth.RoleAdmin {
			list[i].Signature = ""
		}
	}
	if list == nil {
		list = []domain.Runbook{}
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) handleGetRunbook(w http.ResponseWriter, r *http.Request) {
	princ, _ := auth.PrincipalFromContext(r.Context())
	rb, err := s.cfg.Store.GetRunbook(r.Context(), r.PathValue("id"))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "runbook not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	rbTenant := firstNonEmpty(rb.TenantID, domain.DefaultTenantID)
	if princ.Role != auth.RoleAdmin && rbTenant != principalTenant(princ) {
		writeError(w, http.StatusForbidden, fmt.Sprintf("tenant scope violation: runbook %q belongs to tenant %q", rb.ID, rbTenant))
		return
	}
	rb.SignatureVerified = domain.VerifyRunbookSignature(rb, s.runbookSigningKey())
	if princ.Role != auth.RoleAdmin {
		rb.Signature = ""
	}
	writeJSON(w, http.StatusOK, rb)
}

func (s *Server) handleUpsertRunbook(w http.ResponseWriter, r *http.Request) {
	princ, _ := auth.PrincipalFromContext(r.Context())
	rawBody, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxRequestBytes))
	if err != nil {
		writeError(w, http.StatusBadRequest, "failed to read request body")
		return
	}
	rb, err := decodeRunbookPayload(rawBody)
	if err != nil {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("invalid runbook payload: %v", err))
		return
	}

	var boundCluster *domain.Cluster
	if cid := strings.TrimSpace(rb.ClusterID); cid != "" {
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
		rb.ClusterID = cls.ID
		boundCluster = cls
	}

	reqTenant := strings.TrimSpace(rb.TenantID)
	if reqTenant == "" && boundCluster != nil {
		reqTenant = boundCluster.TenantID
	}
	targetTenant, tStatus, tErr := s.resolveWriteTenantID(princ, reqTenant)
	if tStatus != 0 {
		writeError(w, tStatus, tErr)
		return
	}
	if boundCluster != nil && firstNonEmpty(boundCluster.TenantID, domain.DefaultTenantID) != targetTenant {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("runbook tenant_id %q does not match cluster %q tenant %q", targetTenant, boundCluster.ID, boundCluster.TenantID))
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
	rb.TenantID = targetTenant
	rb.CreatedBy = princ.ActorID

	if err := rb.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	signRequested := strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("sign")), "true")
	key := s.runbookSigningKey()
	if princ.Role != auth.RoleAdmin {
		if signRequested {
			writeError(w, http.StatusForbidden, "only platform admins may cryptographically sign runbooks via ?sign=true")
			return
		}
		// Never allow non-admins to replay or supply a cryptographic signature.
		rb.Signature = ""
		rb.SignatureVerified = false
	} else if signRequested {
		rb.Signature = domain.SignRunbook(&rb, key)
		rb.SignatureVerified = domain.VerifyRunbookSignature(&rb, key)
	} else {
		rb.SignatureVerified = domain.VerifyRunbookSignature(&rb, key)
	}

	if err := s.cfg.Store.UpsertRunbookChecked(r.Context(), &rb, principalTenant(princ), princ.Role == auth.RoleAdmin); err != nil {
		if errors.Is(err, store.ErrRunbookOwnershipConflict) {
			writeError(w, http.StatusForbidden, err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	s.appendAudit(r.Context(), &domain.AuditEvent{
		TenantID:  rb.TenantID,
		ActorID:   princ.ActorID,
		ActorType: string(princ.Role),
		EventType: "runbook.applied",
		ClusterID: rb.ClusterID,
		Evidence:  fmt.Sprintf("Applied Runbook %q (tenant=%s, action=%s, strategy=%s, enabled=%v, signature_verified=%v)", rb.Name, rb.TenantID, rb.Action, rb.PatchStrategy, rb.Enabled, rb.SignatureVerified),
	})
	writeJSON(w, http.StatusCreated, rb)
}

func (s *Server) handleDeleteRunbook(w http.ResponseWriter, r *http.Request) {
	princ, _ := auth.PrincipalFromContext(r.Context())
	id := r.PathValue("id")
	rb, err := s.cfg.Store.GetRunbook(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "runbook not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := s.cfg.Store.DeleteRunbook(r.Context(), id, principalTenant(princ), princ.Role == auth.RoleAdmin); err != nil {
		if errors.Is(err, store.ErrRunbookOwnershipConflict) {
			writeError(w, http.StatusForbidden, err.Error())
			return
		}
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "runbook not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.appendAudit(r.Context(), &domain.AuditEvent{
		TenantID:  rb.TenantID,
		ActorID:   princ.ActorID,
		ActorType: string(princ.Role),
		EventType: "runbook.deleted",
		ClusterID: rb.ClusterID,
		Evidence:  fmt.Sprintf("Deleted Runbook %q (id=%s, tenant=%s)", rb.Name, rb.ID, rb.TenantID),
	})
	writeJSON(w, http.StatusOK, map[string]string{"deleted": rb.ID, "name": rb.Name})
}

// decodeRunbookPayload parses either a flat JSON/YAML domain.Runbook or a Kubernetes
// Runbook CRD manifest (`kind: Runbook`, `metadata.name`, `spec.*`).
func decodeRunbookPayload(raw []byte) (domain.Runbook, error) {
	var generic map[string]any
	if err := yaml.Unmarshal(raw, &generic); err != nil {
		return domain.Runbook{}, err
	}
	if len(generic) == 0 {
		return domain.Runbook{}, fmt.Errorf("empty payload")
	}

	// Kubernetes CRD envelope (`kind: Runbook` + `spec:`)
	if kind, _ := generic["kind"].(string); strings.EqualFold(strings.TrimSpace(kind), "Runbook") {
		specMap, _ := generic["spec"].(map[string]any)
		if specMap == nil {
			return domain.Runbook{}, fmt.Errorf("Runbook CRD manifest requires spec")
		}
		merged := map[string]any{}
		for k, v := range specMap {
			merged[k] = v
		}
		if meta, _ := generic["metadata"].(map[string]any); meta != nil {
			if name, _ := meta["name"].(string); strings.TrimSpace(name) != "" && merged["name"] == nil {
				merged["name"] = strings.TrimSpace(name)
			}
			if anns, _ := meta["annotations"].(map[string]any); anns != nil {
				if sig, _ := anns["opencube.io/signature"].(string); strings.TrimSpace(sig) != "" && merged["signature"] == nil {
					merged["signature"] = strings.TrimSpace(sig)
				}
			}
		}
		generic = merged
	}

	// Default enabled=true when omitted so declarative manifests work cleanly.
	if _, hasEnabled := generic["enabled"]; !hasEnabled {
		generic["enabled"] = true
	}

	normJSON, err := json.Marshal(generic)
	if err != nil {
		return domain.Runbook{}, err
	}
	var rb domain.Runbook
	if err := json.Unmarshal(normJSON, &rb); err != nil {
		return domain.Runbook{}, err
	}
	if rb.PatchParams == nil {
		rb.PatchParams = map[string]string{}
	}
	return rb, nil
}
