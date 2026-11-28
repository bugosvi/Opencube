package hub

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/bugosvi/Opencube/internal/auth"
	"github.com/bugosvi/Opencube/internal/domain"
	"github.com/bugosvi/Opencube/internal/notify"
	"github.com/bugosvi/Opencube/internal/store"
)

const defaultSoakDuration = 10 * time.Minute

func (s *Server) soakDuration() time.Duration {
	if s.cfg.SoakDuration > 0 {
		return s.cfg.SoakDuration
	}
	return defaultSoakDuration
}

// stampProposalMergeSoak records MergedAt and, for auto-git proposals, the active SoakUntil deadline.
func (s *Server) stampProposalMergeSoak(prop *domain.Proposal, mergedAt time.Time) {
	if prop == nil {
		return
	}
	t := mergedAt.UTC()
	prop.MergedAt = &t
	if prop.Effect == domain.PolicyEffectAutoGit {
		soakUntil := t.Add(s.soakDuration())
		prop.SoakUntil = &soakUntil
	}
}

// checkAndTriggerAutoRollback checks whether a newly ingested high/critical signal indicates a
// regression on a workload with a recently merged, unverified auto-git proposal still within its
// soak window. If so, it atomically claims the rollback, runs git revert via GitBridge, transitions
// the proposal to rolled_back, and records an immutable proposal.auto_rolled_back audit event.
func (s *Server) checkAndTriggerAutoRollback(ctx context.Context, cls *domain.Cluster, sig *domain.Signal, inc *domain.Incident) (*domain.Proposal, bool) {
	if cls == nil || sig == nil || s.cfg.GitBridge == nil || cls.GitBinding == nil {
		return nil, false
	}
	if sig.Severity != domain.SeverityHigh && sig.Severity != domain.SeverityCritical {
		return nil, false
	}

	now := time.Now().UTC()
	soaking, err := s.cfg.Store.FindActiveSoakingProposals(ctx, cls.ID, sig.Namespace, sig.ResourceName, now)
	if err != nil || len(soaking) == 0 {
		return nil, false
	}

	// Only roll back if the signal was actually observed AFTER the proposal was merged,
	// preventing pre-merge or batched outage signals from reverting a brand-new auto-git fix.
	var target *domain.Proposal
	for i := range soaking {
		cand := &soaking[i]
		if cand.MergedAt == nil {
			continue
		}
		if !sig.ObservedAt.IsZero() && !sig.ObservedAt.After(*cand.MergedAt) {
			continue
		}
		target = cand
		break
	}
	if target == nil {
		return nil, false
	}

	reason := fmt.Sprintf("recurring %s (%s) signal %s on %s/%s during active soak window (until %s): %s",
		sig.Severity, sig.Type, sig.ID, sig.Namespace, sig.ResourceName,
		target.SoakUntil.UTC().Format(time.RFC3339), sig.Message)

	rolledBack, rerr := s.executeProposalRollback(ctx, cls, target, "guardrails:soak-verifier", "guardrails", reason, true)
	if rerr != nil {
		if errors.Is(rerr, store.ErrProposalAlreadyRolledBack) {
			return nil, false
		}
		log.Printf("opencube-hub: automatic soak rollback failed for proposal %s (%s/%s): %v", target.ID, sig.Namespace, sig.ResourceName, rerr)
		return nil, false
	}
	if inc != nil {
		_ = s.cfg.Store.UpdateIncidentProposalAndStatus(ctx, inc.ID, rolledBack.ID, "investigating")
		inc.ProposalID = rolledBack.ID
		inc.Status = "investigating"
	}
	return rolledBack, true
}

func (s *Server) executeProposalRollback(ctx context.Context, cls *domain.Cluster, prop *domain.Proposal, actorID, actorType, reason string, autoTriggered bool) (*domain.Proposal, error) {
	if prop == nil {
		return nil, fmt.Errorf("proposal is required")
	}
	if cls == nil || cls.GitBinding == nil {
		return nil, fmt.Errorf("cluster git binding missing")
	}
	if s.cfg.GitBridge == nil {
		return nil, fmt.Errorf("git bridge is not configured")
	}
	if strings.TrimSpace(prop.GitCommitSHA) == "" {
		return nil, fmt.Errorf("proposal %s has no merged git commit SHA to revert", prop.ID)
	}
	if strings.TrimSpace(reason) == "" {
		reason = "operator-initiated rollback"
	}

	prevStatus, err := s.cfg.Store.ClaimProposalRollback(ctx, prop.ID, reason)
	if err != nil {
		return nil, err
	}

	revRes, err := s.cfg.GitBridge.RevertProposalMerge(ctx, cls.GitBinding, prop.GitCommitSHA, reason)
	if err != nil {
		revertCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if rerr := s.cfg.Store.RevertProposalRollbackClaim(revertCtx, prop.ID, prevStatus); rerr != nil {
			log.Printf("opencube-hub: failed to revert rollback claim for proposal %s: %v", prop.ID, rerr)
		}
		return nil, fmt.Errorf("git revert merge commit %s: %w", shortSHA(prop.GitCommitSHA), err)
	}

	now := time.Now().UTC()
	prop.Status = domain.ProposalStatusRolledBack
	prop.RolledBackAt = &now
	prop.RollbackCommitSHA = revRes.RevertCommitSHA
	prop.RollbackPRURL = revRes.RevertPRURL
	prop.RollbackReason = reason

	argoSummary := fmt.Sprintf("Rolled back commit %s via revert %s", shortSHA(prop.GitCommitSHA), shortSHA(revRes.RevertCommitSHA))
	if cls.ArgoBinding != nil && s.cfg.ArgoAdapter != nil && revRes.RevertCommitSHA != "" {
		if snap, rerr := s.cfg.ArgoAdapter.RefreshStatus(ctx, cls.ArgoBinding, revRes.RevertCommitSHA); rerr == nil {
			cls.ArgoBinding.SyncStatus = snap.SyncStatus
			cls.ArgoBinding.HealthStatus = snap.HealthStatus
			cls.ArgoBinding.LastSyncedRev = snap.LastSyncedRev
			_ = s.cfg.Store.UpsertArgoBinding(ctx, cls.ArgoBinding)
			argoSummary = fmt.Sprintf("Rolled back via %s; %s", shortSHA(revRes.RevertCommitSHA), snap.Summary)
		}
	}
	prop.ArgoSyncResult = argoSummary
	if err := s.cfg.Store.UpdateProposal(ctx, prop); err != nil {
		return nil, err
	}
	if prop.IncidentID != "" {
		_ = s.cfg.Store.UpdateIncidentProposalAndStatus(ctx, prop.IncidentID, prop.ID, "investigating")
	}

	eventType := "proposal.rolled_back"
	if autoTriggered {
		eventType = "proposal.auto_rolled_back"
	}
	baseBranch := "main"
	if cls.GitBinding.BaseBranch != "" {
		baseBranch = cls.GitBinding.BaseBranch
	}
	gitRef := fmt.Sprintf("%s@%s", baseBranch, shortSHA(revRes.RevertCommitSHA))
	if revRes.RevertCommitSHA == "" && revRes.RevertBranch != "" {
		gitRef = revRes.RevertBranch
	}
	prURL := firstNonEmpty(revRes.RevertPRURL, prop.PRURL)

	s.appendAudit(ctx, &domain.AuditEvent{
		TenantID:       prop.TenantID,
		ActorID:        actorID,
		ActorType:      actorType,
		EventType:      eventType,
		ClusterID:      cls.ID,
		ProposalID:     prop.ID,
		PolicyID:       prop.PolicyID,
		Effect:         prop.Effect,
		Evidence:       fmt.Sprintf("Rolled back proposal %s (%s on %s/%s; original=%s, revert=%s): %s", prop.ID, prop.Action, prop.Namespace, prop.ResourceName, shortSHA(prop.GitCommitSHA), shortSHA(revRes.RevertCommitSHA), reason),
		GitRef:         gitRef,
		PRURL:          prURL,
		ArgoSyncResult: argoSummary,
	})
	s.publishEvent("proposal.updated", prop.TenantID, cls.ID, map[string]any{
		"proposal_id":         prop.ID,
		"status":              prop.Status,
		"rollback_commit_sha": prop.RollbackCommitSHA,
		"rollback_reason":     prop.RollbackReason,
		"auto_rolled_back":    autoTriggered,
	})
	s.notifyChatOps(notify.Event{
		EventType:   eventType,
		Severity:    string(prop.Severity),
		Title:       fmt.Sprintf("Rollback Executed: %s (%s/%s)", prop.Title, prop.Namespace, prop.ResourceName),
		Summary:     reason,
		TenantID:    prop.TenantID,
		ClusterID:   cls.ID,
		ClusterName: cls.Name,
		Namespace:   prop.Namespace,
		Resource:    fmt.Sprintf("%s/%s", prop.ResourceKind, prop.ResourceName),
		ProposalID:  prop.ID,
		Action:      prop.Action,
		Effect:      string(prop.Effect),
		LinkURL:     firstNonEmpty(prURL, s.cfg.PublicHubURL),
		LinkLabel:   "Inspect Rollback",
	})

	s.metrics.RecordProposalOutcome("rolled_back")
	return prop, nil
}

func (s *Server) handleVerifyProposal(w http.ResponseWriter, r *http.Request) {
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
	if prop.Status != domain.ProposalStatusApproved && prop.Status != domain.ProposalStatusSynced {
		writeError(w, http.StatusConflict, fmt.Sprintf("proposal %s cannot be verified in status %q (must be approved or synced)", prop.ID, prop.Status))
		return
	}

	var req struct {
		Regress bool   `json:"regress"`
		Reason  string `json:"reason"`
	}
	if err := decodeJSON(w, r, &req); err != nil && !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "invalid json body")
		return
	}

	if req.Regress {
		cls, cerr := s.cfg.Store.GetCluster(r.Context(), prop.ClusterID)
		if cerr != nil {
			writeError(w, http.StatusInternalServerError, "cluster lookup failed")
			return
		}
		reason := strings.TrimSpace(req.Reason)
		if reason == "" {
			reason = fmt.Sprintf("soak verification marked regressed by %s", princ.ActorID)
		}
		rolledBack, rerr := s.executeProposalRollback(r.Context(), cls, prop, princ.ActorID, string(princ.Role), reason, false)
		if rerr != nil {
			if errors.Is(rerr, store.ErrProposalAlreadyRolledBack) {
				writeError(w, http.StatusConflict, rerr.Error())
				return
			}
			writeError(w, http.StatusBadGateway, rerr.Error())
			return
		}
		writeJSON(w, http.StatusOK, rolledBack)
		return
	}

	verified, err := s.cfg.Store.MarkProposalVerified(r.Context(), prop.ID, princ.ActorID, time.Now().UTC())
	if err != nil {
		if errors.Is(err, store.ErrInvalidProposalState) {
			writeError(w, http.StatusConflict, err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.metrics.RecordProposalOutcome("verified")
	s.appendAudit(r.Context(), &domain.AuditEvent{
		TenantID:   verified.TenantID,
		ActorID:    princ.ActorID,
		ActorType:  string(princ.Role),
		EventType:  "proposal.verified",
		ClusterID:  verified.ClusterID,
		ProposalID: verified.ID,
		PolicyID:   verified.PolicyID,
		Effect:     verified.Effect,
		Evidence:   fmt.Sprintf("Verified soak health for proposal %s (%s on %s/%s)", verified.ID, verified.Action, verified.Namespace, verified.ResourceName),
		PRURL:      verified.PRURL,
	})
	s.publishEvent("proposal.updated", verified.TenantID, verified.ClusterID, map[string]any{
		"proposal_id": verified.ID,
		"status":      verified.Status,
		"verified_by": verified.VerifiedBy,
	})
	writeJSON(w, http.StatusOK, verified)
}

func (s *Server) handleRollbackProposal(w http.ResponseWriter, r *http.Request) {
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
	if prop.Status != domain.ProposalStatusApproved && prop.Status != domain.ProposalStatusSynced {
		writeError(w, http.StatusConflict, fmt.Sprintf("proposal %s cannot be rolled back in status %q (must be approved or synced)", prop.ID, prop.Status))
		return
	}

	var req struct {
		Reason string `json:"reason"`
	}
	if err := decodeJSON(w, r, &req); err != nil && !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "invalid json body")
		return
	}

	cls, cerr := s.cfg.Store.GetCluster(r.Context(), prop.ClusterID)
	if cerr != nil {
		writeError(w, http.StatusInternalServerError, "cluster lookup failed")
		return
	}
	reason := strings.TrimSpace(req.Reason)
	if reason == "" {
		reason = fmt.Sprintf("manual rollback requested by %s", princ.ActorID)
	}
	rolledBack, rerr := s.executeProposalRollback(r.Context(), cls, prop, princ.ActorID, string(princ.Role), reason, false)
	if rerr != nil {
		if errors.Is(rerr, store.ErrProposalAlreadyRolledBack) {
			writeError(w, http.StatusConflict, rerr.Error())
			return
		}
		writeError(w, http.StatusBadGateway, rerr.Error())
		return
	}
	writeJSON(w, http.StatusOK, rolledBack)
}
