package hub

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/bugosvi/Opencube/internal/auth"
	"github.com/bugosvi/Opencube/internal/domain"
	"github.com/bugosvi/Opencube/internal/store"
	"github.com/bugosvi/Opencube/internal/tunnel"
)

const (
	maxTunnelResponseBodyBytes = 4 << 20 // 4 MiB
	sseWriteStepTimeout        = 30 * time.Second
)

func setSSEHeaders(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache, no-transform")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
}

// writeSSEFrame clears/refreshes the HTTP server WriteTimeout per SSE write using
// http.NewResponseController so long-lived streams never hit the 60s global WriteTimeout.
func writeSSEFrame(w http.ResponseWriter, flusher http.Flusher, rc *http.ResponseController, frame string) error {
	if rc != nil {
		_ = rc.SetWriteDeadline(time.Now().Add(sseWriteStepTimeout))
	}
	if _, err := fmt.Fprint(w, frame); err != nil {
		return err
	}
	if rc != nil {
		if err := rc.Flush(); err != nil {
			return err
		}
		_ = rc.SetWriteDeadline(time.Time{})
		return nil
	}
	if flusher != nil {
		flusher.Flush()
	}
	return nil
}

func (s *Server) handleAgentTunnelStream(w http.ResponseWriter, r *http.Request) {
	princ, ok := auth.PrincipalFromContext(r.Context())
	if !ok || princ == nil {
		writeError(w, http.StatusUnauthorized, "missing principal")
		return
	}

	clusterID := strings.TrimSpace(r.PathValue("id"))
	if clusterID == "" {
		clusterID = strings.TrimSpace(princ.ClusterID)
	}
	if err := auth.VerifyClusterScope(princ, clusterID); err != nil {
		writeError(w, http.StatusForbidden, err.Error())
		return
	}

	cls, err := s.cfg.Store.GetCluster(r.Context(), clusterID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "cluster not registered")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "streaming unsupported by response writer")
		return
	}

	agentID := strings.TrimSpace(r.Header.Get("X-OpenCube-Agent-ID"))
	if agentID == "" {
		agentID = firstNonEmpty(princ.ActorID, "agent-"+cls.ID)
	}

	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{})

	setSSEHeaders(w)
	w.WriteHeader(http.StatusOK)

	sess, unregister := s.tunnel.RegisterSession(cls.ID, agentID)
	defer unregister()

	connPayload, _ := json.Marshal(map[string]string{
		"cluster_id": cls.ID,
		"session_id": sess.SessionID,
		"agent_id":   agentID,
	})
	if err := writeSSEFrame(w, flusher, rc, fmt.Sprintf("event: connected\ndata: %s\n\n", string(connPayload))); err != nil {
		return
	}

	hbInterval := s.tunnel.HeartbeatInterval()
	if hbInterval <= 0 {
		hbInterval = 20 * time.Second
	}
	ticker := time.NewTicker(hbInterval)
	defer ticker.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-sess.Done:
			return
		case req := <-sess.SendCh:
			raw, merr := json.Marshal(req)
			if merr != nil {
				continue
			}
			if err := writeSSEFrame(w, flusher, rc, fmt.Sprintf("event: request\ndata: %s\n\n", string(raw))); err != nil {
				return
			}
		case <-ticker.C:
			if err := writeSSEFrame(w, flusher, rc, ": keepalive\n\n"); err != nil {
				return
			}
			s.tunnel.TouchHeartbeat(cls.ID, sess.SessionID)
		}
	}
}

func (s *Server) handleAgentTunnelResponse(w http.ResponseWriter, r *http.Request) {
	princ, ok := auth.PrincipalFromContext(r.Context())
	if !ok || princ == nil {
		writeError(w, http.StatusUnauthorized, "missing principal")
		return
	}

	clusterID := strings.TrimSpace(r.PathValue("id"))
	if clusterID == "" {
		clusterID = strings.TrimSpace(princ.ClusterID)
	}
	if err := auth.VerifyClusterScope(princ, clusterID); err != nil {
		writeError(w, http.StatusForbidden, err.Error())
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxTunnelResponseBodyBytes)
	var resp tunnel.Response
	if err := json.NewDecoder(r.Body).Decode(&resp); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeError(w, http.StatusRequestEntityTooLarge, "tunnel response exceeds 4 MiB limit")
			return
		}
		writeError(w, http.StatusBadRequest, "invalid json body")
		return
	}

	if pathReqID := strings.TrimSpace(r.PathValue("req_id")); pathReqID != "" {
		if strings.TrimSpace(resp.RequestID) == "" {
			resp.RequestID = pathReqID
		} else if strings.TrimSpace(resp.RequestID) != pathReqID {
			writeError(w, http.StatusBadRequest, "request_id in body does not match URL path")
			return
		}
	}

	if err := s.tunnel.DeliverResponse(princ.ClusterID, resp); err != nil {
		switch {
		case errors.Is(err, tunnel.ErrCrossClusterForgery):
			s.appendAudit(r.Context(), &domain.AuditEvent{
				ActorID:   princ.ActorID,
				ActorType: string(princ.Role),
				EventType: "tunnel.forgery_blocked",
				ClusterID: princ.ClusterID,
				Effect:    domain.PolicyEffectDeny,
				Evidence:  fmt.Sprintf("Blocked cross-cluster tunnel response forgery for request_id=%q (claimed cluster_id=%q, authenticated cluster_id=%q)", resp.RequestID, resp.ClusterID, princ.ClusterID),
			})
			writeError(w, http.StatusForbidden, err.Error())
		case errors.Is(err, tunnel.ErrUnknownRequestID):
			writeError(w, http.StatusNotFound, err.Error())
		default:
			writeError(w, http.StatusBadRequest, err.Error())
		}
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{
		"status":     "delivered",
		"request_id": resp.RequestID,
	})
}

func (s *Server) handleClusterTunnelStatus(w http.ResponseWriter, r *http.Request) {
	_, cls, ok := s.loadClusterForExplorer(w, r)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, s.tunnel.Status(cls.ID))
}
