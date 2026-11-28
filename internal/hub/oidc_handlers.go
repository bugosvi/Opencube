package hub

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/bugosvi/Opencube/internal/auth"
	"github.com/bugosvi/Opencube/internal/domain"
	"github.com/bugosvi/Opencube/internal/notify"
)

const oidcStateCookieName = "__opencube_oidc_state"

type oidcProviderPublicInfo struct {
	Name      string `json:"name"`
	IssuerURL string `json:"issuer_url"`
	LoginPath string `json:"login_path"`
}

type oidcConfigResponse struct {
	Enabled        bool                     `json:"enabled"`
	DevOIDCEnabled bool                     `json:"dev_oidc_enabled"`
	Providers      []oidcProviderPublicInfo `json:"providers"`
}

func (s *Server) handleOIDCConfig(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Auth == nil {
		writeJSON(w, http.StatusOK, oidcConfigResponse{Providers: []oidcProviderPublicInfo{}})
		return
	}
	provs := s.cfg.Auth.ConfiguredOIDCProviders()
	out := make([]oidcProviderPublicInfo, 0, len(provs))
	for _, p := range provs {
		out = append(out, oidcProviderPublicInfo{
			Name:      p.Name,
			IssuerURL: p.IssuerURL,
			LoginPath: "/api/v1/auth/oidc/login?provider=" + url.QueryEscape(p.Name),
		})
	}
	writeJSON(w, http.StatusOK, oidcConfigResponse{
		Enabled:        len(out) > 0,
		DevOIDCEnabled: s.cfg.Auth.DevOIDCEnabled(),
		Providers:      out,
	})
}

func isHTTPSRequest(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	xfp := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")))
	if xfp == "https" || strings.HasPrefix(xfp, "https,") {
		return true
	}
	return false
}

func (s *Server) oidcCallbackURL(r *http.Request) string {
	if base := strings.TrimRight(strings.TrimSpace(s.cfg.PublicHubURL), "/"); base != "" {
		return base + "/api/v1/auth/oidc/callback"
	}
	scheme := "http"
	if isHTTPSRequest(r) {
		scheme = "https"
	}
	return fmt.Sprintf("%s://%s/api/v1/auth/oidc/callback", scheme, r.Host)
}

func (s *Server) handleOIDCLogin(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Auth == nil {
		writeError(w, http.StatusServiceUnavailable, "authenticator is not configured")
		return
	}
	provider := strings.TrimSpace(r.URL.Query().Get("provider"))
	rawReturnTo := r.URL.Query().Get("return_to")
	// Sanitize untrusted return_to strictly to same-origin relative path (defeating open redirects).
	safeReturnTo := auth.SanitizeReturnTo(rawReturnTo)

	authURL, _, cookieSecret, err := s.cfg.Auth.StartOIDCLogin(r.Context(), provider, s.oidcCallbackURL(r), safeReturnTo)
	if err != nil {
		if errors.Is(err, auth.ErrOIDCNotConfigured) {
			writeError(w, http.StatusNotFound, err.Error())
			return
		}
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	http.SetCookie(w, &http.Cookie{
		Name:     oidcStateCookieName,
		Value:    cookieSecret,
		Path:     "/api/v1/auth/oidc",
		HttpOnly: true,
		Secure:   isHTTPSRequest(r),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   600,
	})
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, authURL, http.StatusFound)
}

func (s *Server) handleOIDCCallback(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Auth == nil {
		writeError(w, http.StatusServiceUnavailable, "authenticator is not configured")
		return
	}
	// Always clear the single-use state cookie immediately.
	http.SetCookie(w, &http.Cookie{
		Name:     oidcStateCookieName,
		Value:    "",
		Path:     "/api/v1/auth/oidc",
		HttpOnly: true,
		Secure:   isHTTPSRequest(r),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
	w.Header().Set("Cache-Control", "no-store")

	if idpErr := strings.TrimSpace(r.URL.Query().Get("error")); idpErr != "" {
		desc := strings.TrimSpace(r.URL.Query().Get("error_description"))
		if desc != "" {
			writeError(w, http.StatusUnauthorized, fmt.Sprintf("oidc authentication failed (%s): %s", idpErr, desc))
			return
		}
		writeError(w, http.StatusUnauthorized, fmt.Sprintf("oidc authentication failed: %s", idpErr))
		return
	}

	cookie, err := r.Cookie(oidcStateCookieName)
	if err != nil || strings.TrimSpace(cookie.Value) == "" {
		writeError(w, http.StatusBadRequest, "missing OIDC state cookie")
		return
	}
	state := strings.TrimSpace(r.URL.Query().Get("state"))
	code := strings.TrimSpace(r.URL.Query().Get("code"))
	if state == "" || code == "" {
		writeError(w, http.StatusBadRequest, "state and code query parameters are required")
		return
	}

	handoffCode, returnTo, princ, err := s.cfg.Auth.CompleteOIDCCallback(r.Context(), state, cookie.Value, code)
	if err != nil {
		switch {
		case errors.Is(err, auth.ErrInvalidPKCEState):
			writeError(w, http.StatusBadRequest, err.Error())
		case errors.Is(err, auth.ErrOIDCNonceMismatch):
			writeError(w, http.StatusUnauthorized, err.Error())
		default:
			writeError(w, http.StatusUnauthorized, err.Error())
		}
		return
	}

	s.appendAudit(r.Context(), &domain.AuditEvent{
		TenantID:  firstNonEmpty(princ.TenantID, domain.DefaultTenantID),
		ActorID:   princ.ActorID,
		ActorType: string(princ.Role),
		EventType: "auth.oidc_login",
		Evidence:  fmt.Sprintf("Completed OIDC PKCE login via %s (role=%s, tenant=%s)", princ.Issuer, princ.Role, firstNonEmpty(princ.TenantID, domain.DefaultTenantID)),
	})

	safeReturn := auth.SanitizeReturnTo(returnTo)
	// Deliver short-lived single-use handoff code in URL fragment (never sent to servers or Referer headers).
	redirectTarget := fmt.Sprintf("%s#oidc_handoff=%s", safeReturn, url.QueryEscape(handoffCode))
	http.Redirect(w, r, redirectTarget, http.StatusFound)
}

func (s *Server) handleOIDCExchange(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Auth == nil {
		writeError(w, http.StatusServiceUnavailable, "authenticator is not configured")
		return
	}
	var req struct {
		HandoffCode string `json:"handoff_code"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json body")
		return
	}
	sess, err := s.cfg.Auth.ExchangePKCEHandoff(req.HandoffCode)
	if err != nil {
		writeError(w, http.StatusUnauthorized, err.Error())
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, sess)
}

func (s *Server) handleGetNotificationConfig(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Notifier == nil {
		writeJSON(w, http.StatusOK, notify.ConfigStatus{Enabled: false, QueueCapacity: 128})
		return
	}
	writeJSON(w, http.StatusOK, s.cfg.Notifier.Status())
}

func (s *Server) handleTestNotification(w http.ResponseWriter, r *http.Request) {
	princ, _ := auth.PrincipalFromContext(r.Context())
	if s.cfg.Notifier == nil || !s.cfg.Notifier.Enabled() {
		writeError(w, http.StatusConflict, "ChatOps notifications are not configured (--chatops-webhook-url)")
		return
	}
	ev := notify.Event{
		EventType:    "notification.test",
		Severity:     "info",
		Title:        "OpenCube ChatOps Connectivity Test",
		Summary:      fmt.Sprintf("Test notification initiated by %s (%s)", princ.ActorID, princ.Role),
		TenantID:     firstNonEmpty(princ.TenantID, domain.DefaultTenantID),
		LinkURL:      strings.TrimSpace(s.cfg.PublicHubURL),
		LinkLabel:    "Open OpenCube Hub",
		TimestampUTC: time.Now().UTC(),
	}
	if err := s.cfg.Notifier.SendSync(r.Context(), ev); err != nil {
		writeError(w, http.StatusBadGateway, fmt.Sprintf("chatops test delivery failed: %v", err))
		return
	}
	s.appendAudit(r.Context(), &domain.AuditEvent{
		TenantID:  firstNonEmpty(princ.TenantID, domain.DefaultTenantID),
		ActorID:   princ.ActorID,
		ActorType: string(princ.Role),
		EventType: "notification.test_sent",
		Evidence:  fmt.Sprintf("Delivered synchronous ChatOps test notification via %s (%s)", s.cfg.Notifier.Provider(), s.cfg.Notifier.Status().WebhookHost),
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"sent":     true,
		"provider": s.cfg.Notifier.Provider(),
		"status":   s.cfg.Notifier.Status(),
	})
}

func (s *Server) notifyChatOps(ev notify.Event) {
	if s == nil || s.cfg.Notifier == nil || !s.cfg.Notifier.Enabled() {
		return
	}
	s.cfg.Notifier.Enqueue(ev)
}
