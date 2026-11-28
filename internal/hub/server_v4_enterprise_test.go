package hub_test

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bugosvi/Opencube/internal/argocd"
	"github.com/bugosvi/Opencube/internal/auth"
	"github.com/bugosvi/Opencube/internal/domain"
	"github.com/bugosvi/Opencube/internal/gitbridge"
	"github.com/bugosvi/Opencube/internal/hub"
	"github.com/bugosvi/Opencube/internal/notify"
	"github.com/bugosvi/Opencube/internal/store"
	"github.com/golang-jwt/jwt/v5"
)

type enterpriseMockIdP struct {
	server        *httptest.Server
	privKey       *rsa.PrivateKey
	kid           string
	mu            sync.Mutex
	code          string
	challenge     string
	nonceOverride string
}

func newEnterpriseMockIdP(t *testing.T) *enterpriseMockIdP {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa key: %v", err)
	}
	m := &enterpriseMockIdP{
		privKey: priv,
		kid:     "ent-kid-1",
		code:    "ent-code-999",
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		iss := m.server.URL
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                 iss,
			"authorization_endpoint": iss + "/authorize",
			"token_endpoint":         iss + "/token",
			"jwks_uri":               iss + "/jwks",
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		pub := &m.privKey.PublicKey
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]any{{
				"kid": m.kid,
				"kty": "RSA",
				"use": "sig",
				"alg": "RS256",
				"n":   base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
				"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
			}},
		})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		m.mu.Lock()
		code := m.code
		challenge := m.challenge
		nonce := m.nonceOverride
		m.mu.Unlock()

		if r.FormValue("code") != code {
			http.Error(w, "bad code", http.StatusBadRequest)
			return
		}
		sum := sha256.Sum256([]byte(r.FormValue("code_verifier")))
		if challenge != "" && base64.RawURLEncoding.EncodeToString(sum[:]) != challenge {
			http.Error(w, "bad pkce verifier", http.StatusBadRequest)
			return
		}
		now := time.Now().UTC()
		claims := jwt.MapClaims{
			"iss":            m.server.URL,
			"sub":            "ent-admin-1",
			"aud":            r.FormValue("client_id"),
			"exp":            now.Add(15 * time.Minute).Unix(),
			"iat":            now.Unix(),
			"nonce":          nonce,
			"email":          "platform-admin@enterprise.io",
			"email_verified": true,
			"name":           "Platform Admin",
			"groups":         []string{"platform-admins"},
			"tenant":         "default",
		}
		tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
		tok.Header["kid"] = m.kid
		signed, _ := tok.SignedString(m.privKey)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "idp-at",
			"id_token":     signed,
		})
	})
	m.server = httptest.NewServer(mux)
	t.Cleanup(m.server.Close)
	return m
}

func TestV4EnterpriseOIDCPKCEAndChatOpsE2E(t *testing.T) {
	idp := newEnterpriseMockIdP(t)

	var hookMu sync.Mutex
	var hookEvents []string
	webhookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		hookMu.Lock()
		hookEvents = append(hookEvents, string(raw))
		hookMu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer webhookSrv.Close()

	tmp := t.TempDir()
	st, err := store.NewSQLiteStore(filepath.Join(tmp, "ent.db"))
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	defer st.Close()

	authn, err := auth.NewAuthenticator(auth.Config{
		SigningSecret: []byte("enterprise-signing-secret-1234567890"),
		EnableDevOIDC: false, // Production mode: Dev OIDC strictly disabled
		OIDCProviders: []auth.OIDCProviderConfig{{
			Name:           "corporate-sso",
			IssuerURL:      idp.server.URL,
			ClientID:       "opencube-console",
			ClientSecret:   "confidential-secret",
			GroupsClaim:    "groups",
			AdminGroups:    []string{"platform-admins"},
			OperatorGroups: []string{"sre-operators"},
		}},
	})
	if err != nil {
		t.Fatalf("NewAuthenticator: %v", err)
	}

	notifier, err := notify.NewDispatcher(notify.Config{
		WebhookURL:               webhookSrv.URL + "/services/T0/B0/SECRET_HOOK_PATH",
		Provider:                 notify.ProviderSlack,
		AllowLoopbackHTTPForTest: true,
	})
	if err != nil {
		t.Fatalf("NewDispatcher: %v", err)
	}
	defer notifier.Close()

	var hubSrv *httptest.Server
	srv := hub.NewServer(hub.Config{
		HubMode:   domain.HubModeMulti,
		Store:     st,
		Auth:      authn,
		Notifier:  notifier,
		GitBridge: gitbridge.NewBridge(gitbridge.Config{LocalReposDir: filepath.Join(tmp, "repos")}),
		ArgoAdapter: argocd.NewAdapter(argocd.Config{}),
	})
	hubSrv = httptest.NewServer(srv.Handler())
	defer hubSrv.Close()

	noRedirectClient := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}

	// 1. Verify OIDC config endpoint (no secrets exposed)
	resp, err := http.Get(hubSrv.URL + "/api/v1/auth/oidc/config")
	if err != nil {
		t.Fatalf("GET oidc/config: %v", err)
	}
	var oidcCfg struct {
		Enabled        bool `json:"enabled"`
		DevOIDCEnabled bool `json:"dev_oidc_enabled"`
		Providers      []struct {
			Name      string `json:"name"`
			IssuerURL string `json:"issuer_url"`
			LoginPath string `json:"login_path"`
		} `json:"providers"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&oidcCfg)
	resp.Body.Close()
	if !oidcCfg.Enabled || oidcCfg.DevOIDCEnabled || len(oidcCfg.Providers) != 1 || oidcCfg.Providers[0].Name != "corporate-sso" {
		t.Fatalf("unexpected oidc config: %+v", oidcCfg)
	}

	// 2. Initiate login with open-redirect attempt `return_to=//evil.com` -> must sanitize to `/`
	loginResp, err := noRedirectClient.Get(hubSrv.URL + "/api/v1/auth/oidc/login?provider=corporate-sso&return_to=//evil.com")
	if err != nil {
		t.Fatalf("GET oidc/login: %v", err)
	}
	loginResp.Body.Close()
	if loginResp.StatusCode != http.StatusFound {
		t.Fatalf("expected 302 from oidc/login, got %d", loginResp.StatusCode)
	}
	var stateCookie *http.Cookie
	for _, c := range loginResp.Cookies() {
		if c.Name == "__opencube_oidc_state" {
			stateCookie = c
		}
	}
	if stateCookie == nil || !stateCookie.HttpOnly {
		t.Fatalf("expected HttpOnly __opencube_oidc_state cookie, got %+v", loginResp.Cookies())
	}
	authRedirect, err := url.Parse(loginResp.Header.Get("Location"))
	if err != nil {
		t.Fatalf("parse redirect: %v", err)
	}
	state := authRedirect.Query().Get("state")
	challenge := authRedirect.Query().Get("code_challenge")
	nonce := authRedirect.Query().Get("nonce")

	// 3. CSRF mismatch test (wrong state) -> 400
	badReq, _ := http.NewRequest(http.MethodGet, hubSrv.URL+"/api/v1/auth/oidc/callback?state=tampered&code=ent-code-999", nil)
	badReq.AddCookie(stateCookie)
	badResp, err := noRedirectClient.Do(badReq)
	if err != nil {
		t.Fatalf("bad callback: %v", err)
	}
	badResp.Body.Close()
	if badResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on CSRF state mismatch, got %d", badResp.StatusCode)
	}

	// 4. Nonce mismatch test -> 401
	login2, _ := noRedirectClient.Get(hubSrv.URL + "/api/v1/auth/oidc/login?provider=corporate-sso")
	login2.Body.Close()
	var cookie2 *http.Cookie
	for _, c := range login2.Cookies() {
		if c.Name == "__opencube_oidc_state" {
			cookie2 = c
		}
	}
	u2, _ := url.Parse(login2.Header.Get("Location"))
	idp.mu.Lock()
	idp.challenge = u2.Query().Get("code_challenge")
	idp.nonceOverride = "wrong-nonce-value"
	idp.mu.Unlock()
	cbBadNonce, _ := http.NewRequest(http.MethodGet, hubSrv.URL+"/api/v1/auth/oidc/callback?state="+url.QueryEscape(u2.Query().Get("state"))+"&code=ent-code-999", nil)
	cbBadNonce.AddCookie(cookie2)
	cbBadNonceResp, _ := noRedirectClient.Do(cbBadNonce)
	cbBadNonceResp.Body.Close()
	if cbBadNonceResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on nonce mismatch, got %d", cbBadNonceResp.StatusCode)
	}

	// 5. Complete valid callback for flow #1 -> redirects to `/#oidc_handoff=...` (sanitized from //evil.com!)
	idp.mu.Lock()
	idp.challenge = challenge
	idp.nonceOverride = nonce
	idp.mu.Unlock()

	cbReq, _ := http.NewRequest(http.MethodGet, hubSrv.URL+"/api/v1/auth/oidc/callback?state="+url.QueryEscape(state)+"&code=ent-code-999", nil)
	cbReq.AddCookie(stateCookie)
	cbResp, err := noRedirectClient.Do(cbReq)
	if err != nil {
		t.Fatalf("valid callback: %v", err)
	}
	cbResp.Body.Close()
	if cbResp.StatusCode != http.StatusFound {
		t.Fatalf("expected 302 from valid callback, got %d", cbResp.StatusCode)
	}
	loc := cbResp.Header.Get("Location")
	if !strings.HasPrefix(loc, "/#oidc_handoff=") || strings.Contains(loc, "evil.com") {
		t.Fatalf("expected sanitized fragment redirect /#oidc_handoff=..., got %q", loc)
	}
	handoffCode := strings.TrimPrefix(loc, "/#oidc_handoff=")

	// 6. Exchange handoff code -> mints session JWT
	exBody, _ := json.Marshal(map[string]string{"handoff_code": handoffCode})
	exResp, err := http.Post(hubSrv.URL+"/api/v1/auth/oidc/exchange", "application/json", bytes.NewReader(exBody))
	if err != nil {
		t.Fatalf("POST oidc/exchange: %v", err)
	}
	var session auth.PKCESession
	_ = json.NewDecoder(exResp.Body).Decode(&session)
	exResp.Body.Close()
	if exResp.StatusCode != http.StatusOK || session.Token == "" || session.Principal == nil || session.Principal.Role != auth.RoleAdmin {
		t.Fatalf("unexpected exchange response (%d): %+v", exResp.StatusCode, session)
	}
	if exResp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("expected Cache-Control: no-store on exchange response")
	}

	// 7. Replaying handoff code MUST return 401
	replayResp, _ := http.Post(hubSrv.URL+"/api/v1/auth/oidc/exchange", "application/json", bytes.NewReader(exBody))
	replayResp.Body.Close()
	if replayResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on handoff replay, got %d", replayResp.StatusCode)
	}

	// 8. Authenticated API call using oidc-pkce session JWT succeeds even with EnableDevOIDC=false!
	meReq, _ := http.NewRequest(http.MethodGet, hubSrv.URL+"/api/v1/auth/me", nil)
	meReq.Header.Set("Authorization", "Bearer "+session.Token)
	meResp, err := http.DefaultClient.Do(meReq)
	if err != nil {
		t.Fatalf("GET /auth/me: %v", err)
	}
	var me auth.Principal
	_ = json.NewDecoder(meResp.Body).Decode(&me)
	meResp.Body.Close()
	if meResp.StatusCode != http.StatusOK || me.AuthMethod != "oidc-pkce" || me.ActorID != "platform-admin@enterprise.io" {
		t.Fatalf("unexpected /auth/me (%d): %+v", meResp.StatusCode, me)
	}

	// 9. ChatOps config endpoint masks webhook path & test endpoint sends sync Slack notification
	cfgReq, _ := http.NewRequest(http.MethodGet, hubSrv.URL+"/api/v1/notifications/config", nil)
	cfgReq.Header.Set("Authorization", "Bearer "+session.Token)
	cfgResp, _ := http.DefaultClient.Do(cfgReq)
	var notifCfg notify.ConfigStatus
	_ = json.NewDecoder(cfgResp.Body).Decode(&notifCfg)
	cfgResp.Body.Close()
	if cfgResp.StatusCode != http.StatusOK || !notifCfg.Enabled || notifCfg.Provider != notify.ProviderSlack || strings.Contains(notifCfg.WebhookHost, "SECRET_HOOK_PATH") {
		t.Fatalf("unexpected notifications/config (%d): %+v", cfgResp.StatusCode, notifCfg)
	}

	testReq, _ := http.NewRequest(http.MethodPost, hubSrv.URL+"/api/v1/notifications/test", nil)
	testReq.Header.Set("Authorization", "Bearer "+session.Token)
	testResp, err := http.DefaultClient.Do(testReq)
	if err != nil {
		t.Fatalf("POST notifications/test: %v", err)
	}
	testResp.Body.Close()
	if testResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 from notifications/test, got %d", testResp.StatusCode)
	}

	// 10. Import cluster + ingest high-severity OOMKilled signal -> triggers async incident + PR ChatOps events
	impBody := `{"name":"ent-prod-1","distribution":"rke2","environment":"prod","git_provider":"local","repo_url":"https://github.com/enterprise/ent-prod-1"}`
	impReq, _ := http.NewRequest(http.MethodPost, hubSrv.URL+"/api/v1/clusters", strings.NewReader(impBody))
	impReq.Header.Set("Authorization", "Bearer "+session.Token)
	impReq.Header.Set("Content-Type", "application/json")
	impResp, _ := http.DefaultClient.Do(impReq)
	impRaw, _ := io.ReadAll(impResp.Body)
	impResp.Body.Close()
	if impResp.StatusCode != http.StatusCreated {
		t.Fatalf("import cluster failed (%d): %s", impResp.StatusCode, string(impRaw))
	}
	var impOut struct {
		Cluster domain.Cluster `json:"cluster"`
	}
	_ = json.Unmarshal(impRaw, &impOut)

	sigBody := `{"signal":{"cluster_id":"` + impOut.Cluster.ID + `","source":"k8s-events","type":"OOMKilled","severity":"high","namespace":"payments","kind":"Deployment","resource_name":"ledger-api","message":"Container killed with exit code 137"}}`
	sigReq, _ := http.NewRequest(http.MethodPost, hubSrv.URL+"/api/v1/signals", strings.NewReader(sigBody))
	sigReq.Header.Set("Authorization", "Bearer "+session.Token)
	sigReq.Header.Set("Content-Type", "application/json")
	sigResp, _ := http.DefaultClient.Do(sigReq)
	sigResp.Body.Close()
	if sigResp.StatusCode != http.StatusCreated {
		t.Fatalf("ingest signal failed: %d", sigResp.StatusCode)
	}

	// Wait briefly for async ChatOps worker delivery of incident + PR notifications
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		hookMu.Lock()
		n := len(hookEvents)
		hookMu.Unlock()
		if n >= 3 { // test + incident.created + proposal.pr_opened
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	hookMu.Lock()
	received := append([]string(nil), hookEvents...)
	hookMu.Unlock()
	if len(received) < 3 {
		t.Fatalf("expected >=3 Slack Block Kit deliveries (test + incident + PR), got %d", len(received))
	}
	joined := strings.Join(received, "\n")
	if !strings.Contains(joined, "OpenCube ChatOps Connectivity Test") || !strings.Contains(joined, "incident.created") || !strings.Contains(joined, "proposal.pr_opened") {
		t.Fatalf("expected test, incident.created, and proposal.pr_opened payloads, got:\n%s", joined)
	}
}
