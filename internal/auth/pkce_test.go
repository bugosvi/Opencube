package auth

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

type mockOIDCIdP struct {
	server       *httptest.Server
	privKey      *rsa.PrivateKey
	kid          string
	mu           sync.Mutex
	expectedCode string
	lastChallenge string
	nonceOverride string
	groups        []string
	tenant        string
}

func newMockOIDCIdP(t *testing.T) *mockOIDCIdP {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	m := &mockOIDCIdP{
		privKey:      priv,
		kid:          "pkce-key-1",
		expectedCode: "authz-code-123",
		groups:       []string{"opencube-admins"},
		tenant:       "payments",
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
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		m.mu.Lock()
		expectedCode := m.expectedCode
		expectedChallenge := m.lastChallenge
		nonceOverride := m.nonceOverride
		groups := m.groups
		tenant := m.tenant
		m.mu.Unlock()

		if r.FormValue("grant_type") != "authorization_code" || r.FormValue("code") != expectedCode {
			http.Error(w, "invalid grant", http.StatusBadRequest)
			return
		}
		verifier := r.FormValue("code_verifier")
		sum := sha256.Sum256([]byte(verifier))
		gotChallenge := base64.RawURLEncoding.EncodeToString(sum[:])
		if expectedChallenge != "" && gotChallenge != expectedChallenge {
			http.Error(w, "pkce verifier mismatch", http.StatusBadRequest)
			return
		}

		nonce := nonceOverride
		if nonce == "" {
			nonce = r.Header.Get("X-Test-Nonce")
		}
		now := time.Now().UTC()
		claims := jwt.MapClaims{
			"iss":            m.server.URL,
			"sub":            "user-42",
			"aud":            r.FormValue("client_id"),
			"exp":            now.Add(15 * time.Minute).Unix(),
			"iat":            now.Unix(),
			"nonce":          nonce,
			"email":          "sre-lead@corp.example",
			"email_verified": true,
			"name":           "SRE Lead",
			"groups":         groups,
			"tenant":         tenant,
		}
		tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
		tok.Header["kid"] = m.kid
		signed, err := tok.SignedString(m.privKey)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "idp-access-token",
			"token_type":   "Bearer",
			"id_token":     signed,
		})
	})

	m.server = httptest.NewServer(mux)
	t.Cleanup(m.server.Close)
	return m
}

func TestPKCERoundTripAndSecurityChecks(t *testing.T) {
	idp := newMockOIDCIdP(t)
	ctx := context.Background()

	authn, err := NewAuthenticator(Config{
		SigningSecret: []byte("0123456789abcdef0123456789abcdef"),
		EnableDevOIDC: false, // Production mode: Dev OIDC disabled!
		OIDCProviders: []OIDCProviderConfig{{
			Name:           "okta-corp",
			IssuerURL:      idp.server.URL,
			ClientID:       "opencube-web",
			ClientSecret:   "super-secret-client-value",
			GroupsClaim:    "groups",
			AdminGroups:    []string{"opencube-admins"},
			OperatorGroups: []string{"opencube-ops"},
			TenantClaim:    "tenant",
		}},
	})
	if err != nil {
		t.Fatalf("NewAuthenticator: %v", err)
	}

	// ConfiguredOIDCProviders must NEVER leak ClientSecret.
	provs := authn.ConfiguredOIDCProviders()
	if len(provs) != 1 || provs[0].ClientSecret != "" {
		t.Fatalf("expected sanitized provider without client_secret, got %+v", provs)
	}

	// Open-redirect and fragment injection protection checks
	for _, bad := range []string{"https://evil.com", "//evil.com/x", "/\\evil.com", "/ok\r\nSet-Cookie: a=b", "/clusters#frag"} {
		if _, err := ValidateReturnTo(bad); !errors.Is(err, ErrInvalidReturnTo) {
			t.Errorf("expected ValidateReturnTo(%q) to fail, got %v", bad, err)
		}
		if got := SanitizeReturnTo(bad); got != "/" {
			t.Errorf("expected SanitizeReturnTo(%q) == '/', got %q", bad, got)
		}
	}
	if got := SanitizeReturnTo("/clusters?tab=explorer"); got != "/clusters?tab=explorer" {
		t.Errorf("expected relative return_to preserved, got %q", got)
	}

	// 1. Start login flow
	authURL, state, cookieSecret, err := authn.StartOIDCLogin(ctx, "okta-corp", "http://127.0.0.1:8080/api/v1/auth/oidc/callback", "/proposals")
	if err != nil {
		t.Fatalf("StartOIDCLogin: %v", err)
	}
	parsedAuth, err := url.Parse(authURL)
	if err != nil {
		t.Fatalf("parse authURL: %v", err)
	}
	q := parsedAuth.Query()
	if q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" || q.Get("nonce") == "" {
		t.Fatalf("missing PKCE S256 or nonce params in %q", authURL)
	}

	// Record expected challenge and nonce in mock IdP
	idp.mu.Lock()
	idp.lastChallenge = q.Get("code_challenge")
	idp.nonceOverride = q.Get("nonce")
	idp.mu.Unlock()

	// 2. Complete callback -> mints handoff code
	handoff, returnTo, princ, err := authn.CompleteOIDCCallback(ctx, state, cookieSecret, "authz-code-123")
	if err != nil {
		t.Fatalf("CompleteOIDCCallback: %v", err)
	}
	if returnTo != "/proposals" || princ.Role != RoleAdmin || princ.TenantID != "payments" || princ.ActorID != "sre-lead@corp.example" {
		t.Fatalf("unexpected callback result: returnTo=%q princ=%+v", returnTo, princ)
	}

	// 3. Replaying the same state must fail
	if _, _, _, err := authn.CompleteOIDCCallback(ctx, state, cookieSecret, "authz-code-123"); !errors.Is(err, ErrInvalidPKCEState) {
		t.Fatalf("expected replayed state to fail with ErrInvalidPKCEState, got %v", err)
	}

	// 4. Exchange handoff code for Hub session JWT
	sess, err := authn.ExchangePKCEHandoff(handoff)
	if err != nil {
		t.Fatalf("ExchangePKCEHandoff: %v", err)
	}
	if sess.Token == "" || sess.Principal.AuthMethod != "oidc-pkce" {
		t.Fatalf("unexpected session: %+v", sess)
	}

	// 5. Replaying handoff code must fail
	if _, err := authn.ExchangePKCEHandoff(handoff); !errors.Is(err, ErrInvalidHandoff) {
		t.Fatalf("expected replayed handoff to fail with ErrInvalidHandoff, got %v", err)
	}

	// 6. Session JWT must be accepted by VerifyBearerToken EVEN THOUGH EnableDevOIDC == false!
	verified, err := authn.VerifyBearerToken(ctx, sess.Token)
	if err != nil {
		t.Fatalf("VerifyBearerToken rejected valid oidc-pkce session token with EnableDevOIDC=false: %v", err)
	}
	if verified.AuthMethod != "oidc-pkce" || verified.Role != RoleAdmin || verified.TenantID != "payments" {
		t.Fatalf("unexpected verified principal: %+v", verified)
	}

	// 7. A forged dev-oidc token (signed with same secret) must STILL be rejected when EnableDevOIDC == false!
	now := time.Now().UTC()
	devTok, _ := jwt.NewWithClaims(jwt.SigningMethodHS256, Claims{
		Email:      "dev@local",
		Role:       RoleAdmin,
		TenantID:   "default",
		AuthMethod: "dev-oidc",
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    localIssuer,
			Subject:   "dev@local",
			Audience:  jwt.ClaimStrings{"opencube-hub"},
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(time.Hour)),
		},
	}).SignedString([]byte("0123456789abcdef0123456789abcdef"))
	if _, err := authn.VerifyBearerToken(ctx, devTok); err == nil {
		t.Fatalf("expected dev-oidc token to remain rejected when EnableDevOIDC=false")
	}
}

func TestPKCERejectsCSRFAndNonceMismatch(t *testing.T) {
	idp := newMockOIDCIdP(t)
	ctx := context.Background()

	authn, err := NewAuthenticator(Config{
		SigningSecret: []byte("0123456789abcdef0123456789abcdef"),
		EnableDevOIDC: false,
		OIDCIssuerURL: idp.server.URL,
		OIDCClientID:  "opencube-web",
	})
	if err != nil {
		t.Fatalf("NewAuthenticator: %v", err)
	}

	// Wrong cookie secret -> ErrInvalidPKCEState
	_, state1, _, err := authn.StartOIDCLogin(ctx, "", "http://127.0.0.1:8080/callback", "/")
	if err != nil {
		t.Fatalf("StartOIDCLogin 1: %v", err)
	}
	if _, _, _, err := authn.CompleteOIDCCallback(ctx, state1, "wrong-cookie-secret", "authz-code-123"); !errors.Is(err, ErrInvalidPKCEState) {
		t.Fatalf("expected ErrInvalidPKCEState on cookie mismatch, got %v", err)
	}

	// Nonce mismatch -> ErrOIDCNonceMismatch
	authURL2, state2, cookie2, err := authn.StartOIDCLogin(ctx, "", "http://127.0.0.1:8080/callback", "/")
	if err != nil {
		t.Fatalf("StartOIDCLogin 2: %v", err)
	}
	u2, _ := url.Parse(authURL2)
	idp.mu.Lock()
	idp.lastChallenge = u2.Query().Get("code_challenge")
	idp.nonceOverride = "completely-wrong-nonce"
	idp.mu.Unlock()

	if _, _, _, err := authn.CompleteOIDCCallback(ctx, state2, cookie2, "authz-code-123"); !errors.Is(err, ErrOIDCNonceMismatch) {
		t.Fatalf("expected ErrOIDCNonceMismatch, got %v", err)
	}
}

func TestGeneratePKCEEntropyAndChallenge(t *testing.T) {
	v1, c1, err := GeneratePKCE()
	if err != nil {
		t.Fatalf("GeneratePKCE: %v", err)
	}
	v2, _, err := GeneratePKCE()
	if err != nil {
		t.Fatalf("GeneratePKCE 2: %v", err)
	}
	if v1 == v2 || len(v1) < 43 {
		t.Fatalf("expected unique >=43-char verifier, got len=%d", len(v1))
	}
	sum := sha256.Sum256([]byte(v1))
	want := base64.RawURLEncoding.EncodeToString(sum[:])
	if c1 != want || strings.ContainsAny(c1, "+/=") {
		t.Fatalf("invalid S256 challenge: got %q, want %q", c1, want)
	}
}
