package auth

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestScopedAgentAndBYOOIDCVerification(t *testing.T) {
	ctx := context.Background()

	// Spin up a mock corporate OIDC IdP with discovery + JWKS.
	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa key: %v", err)
	}
	var jwksHits atomic.Int32
	var srvURL string
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer":   srvURL,
				"jwks_uri": srvURL + "/keys",
			})
		case "/keys":
			jwksHits.Add(1)
			eBytes := big.NewInt(int64(privKey.PublicKey.E)).Bytes()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"keys": []map[string]any{{
					"kid": "corp-key-1",
					"kty": "RSA",
					"n":   base64.RawURLEncoding.EncodeToString(privKey.PublicKey.N.Bytes()),
					"e":   base64.RawURLEncoding.EncodeToString(eBytes),
				}},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer idp.Close()
	srvURL = idp.URL

	// Require OIDCClientID when OIDCIssuerURL is set
	if _, err := NewAuthenticator(Config{
		SigningSecret: []byte("super-secret-hub-signing-key-32b!"),
		OIDCIssuerURL: idp.URL,
	}); err == nil {
		t.Fatalf("expected error when OIDCClientID is missing for configured OIDCIssuerURL")
	}

	authn, err := NewAuthenticator(Config{
		SigningSecret: []byte("super-secret-hub-signing-key-32b!"),
		EnableDevOIDC: true,
		OIDCIssuerURL: idp.URL,
		OIDCClientID:  "opencube-enterprise",
		JWKSCooldown:  5 * time.Second,
		HTTPClient:    idp.Client(),
	})
	if err != nil {
		t.Fatalf("NewAuthenticator: %v", err)
	}

	// 1. Verify BYO Corporate OIDC RS256 token with explicit admin role
	now := time.Now().UTC()
	oidcTok := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"iss":   idp.URL,
		"sub":   "user-99",
		"aud":   "opencube-enterprise",
		"email": "sre@corp.example",
		"name":  "Dana SRE",
		"role":  "admin",
		"iat":   now.Unix(),
		"exp":   now.Add(time.Hour).Unix(),
	})
	oidcTok.Header["kid"] = "corp-key-1"
	signedOIDC, err := oidcTok.SignedString(privKey)
	if err != nil {
		t.Fatalf("sign oidc: %v", err)
	}

	p, err := authn.VerifyBearerToken(ctx, signedOIDC)
	if err != nil {
		t.Fatalf("VerifyBearerToken OIDC: %v", err)
	}
	if p.Email != "sre@corp.example" || p.Role != RoleAdmin {
		t.Fatalf("unexpected OIDC principal: %+v", p)
	}

	// 2. Unmapped corporate OIDC user (missing/invalid role claim) MUST default to RoleViewer
	unmappedTok := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"iss":   idp.URL,
		"sub":   "user-100",
		"aud":   "opencube-enterprise",
		"email": "newbie@corp.example",
		"iat":   now.Unix(),
		"exp":   now.Add(time.Hour).Unix(),
	})
	unmappedTok.Header["kid"] = "corp-key-1"
	signedUnmapped, err := unmappedTok.SignedString(privKey)
	if err != nil {
		t.Fatalf("sign unmapped oidc: %v", err)
	}
	up, err := authn.VerifyBearerToken(ctx, signedUnmapped)
	if err != nil {
		t.Fatalf("VerifyBearerToken unmapped OIDC: %v", err)
	}
	if up.Role != RoleViewer {
		t.Fatalf("expected unmapped OIDC user to default to RoleViewer, got %q", up.Role)
	}

	// 3. Unknown kid triggers cooldown and does NOT hammer JWKS endpoint
	beforeHits := jwksHits.Load()
	badKidTok := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"iss": idp.URL,
		"sub": "attacker",
		"aud": "opencube-enterprise",
		"exp": now.Add(time.Hour).Unix(),
	})
	badKidTok.Header["kid"] = "nonexistent-kid"
	signedBadKid, _ := badKidTok.SignedString(privKey)
	for i := 0; i < 5; i++ {
		if _, err := authn.VerifyBearerToken(ctx, signedBadKid); err == nil {
			t.Fatalf("expected unknown kid to fail")
		}
	}
	if jwksHits.Load() != beforeHits {
		t.Fatalf("expected JWKS cooldown to prevent repeated fetches, got %d -> %d", beforeHits, jwksHits.Load())
	}

	// 4. Verify scoped cluster agent token cannot act on another cluster
	agentTok, err := authn.IssueClusterAgentToken("cls-alpha", time.Hour)
	if err != nil {
		t.Fatalf("IssueClusterAgentToken: %v", err)
	}
	agentPrincipal, err := authn.VerifyBearerToken(ctx, agentTok)
	if err != nil {
		t.Fatalf("VerifyBearerToken agent: %v", err)
	}
	if err := VerifyClusterScope(agentPrincipal, "cls-alpha"); err != nil {
		t.Fatalf("expected cls-alpha allowed: %v", err)
	}
	if err := VerifyClusterScope(agentPrincipal, "cls-beta"); err == nil {
		t.Fatalf("expected cross-cluster agent action on cls-beta to be rejected")
	}
}

func TestOIDCRejectsWeakRSAKeyAndInsecureRemoteJWKS(t *testing.T) {
	ctx := context.Background()

	// Reject non-loopback http JWKS URI
	if err := validateOIDCEndpointURL("http://idp.example.com/keys"); err == nil {
		t.Fatalf("expected non-loopback http JWKS URI to be rejected")
	}
	if err := validateOIDCEndpointURL("https://idp.example.com/keys"); err != nil {
		t.Fatalf("expected https JWKS URI to be allowed: %v", err)
	}

	// Weak 1024-bit RSA key must be ignored/rejected
	weakKey, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatalf("weak rsa key: %v", err)
	}
	var srvURL string
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]any{"issuer": srvURL, "jwks_uri": srvURL + "/keys"})
		case "/keys":
			eBytes := big.NewInt(int64(weakKey.PublicKey.E)).Bytes()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"keys": []map[string]any{{
					"kid": "weak-key",
					"kty": "RSA",
					"n":   base64.RawURLEncoding.EncodeToString(weakKey.PublicKey.N.Bytes()),
					"e":   base64.RawURLEncoding.EncodeToString(eBytes),
				}},
			})
		}
	}))
	defer idp.Close()
	srvURL = idp.URL

	authn, err := NewAuthenticator(Config{
		SigningSecret: []byte("super-secret-hub-signing-key-32b!"),
		OIDCIssuerURL: idp.URL,
		OIDCClientID:  "opencube-hub",
		HTTPClient:    idp.Client(),
	})
	if err != nil {
		t.Fatalf("NewAuthenticator: %v", err)
	}

	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"iss": idp.URL,
		"sub": "u1",
		"aud": "opencube-hub",
		"exp": time.Now().Add(time.Hour).Unix(),
	})
	tok.Header["kid"] = "weak-key"
	signed, _ := tok.SignedString(weakKey)
	if _, err := authn.VerifyBearerToken(ctx, signed); err == nil {
		t.Fatalf("expected 1024-bit RSA key to be rejected")
	}
}
