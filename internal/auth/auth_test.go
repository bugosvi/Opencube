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
	var srvURL string
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer":   srvURL,
				"jwks_uri": srvURL + "/keys",
			})
		case "/keys":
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

	authn, err := NewAuthenticator(Config{
		SigningSecret: []byte("super-secret-hub-signing-key-32b!"),
		EnableDevOIDC: true,
		OIDCIssuerURL: idp.URL,
		OIDCClientID:  "opencube-enterprise",
		HTTPClient:    idp.Client(),
	})
	if err != nil {
		t.Fatalf("NewAuthenticator: %v", err)
	}

	// 1. Verify BYO Corporate OIDC RS256 token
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

	// 2. Verify scoped cluster agent token cannot act on another cluster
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
