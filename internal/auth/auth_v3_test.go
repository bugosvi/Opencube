package auth

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func buildRSAJWK(kid string, pub *rsa.PublicKey) map[string]any {
	return map[string]any{
		"kty": "RSA",
		"alg": "RS256",
		"use": "sig",
		"kid": kid,
		"n":   base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
		"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
	}
}

func buildECJWK(kid string, pub *ecdsa.PublicKey) map[string]any {
	byteLen := (pub.Curve.Params().BitSize + 7) / 8
	xBytes := pub.X.FillBytes(make([]byte, byteLen))
	yBytes := pub.Y.FillBytes(make([]byte, byteLen))
	return map[string]any{
		"kty": "EC",
		"crv": "P-256",
		"alg": "ES256",
		"use": "sig",
		"kid": kid,
		"x":   base64.RawURLEncoding.EncodeToString(xBytes),
		"y":   base64.RawURLEncoding.EncodeToString(yBytes),
	}
}

func TestSPIFFEWorkloadIdentityVerificationAndClusterScope(t *testing.T) {
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ec key: %v", err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}

	jwksSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []any{
				buildECJWK("spire-ec-1", &ecKey.PublicKey),
				buildRSAJWK("spire-rsa-1", &rsaKey.PublicKey),
			},
		})
	}))
	defer jwksSrv.Close()

	authn, err := NewAuthenticator(Config{
		SigningSecret:     []byte("0123456789abcdef0123456789abcdef"),
		EnableDevOIDC:     true,
		SPIFFETrustDomain: "opencube.enterprise",
		SPIFFEJWKSURL:     jwksSrv.URL + "/keys",
	})
	if err != nil {
		t.Fatalf("NewAuthenticator: %v", err)
	}

	signSVID := func(sub string, aud []string, exp time.Time, kid string, method jwt.SigningMethod, priv any) string {
		tok := jwt.NewWithClaims(method, jwt.MapClaims{
			"sub": sub,
			"aud": aud,
			"iat": time.Now().Add(-10 * time.Second).Unix(),
			"exp": exp.Unix(),
		})
		tok.Header["kid"] = kid
		s, err := tok.SignedString(priv)
		if err != nil {
			t.Fatalf("sign SVID: %v", err)
		}
		return s
	}

	validES256 := signSVID(
		"spiffe://opencube.enterprise/ns/opencube-system/sa/opencube-agent/cluster/cls-prod-01",
		[]string{"opencube-hub"},
		time.Now().Add(5*time.Minute),
		"spire-ec-1",
		jwt.SigningMethodES256,
		ecKey,
	)

	princ, err := authn.VerifyBearerToken(context.Background(), validES256)
	if err != nil {
		t.Fatalf("expected valid ES256 SPIFFE SVID to verify, got %v", err)
	}
	if princ.Role != RoleAgent || princ.ClusterID != "cls-prod-01" || princ.AuthMethod != "spiffe" {
		t.Fatalf("unexpected SPIFFE principal: %+v", princ)
	}
	if err := VerifyClusterScope(princ, "cls-prod-01"); err != nil {
		t.Fatalf("expected cluster scope cls-prod-01 allowed: %v", err)
	}
	if err := VerifyClusterScope(princ, "cls-prod-02"); err == nil {
		t.Fatalf("expected SPIFFE agent scoped to cls-prod-01 to be blocked from cls-prod-02")
	}

	validRS256 := signSVID(
		"spiffe://opencube.enterprise/ns/opencube-system/sa/opencube-agent/cluster/cls-airgap-02",
		[]string{"opencube-hub"},
		time.Now().Add(5*time.Minute),
		"spire-rsa-1",
		jwt.SigningMethodRS256,
		rsaKey,
	)
	princRSA, err := authn.VerifyBearerToken(context.Background(), validRS256)
	if err != nil || princRSA.ClusterID != "cls-airgap-02" {
		t.Fatalf("expected valid RS256 SPIFFE SVID to verify, got %+v, err=%v", princRSA, err)
	}

	invalidCases := []struct {
		name string
		sub  string
		aud  []string
		exp  time.Time
	}{
		{
			name: "wrong trust domain",
			sub:  "spiffe://rogue.domain/ns/opencube-system/sa/opencube-agent/cluster/cls-prod-01",
			aud:  []string{"opencube-hub"},
			exp:  time.Now().Add(5 * time.Minute),
		},
		{
			name: "wrong namespace",
			sub:  "spiffe://opencube.enterprise/ns/default/sa/opencube-agent/cluster/cls-prod-01",
			aud:  []string{"opencube-hub"},
			exp:  time.Now().Add(5 * time.Minute),
		},
		{
			name: "wrong service account (sidecar cannot impersonate cluster agent)",
			sub:  "spiffe://opencube.enterprise/ns/opencube-system/sa/opencube-sidecar/cluster/cls-prod-01",
			aud:  []string{"opencube-hub"},
			exp:  time.Now().Add(5 * time.Minute),
		},
		{
			name: "missing cluster segment",
			sub:  "spiffe://opencube.enterprise/ns/opencube-system/sa/opencube-agent",
			aud:  []string{"opencube-hub"},
			exp:  time.Now().Add(5 * time.Minute),
		},
		{
			name: "wrong audience",
			sub:  "spiffe://opencube.enterprise/ns/opencube-system/sa/opencube-agent/cluster/cls-prod-01",
			aud:  []string{"other-service"},
			exp:  time.Now().Add(5 * time.Minute),
		},
		{
			name: "expired SVID",
			sub:  "spiffe://opencube.enterprise/ns/opencube-system/sa/opencube-agent/cluster/cls-prod-01",
			aud:  []string{"opencube-hub"},
			exp:  time.Now().Add(-2 * time.Minute),
		},
	}

	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			badTok := signSVID(tc.sub, tc.aud, tc.exp, "spire-ec-1", jwt.SigningMethodES256, ecKey)
			if _, err := authn.VerifyBearerToken(context.Background(), badTok); err == nil {
				t.Fatalf("expected %s to be rejected", tc.name)
			}
		})
	}

	// Verify static SPIFFESigningKeys work completely offline with zero network calls.
	offlineAuth, err := NewAuthenticator(Config{
		SigningSecret:     []byte("0123456789abcdef0123456789abcdef"),
		SPIFFETrustDomain: "opencube.enterprise",
		SPIFFESigningKeys: map[string]crypto.PublicKey{
			"spire-ec-1": &ecKey.PublicKey,
		},
	})
	if err != nil {
		t.Fatalf("offline NewAuthenticator: %v", err)
	}
	if p, err := offlineAuth.VerifyBearerToken(context.Background(), validES256); err != nil || p.ClusterID != "cls-prod-01" {
		t.Fatalf("offline SPIFFE verification failed: %+v, err=%v", p, err)
	}
}

func TestMultiIDPOIDCGroupToRoleAndTenantMapping(t *testing.T) {
	oktaRSA, _ := rsa.GenerateKey(rand.Reader, 2048)
	entraEC, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	var oktaURL, entraURL string
	oktaSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]any{"issuer": oktaURL, "jwks_uri": oktaURL + "/jwks"})
		case "/jwks":
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{buildRSAJWK("okta-k1", &oktaRSA.PublicKey)}})
		}
	}))
	defer oktaSrv.Close()
	oktaURL = oktaSrv.URL

	entraSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]any{"issuer": entraURL, "jwks_uri": entraURL + "/jwks"})
		case "/jwks":
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{buildECJWK("entra-k1", &entraEC.PublicKey)}})
		}
	}))
	defer entraSrv.Close()
	entraURL = entraSrv.URL

	authn, err := NewAuthenticator(Config{
		SigningSecret: []byte("0123456789abcdef0123456789abcdef"),
		OIDCProviders: []OIDCProviderConfig{
			{
				Name:           "okta-corp",
				IssuerURL:      oktaURL,
				ClientID:       "opencube-okta",
				GroupsClaim:    "groups",
				AdminGroups:    []string{"platform-admins"},
				OperatorGroups: []string{"sre-oncall"},
				TenantClaim:    "org_unit",
			},
			{
				Name:           "entra-workforce",
				IssuerURL:      entraURL,
				ClientID:       "opencube-entra",
				GroupsClaim:    "wids",
				AdminGroups:    []string{"grp-global-admin"},
				OperatorGroups: []string{"grp-payments-ops"},
				TenantClaim:    "tid_slug",
			},
		},
	})
	if err != nil {
		t.Fatalf("NewAuthenticator multi-IdP: %v", err)
	}

	// 1. Okta Admin token
	oktaTok := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"iss":      oktaURL,
		"sub":      "u-okta-1",
		"email":    "alice@corp.example",
		"aud":      "opencube-okta",
		"groups":   []string{"platform-admins", "employees"},
		"org_unit": "platform",
		"exp":      time.Now().Add(10 * time.Minute).Unix(),
	})
	oktaTok.Header["kid"] = "okta-k1"
	oktaSigned, _ := oktaTok.SignedString(oktaRSA)

	pOkta, err := authn.VerifyBearerToken(context.Background(), oktaSigned)
	if err != nil {
		t.Fatalf("verify Okta token: %v", err)
	}
	if pOkta.Role != RoleAdmin || pOkta.TenantID != "platform" || pOkta.AuthMethod != "oidc" {
		t.Fatalf("unexpected Okta principal: %+v", pOkta)
	}

	// 2. Entra ES256 Operator token scoped to payments tenant
	entraTok := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{
		"iss":      entraURL,
		"sub":      "u-entra-2",
		"email":    "bob@payments.example",
		"aud":      "opencube-entra",
		"wids":     []string{"grp-payments-ops"},
		"tid_slug": "payments",
		"exp":      time.Now().Add(10 * time.Minute).Unix(),
	})
	entraTok.Header["kid"] = "entra-k1"
	entraSigned, _ := entraTok.SignedString(entraEC)

	pEntra, err := authn.VerifyBearerToken(context.Background(), entraSigned)
	if err != nil {
		t.Fatalf("verify Entra token: %v", err)
	}
	if pEntra.Role != RoleOperator || pEntra.TenantID != "payments" {
		t.Fatalf("unexpected Entra principal: %+v", pEntra)
	}

	// 3. Unmapped groups strictly default to least-privilege RoleViewer when configured tenant claim is present;
	// missing explicitly-configured TenantClaim MUST fail closed.
	missingTenantTok := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{
		"iss":   entraURL,
		"sub":   "u-entra-guest",
		"email": "guest@payments.example",
		"aud":   "opencube-entra",
		"wids":  []string{"all-staff"},
		"exp":   time.Now().Add(10 * time.Minute).Unix(),
	})
	missingTenantTok.Header["kid"] = "entra-k1"
	missingTenantSigned, _ := missingTenantTok.SignedString(entraEC)
	if _, err := authn.VerifyBearerToken(context.Background(), missingTenantSigned); err == nil {
		t.Fatalf("expected token missing explicitly configured TenantClaim 'tid_slug' to fail closed")
	}

	unmappedTok := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{
		"iss":      entraURL,
		"sub":      "u-entra-guest",
		"email":    "guest@payments.example",
		"aud":      "opencube-entra",
		"wids":     []string{"all-staff"},
		"tid_slug": "payments",
		"exp":      time.Now().Add(10 * time.Minute).Unix(),
	})
	unmappedTok.Header["kid"] = "entra-k1"
	unmappedSigned, _ := unmappedTok.SignedString(entraEC)

	pGuest, err := authn.VerifyBearerToken(context.Background(), unmappedSigned)
	if err != nil {
		t.Fatalf("verify unmapped token: %v", err)
	}
	if pGuest.Role != RoleViewer || pGuest.TenantID != "payments" {
		t.Fatalf("expected RoleViewer + payments tenant for unmapped OIDC user, got %+v", pGuest)
	}

	// 4. Cross-IdP key confusion rejected (Entra key signing an Okta issuer claim)
	confusedTok := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{
		"iss":      oktaURL,
		"sub":      "attacker",
		"aud":      "opencube-okta",
		"groups":   []string{"platform-admins"},
		"org_unit": "platform",
		"exp":      time.Now().Add(10 * time.Minute).Unix(),
	})
	confusedTok.Header["kid"] = "entra-k1"
	confusedSigned, _ := confusedTok.SignedString(entraEC)
	if _, err := authn.VerifyBearerToken(context.Background(), confusedSigned); err == nil {
		t.Fatalf("expected cross-IdP key confusion token to be rejected")
	}
}

func TestV3AuthSecurityHardeningAndConcurrentJWKSExpiry(t *testing.T) {
	ctx := context.Background()
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ec key: %v", err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}

	var jwksFetches int64
	var idpURL string
	idpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer":   idpURL,
				"jwks_uri": idpURL + "/jwks",
			})
		case "/jwks":
			atomic.AddInt64(&jwksFetches, 1)
			// Simulate realistic slight network latency so concurrent goroutines overlap on refresh
			time.Sleep(15 * time.Millisecond)
			encJWK := buildRSAJWK("enc-only-key", &rsaKey.PublicKey)
			encJWK["use"] = "enc"
			badAlgJWK := buildRSAJWK("rs384-key", &rsaKey.PublicKey)
			badAlgJWK["alg"] = "RS384"
			_ = json.NewEncoder(w).Encode(map[string]any{
				"keys": []any{
					encJWK,
					badAlgJWK,
					buildRSAJWK("idp-rsa-1", &rsaKey.PublicKey),
					buildECJWK("idp-ec-1", &ecKey.PublicKey),
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer idpSrv.Close()
	idpURL = idpSrv.URL

	signingSecret := []byte("0123456789abcdef0123456789abcdef")
	authn, err := NewAuthenticator(Config{
		SigningSecret:     signingSecret,
		SPIFFETrustDomain: "opencube.enterprise",
		SPIFFEJWKSURL:     idpURL + "/jwks",
		JWKSCooldown:      30 * time.Second,
		OIDCProviders: []OIDCProviderConfig{
			{
				Name:           "corp-okta",
				IssuerURL:      idpURL,
				ClientID:       "opencube-corp",
				GroupsClaim:    "groups",
				AdminGroups:    []string{"Platform Admins"},
				OperatorGroups: []string{"SRE Oncall"},
			},
		},
	})
	if err != nil {
		t.Fatalf("NewAuthenticator: %v", err)
	}

	// 1. alg:none rejected for both SPIFFE and OIDC
	noneOIDCTok, err := jwt.NewWithClaims(jwt.SigningMethodNone, jwt.MapClaims{
		"iss": idpURL,
		"sub": "attacker",
		"aud": "opencube-corp",
		"exp": time.Now().Add(5 * time.Minute).Unix(),
	}).SignedString(jwt.UnsafeAllowNoneSignatureType)
	if err != nil {
		t.Fatalf("sign alg:none OIDC: %v", err)
	}
	if _, err := authn.VerifyBearerToken(ctx, noneOIDCTok); err == nil {
		t.Fatalf("expected alg:none OIDC token to be rejected")
	}

	noneSPIFFETok, err := jwt.NewWithClaims(jwt.SigningMethodNone, jwt.MapClaims{
		"sub": "spiffe://opencube.enterprise/ns/opencube-system/sa/opencube-agent/cluster/cls-1",
		"aud": []string{"opencube-hub"},
		"exp": time.Now().Add(5 * time.Minute).Unix(),
	}).SignedString(jwt.UnsafeAllowNoneSignatureType)
	if err != nil {
		t.Fatalf("sign alg:none SPIFFE: %v", err)
	}
	if _, err := authn.VerifyBearerToken(ctx, noneSPIFFETok); err == nil {
		t.Fatalf("expected alg:none SPIFFE token to be rejected")
	}

	// 2. HS256 algorithm confusion rejected on both OIDC and SPIFFE paths
	hsOIDC := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"iss": idpURL,
		"sub": "attacker",
		"aud": "opencube-corp",
		"exp": time.Now().Add(5 * time.Minute).Unix(),
	})
	hsOIDC.Header["kid"] = "idp-rsa-1"
	hsOIDCSigned, _ := hsOIDC.SignedString(signingSecret)
	if _, err := authn.VerifyBearerToken(ctx, hsOIDCSigned); err == nil {
		t.Fatalf("expected HS256 algorithm confusion on OIDC issuer to be rejected")
	}

	hsSPIFFE := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"sub": "spiffe://opencube.enterprise/ns/opencube-system/sa/opencube-agent/cluster/cls-1",
		"aud": []string{"opencube-hub"},
		"exp": time.Now().Add(5 * time.Minute).Unix(),
	})
	hsSPIFFE.Header["kid"] = "idp-ec-1"
	hsSPIFFESigned, _ := hsSPIFFE.SignedString(signingSecret)
	if _, err := authn.VerifyBearerToken(ctx, hsSPIFFESigned); err == nil {
		t.Fatalf("expected HS256 algorithm confusion on SPIFFE SVID to be rejected")
	}

	// 3. Percent-encoded SPIFFE ID rejected
	for _, badSPIFFE := range []string{
		"spiffe://opencube.enterprise/ns/opencube-system/sa/opencube-agent/cluster/cls%2Fevil",
		"spiffe://opencube.enterprise/ns/opencube-system/sa/opencube-agent/cluster/cls-1%20x",
		"spiffe://opencube.enterprise/ns/opencube-system/sa/opencube-agent%2fcluster/cls-1",
	} {
		if _, _, err := ParseAndValidateAgentSPIFFEID(badSPIFFE, "opencube.enterprise"); err == nil {
			t.Fatalf("expected percent-encoded SPIFFE ID %q to be rejected", badSPIFFE)
		}
	}

	// 4. OIDC "role":"admin" claim MUST be ignored when group mappings are configured and RoleClaim is unset
	roleSpoofTok := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"iss":    idpURL,
		"sub":    "user-spoof",
		"email":  "spoof@corp.example",
		"aud":    "opencube-corp",
		"role":   "admin",
		"groups": []string{"unrelated-group"},
		"exp":    time.Now().Add(5 * time.Minute).Unix(),
	})
	roleSpoofTok.Header["kid"] = "idp-rsa-1"
	roleSpoofSigned, _ := roleSpoofTok.SignedString(rsaKey)
	pSpoof, err := authn.VerifyBearerToken(ctx, roleSpoofSigned)
	if err != nil {
		t.Fatalf("verify role-spoof token: %v", err)
	}
	if pSpoof.Role != RoleViewer {
		t.Fatalf("expected unconfigured 'role' claim to be ignored when group mappings exist (want viewer, got %q)", pSpoof.Role)
	}
	if pSpoof.ActorID != "user-spoof" {
		t.Fatalf("expected immutable sub 'user-spoof' as ActorID when email_verified is absent/false, got %q", pSpoof.ActorID)
	}

	// 5. Comma-only splitting preserves spaces in group names like "Platform Admins" and email_verified=true sets ActorID
	spaceGroupTok := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"iss":            idpURL,
		"sub":            "user-admin",
		"email":          "admin@corp.example",
		"email_verified": true,
		"aud":            "opencube-corp",
		"groups":         "Engineering, Platform Admins",
		"exp":            time.Now().Add(5 * time.Minute).Unix(),
	})
	spaceGroupTok.Header["kid"] = "idp-rsa-1"
	spaceGroupSigned, _ := spaceGroupTok.SignedString(rsaKey)
	pAdmin, err := authn.VerifyBearerToken(ctx, spaceGroupSigned)
	if err != nil {
		t.Fatalf("verify space-group token: %v", err)
	}
	if pAdmin.Role != RoleAdmin || pAdmin.ActorID != "admin@corp.example" {
		t.Fatalf("expected RoleAdmin + verified email ActorID, got %+v", pAdmin)
	}

	// 6. JWK filtering: use="enc", mismatched alg="RS384", and empty kid when len(keys) > 1 must be rejected
	for _, tc := range []struct {
		name string
		kid  string
	}{
		{"use=enc key ignored", "enc-only-key"},
		{"alg=RS384 key ignored", "rs384-key"},
		{"empty kid rejected when multiple JWKs exist", ""},
	} {
		tok := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
			"iss": idpURL,
			"sub": "user-jwk",
			"aud": "opencube-corp",
			"exp": time.Now().Add(5 * time.Minute).Unix(),
		})
		if tc.kid != "" {
			tok.Header["kid"] = tc.kid
		}
		signed, _ := tok.SignedString(rsaKey)
		if _, err := authn.VerifyBearerToken(ctx, signed); err == nil {
			t.Fatalf("expected %s to be rejected", tc.name)
		}
	}

	// 7. Concurrent JWKS expiry under -race: NO 401 cooldown blackout and singleflight refresh!
	cache := authn.oidcCaches[normalizeIssuerURL(idpURL)]
	cache.mu.Lock()
	cache.exp = time.Now().Add(-1 * time.Second)
	cache.lastRefresh = time.Now() // even if lastRefresh was recent, expired cache MUST refresh without cooldown blackout!
	cache.mu.Unlock()
	beforeFetches := atomic.LoadInt64(&jwksFetches)

	const workers = 32
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			p, err := authn.VerifyBearerToken(ctx, spaceGroupSigned)
			if err != nil {
				errs <- err
				return
			}
			if p.Role != RoleAdmin {
				errs <- errors.New("unexpected role during concurrent JWKS refresh")
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent JWKS expiry request failed (blackout regression): %v", err)
	}
	afterFetches := atomic.LoadInt64(&jwksFetches)
	if afterFetches-beforeFetches != 1 {
		t.Fatalf("expected singleflight JWKS refresh (1 fetch), got %d fetches", afterFetches-beforeFetches)
	}

	// 8. SSRF hardening on OIDC URLs
	for _, badURL := range []string{
		"https://metadata.google.internal./",
		"https://100.100.100.200/latest",
		"https://[fd00:ec2::254]/latest",
		"https://idp.corp.example/oidc?foo=bar",
		"https://idp.corp.example/oidc#frag",
	} {
		if err := validateOIDCEndpointURL(badURL); err == nil {
			t.Fatalf("expected validateOIDCEndpointURL to reject %q", badURL)
		}
	}

	// 9. Discovery issuer mismatch rejected
	var mismatchURL string
	mismatchSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":   "https://wrong-issuer.example.com",
			"jwks_uri": mismatchURL + "/jwks",
		})
	}))
	defer mismatchSrv.Close()
	mismatchURL = mismatchSrv.URL
	mismatchAuth, err := NewAuthenticator(Config{
		SigningSecret: signingSecret,
		OIDCIssuerURL: mismatchURL,
		OIDCClientID:  "opencube",
	})
	if err != nil {
		t.Fatalf("NewAuthenticator mismatch: %v", err)
	}
	mTok := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"iss": mismatchURL,
		"sub": "u1",
		"aud": "opencube",
		"exp": time.Now().Add(5 * time.Minute).Unix(),
	})
	mTok.Header["kid"] = "k1"
	mSigned, _ := mTok.SignedString(rsaKey)
	if _, err := mismatchAuth.VerifyBearerToken(ctx, mSigned); err == nil {
		t.Fatalf("expected OIDC discovery issuer mismatch to be rejected")
	}
}
