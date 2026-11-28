package auth

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const (
	pkceMaxReplayEntries = 4096
	pkceStateTTL         = 10 * time.Minute
	pkceHandoffTTL       = 60 * time.Second
	pkceDiscoveryTTL     = 15 * time.Minute
	pkceSessionTTL       = 8 * time.Hour
	pkceMaxTokenBody     = 256 << 10 // 256 KiB
)

var (
	ErrOIDCNotConfigured = errors.New("corporate OIDC provider is not configured")
	ErrInvalidPKCEState  = errors.New("invalid, expired, or mismatched OIDC state")
	ErrInvalidHandoff    = errors.New("invalid or expired OIDC handoff code")
	ErrInvalidReturnTo   = errors.New("return_to must be a safe relative path")
	ErrOIDCNonceMismatch = errors.New("oidc id_token nonce mismatch")
)

type oidcDiscoveryDoc struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
	fetchedAt             time.Time
}

type pkcePendingFlow struct {
	State          string    `json:"s"`
	CodeVerifier   string    `json:"v"`
	Nonce          string    `json:"n"`
	ProviderName   string    `json:"p"`
	ProviderIssuer string    `json:"i"`
	RedirectURI    string    `json:"r"`
	ReturnTo       string    `json:"t"`
	ExpiresAt      time.Time `json:"e"`
}

// PKCESession holds a Hub session JWT and authenticated principal minted after OIDC PKCE login.
type PKCESession struct {
	Token     string     `json:"token"`
	ExpiresAt time.Time  `json:"expires_at"`
	Principal *Principal `json:"principal"`
}

type pkceHandoffPayload struct {
	JTI       string      `json:"j"`
	Session   PKCESession `json:"s"`
	ExpiresAt time.Time   `json:"e"`
}

type pkceManager struct {
	mu           sync.Mutex
	usedStates   map[string]time.Time
	usedHandoffs map[string]time.Time
	discoMu      sync.RWMutex
	discovery    map[string]oidcDiscoveryDoc
}

func newPKCEManager() *pkceManager {
	return &pkceManager{
		usedStates:   make(map[string]time.Time),
		usedHandoffs: make(map[string]time.Time),
		discovery:    make(map[string]oidcDiscoveryDoc),
	}
}

func (a *Authenticator) derivePKCEKey(purpose string) ([]byte, error) {
	if a == nil || len(a.cfg.SigningSecret) == 0 {
		return nil, errors.New("signing secret is required for OIDC PKCE")
	}
	h := sha256.New()
	_, _ = h.Write([]byte("opencube:oidc:" + purpose + ":v1:"))
	_, _ = h.Write(a.cfg.SigningSecret)
	return h.Sum(nil), nil
}

func (a *Authenticator) sealPKCEPayload(purpose string, v any) (string, error) {
	key, err := a.derivePKCEKey(purpose)
	if err != nil {
		return "", err
	}
	plain, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := gcm.Seal(nonce, nonce, plain, []byte(purpose))
	return base64.RawURLEncoding.EncodeToString(sealed), nil
}

func (a *Authenticator) openPKCEPayload(purpose, token string, out any) error {
	key, err := a.derivePKCEKey(purpose)
	if err != nil {
		return err
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(token))
	if err != nil {
		return errors.New("malformed sealed payload")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	ns := gcm.NonceSize()
	if len(raw) < ns+gcm.Overhead() {
		return errors.New("truncated sealed payload")
	}
	plain, err := gcm.Open(nil, raw[:ns], raw[ns:], []byte(purpose))
	if err != nil {
		return errors.New("sealed payload authentication failed")
	}
	return json.Unmarshal(plain, out)
}

func markReplayConsumed(cache map[string]time.Time, key string, exp, now time.Time) bool {
	for k, v := range cache {
		if now.After(v) {
			delete(cache, k)
		}
	}
	if _, seen := cache[key]; seen {
		return false
	}
	if len(cache) >= pkceMaxReplayEntries {
		// Evict earliest-expiring entry to keep memory strictly bounded.
		var oldestKey string
		var oldestExp time.Time
		for k, v := range cache {
			if oldestKey == "" || v.Before(oldestExp) {
				oldestKey = k
				oldestExp = v
			}
		}
		if oldestKey != "" {
			delete(cache, oldestKey)
		}
	}
	cache[key] = exp
	return true
}

// GeneratePKCE creates a cryptographically random RFC 7636 verifier (32 random bytes -> base64url)
// and its S256 code challenge.
func GeneratePKCE() (verifier, challengeS256 string, err error) {
	verifier, err = randomBase64URL(32)
	if err != nil {
		return "", "", err
	}
	sum := sha256.Sum256([]byte(verifier))
	challengeS256 = base64.RawURLEncoding.EncodeToString(sum[:])
	return verifier, challengeS256, nil
}

func randomBase64URL(nBytes int) (string, error) {
	buf := make([]byte, nBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("crypto/rand failed: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// ValidateReturnTo enforces a strict same-origin relative path, blocking open redirects
// such as "https://evil.com", "//evil.com", "/\\evil.com", fragments ('#'), or header injection newlines.
func ValidateReturnTo(raw string) (string, error) {
	p := strings.TrimSpace(raw)
	if p == "" {
		return "/", nil
	}
	if !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") {
		return "", ErrInvalidReturnTo
	}
	if strings.ContainsAny(p, "#\\\r\n\x00") {
		return "", ErrInvalidReturnTo
	}
	for _, r := range p {
		if r < 0x20 || r == 0x7f {
			return "", ErrInvalidReturnTo
		}
	}
	u, err := url.Parse(p)
	if err != nil || u.Scheme != "" || u.Host != "" || u.User != nil || u.Fragment != "" {
		return "", ErrInvalidReturnTo
	}
	return p, nil
}

// SanitizeReturnTo returns raw if it passes ValidateReturnTo, otherwise falls back safely to "/".
func SanitizeReturnTo(raw string) string {
	clean, err := ValidateReturnTo(raw)
	if err != nil {
		return "/"
	}
	return clean
}

func (a *Authenticator) resolveOIDCProviderForLogin(nameOrIssuer string) (OIDCProviderConfig, error) {
	if a == nil || len(a.oidcOrder) == 0 {
		return OIDCProviderConfig{}, ErrOIDCNotConfigured
	}
	key := strings.TrimSpace(nameOrIssuer)
	if key == "" {
		return a.oidcOrder[0], nil
	}
	normKey := normalizeIssuerURL(key)
	for _, p := range a.oidcOrder {
		if strings.EqualFold(p.Name, key) || p.IssuerURL == normKey {
			return p, nil
		}
	}
	return OIDCProviderConfig{}, fmt.Errorf("unknown OIDC provider %q", key)
}

func (a *Authenticator) discoverOIDC(ctx context.Context, prov OIDCProviderConfig) (oidcDiscoveryDoc, error) {
	now := time.Now()
	a.pkce.discoMu.RLock()
	if cached, ok := a.pkce.discovery[prov.IssuerURL]; ok && now.Sub(cached.fetchedAt) < pkceDiscoveryTTL {
		a.pkce.discoMu.RUnlock()
		return cached, nil
	}
	a.pkce.discoMu.RUnlock()

	discoURL := strings.TrimRight(prov.IssuerURL, "/") + "/.well-known/openid-configuration"
	if err := validateOIDCEndpointURL(discoURL); err != nil {
		return oidcDiscoveryDoc{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, discoURL, nil)
	if err != nil {
		return oidcDiscoveryDoc{}, err
	}
	resp, err := a.client.Do(req)
	if err != nil {
		return oidcDiscoveryDoc{}, fmt.Errorf("fetch oidc discovery: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return oidcDiscoveryDoc{}, fmt.Errorf("oidc discovery status %d", resp.StatusCode)
	}

	var doc oidcDiscoveryDoc
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxOIDCResponseBody)).Decode(&doc); err != nil {
		return oidcDiscoveryDoc{}, fmt.Errorf("decode oidc discovery: %w", err)
	}
	if normalizeIssuerURL(doc.Issuer) != prov.IssuerURL {
		return oidcDiscoveryDoc{}, fmt.Errorf("oidc discovery issuer mismatch: got %q, expected %q", doc.Issuer, prov.IssuerURL)
	}
	if strings.TrimSpace(doc.AuthorizationEndpoint) == "" || strings.TrimSpace(doc.TokenEndpoint) == "" {
		return oidcDiscoveryDoc{}, errors.New("oidc discovery missing authorization_endpoint or token_endpoint")
	}
	if err := validateOIDCEndpointURL(doc.AuthorizationEndpoint); err != nil {
		return oidcDiscoveryDoc{}, fmt.Errorf("invalid authorization_endpoint: %w", err)
	}
	if err := validateOIDCEndpointURL(doc.TokenEndpoint); err != nil {
		return oidcDiscoveryDoc{}, fmt.Errorf("invalid token_endpoint: %w", err)
	}
	if strings.TrimSpace(doc.JWKSURI) != "" {
		if err := validateOIDCEndpointURL(doc.JWKSURI); err != nil {
			return oidcDiscoveryDoc{}, fmt.Errorf("invalid jwks_uri: %w", err)
		}
	}
	doc.fetchedAt = time.Now()

	a.pkce.discoMu.Lock()
	a.pkce.discovery[prov.IssuerURL] = doc
	a.pkce.discoMu.Unlock()
	return doc, nil
}

// StartOIDCLogin initiates an OIDC Authorization Code + PKCE (S256) flow, returning the
// IdP authorization redirect URL, CSRF state, and AES-256-GCM sealed HttpOnly cookie token.
// Because pending flow state is authenticated and encrypted in the browser cookie using the
// shared SigningSecret, login->callback works seamlessly across HA Hub replicas with zero
// server-side memory allocation (immune to unauthenticated flow-flood DoS).
func (a *Authenticator) StartOIDCLogin(ctx context.Context, providerNameOrIssuer, redirectURI, returnTo string) (authURL, state, cookieToken string, err error) {
	prov, err := a.resolveOIDCProviderForLogin(providerNameOrIssuer)
	if err != nil {
		return "", "", "", err
	}
	doc, err := a.discoverOIDC(ctx, prov)
	if err != nil {
		return "", "", "", err
	}

	verifier, challenge, err := GeneratePKCE()
	if err != nil {
		return "", "", "", err
	}
	state, err = randomBase64URL(32)
	if err != nil {
		return "", "", "", err
	}
	nonce, err := randomBase64URL(24)
	if err != nil {
		return "", "", "", err
	}

	safeReturnTo := SanitizeReturnTo(returnTo)
	now := time.Now().UTC()
	flow := pkcePendingFlow{
		State:          state,
		CodeVerifier:   verifier,
		Nonce:          nonce,
		ProviderName:   prov.Name,
		ProviderIssuer: prov.IssuerURL,
		RedirectURI:    strings.TrimSpace(redirectURI),
		ReturnTo:       safeReturnTo,
		ExpiresAt:      now.Add(pkceStateTTL),
	}
	cookieToken, err = a.sealPKCEPayload("pkce-flow", flow)
	if err != nil {
		return "", "", "", fmt.Errorf("seal oidc state cookie: %w", err)
	}

	u, err := url.Parse(doc.AuthorizationEndpoint)
	if err != nil {
		return "", "", "", fmt.Errorf("parse authorization_endpoint: %w", err)
	}
	q := u.Query()
	q.Set("response_type", "code")
	q.Set("client_id", prov.ClientID)
	q.Set("redirect_uri", flow.RedirectURI)
	q.Set("scope", "openid profile email")
	q.Set("state", state)
	q.Set("nonce", nonce)
	q.Set("code_challenge", challenge)
	q.Set("code_challenge_method", "S256")
	u.RawQuery = q.Encode()

	return u.String(), state, cookieToken, nil
}

// ConsumePKCEState decrypts and authenticates the sealed HttpOnly CSRF cookie, validates
// expiration and state binding, and rejects replayed states within their TTL.
func (a *Authenticator) ConsumePKCEState(state, cookieToken string) (pkcePendingFlow, error) {
	state = strings.TrimSpace(state)
	cookieToken = strings.TrimSpace(cookieToken)
	if state == "" || cookieToken == "" {
		return pkcePendingFlow{}, ErrInvalidPKCEState
	}
	var flow pkcePendingFlow
	if err := a.openPKCEPayload("pkce-flow", cookieToken, &flow); err != nil {
		return pkcePendingFlow{}, ErrInvalidPKCEState
	}
	now := time.Now().UTC()
	if flow.State == "" || now.After(flow.ExpiresAt) {
		return pkcePendingFlow{}, ErrInvalidPKCEState
	}
	if subtle.ConstantTimeCompare([]byte(flow.State), []byte(state)) != 1 {
		return pkcePendingFlow{}, ErrInvalidPKCEState
	}

	a.pkce.mu.Lock()
	ok := markReplayConsumed(a.pkce.usedStates, state, flow.ExpiresAt, now)
	a.pkce.mu.Unlock()
	if !ok {
		return pkcePendingFlow{}, ErrInvalidPKCEState
	}
	return flow, nil
}

// CompleteOIDCCallback validates CSRF state + cookie, exchanges the authorization code with
// the PKCE verifier at the IdP token endpoint, verifies the ID token signature + nonce + claims,
// mints a Hub oidc-pkce session JWT, and stores it under a single-use 60s handoff code.
func (a *Authenticator) CompleteOIDCCallback(ctx context.Context, state, cookieToken, code string) (handoffCode, returnTo string, principal *Principal, err error) {
	flow, err := a.ConsumePKCEState(state, cookieToken)
	if err != nil {
		return "", "", nil, err
	}
	code = strings.TrimSpace(code)
	if code == "" {
		return "", "", nil, errors.New("missing authorization code")
	}

	prov, ok := a.oidcProviders[flow.ProviderIssuer]
	if !ok {
		return "", "", nil, ErrOIDCNotConfigured
	}
	doc, err := a.discoverOIDC(ctx, prov)
	if err != nil {
		return "", "", nil, err
	}

	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", flow.RedirectURI)
	form.Set("client_id", prov.ClientID)
	form.Set("code_verifier", flow.CodeVerifier)
	if prov.ClientSecret != "" {
		form.Set("client_secret", prov.ClientSecret)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, doc.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return "", "", nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Cache-Control", "no-store")

	resp, err := a.client.Do(req)
	if err != nil {
		return "", "", nil, fmt.Errorf("oidc token exchange failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, pkceMaxTokenBody))
		return "", "", nil, fmt.Errorf("oidc token endpoint returned HTTP %d", resp.StatusCode)
	}

	var tokenResp struct {
		IDToken string `json:"id_token"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, pkceMaxTokenBody)).Decode(&tokenResp); err != nil {
		return "", "", nil, errors.New("invalid oidc token response payload")
	}
	rawIDToken := strings.TrimSpace(tokenResp.IDToken)
	if rawIDToken == "" {
		return "", "", nil, errors.New("oidc token response missing id_token")
	}

	principal, err = a.verifyOIDCIDTokenWithNonce(ctx, prov, rawIDToken, flow.Nonce)
	if err != nil {
		return "", "", nil, err
	}

	sessionToken, expiresAt, err := a.IssueOIDCPKCESessionToken(principal, pkceSessionTTL)
	if err != nil {
		return "", "", nil, err
	}
	jti, err := randomBase64URL(24)
	if err != nil {
		return "", "", nil, err
	}

	now := time.Now().UTC()
	payload := pkceHandoffPayload{
		JTI: jti,
		Session: PKCESession{
			Token:     sessionToken,
			ExpiresAt: expiresAt,
			Principal: principal,
		},
		ExpiresAt: now.Add(pkceHandoffTTL),
	}
	handoffCode, err = a.sealPKCEPayload("pkce-handoff", payload)
	if err != nil {
		return "", "", nil, fmt.Errorf("seal oidc handoff token: %w", err)
	}

	return handoffCode, flow.ReturnTo, principal, nil
}

func (a *Authenticator) verifyOIDCIDTokenWithNonce(ctx context.Context, prov OIDCProviderConfig, rawIDToken, expectedNonce string) (*Principal, error) {
	var unverified jwt.RegisteredClaims
	parser := jwt.NewParser()
	tokHeader, _, err := parser.ParseUnverified(rawIDToken, &unverified)
	if err != nil {
		return nil, fmt.Errorf("malformed oidc id_token: %w", err)
	}
	if normalizeIssuerURL(unverified.Issuer) != prov.IssuerURL {
		return nil, fmt.Errorf("oidc id_token issuer mismatch: got %q, expected %q", unverified.Issuer, prov.IssuerURL)
	}

	kid, _ := tokHeader.Header["kid"].(string)
	pubKey, err := a.lookupOIDCPublicKey(ctx, prov, kid)
	if err != nil {
		return nil, err
	}

	mapClaims := jwt.MapClaims{}
	parsed, err := jwt.ParseWithClaims(rawIDToken, mapClaims, func(t *jwt.Token) (any, error) {
		if err := verifyAsymmetricMethodMatchesKey(t, pubKey); err != nil {
			return nil, err
		}
		return pubKey, nil
	},
		jwt.WithValidMethods([]string{jwt.SigningMethodRS256.Alg(), jwt.SigningMethodES256.Alg()}),
		jwt.WithExpirationRequired(),
		jwt.WithIssuer(unverified.Issuer),
		jwt.WithAudience(prov.ClientID),
	)
	if err != nil || !parsed.Valid {
		return nil, fmt.Errorf("oidc id_token verification failed: %w", err)
	}

	gotNonce, _ := mapClaims["nonce"].(string)
	if expectedNonce == "" || gotNonce == "" || subtle.ConstantTimeCompare([]byte(gotNonce), []byte(expectedNonce)) != 1 {
		return nil, ErrOIDCNonceMismatch
	}

	sub, _ := mapClaims["sub"].(string)
	email, _ := mapClaims["email"].(string)
	name, _ := mapClaims["name"].(string)
	emailVerified, hasEmailVerified := mapClaims["email_verified"].(bool)
	role := resolveOIDCRole(mapClaims, prov)
	tenantID, err := resolveOIDCTenant(mapClaims, prov)
	if err != nil {
		return nil, err
	}

	actor := strings.TrimSpace(sub)
	if emailVerified && strings.TrimSpace(email) != "" {
		actor = strings.TrimSpace(email)
	} else if actor == "" && (!hasEmailVerified || emailVerified) {
		actor = strings.TrimSpace(email)
	}
	if actor == "" {
		return nil, errors.New("oidc id_token missing usable subject or verified email claim")
	}
	verifiedEmail := email
	if hasEmailVerified && !emailVerified {
		verifiedEmail = ""
	}
	return &Principal{
		ActorID:    actor,
		Email:      verifiedEmail,
		Name:       name,
		Role:       role,
		TenantID:   tenantID,
		Issuer:     unverified.Issuer,
		AuthMethod: "oidc-pkce",
	}, nil
}

// ExchangePKCEHandoff decrypts and consumes a single-use 60s handoff token and returns the session JWT.
func (a *Authenticator) ExchangePKCEHandoff(handoffCode string) (*PKCESession, error) {
	code := strings.TrimSpace(handoffCode)
	if code == "" {
		return nil, ErrInvalidHandoff
	}
	var payload pkceHandoffPayload
	if err := a.openPKCEPayload("pkce-handoff", code, &payload); err != nil {
		return nil, ErrInvalidHandoff
	}
	now := time.Now().UTC()
	if payload.JTI == "" || now.After(payload.ExpiresAt) {
		return nil, ErrInvalidHandoff
	}

	a.pkce.mu.Lock()
	ok := markReplayConsumed(a.pkce.usedHandoffs, payload.JTI, payload.ExpiresAt, now)
	a.pkce.mu.Unlock()
	if !ok {
		return nil, ErrInvalidHandoff
	}
	sess := payload.Session
	return &sess, nil
}
