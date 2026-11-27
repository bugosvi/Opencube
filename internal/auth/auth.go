package auth

import (
	"context"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

type Role string

const (
	RoleAdmin    Role = "admin"
	RoleOperator Role = "operator"
	RoleViewer   Role = "viewer"
	RoleAgent    Role = "agent"
)

type Principal struct {
	ActorID   string `json:"actor_id"`
	Email     string `json:"email,omitempty"`
	Name      string `json:"name,omitempty"`
	Role      Role   `json:"role"`
	ClusterID string `json:"cluster_id,omitempty"` // populated and enforced when Role == RoleAgent
	Issuer    string `json:"issuer,omitempty"`
}

type Claims struct {
	Email     string `json:"email,omitempty"`
	Name      string `json:"name,omitempty"`
	Role      Role   `json:"role"`
	ClusterID string `json:"cluster_id,omitempty"`
	jwt.RegisteredClaims
}

type Config struct {
	SigningSecret  []byte // used for Hub-issued scoped agent tokens & optional dev OIDC login
	EnableDevOIDC  bool
	OIDCIssuerURL  string
	OIDCClientID   string
	JWKSCooldown   time.Duration
	HTTPClient     *http.Client
}

type Authenticator struct {
	cfg             Config
	jwksMu          sync.Mutex
	jwksCache       map[string]*rsa.PublicKey
	jwksFirstKey    *rsa.PublicKey
	jwksExp         time.Time
	jwksLastRefresh time.Time
}

const (
	defaultJWKSCooldown = 30 * time.Second
	maxOIDCResponseBody = 1 << 20 // 1 MiB
)

func NewAuthenticator(cfg Config) (*Authenticator, error) {
	if len(cfg.SigningSecret) < 16 {
		return nil, errors.New("auth signing secret must be at least 16 bytes")
	}
	if strings.TrimSpace(cfg.OIDCIssuerURL) != "" && strings.TrimSpace(cfg.OIDCClientID) == "" {
		return nil, errors.New("oidc_client_id is required when oidc_issuer_url is configured")
	}
	if cfg.JWKSCooldown <= 0 {
		cfg.JWKSCooldown = defaultJWKSCooldown
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 10 * time.Second}
	}
	return &Authenticator{
		cfg:       cfg,
		jwksCache: make(map[string]*rsa.PublicKey),
	}, nil
}

const localIssuer = "https://hub.opencube.local/oidc"

// IssueUserToken mints an OIDC-compatible JWT when EnableDevOIDC is enabled (POC / single-binary / CLI login).
func (a *Authenticator) IssueUserToken(subject, email, name string, role Role, ttl time.Duration) (string, error) {
	if !a.cfg.EnableDevOIDC {
		return "", errors.New("local dev OIDC issuer is disabled; authenticate against configured corporate OIDC IdP")
	}
	if role == "" {
		role = RoleOperator
	}
	switch role {
	case RoleAdmin, RoleOperator, RoleViewer:
	default:
		return "", fmt.Errorf("invalid user role %q", role)
	}
	if ttl <= 0 {
		ttl = 12 * time.Hour
	}
	now := time.Now().UTC()
	claims := Claims{
		Email: email,
		Name:  name,
		Role:  role,
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    localIssuer,
			Subject:   subject,
			Audience:  jwt.ClaimStrings{"opencube-hub"},
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(ttl)),
		},
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	return tok.SignedString(a.cfg.SigningSecret)
}

// IssueClusterAgentToken mints a short-lived or enrollment token strictly bound to one cluster ID.
func (a *Authenticator) IssueClusterAgentToken(clusterID string, ttl time.Duration) (string, error) {
	if strings.TrimSpace(clusterID) == "" {
		return "", errors.New("cluster_id is required for scoped agent token")
	}
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	now := time.Now().UTC()
	actor := fmt.Sprintf("system:agent:%s", clusterID)
	claims := Claims{
		Name:      actor,
		Role:      RoleAgent,
		ClusterID: clusterID,
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    localIssuer,
			Subject:   actor,
			Audience:  jwt.ClaimStrings{"opencube-hub"},
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(ttl)),
		},
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	return tok.SignedString(a.cfg.SigningSecret)
}

func (a *Authenticator) VerifyBearerToken(ctx context.Context, rawToken string) (*Principal, error) {
	rawToken = strings.TrimSpace(rawToken)
	if rawToken == "" {
		return nil, errors.New("missing bearer token")
	}

	var unverified jwt.RegisteredClaims
	parser := jwt.NewParser()
	tokHeader, _, err := parser.ParseUnverified(rawToken, &unverified)
	if err != nil {
		return nil, fmt.Errorf("malformed jwt: %w", err)
	}

	// Path 1: Hub-signed token (scoped cluster agent token or Dev OIDC user token)
	if unverified.Issuer == localIssuer {
		var claims Claims
		parsed, err := jwt.ParseWithClaims(rawToken, &claims, func(t *jwt.Token) (any, error) {
			if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
				return nil, fmt.Errorf("unexpected signing method %v", t.Header["alg"])
			}
			return a.cfg.SigningSecret, nil
		}, jwt.WithExpirationRequired(), jwt.WithIssuer(localIssuer), jwt.WithAudience("opencube-hub"))
		if err != nil || !parsed.Valid {
			return nil, fmt.Errorf("invalid token: %w", err)
		}
		if claims.Role != RoleAgent && !a.cfg.EnableDevOIDC {
			return nil, errors.New("dev OIDC user tokens are disabled")
		}
		return &Principal{
			ActorID:   claims.Subject,
			Email:     claims.Email,
			Name:      claims.Name,
			Role:      claims.Role,
			ClusterID: claims.ClusterID,
			Issuer:    claims.Issuer,
		}, nil
	}

	// Path 2: External BYO Corporate OIDC IdP (RS256 via OIDC discovery + JWKS)
	if a.cfg.OIDCIssuerURL == "" {
		return nil, fmt.Errorf("untrusted token issuer %q", unverified.Issuer)
	}
	if strings.TrimRight(unverified.Issuer, "/") != strings.TrimRight(a.cfg.OIDCIssuerURL, "/") {
		return nil, fmt.Errorf("issuer mismatch: got %q, expected %q", unverified.Issuer, a.cfg.OIDCIssuerURL)
	}
	kid, _ := tokHeader.Header["kid"].(string)
	pubKey, err := a.lookupOIDCPublicKey(ctx, kid)
	if err != nil {
		return nil, err
	}

	mapClaims := jwt.MapClaims{}
	opts := []jwt.ParserOption{
		jwt.WithExpirationRequired(),
		jwt.WithIssuer(unverified.Issuer),
		jwt.WithAudience(a.cfg.OIDCClientID),
	}
	parsed, err := jwt.ParseWithClaims(rawToken, mapClaims, func(t *jwt.Token) (any, error) {
		if _, ok := t.Method.(*jwt.SigningMethodRSA); !ok {
			return nil, fmt.Errorf("expected RSA signing method for OIDC, got %v", t.Header["alg"])
		}
		return pubKey, nil
	}, opts...)
	if err != nil || !parsed.Valid {
		return nil, fmt.Errorf("oidc token verification failed: %w", err)
	}

	sub, _ := mapClaims["sub"].(string)
	email, _ := mapClaims["email"].(string)
	name, _ := mapClaims["name"].(string)
	roleStr, _ := mapClaims["role"].(string)
	role := Role(roleStr)
	if role != RoleAdmin && role != RoleOperator && role != RoleViewer {
		role = RoleViewer
	}
	actor := email
	if actor == "" {
		actor = sub
	}
	return &Principal{
		ActorID: actor,
		Email:   email,
		Name:    name,
		Role:    role,
		Issuer:  unverified.Issuer,
	}, nil
}

func validateOIDCEndpointURL(rawURL string) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return fmt.Errorf("invalid OIDC URL %q: %w", rawURL, err)
	}
	if u.Host == "" {
		return fmt.Errorf("OIDC URL %q missing host", rawURL)
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return nil
	case "http":
		host := strings.ToLower(u.Hostname())
		if host == "localhost" {
			return nil
		}
		if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
			return nil
		}
		return fmt.Errorf("insecure http OIDC URL %q is only permitted for loopback addresses", rawURL)
	default:
		return fmt.Errorf("unsupported OIDC URL scheme %q", u.Scheme)
	}
}

func (a *Authenticator) lookupOIDCPublicKey(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	now := time.Now()
	a.jwksMu.Lock()
	if now.Before(a.jwksExp) {
		if kid != "" {
			if k, ok := a.jwksCache[kid]; ok {
				a.jwksMu.Unlock()
				return k, nil
			}
		} else if a.jwksFirstKey != nil {
			k := a.jwksFirstKey
			a.jwksMu.Unlock()
			return k, nil
		}
	}
	if !a.jwksLastRefresh.IsZero() && now.Sub(a.jwksLastRefresh) < a.cfg.JWKSCooldown {
		a.jwksMu.Unlock()
		return nil, fmt.Errorf("jwks key %q not found (refresh cooldown active)", kid)
	}
	// Record refresh attempt before releasing lock to rate-limit unknown-kid refresh storms.
	a.jwksLastRefresh = now
	a.jwksMu.Unlock()

	discoURL := strings.TrimRight(a.cfg.OIDCIssuerURL, "/") + "/.well-known/openid-configuration"
	if err := validateOIDCEndpointURL(discoURL); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, discoURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := a.cfg.HTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch oidc discovery: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("oidc discovery status %d", resp.StatusCode)
	}
	var disco struct {
		JWKSURI string `json:"jwks_uri"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxOIDCResponseBody)).Decode(&disco); err != nil || disco.JWKSURI == "" {
		return nil, errors.New("invalid oidc discovery document")
	}
	if err := validateOIDCEndpointURL(disco.JWKSURI); err != nil {
		return nil, fmt.Errorf("invalid jwks_uri: %w", err)
	}

	jreq, err := http.NewRequestWithContext(ctx, http.MethodGet, disco.JWKSURI, nil)
	if err != nil {
		return nil, err
	}
	jresp, err := a.cfg.HTTPClient.Do(jreq)
	if err != nil {
		return nil, fmt.Errorf("fetch jwks: %w", err)
	}
	defer jresp.Body.Close()
	if jresp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("jwks fetch status %d", jresp.StatusCode)
	}

	var jwks struct {
		Keys []struct {
			Kid string `json:"kid"`
			Kty string `json:"kty"`
			N   string `json:"n"`
			E   string `json:"e"`
		} `json:"keys"`
	}
	if err := json.NewDecoder(io.LimitReader(jresp.Body, maxOIDCResponseBody)).Decode(&jwks); err != nil {
		return nil, fmt.Errorf("decode jwks: %w", err)
	}

	newCache := make(map[string]*rsa.PublicKey)
	var firstKey *rsa.PublicKey
	for _, k := range jwks.Keys {
		if k.Kty != "RSA" {
			continue
		}
		nb, err1 := base64.RawURLEncoding.DecodeString(k.N)
		eb, err2 := base64.RawURLEncoding.DecodeString(k.E)
		if err1 != nil || err2 != nil || len(nb) == 0 || len(eb) == 0 || len(eb) > 8 {
			continue
		}
		eBig := new(big.Int).SetBytes(eb)
		if !eBig.IsInt64() {
			continue
		}
		eVal := eBig.Int64()
		if eVal < 3 || eVal > int64(^uint(0)>>1) {
			continue
		}
		nBig := new(big.Int).SetBytes(nb)
		if nBig.BitLen() < 2048 {
			continue
		}
		pub := &rsa.PublicKey{
			N: nBig,
			E: int(eVal),
		}
		newCache[k.Kid] = pub
		if firstKey == nil {
			firstKey = pub
		}
	}

	a.jwksMu.Lock()
	a.jwksCache = newCache
	a.jwksFirstKey = firstKey
	a.jwksExp = time.Now().Add(10 * time.Minute)
	a.jwksLastRefresh = time.Now()
	a.jwksMu.Unlock()

	if k, ok := newCache[kid]; ok {
		return k, nil
	}
	if kid == "" && firstKey != nil {
		return firstKey, nil
	}
	return nil, fmt.Errorf("jwks key %q not found", kid)
}

type principalCtxKey struct{}

func WithPrincipal(ctx context.Context, p *Principal) context.Context {
	return context.WithValue(ctx, principalCtxKey{}, p)
}

func PrincipalFromContext(ctx context.Context) (*Principal, bool) {
	p, ok := ctx.Value(principalCtxKey{}).(*Principal)
	return p, ok && p != nil
}

func ExtractBearer(r *http.Request) string {
	hdr := r.Header.Get("Authorization")
	if strings.HasPrefix(strings.ToLower(hdr), "bearer ") {
		return strings.TrimSpace(hdr[7:])
	}
	return ""
}

// VerifyClusterScope enforces that an agent token can only act on its bound cluster, while human operators/admins can act across clusters.
func VerifyClusterScope(p *Principal, targetClusterID string) error {
	if p == nil {
		return errors.New("unauthenticated")
	}
	if p.Role == RoleAgent {
		if p.ClusterID == "" || p.ClusterID != targetClusterID {
			return fmt.Errorf("agent %q is scoped to cluster %q and forbidden from acting on cluster %q", p.ActorID, p.ClusterID, targetClusterID)
		}
	}
	return nil
}
