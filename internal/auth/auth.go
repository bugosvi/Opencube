package auth

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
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
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/bugosvi/Opencube/internal/domain"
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
	ActorID    string `json:"actor_id"`
	Email      string `json:"email,omitempty"`
	Name       string `json:"name,omitempty"`
	Role       Role   `json:"role"`
	TenantID   string `json:"tenant_id,omitempty"`
	ClusterID  string `json:"cluster_id,omitempty"` // populated and enforced when Role == RoleAgent
	Issuer     string `json:"issuer,omitempty"`
	AuthMethod string `json:"auth_method,omitempty"`
}

type Claims struct {
	Email      string `json:"email,omitempty"`
	Name       string `json:"name,omitempty"`
	Role       Role   `json:"role"`
	TenantID   string `json:"tenant_id,omitempty"`
	ClusterID  string `json:"cluster_id,omitempty"`
	AuthMethod string `json:"auth_method,omitempty"`
	jwt.RegisteredClaims
}

type OIDCProviderConfig struct {
	Name           string   `json:"name" yaml:"name"`
	IssuerURL      string   `json:"issuer_url" yaml:"issuer_url"`
	ClientID       string   `json:"client_id" yaml:"client_id"`
	ClientSecret   string   `json:"client_secret,omitempty" yaml:"client_secret,omitempty"`
	RoleClaim      string   `json:"role_claim,omitempty" yaml:"role_claim,omitempty"`
	GroupsClaim    string   `json:"groups_claim,omitempty" yaml:"groups_claim,omitempty"`
	AdminGroups    []string `json:"admin_groups,omitempty" yaml:"admin_groups,omitempty"`
	OperatorGroups []string `json:"operator_groups,omitempty" yaml:"operator_groups,omitempty"`
	TenantClaim    string   `json:"tenant_claim,omitempty" yaml:"tenant_claim,omitempty"`
}

type Config struct {
	SigningSecret     []byte // used for Hub-issued scoped agent tokens & optional dev OIDC login
	EnableDevOIDC     bool
	OIDCIssuerURL     string
	OIDCClientID      string
	OIDCClientSecret  string
	OIDCProviders     []OIDCProviderConfig
	SPIFFETrustDomain string
	SPIFFEJWKSURL     string
	SPIFFESigningKeys map[string]crypto.PublicKey // RS256 (*rsa.PublicKey) or ES256 (*ecdsa.PublicKey)
	JWKSCooldown      time.Duration
	HTTPClient        *http.Client
}

type jwksKeySetCache struct {
	mu          sync.RWMutex
	refreshMu   sync.Mutex
	keys        map[string]crypto.PublicKey
	singleKey   crypto.PublicKey // populated ONLY when the JWKS contains exactly 1 valid key
	exp         time.Time
	lastRefresh time.Time
}

type Authenticator struct {
	cfg           Config
	client        *http.Client
	oidcProviders map[string]OIDCProviderConfig
	oidcOrder     []OIDCProviderConfig
	oidcCaches    map[string]*jwksKeySetCache
	spiffeKeys    map[string]crypto.PublicKey
	spiffeCache   *jwksKeySetCache
	pkce          *pkceManager
}

const (
	defaultJWKSCooldown = 30 * time.Second
	maxOIDCResponseBody = 1 << 20 // 1 MiB
	localIssuer         = "https://hub.opencube.local/oidc"
)

var (
	spiffeTrustDomainRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9._-]*[a-z0-9])?$`)
	forbiddenMetaHosts  = map[string]bool{
		"metadata.google.internal": true,
		"metadata.goog":            true,
		"metadata.azure.internal":  true,
		"instance-data":            true,
	}
)

func refuseRedirects(_ *http.Request, _ []*http.Request) error {
	return http.ErrUseLastResponse
}

func normalizeIssuerURL(raw string) string {
	return strings.TrimRight(strings.TrimSpace(raw), "/")
}

func validatePublicKeyStrength(pub crypto.PublicKey) error {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		if k == nil || k.N == nil || k.N.BitLen() < 2048 || k.E < 3 {
			return errors.New("RSA public key must be at least 2048 bits")
		}
		return nil
	case *ecdsa.PublicKey:
		if k == nil || k.Curve != elliptic.P256() || k.X == nil || k.Y == nil {
			return errors.New("ECDSA public key must use P-256 curve (ES256)")
		}
		return nil
	default:
		return fmt.Errorf("unsupported public key type %T (expected *rsa.PublicKey or *ecdsa.PublicKey)", pub)
	}
}

func NewAuthenticator(cfg Config) (*Authenticator, error) {
	if len(cfg.SigningSecret) < 16 {
		return nil, errors.New("auth signing secret must be at least 16 bytes")
	}
	if cfg.JWKSCooldown <= 0 {
		cfg.JWKSCooldown = defaultJWKSCooldown
	}

	var client *http.Client
	if cfg.HTTPClient == nil {
		client = &http.Client{
			Timeout:       10 * time.Second,
			CheckRedirect: refuseRedirects,
		}
	} else {
		copied := *cfg.HTTPClient
		if copied.CheckRedirect == nil {
			copied.CheckRedirect = refuseRedirects
		}
		client = &copied
	}

	providersMap := make(map[string]OIDCProviderConfig)
	oidcCaches := make(map[string]*jwksKeySetCache)
	var providerOrder []OIDCProviderConfig
	var implicitPrimaryIssuer string

	if strings.TrimSpace(cfg.OIDCIssuerURL) != "" {
		if strings.TrimSpace(cfg.OIDCClientID) == "" {
			return nil, errors.New("oidc_client_id is required when oidc_issuer_url is configured")
		}
		if err := validateOIDCEndpointURL(cfg.OIDCIssuerURL); err != nil {
			return nil, err
		}
		normIss := normalizeIssuerURL(cfg.OIDCIssuerURL)
		primary := OIDCProviderConfig{
			Name:         "primary",
			IssuerURL:    normIss,
			ClientID:     strings.TrimSpace(cfg.OIDCClientID),
			ClientSecret: strings.TrimSpace(cfg.OIDCClientSecret),
		}
		providersMap[normIss] = primary
		oidcCaches[normIss] = &jwksKeySetCache{keys: make(map[string]crypto.PublicKey)}
		providerOrder = append(providerOrder, primary)
		implicitPrimaryIssuer = normIss
	}

	for i, rawProv := range cfg.OIDCProviders {
		iss := normalizeIssuerURL(rawProv.IssuerURL)
		cid := strings.TrimSpace(rawProv.ClientID)
		if iss == "" {
			return nil, fmt.Errorf("oidc_providers[%d]: issuer_url is required", i)
		}
		if cid == "" {
			return nil, fmt.Errorf("oidc_providers[%d] (%s): client_id is required", i, iss)
		}
		if err := validateOIDCEndpointURL(iss); err != nil {
			return nil, fmt.Errorf("oidc_providers[%d]: %w", i, err)
		}
		name := strings.TrimSpace(rawProv.Name)
		if name == "" {
			name = fmt.Sprintf("idp-%d", i+1)
		}
		secret := strings.TrimSpace(rawProv.ClientSecret)
		if secret == "" && implicitPrimaryIssuer != "" && iss == implicitPrimaryIssuer {
			secret = strings.TrimSpace(cfg.OIDCClientSecret)
		}
		p := OIDCProviderConfig{
			Name:           name,
			IssuerURL:      iss,
			ClientID:       cid,
			ClientSecret:   secret,
			RoleClaim:      strings.TrimSpace(rawProv.RoleClaim),
			GroupsClaim:    strings.TrimSpace(rawProv.GroupsClaim),
			AdminGroups:    trimStringSlice(rawProv.AdminGroups),
			OperatorGroups: trimStringSlice(rawProv.OperatorGroups),
			TenantClaim:    strings.TrimSpace(rawProv.TenantClaim),
		}
		if _, exists := providersMap[iss]; exists {
			if implicitPrimaryIssuer != "" && iss == implicitPrimaryIssuer {
				// Allow explicit OIDCProviders entry to enrich the implicit primary issuer config once.
				providersMap[iss] = p
				for idx := range providerOrder {
					if providerOrder[idx].IssuerURL == iss {
						providerOrder[idx] = p
					}
				}
				implicitPrimaryIssuer = ""
				continue
			}
			return nil, fmt.Errorf("duplicate OIDC issuer_url %q in oidc_providers", iss)
		}
		providersMap[iss] = p
		oidcCaches[iss] = &jwksKeySetCache{keys: make(map[string]crypto.PublicKey)}
		providerOrder = append(providerOrder, p)
	}

	cfg.SPIFFETrustDomain = strings.ToLower(strings.TrimSpace(cfg.SPIFFETrustDomain))
	if cfg.SPIFFETrustDomain != "" {
		if len(cfg.SPIFFETrustDomain) > 253 || !spiffeTrustDomainRe.MatchString(cfg.SPIFFETrustDomain) || strings.Contains(cfg.SPIFFETrustDomain, "..") {
			return nil, fmt.Errorf("invalid spiffe_trust_domain %q", cfg.SPIFFETrustDomain)
		}
	}
	cfg.SPIFFEJWKSURL = strings.TrimSpace(cfg.SPIFFEJWKSURL)
	if cfg.SPIFFEJWKSURL != "" {
		if cfg.SPIFFETrustDomain == "" {
			return nil, errors.New("spiffe_trust_domain is required when spiffe_jwks_url is configured")
		}
		if err := validateOIDCEndpointURL(cfg.SPIFFEJWKSURL); err != nil {
			return nil, fmt.Errorf("spiffe_jwks_url: %w", err)
		}
	}

	spiffeKeys := make(map[string]crypto.PublicKey, len(cfg.SPIFFESigningKeys))
	for kid, pub := range cfg.SPIFFESigningKeys {
		if cfg.SPIFFETrustDomain == "" {
			return nil, errors.New("spiffe_trust_domain is required when spiffe_signing_keys are configured")
		}
		if err := validatePublicKeyStrength(pub); err != nil {
			return nil, fmt.Errorf("spiffe_signing_keys[%q]: %w", kid, err)
		}
		spiffeKeys[kid] = pub
	}

	return &Authenticator{
		cfg:           cfg,
		client:        client,
		oidcProviders: providersMap,
		oidcOrder:     providerOrder,
		oidcCaches:    oidcCaches,
		spiffeKeys:    spiffeKeys,
		spiffeCache:   &jwksKeySetCache{keys: make(map[string]crypto.PublicKey)},
		pkce:          newPKCEManager(),
	}, nil
}

func trimStringSlice(in []string) []string {
	var out []string
	for _, s := range in {
		if t := strings.TrimSpace(s); t != "" {
			out = append(out, t)
		}
	}
	return out
}

// ConfiguredOIDCProviders returns sanitized metadata for configured corporate OIDC providers.
func (a *Authenticator) ConfiguredOIDCProviders() []OIDCProviderConfig {
	if a == nil {
		return nil
	}
	out := make([]OIDCProviderConfig, len(a.oidcOrder))
	copy(out, a.oidcOrder)
	for i := range out {
		out[i].ClientSecret = ""
	}
	return out
}

// SPIFFEInfo returns sanitized SPIFFE trust configuration status for provider discovery.
func (a *Authenticator) SPIFFEInfo() (enabled bool, trustDomain string, jwksConfigured bool) {
	if a == nil || a.cfg.SPIFFETrustDomain == "" {
		return false, "", false
	}
	return true, a.cfg.SPIFFETrustDomain, a.cfg.SPIFFEJWKSURL != "" || len(a.spiffeKeys) > 0
}

// DevOIDCEnabled reports whether local development OIDC login is enabled.
func (a *Authenticator) DevOIDCEnabled() bool {
	return a != nil && a.cfg.EnableDevOIDC
}

// ParseAndValidateAgentSPIFFEID strictly parses and validates a SPIFFE ID URI of the form:
// spiffe://<trust-domain>/ns/opencube-system/sa/opencube-agent/cluster/<cluster-id>
func ParseAndValidateAgentSPIFFEID(rawURI, expectedTrustDomain string) (string, string, error) {
	expectedTD := strings.ToLower(strings.TrimSpace(expectedTrustDomain))
	if expectedTD == "" {
		return "", "", errors.New("spiffe trust domain is not configured")
	}
	if rawURI == "" || strings.TrimSpace(rawURI) != rawURI {
		return "", "", errors.New("invalid spiffe ID: empty or contains leading/trailing whitespace")
	}
	for _, r := range rawURI {
		if r <= 0x20 || r == 0x7f {
			return "", "", errors.New("invalid spiffe ID: contains whitespace or control characters")
		}
	}
	if !strings.HasPrefix(rawURI, "spiffe://") {
		return "", "", fmt.Errorf("invalid spiffe ID %q: must start with spiffe://", rawURI)
	}
	rest := strings.TrimPrefix(rawURI, "spiffe://")
	if strings.Contains(rest, "//") || strings.Contains(rest, "..") || strings.Contains(rest, "\\") || strings.ContainsAny(rest, "?#@%") {
		return "", "", fmt.Errorf("invalid spiffe ID %q: contains forbidden URI characters, percent-encoding, or traversal segments", rawURI)
	}

	u, err := url.Parse(rawURI)
	if err != nil {
		return "", "", fmt.Errorf("invalid spiffe ID %q: %w", rawURI, err)
	}
	if u.Scheme != "spiffe" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Port() != "" {
		return "", "", fmt.Errorf("invalid spiffe ID %q: userinfo, port, query, and fragment are forbidden", rawURI)
	}
	if u.Host != expectedTD {
		return "", "", fmt.Errorf("spiffe trust domain mismatch: got %q, expected %q", u.Host, expectedTD)
	}

	trimmedPath := strings.TrimPrefix(u.Path, "/")
	parts := strings.Split(trimmedPath, "/")
	if len(parts) != 6 || parts[0] != "ns" || parts[2] != "sa" || parts[4] != "cluster" {
		return "", "", fmt.Errorf("spiffe ID %q must match spiffe://%s/ns/<ns>/sa/<sa>/cluster/<cluster-id>", rawURI, expectedTD)
	}
	ns := parts[1]
	sa := parts[3]
	clusterID := parts[5]

	if ns != "opencube-system" || sa != "opencube-agent" {
		return "", "", fmt.Errorf("spiffe ID %q rejected: cluster agents must run as ns=opencube-system sa=opencube-agent (got ns=%q sa=%q)", rawURI, ns, sa)
	}
	if err := domain.ValidateDNS1123Subdomain(clusterID); err != nil {
		return "", "", fmt.Errorf("spiffe ID %q has invalid cluster ID %q: %w", rawURI, clusterID, err)
	}

	return rawURI, clusterID, nil
}

// IssueUserToken mints an OIDC-compatible JWT in the default tenant when EnableDevOIDC is enabled.
func (a *Authenticator) IssueUserToken(subject, email, name string, role Role, ttl time.Duration) (string, error) {
	return a.IssueUserTokenWithTenant(subject, email, name, role, domain.DefaultTenantID, ttl)
}

// IssueUserTokenWithTenant mints a tenant-bound OIDC-compatible JWT when EnableDevOIDC is enabled.
func (a *Authenticator) IssueUserTokenWithTenant(subject, email, name string, role Role, tenantID string, ttl time.Duration) (string, error) {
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
	tid := strings.ToLower(strings.TrimSpace(tenantID))
	if tid == "" {
		tid = domain.DefaultTenantID
	}
	if err := domain.ValidateDNS1123Label(tid); err != nil {
		return "", fmt.Errorf("invalid tenant_id: %w", err)
	}
	if ttl <= 0 {
		ttl = 12 * time.Hour
	}
	now := time.Now().UTC()
	claims := Claims{
		Email:      email,
		Name:       name,
		Role:       role,
		TenantID:   tid,
		AuthMethod: "dev-oidc",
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

// IssueOIDCPKCESessionToken mints a Hub-signed human session JWT after a completed
// corporate OIDC Authorization Code + PKCE login. Unlike dev-oidc tokens, these
// session tokens remain valid when EnableDevOIDC is false.
func (a *Authenticator) IssueOIDCPKCESessionToken(principal *Principal, ttl time.Duration) (string, time.Time, error) {
	if principal == nil || strings.TrimSpace(principal.ActorID) == "" {
		return "", time.Time{}, errors.New("principal with non-empty actor_id is required")
	}
	switch principal.Role {
	case RoleAdmin, RoleOperator, RoleViewer:
	default:
		return "", time.Time{}, fmt.Errorf("invalid OIDC PKCE session role %q", principal.Role)
	}
	tid := strings.ToLower(strings.TrimSpace(principal.TenantID))
	if tid == "" {
		tid = domain.DefaultTenantID
	}
	if err := domain.ValidateDNS1123Label(tid); err != nil {
		return "", time.Time{}, fmt.Errorf("invalid tenant_id: %w", err)
	}
	if ttl <= 0 {
		ttl = 8 * time.Hour
	}
	now := time.Now().UTC()
	exp := now.Add(ttl)
	claims := Claims{
		Email:      principal.Email,
		Name:       principal.Name,
		Role:       principal.Role,
		TenantID:   tid,
		AuthMethod: "oidc-pkce",
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    localIssuer,
			Subject:   strings.TrimSpace(principal.ActorID),
			Audience:  jwt.ClaimStrings{"opencube-hub"},
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(exp),
		},
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	signed, err := tok.SignedString(a.cfg.SigningSecret)
	if err != nil {
		return "", time.Time{}, err
	}
	return signed, exp, nil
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

func verifyAsymmetricMethodMatchesKey(t *jwt.Token, pub crypto.PublicKey) error {
	switch pub.(type) {
	case *rsa.PublicKey:
		if t.Method.Alg() != jwt.SigningMethodRS256.Alg() {
			return fmt.Errorf("expected RS256 signing method for RSA key, got %v", t.Header["alg"])
		}
		return nil
	case *ecdsa.PublicKey:
		if t.Method.Alg() != jwt.SigningMethodES256.Alg() {
			return fmt.Errorf("expected ES256 signing method for EC P-256 key, got %v", t.Header["alg"])
		}
		return nil
	default:
		return fmt.Errorf("unsupported verification key type %T", pub)
	}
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

	// Path 1: Hub-signed token (scoped cluster agent token, OIDC PKCE session token, or Dev OIDC user token)
	if unverified.Issuer == localIssuer {
		var claims Claims
		parsed, err := jwt.ParseWithClaims(rawToken, &claims, func(t *jwt.Token) (any, error) {
			if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
				return nil, fmt.Errorf("unexpected signing method %v", t.Header["alg"])
			}
			return a.cfg.SigningSecret, nil
		},
			jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}),
			jwt.WithExpirationRequired(),
			jwt.WithIssuer(localIssuer),
			jwt.WithAudience("opencube-hub"),
		)
		if err != nil || !parsed.Valid {
			return nil, fmt.Errorf("invalid token: %w", err)
		}
		if claims.Role == RoleAgent {
			return &Principal{
				ActorID:    claims.Subject,
				Email:      claims.Email,
				Name:       claims.Name,
				Role:       RoleAgent,
				ClusterID:  claims.ClusterID,
				Issuer:     claims.Issuer,
				AuthMethod: "hub-agent-token",
			}, nil
		}
		isPKCE := claims.AuthMethod == "oidc-pkce"
		if !isPKCE && !a.cfg.EnableDevOIDC {
			return nil, errors.New("dev OIDC user tokens are disabled")
		}
		switch claims.Role {
		case RoleAdmin, RoleOperator, RoleViewer:
		default:
			return nil, fmt.Errorf("invalid user role %q in token", claims.Role)
		}
		tid := strings.ToLower(strings.TrimSpace(claims.TenantID))
		if tid == "" {
			tid = domain.DefaultTenantID
		}
		if err := domain.ValidateDNS1123Label(tid); err != nil {
			return nil, fmt.Errorf("invalid tenant_id claim: %w", err)
		}
		authMethod := "dev-oidc"
		if isPKCE {
			authMethod = "oidc-pkce"
		}
		return &Principal{
			ActorID:    claims.Subject,
			Email:      claims.Email,
			Name:       claims.Name,
			Role:       claims.Role,
			TenantID:   tid,
			Issuer:     claims.Issuer,
			AuthMethod: authMethod,
		}, nil
	}

	// Path 2: SPIFFE/SPIRE JWT-SVID workload identity (RS256 or ES256)
	if strings.HasPrefix(unverified.Subject, "spiffe://") {
		if a.cfg.SPIFFETrustDomain == "" {
			return nil, errors.New("spiffe workload authentication is not enabled on this hub")
		}
		if _, _, err := ParseAndValidateAgentSPIFFEID(unverified.Subject, a.cfg.SPIFFETrustDomain); err != nil {
			return nil, err
		}
		kid, _ := tokHeader.Header["kid"].(string)
		pubKey, err := a.lookupSPIFFEPublicKey(ctx, kid)
		if err != nil {
			return nil, err
		}

		var svidClaims jwt.RegisteredClaims
		parsed, err := jwt.ParseWithClaims(rawToken, &svidClaims, func(t *jwt.Token) (any, error) {
			if err := verifyAsymmetricMethodMatchesKey(t, pubKey); err != nil {
				return nil, err
			}
			return pubKey, nil
		},
			jwt.WithValidMethods([]string{jwt.SigningMethodRS256.Alg(), jwt.SigningMethodES256.Alg()}),
			jwt.WithExpirationRequired(),
			jwt.WithAudience("opencube-hub"),
		)
		if err != nil || !parsed.Valid {
			return nil, fmt.Errorf("spiffe jwt-svid verification failed: %w", err)
		}

		spiffeID, clusterID, err := ParseAndValidateAgentSPIFFEID(svidClaims.Subject, a.cfg.SPIFFETrustDomain)
		if err != nil {
			return nil, fmt.Errorf("verified spiffe jwt-svid subject invalid: %w", err)
		}

		return &Principal{
			ActorID:    spiffeID,
			Name:       spiffeID,
			Role:       RoleAgent,
			ClusterID:  clusterID,
			Issuer:     svidClaims.Issuer,
			AuthMethod: "spiffe",
		}, nil
	}

	// Path 3: External BYO Corporate OIDC IdPs (single or multi-IdP via OIDC discovery + JWKS)
	if len(a.oidcProviders) == 0 {
		return nil, fmt.Errorf("untrusted token issuer %q", unverified.Issuer)
	}
	normIss := normalizeIssuerURL(unverified.Issuer)
	provider, ok := a.oidcProviders[normIss]
	if !ok {
		return nil, fmt.Errorf("untrusted OIDC token issuer %q", unverified.Issuer)
	}

	kid, _ := tokHeader.Header["kid"].(string)
	pubKey, err := a.lookupOIDCPublicKey(ctx, provider, kid)
	if err != nil {
		return nil, err
	}

	mapClaims := jwt.MapClaims{}
	opts := []jwt.ParserOption{
		jwt.WithValidMethods([]string{jwt.SigningMethodRS256.Alg(), jwt.SigningMethodES256.Alg()}),
		jwt.WithExpirationRequired(),
		jwt.WithIssuer(unverified.Issuer),
		jwt.WithAudience(provider.ClientID),
	}
	parsed, err := jwt.ParseWithClaims(rawToken, mapClaims, func(t *jwt.Token) (any, error) {
		if err := verifyAsymmetricMethodMatchesKey(t, pubKey); err != nil {
			return nil, err
		}
		return pubKey, nil
	}, opts...)
	if err != nil || !parsed.Valid {
		return nil, fmt.Errorf("oidc token verification failed: %w", err)
	}

	sub, _ := mapClaims["sub"].(string)
	email, _ := mapClaims["email"].(string)
	name, _ := mapClaims["name"].(string)
	emailVerified, hasEmailVerified := mapClaims["email_verified"].(bool)
	role := resolveOIDCRole(mapClaims, provider)
	tenantID, err := resolveOIDCTenant(mapClaims, provider)
	if err != nil {
		return nil, err
	}

	// Prefer immutable sub as ActorID unless email is explicitly verified.
	actor := strings.TrimSpace(sub)
	if emailVerified && strings.TrimSpace(email) != "" {
		actor = strings.TrimSpace(email)
	} else if actor == "" && (!hasEmailVerified || emailVerified) {
		actor = strings.TrimSpace(email)
	}
	if actor == "" {
		return nil, errors.New("oidc token missing usable subject or verified email claim")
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
		AuthMethod: "oidc",
	}, nil
}

func humanRoleRank(r Role) int {
	switch r {
	case RoleAdmin:
		return 3
	case RoleOperator:
		return 2
	case RoleViewer:
		return 1
	default:
		return 0
	}
}

func resolveOIDCRole(claims jwt.MapClaims, prov OIDCProviderConfig) Role {
	best := Role("")
	hasGroupMappings := len(prov.AdminGroups) > 0 || len(prov.OperatorGroups) > 0

	// Only read role claim when RoleClaim is explicitly configured OR no group mappings are set.
	if prov.RoleClaim != "" || !hasGroupMappings {
		roleClaim := prov.RoleClaim
		if roleClaim == "" {
			roleClaim = "role"
		}
		if rawRole, ok := claims[roleClaim].(string); ok {
			candidate := Role(strings.ToLower(strings.TrimSpace(rawRole)))
			if candidate == RoleAdmin || candidate == RoleOperator || candidate == RoleViewer {
				best = candidate
			}
		}
	}

	if hasGroupMappings {
		groupsClaim := prov.GroupsClaim
		if groupsClaim == "" {
			groupsClaim = "groups"
		}
		userGroups := extractStringClaimValues(claims[groupsClaim])
		var groupRole Role
		if hasAnyGroup(userGroups, prov.AdminGroups) {
			groupRole = RoleAdmin
		} else if hasAnyGroup(userGroups, prov.OperatorGroups) {
			groupRole = RoleOperator
		}
		if humanRoleRank(groupRole) > humanRoleRank(best) {
			best = groupRole
		}
	}

	if best != RoleAdmin && best != RoleOperator && best != RoleViewer {
		return RoleViewer
	}
	return best
}

func extractStringClaimValues(raw any) []string {
	switch v := raw.(type) {
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
				out = append(out, strings.TrimSpace(s))
			}
		}
		return out
	case []string:
		out := make([]string, 0, len(v))
		for _, s := range v {
			if strings.TrimSpace(s) != "" {
				out = append(out, strings.TrimSpace(s))
			}
		}
		return out
	case string:
		var out []string
		for _, part := range strings.Split(v, ",") {
			if trimmed := strings.TrimSpace(part); trimmed != "" {
				out = append(out, trimmed)
			}
		}
		return out
	default:
		return nil
	}
}

func hasAnyGroup(userGroups, targetGroups []string) bool {
	for _, ug := range userGroups {
		for _, tg := range targetGroups {
			if ug == tg {
				return true
			}
		}
	}
	return false
}

func resolveOIDCTenant(claims jwt.MapClaims, prov OIDCProviderConfig) (string, error) {
	if prov.TenantClaim != "" {
		rawTenant, _ := claims[prov.TenantClaim].(string)
		tid := strings.ToLower(strings.TrimSpace(rawTenant))
		if tid == "" {
			return "", fmt.Errorf("missing required OIDC tenant claim %q", prov.TenantClaim)
		}
		if err := domain.ValidateDNS1123Label(tid); err != nil {
			return "", fmt.Errorf("invalid OIDC tenant claim %q: %w", rawTenant, err)
		}
		return tid, nil
	}

	rawTenant, _ := claims["tenant"].(string)
	if strings.TrimSpace(rawTenant) == "" {
		rawTenant, _ = claims["tenant_id"].(string)
	}
	tid := strings.ToLower(strings.TrimSpace(rawTenant))
	if tid == "" {
		return domain.DefaultTenantID, nil
	}
	if err := domain.ValidateDNS1123Label(tid); err != nil {
		return "", fmt.Errorf("invalid OIDC tenant claim %q: %w", rawTenant, err)
	}
	return tid, nil
}

func validateOIDCEndpointURL(rawURL string) error {
	trimmed := strings.TrimSpace(rawURL)
	for _, r := range trimmed {
		if r < 0x20 || r == 0x7f {
			return errors.New("invalid OIDC/JWKS URL: contains control characters")
		}
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return fmt.Errorf("invalid OIDC URL %q: %w", rawURL, err)
	}
	if u.User != nil {
		return errors.New("invalid OIDC/JWKS URL: embedded userinfo credentials are forbidden")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return errors.New("invalid OIDC/JWKS URL: query parameters and fragments are forbidden")
	}
	if u.Host == "" {
		return fmt.Errorf("OIDC URL %q missing host", rawURL)
	}
	host := strings.TrimRight(strings.ToLower(u.Hostname()), ".")
	if host == "" {
		return fmt.Errorf("OIDC URL %q missing host", rawURL)
	}
	if forbiddenMetaHosts[host] {
		return fmt.Errorf("OIDC/JWKS host %q is forbidden", host)
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() ||
			ip.Equal(net.ParseIP("169.254.169.254")) ||
			ip.Equal(net.ParseIP("100.100.100.200")) ||
			ip.Equal(net.ParseIP("fd00:ec2::254")) {
			return fmt.Errorf("OIDC/JWKS IP %q is forbidden (link-local/metadata address)", host)
		}
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return nil
	case "http":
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

func (a *Authenticator) lookupSPIFFEPublicKey(ctx context.Context, kid string) (crypto.PublicKey, error) {
	if kid != "" {
		if k, ok := a.spiffeKeys[kid]; ok {
			return k, nil
		}
	} else if len(a.spiffeKeys) == 1 {
		for _, k := range a.spiffeKeys {
			return k, nil
		}
	}

	if a.cfg.SPIFFEJWKSURL == "" {
		return nil, fmt.Errorf("spiffe signing key %q not found", kid)
	}
	return a.fetchOrCachedJWKSKey(ctx, a.spiffeCache, kid, func(ctx context.Context) (string, error) {
		return a.cfg.SPIFFEJWKSURL, nil
	})
}

func (a *Authenticator) lookupOIDCPublicKey(ctx context.Context, prov OIDCProviderConfig, kid string) (crypto.PublicKey, error) {
	cache := a.oidcCaches[prov.IssuerURL]
	if cache == nil {
		return nil, fmt.Errorf("oidc cache missing for issuer %q", prov.IssuerURL)
	}
	return a.fetchOrCachedJWKSKey(ctx, cache, kid, func(ctx context.Context) (string, error) {
		discoURL := strings.TrimRight(prov.IssuerURL, "/") + "/.well-known/openid-configuration"
		if err := validateOIDCEndpointURL(discoURL); err != nil {
			return "", err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, discoURL, nil)
		if err != nil {
			return "", err
		}
		resp, err := a.client.Do(req)
		if err != nil {
			return "", fmt.Errorf("fetch oidc discovery: %w", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return "", fmt.Errorf("oidc discovery status %d", resp.StatusCode)
		}
		var disco struct {
			Issuer  string `json:"issuer"`
			JWKSURI string `json:"jwks_uri"`
		}
		if err := json.NewDecoder(io.LimitReader(resp.Body, maxOIDCResponseBody)).Decode(&disco); err != nil || disco.JWKSURI == "" {
			return "", errors.New("invalid oidc discovery document")
		}
		if normalizeIssuerURL(disco.Issuer) != prov.IssuerURL {
			return "", fmt.Errorf("oidc discovery issuer mismatch: got %q, expected %q", disco.Issuer, prov.IssuerURL)
		}
		if err := validateOIDCEndpointURL(disco.JWKSURI); err != nil {
			return "", fmt.Errorf("invalid jwks_uri: %w", err)
		}
		return disco.JWKSURI, nil
	})
}

func lookupCachedKeyLocked(cache *jwksKeySetCache, kid string) (crypto.PublicKey, bool) {
	if kid != "" {
		k, ok := cache.keys[kid]
		return k, ok
	}
	if cache.singleKey != nil {
		return cache.singleKey, true
	}
	return nil, false
}

func (a *Authenticator) fetchOrCachedJWKSKey(ctx context.Context, cache *jwksKeySetCache, kid string, resolveJWKSURL func(context.Context) (string, error)) (crypto.PublicKey, error) {
	// Fast path: read-lock cache lookup when unexpired.
	cache.mu.RLock()
	if time.Now().Before(cache.exp) {
		if k, ok := lookupCachedKeyLocked(cache, kid); ok {
			cache.mu.RUnlock()
			return k, nil
		}
	}
	cache.mu.RUnlock()

	// Coordinate concurrent refreshes with a singleflight-style per-cache mutex so
	// callers arriving at cache expiry wait for the in-flight refresh instead of getting 401.
	cache.refreshMu.Lock()
	defer cache.refreshMu.Unlock()

	now := time.Now()
	cache.mu.RLock()
	expired := !now.Before(cache.exp)
	if !expired {
		if k, ok := lookupCachedKeyLocked(cache, kid); ok {
			cache.mu.RUnlock()
			return k, nil
		}
		// Apply cooldown ONLY to unknown-kid misses while cache is still fresh (not expired).
		if !cache.lastRefresh.IsZero() && now.Sub(cache.lastRefresh) < a.cfg.JWKSCooldown {
			cache.mu.RUnlock()
			return nil, fmt.Errorf("jwks key %q not found (refresh cooldown active)", kid)
		}
	}
	cache.mu.RUnlock()

	jwksURI, err := resolveJWKSURL(ctx)
	if err != nil {
		if !expired {
			cache.mu.Lock()
			cache.lastRefresh = time.Now()
			cache.mu.Unlock()
		}
		return nil, err
	}
	if err := validateOIDCEndpointURL(jwksURI); err != nil {
		return nil, err
	}

	jreq, err := http.NewRequestWithContext(ctx, http.MethodGet, jwksURI, nil)
	if err != nil {
		return nil, err
	}
	jresp, err := a.client.Do(jreq)
	if err != nil {
		if !expired {
			cache.mu.Lock()
			cache.lastRefresh = time.Now()
			cache.mu.Unlock()
		}
		return nil, fmt.Errorf("fetch jwks: %w", err)
	}
	defer jresp.Body.Close()
	if jresp.StatusCode != http.StatusOK {
		if !expired {
			cache.mu.Lock()
			cache.lastRefresh = time.Now()
			cache.mu.Unlock()
		}
		return nil, fmt.Errorf("jwks fetch status %d", jresp.StatusCode)
	}

	var jwks struct {
		Keys []struct {
			Kid string `json:"kid"`
			Kty string `json:"kty"`
			Use string `json:"use"`
			Alg string `json:"alg"`
			Crv string `json:"crv"`
			N   string `json:"n"`
			E   string `json:"e"`
			X   string `json:"x"`
			Y   string `json:"y"`
		} `json:"keys"`
	}
	if err := json.NewDecoder(io.LimitReader(jresp.Body, maxOIDCResponseBody)).Decode(&jwks); err != nil {
		return nil, fmt.Errorf("decode jwks: %w", err)
	}

	newCache := make(map[string]crypto.PublicKey)
	var soleKey crypto.PublicKey
	validCount := 0
	for _, k := range jwks.Keys {
		if k.Use != "" && k.Use != "sig" {
			continue
		}
		switch k.Kty {
		case "RSA":
			if k.Alg != "" && k.Alg != jwt.SigningMethodRS256.Alg() {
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
			validCount++
			soleKey = pub
			if k.Kid != "" {
				newCache[k.Kid] = pub
			}
		case "EC":
			if k.Crv != "P-256" {
				continue
			}
			if k.Alg != "" && k.Alg != jwt.SigningMethodES256.Alg() {
				continue
			}
			xb, err1 := base64.RawURLEncoding.DecodeString(k.X)
			yb, err2 := base64.RawURLEncoding.DecodeString(k.Y)
			if err1 != nil || err2 != nil || len(xb) == 0 || len(yb) == 0 || len(xb) > 32 || len(yb) > 32 {
				continue
			}
			xBig := new(big.Int).SetBytes(xb)
			yBig := new(big.Int).SetBytes(yb)
			if !elliptic.P256().IsOnCurve(xBig, yBig) {
				continue
			}
			pub := &ecdsa.PublicKey{
				Curve: elliptic.P256(),
				X:     xBig,
				Y:     yBig,
			}
			validCount++
			soleKey = pub
			if k.Kid != "" {
				newCache[k.Kid] = pub
			}
		}
	}

	var singleKey crypto.PublicKey
	if validCount == 1 {
		singleKey = soleKey
	}

	refreshedAt := time.Now()
	cache.mu.Lock()
	cache.keys = newCache
	cache.singleKey = singleKey
	cache.exp = refreshedAt.Add(10 * time.Minute)
	cache.lastRefresh = refreshedAt
	cache.mu.Unlock()

	if kid != "" {
		if k, ok := newCache[kid]; ok {
			return k, nil
		}
	} else if singleKey != nil {
		return singleKey, nil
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

// VerifyClusterScope enforces that an agent token (including SPIFFE JWT-SVID principals)
// can only act on its bound cluster, while human operators/admins can act across clusters.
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
