package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"io/fs"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/bugosvi/Opencube/internal/argocd"
	"github.com/bugosvi/Opencube/internal/auth"
	"github.com/bugosvi/Opencube/internal/capi"
	"github.com/bugosvi/Opencube/internal/domain"
	"github.com/bugosvi/Opencube/internal/gitbridge"
	"github.com/bugosvi/Opencube/internal/guardrails"
	"github.com/bugosvi/Opencube/internal/hub"
	"github.com/bugosvi/Opencube/internal/llm"
	"github.com/bugosvi/Opencube/internal/notify"
	"github.com/bugosvi/Opencube/internal/rancher"
	"github.com/bugosvi/Opencube/internal/rules"
	"github.com/bugosvi/Opencube/internal/sidecar"
	"github.com/bugosvi/Opencube/internal/store"
	"github.com/bugosvi/Opencube/internal/telemetry"
	uiassets "github.com/bugosvi/Opencube/ui"
)

func main() {
	defaultListen := ":8080"
	if port := strings.TrimSpace(os.Getenv("PORT")); port != "" {
		defaultListen = ":" + strings.TrimPrefix(port, ":")
	}
	listen := flag.String("listen", envOr("OPENCUBE_LISTEN", defaultListen), "HTTP listen address")
	dbDriver := flag.String("db-driver", envOr("OPENCUBE_DB_DRIVER", "sqlite"), "Database driver: sqlite or postgres")
	dbPath := flag.String("db", envOr("OPENCUBE_DB", "./opencube-hub.db"), "SQLite database path (used when --db-driver=sqlite)")
	databaseURL := flag.String("database-url", os.Getenv("OPENCUBE_DATABASE_URL"), "PostgreSQL connection URL (required when --db-driver=postgres)")
	hubMode := flag.String("hub-mode", envOr("OPENCUBE_HUB_MODE", "multi"), "Hub mode: single or multi")
	publicURL := flag.String("public-hub-url", envOr("OPENCUBE_PUBLIC_URL", "http://127.0.0.1:8080"), "Externally reachable Hub URL for cluster agents")
	agentImage := flag.String("agent-image", os.Getenv("OPENCUBE_AGENT_IMAGE"), "Container image for rendered opencube-agent manifests (defaults to ghcr.io/bugosvi/opencube-agent:<version>)")
	secret := flag.String("signing-secret", os.Getenv("OPENCUBE_SIGNING_SECRET"), "HMAC signing secret (>=16 chars); auto-generated if empty")
	enableDevOIDC := flag.Bool("enable-dev-oidc", envOr("OPENCUBE_ENABLE_DEV_OIDC", "false") == "true", "Enable local OIDC-compatible login issuer for local dev only")
	oidcIssuer := flag.String("oidc-issuer-url", os.Getenv("OPENCUBE_OIDC_ISSUER_URL"), "Corporate OIDC IdP issuer URL")
	oidcClientID := flag.String("oidc-client-id", os.Getenv("OPENCUBE_OIDC_CLIENT_ID"), "Corporate OIDC client ID")
	oidcClientSecret := flag.String("oidc-client-secret", os.Getenv("OPENCUBE_OIDC_CLIENT_SECRET"), "Optional corporate OIDC confidential client secret for PKCE code exchange")
	oidcProvidersJSON := flag.String("oidc-providers", os.Getenv("OPENCUBE_OIDC_PROVIDERS"), "Optional JSON array of OIDCProviderConfig objects for multi-IdP OIDC")
	spiffeTrustDomain := flag.String("spiffe-trust-domain", os.Getenv("OPENCUBE_SPIFFE_TRUST_DOMAIN"), "Optional SPIFFE trust domain for cluster agent JWT-SVID attestation (e.g. opencube.enterprise)")
	spiffeJWKSURL := flag.String("spiffe-jwks-url", os.Getenv("OPENCUBE_SPIFFE_JWKS_URL"), "Optional SPIFFE bundle / JWKS HTTPS URL for verifying agent JWT-SVIDs")
	rancherURL := flag.String("rancher-url", os.Getenv("OPENCUBE_RANCHER_URL"), "Optional Rancher server URL for /v3/clusters inventory discovery (soft dependency; Fleet is never used)")
	rancherToken := flag.String("rancher-token", os.Getenv("OPENCUBE_RANCHER_TOKEN"), "Optional Rancher API bearer token")
	corsOrigins := flag.String("cors-allowed-origins", os.Getenv("OPENCUBE_CORS_ALLOWED_ORIGINS"), "Comma-separated list of allowed CORS origins (empty = same-origin only)")
	githubToken := flag.String("github-token", os.Getenv("OPENCUBE_GITHUB_TOKEN"), "GitHub App / installation token for Git Bridge")
	gitlabToken := flag.String("gitlab-token", os.Getenv("OPENCUBE_GITLAB_TOKEN"), "GitLab token for Git Bridge")
	argoToken := flag.String("argo-token", os.Getenv("OPENCUBE_ARGO_TOKEN"), "Argo CD API bearer token (BYO Argo)")
	argoAllowedServers := flag.String("argo-allowed-servers", os.Getenv("OPENCUBE_ARGO_ALLOWED_SERVERS"), "Comma-separated allowlist of Argo CD server URLs permitted to receive the Hub Argo bearer token")
	llmEndpoint := flag.String("llm-endpoint", os.Getenv("OPENCUBE_LLM_ENDPOINT"), "Optional BYO OpenAI-compatible Chat Completions endpoint (HTTPS or loopback)")
	llmAPIKey := flag.String("llm-api-key", os.Getenv("OPENCUBE_LLM_API_KEY"), "Optional Hub-scoped BYO LLM API key (never sent to agents or sidecars)")
	llmModel := flag.String("llm-model", envOr("OPENCUBE_LLM_MODEL", llm.DefaultModel), "BYO LLM model identifier")
	chatopsWebhookURL := flag.String("chatops-webhook-url", os.Getenv("OPENCUBE_CHATOPS_WEBHOOK_URL"), "Optional HTTPS Slack, Teams, or Generic ChatOps webhook URL")
	chatopsProvider := flag.String("chatops-provider", envOr("OPENCUBE_CHATOPS_PROVIDER", ""), "Optional ChatOps provider: slack, teams, or generic (auto-detected if empty)")
	chatopsSigningSecret := flag.String("chatops-signing-secret", os.Getenv("OPENCUBE_CHATOPS_SIGNING_SECRET"), "Optional HMAC-SHA256 signing secret for generic ChatOps webhooks")
	metricsBearerToken := flag.String("metrics-bearer-token", os.Getenv("OPENCUBE_METRICS_TOKEN"), "Optional bearer token protecting Prometheus /metrics endpoint")
	reposDir := flag.String("repos-dir", envOr("OPENCUBE_REPOS_DIR", "./opencube-gitops-repos"), "Directory for local GitOps repositories")
	soakDurationStr := flag.String("soak-duration", envOr("OPENCUBE_SOAK_DURATION", "15m"), "Post-merge soak verification window for auto-git proposals (e.g. 15m)")
	runbookSigningSecret := flag.String("runbook-signing-secret", os.Getenv("OPENCUBE_RUNBOOK_SIGNING_SECRET"), "HMAC-SHA256 signing secret for custom Runbooks (defaults to --signing-secret)")
	uiDir := flag.String("ui-dir", os.Getenv("OPENCUBE_UI_DIR"), "Optional override directory for static UI assets")
	flag.Parse()

	soakDur, err := time.ParseDuration(strings.TrimSpace(*soakDurationStr))
	if err != nil || soakDur <= 0 {
		log.Fatalf("invalid --soak-duration %q: must be a positive duration (e.g. 15m)", *soakDurationStr)
	}

	var mode domain.HubMode
	switch domain.HubMode(strings.TrimSpace(*hubMode)) {
	case domain.HubModeSingle:
		mode = domain.HubModeSingle
	case domain.HubModeMulti:
		mode = domain.HubModeMulti
	default:
		log.Fatalf("invalid --hub-mode %q: must be 'single' or 'multi'", *hubMode)
	}

	var extraIDPs []auth.OIDCProviderConfig
	if raw := strings.TrimSpace(*oidcProvidersJSON); raw != "" {
		if err := json.Unmarshal([]byte(raw), &extraIDPs); err != nil {
			log.Fatalf("invalid --oidc-providers JSON: %v", err)
		}
	}

	if !*enableDevOIDC && strings.TrimSpace(*oidcIssuer) == "" && len(extraIDPs) == 0 {
		log.Fatalf("authentication configuration required: configure --oidc-issuer-url, --oidc-providers, or explicitly pass --enable-dev-oidc=true for local development")
	}

	signingSecret := *secret
	if len(signingSecret) < 16 {
		buf := make([]byte, 24)
		_, _ = rand.Read(buf)
		signingSecret = hex.EncodeToString(buf)
		log.Printf("WARNING: OPENCUBE_SIGNING_SECRET not set (<16 bytes); using ephemeral random signing key (tokens will invalidate on restart)")
	}

	driver := strings.ToLower(strings.TrimSpace(*dbDriver))
	var st store.Store
	switch driver {
	case "", "sqlite":
		driver = "sqlite"
		if err := os.MkdirAll(filepath.Dir(*dbPath), 0o755); err != nil {
			log.Fatalf("prepare db directory: %v", err)
		}
		sq, err := store.NewSQLiteStore(*dbPath)
		if err != nil {
			log.Fatalf("open sqlite store: %v", err)
		}
		st = sq
	case "postgres", "postgresql":
		driver = "postgres"
		if strings.TrimSpace(*databaseURL) == "" {
			log.Fatalf("--database-url (or OPENCUBE_DATABASE_URL) is required when --db-driver=postgres")
		}
		initCtx, initCancel := context.WithTimeout(context.Background(), 20*time.Second)
		pg, err := store.NewPostgresStore(initCtx, *databaseURL)
		initCancel()
		if err != nil {
			log.Fatalf("open postgres store (%s): %v", store.RedactDatabaseURL(*databaseURL), err)
		}
		log.Printf("OpenCube Hub connected to PostgreSQL (%s)", store.RedactDatabaseURL(*databaseURL))
		st = pg
	default:
		log.Fatalf("invalid --db-driver %q: must be 'sqlite' or 'postgres'", *dbDriver)
	}
	defer st.Close()

	authn, err := auth.NewAuthenticator(auth.Config{
		SigningSecret:     []byte(signingSecret),
		EnableDevOIDC:     *enableDevOIDC,
		OIDCIssuerURL:     strings.TrimSpace(*oidcIssuer),
		OIDCClientID:      strings.TrimSpace(*oidcClientID),
		OIDCClientSecret:  strings.TrimSpace(*oidcClientSecret),
		OIDCProviders:     extraIDPs,
		SPIFFETrustDomain: strings.TrimSpace(*spiffeTrustDomain),
		SPIFFEJWKSURL:     strings.TrimSpace(*spiffeJWKSURL),
	})
	if err != nil {
		log.Fatalf("init auth: %v", err)
	}

	investigator, err := llm.NewInvestigator(llm.Config{
		Endpoint: *llmEndpoint,
		APIKey:   *llmAPIKey,
		Model:    *llmModel,
	})
	if err != nil {
		log.Fatalf("init llm investigator: %v", err)
	}

	rancherAdapter, err := rancher.NewAdapter(rancher.Config{
		ServerURL:   *rancherURL,
		BearerToken: *rancherToken,
	})
	if err != nil {
		log.Fatalf("init rancher adapter: %v", err)
	}

	metricsReg := telemetry.NewRegistry()
	notifier, err := notify.NewDispatcher(notify.Config{
		WebhookURL:    strings.TrimSpace(*chatopsWebhookURL),
		Provider:      strings.TrimSpace(*chatopsProvider),
		SigningSecret: strings.TrimSpace(*chatopsSigningSecret),
		OnDelivery:    metricsReg.RecordChatOps,
	})
	if err != nil {
		log.Fatalf("init chatops notifier: %v", err)
	}
	defer notifier.Close()

	var staticFS fs.FS
	if *uiDir != "" {
		staticFS = os.DirFS(*uiDir)
	} else if emb, err := uiassets.DistFS(); err == nil {
		staticFS = emb
	}

	rbSecret := strings.TrimSpace(*runbookSigningSecret)
	if rbSecret == "" {
		rbSecret = signingSecret
	}

	srv := hub.NewServer(hub.Config{
		HubMode:              mode,
		DBDriver:             driver,
		PublicHubURL:         *publicURL,
		AgentImage:           strings.TrimSpace(*agentImage),
		CORSAllowedOrigins:   splitCSV(*corsOrigins),
		SoakDuration:         soakDur,
		RunbookSigningSecret: []byte(rbSecret),
		Store:                st,
		Auth:                 authn,
		Guardrails:           guardrails.NewEngine(),
		Rules:                rules.NewEngine(),
		Investigator:         investigator,
		SidecarInjector:      sidecar.NewInjector(sidecar.Config{}),
		CAPIProvisioner:      capi.NewProvisioner(),
		RancherAdapter:       rancherAdapter,
		Notifier:             notifier,
		Metrics:              metricsReg,
		MetricsBearerToken:   strings.TrimSpace(*metricsBearerToken),
		GitBridge: gitbridge.NewBridge(gitbridge.Config{
			GitHubToken:   *githubToken,
			GitLabToken:   *gitlabToken,
			LocalReposDir: *reposDir,
		}),
		ArgoAdapter: argocd.NewAdapter(argocd.Config{
			BearerToken:       *argoToken,
			AllowedServerURLs: splitCSV(*argoAllowedServers),
		}),
		UIFS: staticFS,
	})

	httpSrv := &http.Server{
		Addr:              *listen,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go func() {
		log.Printf("OpenCube Hub %s (%s mode, db=%s) listening on %s", hub.Version, mode, driver, *listen)
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("http listen: %v", err)
		}
	}()

	<-ctx.Done()
	shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(shutCtx)
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func splitCSV(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}
