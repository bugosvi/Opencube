package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"flag"
	"io/fs"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/bugosvi/Opencube/internal/argocd"
	"github.com/bugosvi/Opencube/internal/auth"
	"github.com/bugosvi/Opencube/internal/domain"
	"github.com/bugosvi/Opencube/internal/gitbridge"
	"github.com/bugosvi/Opencube/internal/guardrails"
	"github.com/bugosvi/Opencube/internal/hub"
	"github.com/bugosvi/Opencube/internal/rules"
	"github.com/bugosvi/Opencube/internal/store"
	uiassets "github.com/bugosvi/Opencube/ui"
)

func main() {
	listen := flag.String("listen", envOr("OPENCUBE_LISTEN", ":8080"), "HTTP listen address")
	dbPath := flag.String("db", envOr("OPENCUBE_DB", "./opencube-hub.db"), "SQLite database path")
	hubMode := flag.String("hub-mode", envOr("OPENCUBE_HUB_MODE", "multi"), "Hub mode: single or multi")
	publicURL := flag.String("public-hub-url", envOr("OPENCUBE_PUBLIC_URL", "http://127.0.0.1:8080"), "Externally reachable Hub URL for cluster agents")
	secret := flag.String("signing-secret", os.Getenv("OPENCUBE_SIGNING_SECRET"), "HMAC signing secret (>=16 chars); auto-generated if empty")
	enableDevOIDC := flag.Bool("enable-dev-oidc", envOr("OPENCUBE_ENABLE_DEV_OIDC", "true") == "true", "Enable local OIDC-compatible login issuer for POC/dev")
	oidcIssuer := flag.String("oidc-issuer-url", os.Getenv("OPENCUBE_OIDC_ISSUER_URL"), "Corporate OIDC IdP issuer URL")
	oidcClientID := flag.String("oidc-client-id", os.Getenv("OPENCUBE_OIDC_CLIENT_ID"), "Corporate OIDC client ID")
	githubToken := flag.String("github-token", os.Getenv("OPENCUBE_GITHUB_TOKEN"), "GitHub App / installation token for Git Bridge")
	gitlabToken := flag.String("gitlab-token", os.Getenv("OPENCUBE_GITLAB_TOKEN"), "GitLab token for Git Bridge")
	argoToken := flag.String("argo-token", os.Getenv("OPENCUBE_ARGO_TOKEN"), "Argo CD API bearer token (BYO Argo)")
	reposDir := flag.String("repos-dir", envOr("OPENCUBE_REPOS_DIR", "./opencube-gitops-repos"), "Directory for local GitOps repositories")
	uiDir := flag.String("ui-dir", os.Getenv("OPENCUBE_UI_DIR"), "Optional override directory for static UI assets")
	flag.Parse()

	signingSecret := *secret
	if len(signingSecret) < 16 {
		buf := make([]byte, 24)
		_, _ = rand.Read(buf)
		signingSecret = hex.EncodeToString(buf)
	}

	if err := os.MkdirAll(filepath.Dir(*dbPath), 0o755); err != nil {
		log.Fatalf("prepare db directory: %v", err)
	}
	st, err := store.NewSQLiteStore(*dbPath)
	if err != nil {
		log.Fatalf("open store: %v", err)
	}
	defer st.Close()

	authn, err := auth.NewAuthenticator(auth.Config{
		SigningSecret: []byte(signingSecret),
		EnableDevOIDC: *enableDevOIDC,
		OIDCIssuerURL: *oidcIssuer,
		OIDCClientID:  *oidcClientID,
	})
	if err != nil {
		log.Fatalf("init auth: %v", err)
	}

	var staticFS fs.FS
	if *uiDir != "" {
		staticFS = os.DirFS(*uiDir)
	} else if emb, err := uiassets.DistFS(); err == nil {
		staticFS = emb
	}

	mode := domain.HubModeMulti
	if *hubMode == string(domain.HubModeSingle) {
		mode = domain.HubModeSingle
	}

	srv := hub.NewServer(hub.Config{
		HubMode:      mode,
		PublicHubURL: *publicURL,
		Store:        st,
		Auth:         authn,
		Guardrails:   guardrails.NewEngine(),
		Rules:        rules.NewEngine(),
		GitBridge: gitbridge.NewBridge(gitbridge.Config{
			GitHubToken:   *githubToken,
			GitLabToken:   *gitlabToken,
			LocalReposDir: *reposDir,
		}),
		ArgoAdapter: argocd.NewAdapter(argocd.Config{
			BearerToken: *argoToken,
		}),
		UIFS: staticFS,
	})

	httpSrv := &http.Server{
		Addr:              *listen,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go func() {
		log.Printf("OpenCube Hub %s (%s mode) listening on %s", hub.Version, mode, *listen)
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
