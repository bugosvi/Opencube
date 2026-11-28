package argocd

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/bugosvi/Opencube/internal/domain"
	"gopkg.in/yaml.v3"
)

var forbiddenMetadataHosts = map[string]bool{
	"metadata.google.internal": true,
	"metadata.goog":            true,
	"metadata.azure.internal":  true,
	"instance-data":            true,
}

func refuseRedirects(_ *http.Request, _ []*http.Request) error {
	return http.ErrUseLastResponse
}

func validateArgoServerURL(raw string) error {
	if err := domain.ValidateHTTPURL(raw); err != nil {
		return err
	}
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return err
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("query strings and fragments are forbidden on Argo CD server_url")
	}
	host := strings.TrimRight(strings.ToLower(u.Hostname()), ".")
	if forbiddenMetadataHosts[host] {
		return fmt.Errorf("Argo CD host %q is forbidden (cloud metadata endpoint)", host)
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() ||
			ip.Equal(net.ParseIP("169.254.169.254")) ||
			ip.Equal(net.ParseIP("100.100.100.200")) ||
			ip.Equal(net.ParseIP("fd00:ec2::254")) {
			return fmt.Errorf("Argo CD IP %q is forbidden (link-local/metadata address)", host)
		}
	}
	return nil
}

type Config struct {
	BearerToken       string
	AllowedServerURLs []string
	HTTPClient        *http.Client
}

type Adapter struct {
	cfg            Config
	allowedOrigins map[string]struct{}
}

func NewAdapter(cfg Config) *Adapter {
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{
			Timeout:       10 * time.Second,
			CheckRedirect: refuseRedirects,
		}
	} else {
		copied := *cfg.HTTPClient
		copied.CheckRedirect = refuseRedirects
		cfg.HTTPClient = &copied
	}
	allowed := make(map[string]struct{})
	for _, raw := range cfg.AllowedServerURLs {
		if orig := normalizeOrigin(raw); orig != "" {
			allowed[orig] = struct{}{}
		}
	}
	return &Adapter{
		cfg:            cfg,
		allowedOrigins: allowed,
	}
}

func normalizeOrigin(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return ""
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return ""
	}
	return scheme + "://" + strings.ToLower(u.Host)
}

func (a *Adapter) canSendToken(serverURL string) bool {
	if a.cfg.BearerToken == "" || len(a.allowedOrigins) == 0 {
		return false
	}
	orig := normalizeOrigin(serverURL)
	if orig == "" {
		return false
	}
	_, ok := a.allowedOrigins[orig]
	return ok
}

type SyncSnapshot struct {
	SyncStatus    string `json:"sync_status"`
	HealthStatus  string `json:"health_status"`
	LastSyncedRev string `json:"last_synced_rev"`
	Summary       string `json:"summary"`
}

// RefreshStatus queries an existing BYO Argo CD API when ServerURL is configured,
// returning real errors on failure rather than fabricating a Synced state.
// When ServerURL is empty, it reports Pending/Unknown awaiting asynchronous Git reconciliation.
func (a *Adapter) RefreshStatus(ctx context.Context, binding *domain.ArgoBinding, expectedRevision string) (*SyncSnapshot, error) {
	if binding == nil {
		return nil, fmt.Errorf("missing argo binding")
	}

	serverURL := strings.TrimSpace(binding.ServerURL)
	if serverURL != "" {
		if err := validateArgoServerURL(serverURL); err != nil {
			return nil, fmt.Errorf("invalid argo server_url: %w", err)
		}
		if strings.TrimSpace(binding.ApplicationName) == "" {
			return nil, fmt.Errorf("missing argo application_name")
		}
		apiURL := fmt.Sprintf("%s/api/v1/applications/%s?refresh=normal",
			strings.TrimRight(serverURL, "/"),
			url.PathEscape(binding.ApplicationName),
		)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiURL, nil)
		if err != nil {
			return nil, fmt.Errorf("build argo request: %w", err)
		}
		if a.canSendToken(serverURL) {
			req.Header.Set("Authorization", "Bearer "+a.cfg.BearerToken)
		}
		resp, err := a.cfg.HTTPClient.Do(req)
		if err != nil {
			return nil, fmt.Errorf("query argo server: %w", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode >= 300 && resp.StatusCode < 400 {
			return nil, fmt.Errorf("argo server returned redirect HTTP %d: redirects are refused to protect credentials", resp.StatusCode)
		}
		if resp.StatusCode != http.StatusOK {
			msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
			return nil, fmt.Errorf("argo server returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(msg)))
		}
		var appResp struct {
			Status struct {
				Sync struct {
					Status   string `json:"status"`
					Revision string `json:"revision"`
				} `json:"sync"`
				Health struct {
					Status string `json:"status"`
				} `json:"health"`
			} `json:"status"`
		}
		if err := json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(&appResp); err != nil {
			return nil, fmt.Errorf("decode argo response: %w", err)
		}
		if appResp.Status.Sync.Status == "" {
			return nil, fmt.Errorf("argo response missing status.sync.status for application %q", binding.ApplicationName)
		}
		healthStatus := appResp.Status.Health.Status
		if healthStatus == "" {
			healthStatus = "Unknown"
		}
		shortRev := appResp.Status.Sync.Revision
		if len(shortRev) > 12 {
			shortRev = shortRev[:12]
		}
		return &SyncSnapshot{
			SyncStatus:    appResp.Status.Sync.Status,
			HealthStatus:  healthStatus,
			LastSyncedRev: appResp.Status.Sync.Revision,
			Summary:       fmt.Sprintf("Argo CD Application %q reconciled: %s / %s @ %s", binding.ApplicationName, appResp.Status.Sync.Status, healthStatus, shortRev),
		}, nil
	}

	// No live Argo CD API configured: report honest Pending/Unknown state awaiting asynchronous Git polling/webhook.
	rev := expectedRevision
	if rev == "" {
		rev = binding.LastSyncedRev
	}
	shortRev := rev
	if len(shortRev) > 12 {
		shortRev = shortRev[:12]
	}
	summary := fmt.Sprintf("Argo CD Application %q (%s) pending asynchronous Git reconciliation (no live Argo server configured)", binding.ApplicationName, binding.Mode)
	if shortRev != "" {
		summary = fmt.Sprintf("Argo CD Application %q (%s) pending asynchronous Git reconciliation @ %s (no live Argo server configured)", binding.ApplicationName, binding.Mode, shortRev)
	}
	return &SyncSnapshot{
		SyncStatus:    "Pending",
		HealthStatus:  "Unknown",
		LastSyncedRev: rev,
		Summary:       summary,
	}, nil
}

// RenderOnboardingManifests produces declarative Argo CD AppProject + Application manifests for an imported cluster
// using structured YAML marshaling to prevent YAML injection.
func RenderOnboardingManifests(cluster *domain.Cluster, gitBinding *domain.GitBinding, argoBinding *domain.ArgoBinding) string {
	destServer := cluster.APIServerURL
	if destServer == "" {
		destServer = "https://kubernetes.default.svc"
	}
	project := argoBinding.AppProject
	if project == "" {
		project = "opencube-managed"
	}
	appName := argoBinding.ApplicationName
	if appName == "" {
		appName = cluster.Name + "-workloads"
	}

	sourceRepos := []string{gitBinding.RepoURL}
	if pURL := strings.TrimSpace(gitBinding.PolicyRepoURL); pURL != "" && pURL != gitBinding.RepoURL {
		sourceRepos = append(sourceRepos, pURL)
	}

	appProject := map[string]any{
		"apiVersion": "argoproj.io/v1alpha1",
		"kind":       "AppProject",
		"metadata": map[string]any{
			"name":      project,
			"namespace": "argocd",
		},
		"spec": map[string]any{
			"description": fmt.Sprintf("OpenCube GitOps boundary for cluster %s", cluster.Name),
			"sourceRepos": sourceRepos,
			"destinations": []map[string]any{
				{
					"namespace": "*",
					"server":    destServer,
				},
			},
		},
	}

	application := map[string]any{
		"apiVersion": "argoproj.io/v1alpha1",
		"kind":       "Application",
		"metadata": map[string]any{
			"name":      appName,
			"namespace": "argocd",
			"labels": map[string]string{
				"opencube.io/cluster-id": cluster.ID,
			},
		},
		"spec": map[string]any{
			"project": project,
			"source": map[string]any{
				"repoURL":        gitBinding.RepoURL,
				"targetRevision": gitBinding.BaseBranch,
				"path":           gitBinding.ManifestRoot,
			},
			"destination": map[string]any{
				"server": destServer,
			},
			"syncPolicy": map[string]any{
				"automated": map[string]any{
					"prune":    false,
					"selfHeal": true,
				},
			},
		},
	}

	return marshalMultiDocYAML(appProject, application)
}

func marshalMultiDocYAML(docs ...any) string {
	var parts []string
	for _, doc := range docs {
		var sb strings.Builder
		enc := yaml.NewEncoder(&sb)
		enc.SetIndent(2)
		if err := enc.Encode(doc); err == nil {
			_ = enc.Close()
			parts = append(parts, strings.TrimRight(sb.String(), "\n"))
		}
	}
	return strings.Join(parts, "\n---\n") + "\n"
}
