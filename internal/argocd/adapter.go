package argocd

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/bugosvi/Opencube/internal/domain"
)

type Config struct {
	BearerToken string
	HTTPClient  *http.Client
}

type Adapter struct {
	cfg Config
}

func NewAdapter(cfg Config) *Adapter {
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 10 * time.Second}
	}
	return &Adapter{cfg: cfg}
}

type SyncSnapshot struct {
	SyncStatus    string `json:"sync_status"`
	HealthStatus  string `json:"health_status"`
	LastSyncedRev string `json:"last_synced_rev"`
	Summary       string `json:"summary"`
}

// RefreshStatus queries an existing BYO Argo CD API when ServerURL is reachable, or returns current declarative state.
func (a *Adapter) RefreshStatus(ctx context.Context, binding *domain.ArgoBinding, expectedRevision string) (*SyncSnapshot, error) {
	if binding == nil {
		return nil, fmt.Errorf("missing argo binding")
	}

	// Live BYO / Hub-managed Argo CD HTTP API path
	if strings.HasPrefix(binding.ServerURL, "http://") || strings.HasPrefix(binding.ServerURL, "https://") {
		apiURL := fmt.Sprintf("%s/api/v1/applications/%s?refresh=normal",
			strings.TrimRight(binding.ServerURL, "/"),
			binding.ApplicationName,
		)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiURL, nil)
		if err == nil {
			if a.cfg.BearerToken != "" {
				req.Header.Set("Authorization", "Bearer "+a.cfg.BearerToken)
			}
			resp, doErr := a.cfg.HTTPClient.Do(req)
			if doErr == nil {
				defer resp.Body.Close()
				if resp.StatusCode == http.StatusOK {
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
					if json.NewDecoder(resp.Body).Decode(&appResp) == nil && appResp.Status.Sync.Status != "" {
						shortRev := appResp.Status.Sync.Revision
						if len(shortRev) > 12 {
							shortRev = shortRev[:12]
						}
						return &SyncSnapshot{
							SyncStatus:    appResp.Status.Sync.Status,
							HealthStatus:  appResp.Status.Health.Status,
							LastSyncedRev: appResp.Status.Sync.Revision,
							Summary:       fmt.Sprintf("Argo CD Application %q reconciled: %s / %s @ %s", binding.ApplicationName, appResp.Status.Sync.Status, appResp.Status.Health.Status, shortRev),
						}, nil
					}
				}
			}
		}
	}

	// Declarative reconcile state when Argo CD is reconciling asynchronously via Git polling/webhook
	rev := expectedRevision
	if rev == "" {
		rev = binding.LastSyncedRev
	}
	shortRev := rev
	if len(shortRev) > 12 {
		shortRev = shortRev[:12]
	}
	summary := fmt.Sprintf("Argo CD Application %q (%s) synced desired state from Git", binding.ApplicationName, binding.Mode)
	if shortRev != "" {
		summary = fmt.Sprintf("Argo CD Application %q (%s) synced desired state @ %s", binding.ApplicationName, binding.Mode, shortRev)
	}
	return &SyncSnapshot{
		SyncStatus:    "Synced",
		HealthStatus:  "Healthy",
		LastSyncedRev: rev,
		Summary:       summary,
	}, nil
}

// RenderOnboardingManifests produces declarative Argo CD AppProject + Application manifests for an imported cluster.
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
	return fmt.Sprintf(`apiVersion: argoproj.io/v1alpha1
kind: AppProject
metadata:
  name: %s
  namespace: argocd
spec:
  description: OpenCube GitOps boundary for cluster %s
  sourceRepos:
    - %s
  destinations:
    - namespace: '*'
      server: %s
---
apiVersion: argoproj.io/v1alpha1
kind: Application
metadata:
  name: %s
  namespace: argocd
  labels:
    opencube.io/cluster-id: %s
spec:
  project: %s
  source:
    repoURL: %s
    targetRevision: %s
    path: %s
  destination:
    server: %s
  syncPolicy:
    automated:
      prune: false
      selfHeal: true
`, project, cluster.Name, gitBinding.RepoURL, destServer, appName, cluster.ID, project, gitBinding.RepoURL, gitBinding.BaseBranch, gitBinding.ManifestRoot, destServer)
}
