package argocd

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/bugosvi/Opencube/internal/domain"
)

func TestArgoCDAdapterBYOAndManifests(t *testing.T) {
	argoSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/applications/prod-eu-workloads" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status": map[string]any{
					"sync":   map[string]any{"status": "Synced", "revision": "9f8e7d6c5b4a3210"},
					"health": map[string]any{"status": "Healthy"},
				},
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer argoSrv.Close()

	adapter := NewAdapter(Config{BearerToken: "argo-token", HTTPClient: argoSrv.Client()})
	binding := &domain.ArgoBinding{
		ClusterID:       "cls-1",
		Mode:            "byo",
		ServerURL:       argoSrv.URL,
		ApplicationName: "prod-eu-workloads",
		AppProject:      "production",
	}
	snap, err := adapter.RefreshStatus(context.Background(), binding, "")
	if err != nil {
		t.Fatalf("RefreshStatus: %v", err)
	}
	if snap.SyncStatus != "Synced" || snap.HealthStatus != "Healthy" || !strings.Contains(snap.Summary, "9f8e7d6c5b4a") {
		t.Fatalf("unexpected argo snapshot: %+v", snap)
	}

	manifests := RenderOnboardingManifests(
		&domain.Cluster{ID: "cls-1", Name: "prod-eu", APIServerURL: "https://k8s.prod-eu.internal:6443"},
		&domain.GitBinding{RepoURL: "https://github.com/acme/prod-eu-gitops", BaseBranch: "main", ManifestRoot: "workloads"},
		binding,
	)
	if !strings.Contains(manifests, "kind: AppProject") || !strings.Contains(manifests, "kind: Application") {
		t.Fatalf("expected AppProject and Application manifests, got:\n%s", manifests)
	}
}
