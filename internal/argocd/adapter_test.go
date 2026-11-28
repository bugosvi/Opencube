package argocd

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/bugosvi/Opencube/internal/domain"
	"gopkg.in/yaml.v3"
)

func TestArgoCDAdapterBYOAndManifests(t *testing.T) {
	var seenAuth string
	argoSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenAuth = r.Header.Get("Authorization")
		if r.URL.Path == "/api/v1/applications/prod-eu-workloads" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status": map[string]any{
					"sync":   map[string]any{"status": "Synced", "revision": "9f8e7d6c5b4a3210"},
					"health": map[string]any{"status": "Healthy"},
				},
			})
			return
		}
		http.Error(w, "upstream failure", http.StatusInternalServerError)
	}))
	defer argoSrv.Close()

	// 1. Allowlisted Argo server receives BearerToken and returns live Synced/Healthy state
	adapter := NewAdapter(Config{
		BearerToken:       "argo-token",
		AllowedServerURLs: []string{argoSrv.URL},
		HTTPClient:        argoSrv.Client(),
	})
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
	if seenAuth != "Bearer argo-token" {
		t.Fatalf("expected allowlisted Argo server to receive bearer token, got %q", seenAuth)
	}
	if snap.SyncStatus != "Synced" || snap.HealthStatus != "Healthy" || !strings.Contains(snap.Summary, "9f8e7d6c5b4a") {
		t.Fatalf("unexpected argo snapshot: %+v", snap)
	}

	// 2. Argo HTTP error MUST return real error and NEVER fabricate Synced/Healthy
	errBinding := *binding
	errBinding.ApplicationName = "broken-app"
	if snapErr, err := adapter.RefreshStatus(context.Background(), &errBinding, "abc123"); err == nil {
		t.Fatalf("expected error on HTTP 500 from Argo CD, got fabricated snapshot: %+v", snapErr)
	}

	// 3. Non-allowlisted Argo server MUST NOT receive BearerToken (SSRF token protection)
	seenAuth = ""
	unlistedAdapter := NewAdapter(Config{
		BearerToken:       "super-secret-argo-token",
		AllowedServerURLs: []string{"https://trusted-argocd.internal"},
		HTTPClient:        argoSrv.Client(),
	})
	if _, err := unlistedAdapter.RefreshStatus(context.Background(), binding, ""); err != nil {
		t.Fatalf("RefreshStatus unlisted: %v", err)
	}
	if seenAuth != "" {
		t.Fatalf("expected BearerToken NOT to be sent to non-allowlisted server, got %q", seenAuth)
	}

	// 4. Empty ServerURL MUST return Pending/Unknown (NOT Synced/Healthy)
	noServerBinding := &domain.ArgoBinding{
		ClusterID:       "cls-1",
		Mode:            "byo",
		ApplicationName: "prod-eu-workloads",
	}
	pendingSnap, err := adapter.RefreshStatus(context.Background(), noServerBinding, "abc123456789")
	if err != nil {
		t.Fatalf("RefreshStatus empty ServerURL: %v", err)
	}
	if pendingSnap.SyncStatus != "Pending" || pendingSnap.HealthStatus != "Unknown" {
		t.Fatalf("expected Pending/Unknown when ServerURL is empty, got %+v", pendingSnap)
	}

	// 5. YAML injection safety in RenderOnboardingManifests
	manifests := RenderOnboardingManifests(
		&domain.Cluster{ID: "cls-1", Name: "prod-eu\n  injected: true", APIServerURL: "https://k8s.prod-eu.internal:6443"},
		&domain.GitBinding{RepoURL: "https://github.com/acme/prod-eu-gitops", BaseBranch: "main", ManifestRoot: "workloads"},
		binding,
	)
	dec := yaml.NewDecoder(bytes.NewReader([]byte(manifests)))
	var docs []map[string]any
	for {
		var d map[string]any
		err := dec.Decode(&d)
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("RenderOnboardingManifests produced invalid YAML: %v\n%s", err, manifests)
		}
		docs = append(docs, d)
	}
	if len(docs) != 2 || docs[0]["kind"] != "AppProject" || docs[1]["kind"] != "Application" {
		t.Fatalf("expected exactly 2 YAML docs (AppProject, Application), got %d", len(docs))
	}
	spec := docs[0]["spec"].(map[string]any)
	if _, injected := spec["injected"]; injected {
		t.Fatalf("YAML injection succeeded in AppProject spec: %+v", spec)
	}
}
