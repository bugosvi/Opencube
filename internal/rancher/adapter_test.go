package rancher

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestValidateEndpointURLHardening(t *testing.T) {
	valid := []string{
		"",
		"https://rancher.corp.example.com",
		"https://rancher.internal:8443",
		"http://127.0.0.1:8080",
		"http://localhost:8443",
		"http://[::1]:8080",
	}
	for _, raw := range valid {
		if err := ValidateEndpointURL(raw); err != nil {
			t.Fatalf("expected %q to be valid, got %v", raw, err)
		}
	}

	invalid := []string{
		"http://rancher.corp.example.com",
		"https://token:secret@rancher.corp.example.com",
		"http://169.254.169.254/latest/meta-data",
		"https://169.254.169.254",
		"https://100.100.100.200/latest",
		"https://[fd00:ec2::254]/latest",
		"https://metadata.google.internal",
		"https://metadata.google.internal.",
		"https://rancher.corp.example.com?foo=bar",
		"https://rancher.corp.example.com#frag",
		"https://[fe80::1]:8443",
		"https://0.0.0.0:8443",
		"ftp://rancher.corp.example.com",
		"https://rancher.corp.example.com/bad\x00path",
	}
	for _, raw := range invalid {
		if err := ValidateEndpointURL(raw); err == nil {
			t.Fatalf("expected %q to be rejected", raw)
		}
	}
}

func TestDiscoverClustersAndDeepLinks(t *testing.T) {
	const token = "token-rancher-v3-secret"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v3/clusters" {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+token {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": []map[string]any{
				{
					"id":          "c-m-rke2prod",
					"name":        "Prod EU RKE2",
					"displayName": "Prod EU RKE2",
					"provider":    "rke2",
					"state":       "active",
					"nodeCount":   6,
					"apiEndpoint": "https://k8s-prod-eu.internal:6443",
					"version": map[string]any{
						"gitVersion": "v1.31.2+rke2r1",
					},
					"labels": map[string]string{
						"env":    "prod",
						"region": "eu-central-1",
					},
				},
				{
					"id":          "c-m-eksstage",
					"displayName": "staging-eks-01",
					"driver":      "eks",
					"state":       "active",
					"status": map[string]any{
						"nodeCount":   3,
						"apiEndpoint": "https://eks-stage.amazonaws.com",
						"version": map[string]any{
							"gitVersion": "v1.30.4-eks",
						},
					},
				},
			},
		})
	}))
	defer srv.Close()

	adp, err := NewAdapter(Config{
		ServerURL:   srv.URL,
		BearerToken: token,
	})
	if err != nil {
		t.Fatalf("NewAdapter: %v", err)
	}
	if !adp.IsConfigured() {
		t.Fatalf("expected adapter to be configured")
	}

	clusters, err := adp.DiscoverClusters(context.Background())
	if err != nil {
		t.Fatalf("DiscoverClusters: %v", err)
	}
	if len(clusters) != 2 {
		t.Fatalf("expected 2 clusters, got %d", len(clusters))
	}

	c0 := clusters[0]
	if c0.RancherID != "c-m-rke2prod" || c0.Name != "prod-eu-rke2" || c0.Distribution != "rke2" || c0.NodeCount != 6 {
		t.Fatalf("unexpected cluster[0]: %+v", c0)
	}
	wantDeepLink := srv.URL + "/dashboard/c/c-m-rke2prod/explorer"
	if c0.RancherUIURL != wantDeepLink {
		t.Fatalf("expected deep link %q, got %q", wantDeepLink, c0.RancherUIURL)
	}
	if c0.KubernetesVersion != "v1.31.2+rke2r1" || c0.Labels["env"] != "prod" {
		t.Fatalf("unexpected version/labels: %+v", c0)
	}

	c1 := clusters[1]
	if c1.RancherID != "c-m-eksstage" || c1.Distribution != "eks" || c1.NodeCount != 3 || c1.KubernetesVersion != "v1.30.4-eks" {
		t.Fatalf("unexpected cluster[1]: %+v", c1)
	}
}

func TestAdapterBlocksRedirectsAndOversizedResponses(t *testing.T) {
	leakedToTarget := false
	evilTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			leakedToTarget = true
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer evilTarget.Close()

	redirectSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, evilTarget.URL+"/steal", http.StatusFound)
	}))
	defer redirectSrv.Close()

	adp, err := NewAdapter(Config{
		ServerURL:   redirectSrv.URL,
		BearerToken: "token-super-secret",
	})
	if err != nil {
		t.Fatalf("NewAdapter: %v", err)
	}
	_, err = adp.DiscoverClusters(context.Background())
	if err == nil || !strings.Contains(err.Error(), "redirect") {
		t.Fatalf("expected redirect refusal error, got %v", err)
	}
	if strings.Contains(err.Error(), "token-super-secret") {
		t.Fatalf("error leaked bearer token: %v", err)
	}
	if leakedToTarget {
		t.Fatalf("bearer token leaked across HTTP redirect")
	}

	oversizeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"data":[{"id":"` + strings.Repeat("a", 2048) + `"}]}`))
	}))
	defer oversizeSrv.Close()

	smallCapAdp, err := NewAdapter(Config{
		ServerURL:        oversizeSrv.URL,
		MaxResponseBytes: 512,
	})
	if err != nil {
		t.Fatalf("NewAdapter: %v", err)
	}
	if _, err := smallCapAdp.DiscoverClusters(context.Background()); err == nil || !strings.Contains(err.Error(), "exceeded maximum") {
		t.Fatalf("expected response size cap error, got %v", err)
	}

	traversalSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"data":[{"id":"../escape","name":"bad"}]}`))
	}))
	defer traversalSrv.Close()

	travAdp, _ := NewAdapter(Config{ServerURL: traversalSrv.URL})
	if _, err := travAdp.DiscoverClusters(context.Background()); err == nil {
		t.Fatalf("expected path traversal cluster id to be rejected")
	}
}

func TestDiscoverClustersPaginationAndSameOriginEnforcement(t *testing.T) {
	var baseURL string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Query().Get("marker") == "" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": []map[string]any{{"id": "c-m-page1", "name": "cluster-p1", "provider": "rke2"}},
				"pagination": map[string]any{
					"next": baseURL + "/v3/clusters?marker=p2",
				},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": []map[string]any{{"id": "c-m-page2", "name": "cluster-p2", "provider": "eks"}},
		})
	}))
	defer srv.Close()
	baseURL = srv.URL

	adp, err := NewAdapter(Config{ServerURL: srv.URL, BearerToken: "tok"})
	if err != nil {
		t.Fatalf("NewAdapter: %v", err)
	}
	list, err := adp.DiscoverClusters(context.Background())
	if err != nil || len(list) != 2 || list[0].RancherID != "c-m-page1" || list[1].RancherID != "c-m-page2" {
		t.Fatalf("expected 2 clusters across paginated Rancher responses, got %+v err=%v", list, err)
	}

	// Cross-origin pagination.next must be rejected to prevent bearer token exfiltration
	evilSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": []map[string]any{{"id": "c-m-1", "name": "cls-1", "provider": "rke2"}},
			"pagination": map[string]any{
				"next": "https://attacker.example.com/steal-token",
			},
		})
	}))
	defer evilSrv.Close()
	evilAdp, _ := NewAdapter(Config{ServerURL: evilSrv.URL, BearerToken: "tok"})
	if _, err := evilAdp.DiscoverClusters(context.Background()); err == nil {
		t.Fatalf("expected cross-origin pagination.next to be rejected")
	}
}
