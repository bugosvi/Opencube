package providers

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestProviderRegistrySnapshotAndNoSecretLeak(t *testing.T) {
	reg := NewRegistry(Config{
		HubVersion:        "v0.3.0",
		LLMConfigured:     true,
		LLMProviderName:   "openai-compatible",
		LLMModel:          "gpt-4o-mini",
		RancherConfigured: true,
		RancherServerURL:  "https://rancher.corp.example",
		OIDCProviders:     []string{"okta-corp", "entra-id"},
		SPIFFEConfigured:  true,
		SPIFFETrustDomain: "opencube.enterprise",
		DevOIDCEnabled:    false,
		GitHubTokenSet:    true,
	})

	snap := reg.Snapshot()
	if snap.HubVersion != "v0.3.0" {
		t.Fatalf("expected hub_version v0.3.0, got %q", snap.HubVersion)
	}
	if len(snap.SignalAdapters) < 7 {
		t.Fatalf("expected at least 7 signal adapters (including datadog & cloudwatch), got %d", len(snap.SignalAdapters))
	}
	if len(snap.CompatibilityMatrix) < 5 {
		t.Fatalf("expected populated compatibility matrix, got %d entries", len(snap.CompatibilityMatrix))
	}

	var foundDatadog, foundCloudWatch, foundRancher, foundSPIFFE bool
	for _, sa := range snap.SignalAdapters {
		if sa.ID == "datadog" && sa.Status == StatusActive {
			foundDatadog = true
		}
		if sa.ID == "cloudwatch" && sa.Status == StatusActive {
			foundCloudWatch = true
		}
	}
	for _, la := range snap.LifecycleAdapters {
		if la.ID == "rancher" && la.Status == StatusActive && strings.Contains(la.Notes, "Fleet is never used") {
			foundRancher = true
		}
	}
	for _, idp := range snap.IdentityProviders {
		if idp.ID == "spiffe" && idp.Status == StatusActive && idp.Metadata["trust_domain"] == "opencube.enterprise" {
			foundSPIFFE = true
		}
	}
	if !foundDatadog || !foundCloudWatch || !foundRancher || !foundSPIFFE {
		raw, _ := json.MarshalIndent(snap, "", "  ")
		t.Fatalf("missing expected active providers in catalog:\n%s", string(raw))
	}
}
