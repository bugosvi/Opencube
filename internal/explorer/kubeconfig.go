package explorer

import (
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/bugosvi/Opencube/internal/domain"
	"gopkg.in/yaml.v3"
)

const (
	DefaultOIDCIssuerURL = "https://hub.opencube.local/oidc"
	DefaultOIDCClientID  = "opencube-hub"
)

// KubeConfig models a strict Kubernetes clientcmd/v1 Config document.
// Note that KubeUserSpec intentionally omits Token, Password, and ClientKeyData fields
// so static secrets or bearer tokens can never be serialized into exported kubeconfigs.
type KubeConfig struct {
	APIVersion     string             `yaml:"apiVersion" json:"apiVersion"`
	Kind           string             `yaml:"kind" json:"kind"`
	CurrentContext string             `yaml:"current-context" json:"current-context"`
	Preferences    map[string]any     `yaml:"preferences" json:"preferences"`
	Clusters       []KubeClusterEntry `yaml:"clusters" json:"clusters"`
	Contexts       []KubeContextEntry `yaml:"contexts" json:"contexts"`
	Users          []KubeUserEntry    `yaml:"users" json:"users"`
}

type KubeClusterEntry struct {
	Name    string          `yaml:"name" json:"name"`
	Cluster KubeClusterSpec `yaml:"cluster" json:"cluster"`
}

type KubeClusterSpec struct {
	Server string `yaml:"server" json:"server"`
}

type KubeContextEntry struct {
	Name    string          `yaml:"name" json:"name"`
	Context KubeContextSpec `yaml:"context" json:"context"`
}

type KubeContextSpec struct {
	Cluster   string `yaml:"cluster" json:"cluster"`
	User      string `yaml:"user" json:"user"`
	Namespace string `yaml:"namespace,omitempty" json:"namespace,omitempty"`
}

type KubeUserEntry struct {
	Name string       `yaml:"name" json:"name"`
	User KubeUserSpec `yaml:"user" json:"user"`
}

type KubeUserSpec struct {
	Exec *KubeExecConfig `yaml:"exec" json:"exec"`
}

type KubeExecConfig struct {
	APIVersion         string   `yaml:"apiVersion" json:"apiVersion"`
	Command            string   `yaml:"command" json:"command"`
	Args               []string `yaml:"args" json:"args"`
	InteractiveMode    string   `yaml:"interactiveMode" json:"interactiveMode"`
	ProvideClusterInfo bool     `yaml:"provideClusterInfo" json:"provideClusterInfo"`
}

type KubeconfigOptions struct {
	OIDCIssuerURL string
	OIDCClientID  string
	PublicHubURL  string
}

type KubeconfigExport struct {
	ClusterID      string `json:"cluster_id"`
	ClusterName    string `json:"cluster_name"`
	ContextName    string `json:"context_name"`
	Filename       string `json:"filename"`
	KubeconfigYAML string `json:"kubeconfig_yaml"`
}

// SanitizeDNSLabel converts an arbitrary name into a safe lowercase DNS-1123 label.
func SanitizeDNSLabel(raw string) string {
	lower := strings.ToLower(strings.TrimSpace(raw))
	var b strings.Builder
	prevDash := false
	for _, r := range lower {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			prevDash = false
		} else if !prevDash && b.Len() > 0 {
			b.WriteByte('-')
			prevDash = true
		}
	}
	s := strings.Trim(b.String(), "-")
	if len(s) > 52 {
		s = strings.Trim(s[:52], "-")
	}
	if s == "" {
		return "cluster"
	}
	return s
}

// SanitizeKubeconfigFilename returns a header-safe `<sanitized-name>-kubeconfig.yaml` filename.
func SanitizeKubeconfigFilename(clusterName string) string {
	return SanitizeDNSLabel(clusterName) + "-kubeconfig.yaml"
}

func sanitizeCleanURL(raw, fallback string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return fallback
	}
	for _, r := range trimmed {
		if r <= 0x20 || r == 0x7f {
			return fallback
		}
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" || u.User != nil {
		return fallback
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && scheme != "http" {
		return fallback
	}
	u.RawQuery = ""
	u.Fragment = ""
	return strings.TrimRight(u.String(), "/")
}

// BuildKubeconfig generates a Kubernetes v1 Config YAML using yaml.Marshal on typed structs
// with OIDC exec login configuration and zero embedded secrets or bearer tokens.
func BuildKubeconfig(cls *domain.Cluster, opts KubeconfigOptions) (*KubeconfigExport, error) {
	if cls == nil {
		return nil, errors.New("cluster is required")
	}
	safeSlug := SanitizeDNSLabel(cls.Name)
	clusterEntryName := strings.TrimSpace(cls.Name)
	if clusterEntryName == "" {
		clusterEntryName = safeSlug
	}
	// Strip control characters from clusterEntryName if any synthetic input has them,
	// while relying on yaml.Marshal for full structural escaping.
	cleanClusterName := strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return '-'
		}
		return r
	}, clusterEntryName)

	fallbackServer := fmt.Sprintf("https://%s.k8s.opencube.local:6443", safeSlug)
	serverURL := sanitizeCleanURL(cls.APIServerURL, fallbackServer)

	fallbackIssuer := DefaultOIDCIssuerURL
	if pub := sanitizeCleanURL(opts.PublicHubURL, ""); pub != "" {
		fallbackIssuer = pub + "/oidc"
	}
	issuerURL := sanitizeCleanURL(opts.OIDCIssuerURL, fallbackIssuer)

	clientID := strings.TrimSpace(opts.OIDCClientID)
	if clientID == "" {
		clientID = DefaultOIDCClientID
	}
	clientID = strings.Map(func(r rune) rune {
		if r <= 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, clientID)
	if clientID == "" {
		clientID = DefaultOIDCClientID
	}

	contextName := "opencube-" + safeSlug
	userName := "oidc-" + safeSlug

	cfg := KubeConfig{
		APIVersion:     "v1",
		Kind:           "Config",
		CurrentContext: contextName,
		Preferences:    map[string]any{},
		Clusters: []KubeClusterEntry{
			{
				Name: cleanClusterName,
				Cluster: KubeClusterSpec{
					Server: serverURL,
				},
			},
		},
		Contexts: []KubeContextEntry{
			{
				Name: contextName,
				Context: KubeContextSpec{
					Cluster:   cleanClusterName,
					User:      userName,
					Namespace: "default",
				},
			},
		},
		Users: []KubeUserEntry{
			{
				Name: userName,
				User: KubeUserSpec{
					Exec: &KubeExecConfig{
						APIVersion: "client.authentication.k8s.io/v1",
						Command:    "kubectl",
						Args: []string{
							"oidc-login",
							"get-token",
							"--oidc-issuer-url=" + issuerURL,
							"--oidc-client-id=" + clientID,
						},
						InteractiveMode:    "IfAvailable",
						ProvideClusterInfo: false,
					},
				},
			},
		},
	}

	rawYAML, err := yaml.Marshal(cfg)
	if err != nil {
		return nil, fmt.Errorf("marshal kubeconfig yaml: %w", err)
	}

	return &KubeconfigExport{
		ClusterID:      cls.ID,
		ClusterName:    cls.Name,
		ContextName:    contextName,
		Filename:       SanitizeKubeconfigFilename(cls.Name),
		KubeconfigYAML: string(rawYAML),
	}, nil
}
