package rancher

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/bugosvi/Opencube/internal/domain"
)

const (
	defaultTimeout          = 15 * time.Second
	defaultMaxResponseBytes = 2 << 20 // 2 MiB
)

var (
	ErrNotConfigured = errors.New("rancher adapter is not configured")

	forbiddenMetadataHosts = map[string]bool{
		"metadata.google.internal": true,
		"metadata.goog":            true,
		"metadata.azure.internal":  true,
		"instance-data":            true,
	}
)

type Config struct {
	ServerURL        string
	BearerToken      string
	HTTPClient       *http.Client
	MaxResponseBytes int64
}

type DiscoveredCluster struct {
	RancherID         string            `json:"rancher_id"`
	Name              string            `json:"name"`
	DisplayName       string            `json:"display_name,omitempty"`
	Provider          string            `json:"provider"`
	Distribution      string            `json:"distribution"`
	State             string            `json:"state"`
	NodeCount         int               `json:"node_count"`
	KubernetesVersion string            `json:"kubernetes_version,omitempty"`
	APIServerURL      string            `json:"api_server_url,omitempty"`
	Labels            map[string]string `json:"labels,omitempty"`
	RancherUIURL      string            `json:"rancher_ui_url"`
	Linked            bool              `json:"linked"`
	OpenCubeClusterID string            `json:"opencube_cluster_id,omitempty"`
	TenantID          string            `json:"tenant_id,omitempty"`
}

type Adapter struct {
	serverURL        string
	bearerToken      string
	client           *http.Client
	maxResponseBytes int64
}

// SanitizeURL removes embedded userinfo, query strings, and fragments for safe logging and UI metadata.
func SanitizeURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "[invalid-url]"
	}
	u.User = nil
	u.RawQuery = ""
	u.Fragment = ""
	return strings.TrimRight(u.String(), "/")
}

func refuseRedirects(_ *http.Request, _ []*http.Request) error {
	return http.ErrUseLastResponse
}

// ValidateEndpointURL enforces HTTPS for remote Rancher servers, allowing plain HTTP strictly on
// loopback addresses for local development/testing. Rejects userinfo and link-local/metadata IPs.
func ValidateEndpointURL(rawURL string) error {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return nil
	}
	for _, r := range trimmed {
		if r < 0x20 || r == 0x7f {
			return errors.New("invalid Rancher URL: contains control characters")
		}
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return fmt.Errorf("invalid Rancher URL: %w", err)
	}
	if u.User != nil {
		return fmt.Errorf("invalid Rancher URL %q: embedded userinfo credentials are forbidden", SanitizeURL(trimmed))
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("invalid Rancher URL %q: query strings and fragments are forbidden on base server URL", SanitizeURL(trimmed))
	}
	if u.Host == "" {
		return fmt.Errorf("invalid Rancher URL %q: missing host", SanitizeURL(trimmed))
	}
	host := strings.TrimRight(strings.ToLower(u.Hostname()), ".")
	if forbiddenMetadataHosts[host] {
		return fmt.Errorf("Rancher host %q is forbidden (cloud metadata endpoint)", host)
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() ||
			ip.Equal(net.ParseIP("169.254.169.254")) ||
			ip.Equal(net.ParseIP("100.100.100.200")) ||
			ip.Equal(net.ParseIP("fd00:ec2::254")) {
			return fmt.Errorf("Rancher IP %q is forbidden (link-local/metadata address)", host)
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
		return fmt.Errorf("insecure http Rancher URL %q is forbidden: use https:// or loopback address", SanitizeURL(trimmed))
	default:
		return fmt.Errorf("unsupported Rancher URL scheme %q: only https (or loopback http) is allowed", u.Scheme)
	}
}

func NewAdapter(cfg Config) (*Adapter, error) {
	if err := ValidateEndpointURL(cfg.ServerURL); err != nil {
		return nil, err
	}
	var client *http.Client
	if cfg.HTTPClient == nil {
		client = &http.Client{
			Timeout:       defaultTimeout,
			CheckRedirect: refuseRedirects,
		}
	} else {
		copied := *cfg.HTTPClient
		copied.CheckRedirect = refuseRedirects
		client = &copied
	}
	maxBytes := cfg.MaxResponseBytes
	if maxBytes <= 0 {
		maxBytes = defaultMaxResponseBytes
	}
	cleanServer := strings.TrimRight(strings.TrimSpace(cfg.ServerURL), "/")
	return &Adapter{
		serverURL:        cleanServer,
		bearerToken:      strings.TrimSpace(cfg.BearerToken),
		client:           client,
		maxResponseBytes: maxBytes,
	}, nil
}

func (a *Adapter) IsConfigured() bool {
	return a != nil && a.serverURL != ""
}

func (a *Adapter) SanitizedServerURL() string {
	if !a.IsConfigured() {
		return ""
	}
	return SanitizeURL(a.serverURL)
}

type rancherClusterListResponse struct {
	Data       []rancherClusterItem `json:"data"`
	Pagination *struct {
		Next string `json:"next"`
	} `json:"pagination,omitempty"`
}

const maxRancherPaginationPages = 50

func (a *Adapter) resolveNextPageURL(rawNext string) (string, error) {
	trimmed := strings.TrimSpace(rawNext)
	if trimmed == "" {
		return "", nil
	}
	base, err := url.Parse(a.serverURL)
	if err != nil {
		return "", err
	}
	nextU, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("invalid rancher pagination.next URL: %w", err)
	}
	if !nextU.IsAbs() {
		nextU = base.ResolveReference(nextU)
	}
	if nextU.User != nil {
		return "", errors.New("rancher pagination.next URL contains forbidden userinfo")
	}
	if !strings.EqualFold(nextU.Scheme, base.Scheme) || !strings.EqualFold(nextU.Host, base.Host) {
		return "", fmt.Errorf("rancher pagination.next %q points to a different origin than configured server %q", SanitizeURL(nextU.String()), SanitizeURL(a.serverURL))
	}
	return nextU.String(), nil
}

type rancherClusterItem struct {
	ID                string            `json:"id"`
	Name              string            `json:"name"`
	DisplayName       string            `json:"displayName"`
	Provider          string            `json:"provider"`
	Driver            string            `json:"driver"`
	State             string            `json:"state"`
	NodeCount         int               `json:"nodeCount"`
	KubernetesVersion string            `json:"kubernetesVersion"`
	APIEndpoint       string            `json:"apiEndpoint"`
	Labels            map[string]string `json:"labels"`
	Version           *struct {
		GitVersion string `json:"gitVersion"`
	} `json:"version"`
	Status *struct {
		Provider    string `json:"provider"`
		NodeCount   int    `json:"nodeCount"`
		APIEndpoint string `json:"apiEndpoint"`
		Version     *struct {
			GitVersion string `json:"gitVersion"`
		} `json:"version"`
	} `json:"status"`
}

// DiscoverClusters queries /v3/clusters on the optional Rancher management server (following
// same-origin pagination.next links) and returns normalized cluster inventory entries.
func (a *Adapter) DiscoverClusters(ctx context.Context) ([]DiscoveredCluster, error) {
	if !a.IsConfigured() {
		return nil, ErrNotConfigured
	}

	nextEndpoint := a.serverURL + "/v3/clusters"
	seenURLs := make(map[string]bool)
	seenIDs := make(map[string]bool)
	var out []DiscoveredCluster

	for page := 0; nextEndpoint != "" && page < maxRancherPaginationPages; page++ {
		if seenURLs[nextEndpoint] {
			break
		}
		seenURLs[nextEndpoint] = true

		endpoint := nextEndpoint
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if err != nil {
			return nil, fmt.Errorf("create rancher request for %s: %w", SanitizeURL(endpoint), sanitizeRequestErr(err))
		}
		req.Header.Set("Accept", "application/json")
		if a.bearerToken != "" {
			req.Header.Set("Authorization", "Bearer "+a.bearerToken)
		}

		resp, err := a.client.Do(req)
		if err != nil {
			return nil, fmt.Errorf("query rancher %s: %w", SanitizeURL(endpoint), sanitizeRequestErr(err))
		}

		if resp.StatusCode >= 300 && resp.StatusCode < 400 {
			resp.Body.Close()
			return nil, fmt.Errorf("rancher endpoint %s returned redirect HTTP %d: redirects are refused to protect credentials", SanitizeURL(endpoint), resp.StatusCode)
		}

		body, err := io.ReadAll(io.LimitReader(resp.Body, a.maxResponseBytes+1))
		resp.Body.Close()
		if err != nil {
			return nil, fmt.Errorf("read rancher response from %s: %w", SanitizeURL(endpoint), err)
		}
		if int64(len(body)) > a.maxResponseBytes {
			return nil, fmt.Errorf("rancher response exceeded maximum allowed size (%d bytes)", a.maxResponseBytes)
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return nil, fmt.Errorf("rancher server %s returned HTTP %d", SanitizeURL(endpoint), resp.StatusCode)
		}

		var parsed rancherClusterListResponse
		if err := json.Unmarshal(body, &parsed); err != nil {
			return nil, fmt.Errorf("decode rancher /v3/clusters response: %w", err)
		}

		for _, item := range parsed.Data {
			rid := strings.TrimSpace(item.ID)
			if rid == "" || rid == "." || rid == ".." || strings.ContainsAny(rid, "/\\") || hasControlOrSpace(rid) {
				return nil, fmt.Errorf("invalid cluster id %q in rancher inventory", item.ID)
			}
			if seenIDs[rid] {
				continue
			}
			seenIDs[rid] = true

			displayName := firstNonEmpty(item.DisplayName, item.Name, rid)
			dnsName := sanitizeDNS1123Name(firstNonEmpty(item.Name, item.DisplayName, rid), rid)

			rawProv := firstNonEmpty(item.Provider, item.Driver)
			if rawProv == "" && item.Status != nil {
				rawProv = strings.TrimSpace(item.Status.Provider)
			}
			distro := normalizeDistribution(rawProv)
			if rawProv == "" {
				rawProv = distro
			}

			nodeCount := item.NodeCount
			if nodeCount <= 0 && item.Status != nil && item.Status.NodeCount > 0 {
				nodeCount = item.Status.NodeCount
			}
			if nodeCount < 0 {
				nodeCount = 0
			}

			k8sVer := strings.TrimSpace(item.KubernetesVersion)
			if k8sVer == "" && item.Version != nil {
				k8sVer = strings.TrimSpace(item.Version.GitVersion)
			}
			if k8sVer == "" && item.Status != nil && item.Status.Version != nil {
				k8sVer = strings.TrimSpace(item.Status.Version.GitVersion)
			}

			apiEndpoint := strings.TrimSpace(item.APIEndpoint)
			if apiEndpoint == "" && item.Status != nil {
				apiEndpoint = strings.TrimSpace(item.Status.APIEndpoint)
			}
			if apiEndpoint != "" && domain.ValidateHTTPURL(apiEndpoint) != nil {
				apiEndpoint = ""
			}

			state := strings.ToLower(strings.TrimSpace(item.State))
			if state == "" {
				state = "active"
			}

			deepLink := fmt.Sprintf("%s/dashboard/c/%s/explorer", a.serverURL, url.PathEscape(rid))

			var cleanLabels map[string]string
			if len(item.Labels) > 0 {
				cleanLabels = make(map[string]string, len(item.Labels))
				for k, v := range item.Labels {
					if !hasControlChar(k) && !hasControlChar(v) && strings.TrimSpace(k) != "" {
						cleanLabels[strings.TrimSpace(k)] = strings.TrimSpace(v)
					}
				}
			}

			out = append(out, DiscoveredCluster{
				RancherID:         rid,
				Name:              dnsName,
				DisplayName:       displayName,
				Provider:          rawProv,
				Distribution:      distro,
				State:             state,
				NodeCount:         nodeCount,
				KubernetesVersion: k8sVer,
				APIServerURL:      apiEndpoint,
				Labels:            cleanLabels,
				RancherUIURL:      deepLink,
			})
		}

		nextEndpoint = ""
		if parsed.Pagination != nil && strings.TrimSpace(parsed.Pagination.Next) != "" {
			resolved, err := a.resolveNextPageURL(parsed.Pagination.Next)
			if err != nil {
				return nil, err
			}
			nextEndpoint = resolved
		}
	}

	return out, nil
}

func normalizeDistribution(raw string) string {
	lower := strings.ToLower(strings.TrimSpace(raw))
	switch {
	case strings.Contains(lower, "rke2"):
		return "rke2"
	case strings.Contains(lower, "k3s"):
		return "k3s"
	case strings.Contains(lower, "eks"):
		return "eks"
	case strings.Contains(lower, "aks"):
		return "aks"
	case strings.Contains(lower, "gke"):
		return "gke"
	case strings.Contains(lower, "openshift"):
		return "openshift"
	case lower == "rke" || strings.Contains(lower, "rancher"):
		return "rke"
	default:
		return "kubernetes"
	}
}

func sanitizeDNS1123Name(candidate, fallbackID string) string {
	lower := strings.ToLower(strings.TrimSpace(candidate))
	if domain.ValidateDNS1123Label(lower) == nil {
		return lower
	}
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
	res := strings.Trim(b.String(), "-")
	if len(res) > 63 {
		res = strings.Trim(res[:63], "-")
	}
	if domain.ValidateDNS1123Label(res) == nil {
		return res
	}
	fb := strings.ToLower(fallbackID)
	if domain.ValidateDNS1123Label(fb) == nil {
		return fb
	}
	return "rancher-cluster"
}

func sanitizeRequestErr(err error) error {
	if err == nil {
		return nil
	}
	var ue *url.Error
	if errors.As(err, &ue) {
		return fmt.Errorf("%s %s: %v", ue.Op, SanitizeURL(ue.URL), ue.Err)
	}
	return err
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}

func hasControlOrSpace(s string) bool {
	for _, r := range s {
		if r <= 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func hasControlChar(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}
