package domain

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var (
	dns1123LabelRe     = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`)
	dns1123SubdomainRe = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`)
	hhmmRe             = regexp.MustCompile(`^([01][0-9]|2[0-3]):([0-5][0-9])$`)
)

// ValidateDNS1123Label validates a Kubernetes DNS-1123 label (e.g., Namespace).
func ValidateDNS1123Label(name string) error {
	if name == "" || len(name) > 63 {
		return fmt.Errorf("invalid DNS-1123 label %q: must be 1-63 characters", name)
	}
	if !dns1123LabelRe.MatchString(name) {
		return fmt.Errorf("invalid DNS-1123 label %q: must consist of lowercase alphanumeric characters or '-'", name)
	}
	return nil
}

// ValidateDNS1123Subdomain validates a Kubernetes DNS-1123 subdomain (e.g., Deployment/Service/Resource name).
func ValidateDNS1123Subdomain(name string) error {
	if name == "" || len(name) > 253 {
		return fmt.Errorf("invalid DNS-1123 name %q: must be 1-253 characters", name)
	}
	if !dns1123SubdomainRe.MatchString(name) {
		return fmt.Errorf("invalid DNS-1123 name %q: must consist of lowercase alphanumeric characters, '-' or '.'", name)
	}
	return nil
}

// ValidateRelativePath validates a repository-relative POSIX path without traversal or leading slashes.
func ValidateRelativePath(p string) error {
	if p == "" {
		return errors.New("path must not be empty")
	}
	if strings.HasPrefix(p, "/") || strings.HasPrefix(p, "\\") || strings.Contains(p, "\\") {
		return fmt.Errorf("path %q must be relative with forward slashes", p)
	}
	for _, r := range p {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("path %q contains control characters", p)
		}
	}
	segments := strings.Split(p, "/")
	for _, seg := range segments {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("path %q contains invalid segment %q", p, seg)
		}
	}
	cleaned := path.Clean(p)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, "/") {
		return fmt.Errorf("path %q escapes repository root", p)
	}
	return nil
}

// ValidateGitBranchName validates a Git branch name against injection and ref format rules.
func ValidateGitBranchName(branch string) error {
	if branch == "" {
		return errors.New("git branch name must not be empty")
	}
	if strings.HasPrefix(branch, "-") || strings.HasPrefix(branch, "/") || strings.HasPrefix(branch, ".") {
		return fmt.Errorf("invalid git branch name %q", branch)
	}
	if strings.HasSuffix(branch, "/") || strings.HasSuffix(branch, ".") || strings.HasSuffix(branch, ".lock") {
		return fmt.Errorf("invalid git branch name %q", branch)
	}
	if strings.Contains(branch, "..") || strings.Contains(branch, "@{") || strings.Contains(branch, "//") {
		return fmt.Errorf("invalid git branch name %q", branch)
	}
	for _, r := range branch {
		if r <= 0x20 || r == 0x7f {
			return fmt.Errorf("invalid git branch name %q: contains whitespace or control characters", branch)
		}
		if strings.ContainsRune("~^:?*[\\", r) {
			return fmt.Errorf("invalid git branch name %q: contains forbidden character %q", branch, r)
		}
	}
	return nil
}

// ValidateHTTPURL validates that an optional URL uses strictly http:// or https:// scheme.
func ValidateHTTPURL(raw string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	for _, r := range raw {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("invalid URL %q: contains control characters", raw)
		}
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid URL %q: %w", raw, err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("invalid URL scheme %q: only http and https are allowed", u.Scheme)
	}
	if u.User != nil {
		return fmt.Errorf("invalid URL %q: embedded userinfo credentials are forbidden", raw)
	}
	if u.Host == "" {
		return fmt.Errorf("invalid URL %q: missing host", raw)
	}
	return nil
}

func validateBaseServerHTTPURL(raw string) (*url.URL, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	if err := ValidateHTTPURL(trimmed); err != nil {
		return nil, err
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("invalid URL %q: %w", raw, err)
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("invalid URL %q: query strings and fragments are forbidden", raw)
	}
	return u, nil
}

func isGitHubHost(host string) bool {
	h := strings.TrimRight(strings.ToLower(strings.TrimSpace(host)), ".")
	return h == "github.com" || strings.HasSuffix(h, ".github.com")
}

// ValidateHHMM validates a strict 24-hour UTC time string (00:00-23:59).
func ValidateHHMM(v string) error {
	m := hhmmRe.FindStringSubmatch(v)
	if len(m) != 3 {
		return fmt.Errorf("must be strict HH:MM (00:00-23:59), got %q", v)
	}
	h, _ := strconv.Atoi(m[1])
	min, _ := strconv.Atoi(m[2])
	if h < 0 || h > 23 || min < 0 || min > 59 {
		return fmt.Errorf("out-of-range time %q", v)
	}
	return nil
}

type HubMode string

const (
	HubModeSingle HubMode = "single"
	HubModeMulti  HubMode = "multi"

	DefaultTenantID = "default"
)

var gitOrgSegmentRe = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9._-]*[a-zA-Z0-9])?$`)

type Tenant struct {
	ID                  string    `json:"id" yaml:"id"`
	Name                string    `json:"name" yaml:"name"`
	Slug                string    `json:"slug" yaml:"slug"`
	GlobalPolicyRepoURL string    `json:"global_policy_repo_url,omitempty" yaml:"global_policy_repo_url,omitempty"`
	AllowedGitOrgs      []string  `json:"allowed_git_orgs,omitempty" yaml:"allowed_git_orgs,omitempty"`
	MaxClusters         int       `json:"max_clusters,omitempty" yaml:"max_clusters,omitempty"`
	CreatedAt           time.Time `json:"created_at" yaml:"created_at"`
}

func slugifyName(name string) string {
	lower := strings.ToLower(strings.TrimSpace(name))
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
	if len(s) > 63 {
		s = strings.Trim(s[:63], "-")
	}
	return s
}

func (t *Tenant) Validate() error {
	t.Name = strings.TrimSpace(t.Name)
	if t.Name == "" {
		return errors.New("tenant name is required")
	}
	t.Slug = strings.ToLower(strings.TrimSpace(t.Slug))
	t.ID = strings.ToLower(strings.TrimSpace(t.ID))
	if t.Slug == "" && t.ID != "" {
		t.Slug = t.ID
	}
	if t.Slug == "" {
		t.Slug = slugifyName(t.Name)
	}
	if err := ValidateDNS1123Label(t.Slug); err != nil {
		return fmt.Errorf("tenant slug: %w", err)
	}
	if t.ID == "" {
		t.ID = t.Slug
	}
	if err := ValidateDNS1123Label(t.ID); err != nil {
		return fmt.Errorf("tenant id: %w", err)
	}
	t.GlobalPolicyRepoURL = strings.TrimSpace(t.GlobalPolicyRepoURL)
	if t.GlobalPolicyRepoURL != "" {
		if _, _, err := ExtractGitRepoOrg(t.GlobalPolicyRepoURL); err != nil {
			return fmt.Errorf("global_policy_repo_url: %w", err)
		}
	}
	if t.MaxClusters < 0 {
		return errors.New("max_clusters must be >= 0")
	}
	var cleanedOrgs []string
	for _, rawOrg := range t.AllowedGitOrgs {
		org := strings.Trim(strings.TrimSpace(rawOrg), "/")
		if org == "" {
			continue
		}
		if org == "*" || strings.Contains(org, "://") || strings.Contains(org, "\\") || strings.Contains(org, "..") {
			return fmt.Errorf("invalid allowed_git_orgs entry %q: must be an explicit Git organization or group path", rawOrg)
		}
		for _, seg := range strings.Split(org, "/") {
			if seg == "" || seg == "." || seg == ".." || !gitOrgSegmentRe.MatchString(seg) {
				return fmt.Errorf("invalid allowed_git_orgs entry %q: invalid segment %q", rawOrg, seg)
			}
		}
		cleanedOrgs = append(cleanedOrgs, org)
	}
	t.AllowedGitOrgs = cleanedOrgs
	if t.GlobalPolicyRepoURL != "" {
		if err := t.ValidateRepoOrgBoundary(t.GlobalPolicyRepoURL); err != nil {
			return fmt.Errorf("global_policy_repo_url: %w", err)
		}
	}
	return nil
}

// ExtractGitRepoOrg parses an HTTP(S) Git repository URL and returns its top-level organization
// and full owner/group namespace path (e.g. for GitLab subgroups).
func ExtractGitRepoOrg(rawRepoURL string) (string, string, error) {
	return ExtractGitRepoOrgForProvider(rawRepoURL, "")
}

// ExtractGitRepoOrgForProvider parses an HTTP(S), ssh://, or SCP-style Git repository URL
// and enforces provider-specific path rules (strictly 2 segments <owner>/<repo> for GitHub;
// full namespace path for GitLab; no embedded HTTP credentials, query parameters, or fragments).
func ExtractGitRepoOrgForProvider(rawRepoURL string, provider GitProviderType) (string, string, error) {
	trimmed := strings.TrimSpace(rawRepoURL)
	if trimmed == "" {
		return "", "", errors.New("repo_url is empty")
	}
	for _, r := range trimmed {
		if r < 0x20 || r == 0x7f {
			return "", "", errors.New("invalid repo_url: contains control characters")
		}
	}

	var host, rawPath string
	lower := strings.ToLower(trimmed)
	switch {
	case strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://"):
		u, err := validateBaseServerHTTPURL(trimmed)
		if err != nil {
			return "", "", err
		}
		host = u.Hostname()
		rawPath = u.Path
	case strings.HasPrefix(lower, "ssh://"):
		u, err := url.Parse(trimmed)
		if err != nil {
			return "", "", fmt.Errorf("invalid SSH repo_url %q: %w", rawRepoURL, err)
		}
		if u.User != nil {
			if _, hasPass := u.User.Password(); hasPass {
				return "", "", errors.New("invalid SSH repo_url: embedded password credentials are forbidden")
			}
		}
		if u.RawQuery != "" || u.Fragment != "" {
			return "", "", errors.New("invalid SSH repo_url: query parameters and fragments are forbidden")
		}
		host = strings.TrimSpace(u.Hostname())
		if host == "" {
			return "", "", fmt.Errorf("invalid SSH repo_url %q: missing host", rawRepoURL)
		}
		rawPath = u.Path
	case !strings.Contains(trimmed, "://") && strings.Contains(trimmed, "@") && strings.Contains(trimmed, ":"):
		if strings.ContainsAny(trimmed, "?# \t") {
			return "", "", errors.New("invalid SCP repo_url: query parameters, fragments, and whitespace are forbidden")
		}
		colonIdx := strings.Index(trimmed, ":")
		userHost := trimmed[:colonIdx]
		rawPath = trimmed[colonIdx+1:]
		atIdx := strings.LastIndex(userHost, "@")
		if atIdx <= 0 || atIdx == len(userHost)-1 {
			return "", "", fmt.Errorf("invalid SCP repo_url %q", rawRepoURL)
		}
		userPart := userHost[:atIdx]
		if strings.Contains(userPart, ":") {
			return "", "", errors.New("invalid SCP repo_url: embedded password credentials are forbidden")
		}
		host = strings.TrimSpace(userHost[atIdx+1:])
		if host == "" {
			return "", "", fmt.Errorf("invalid SCP repo_url %q: missing host", rawRepoURL)
		}
	default:
		u, err := validateBaseServerHTTPURL(trimmed)
		if err != nil {
			return "", "", err
		}
		host = u.Hostname()
		rawPath = u.Path
	}

	cleanPath := strings.Trim(strings.TrimSuffix(strings.TrimRight(rawPath, "/"), ".git"), "/")
	parts := strings.Split(cleanPath, "/")
	if len(parts) < 2 {
		return "", "", fmt.Errorf("repo_url %q must include <org>/<repo> path", rawRepoURL)
	}
	for _, seg := range parts {
		if seg == "" || seg == "." || seg == ".." || strings.Contains(seg, "\\") {
			return "", "", fmt.Errorf("repo_url %q contains invalid path segment", rawRepoURL)
		}
	}
	if provider == GitProviderGitHub || isGitHubHost(host) {
		if len(parts) != 2 {
			return "", "", fmt.Errorf("github repo_url %q must have strictly 2 path segments (<owner>/<repo>)", rawRepoURL)
		}
	}
	return parts[0], strings.Join(parts[:len(parts)-1], "/"), nil
}

// ValidateRepoOrgBoundary enforces that repoURL belongs to one of the tenant's AllowedGitOrgs when configured.
func (t *Tenant) ValidateRepoOrgBoundary(repoURL string) error {
	return t.ValidateRepoOrgBoundaryForProvider(repoURL, "")
}

// ValidateRepoOrgBoundaryForProvider enforces AllowedGitOrgs using provider-aware URL parsing and strict
// full-namespace / explicit subgroup prefix matching.
func (t *Tenant) ValidateRepoOrgBoundaryForProvider(repoURL string, provider GitProviderType) error {
	if t == nil || len(t.AllowedGitOrgs) == 0 {
		return nil
	}
	_, fullNS, err := ExtractGitRepoOrgForProvider(repoURL, provider)
	if err != nil {
		return fmt.Errorf("tenant %q enforces allowed_git_orgs %v: %w", t.Slug, t.AllowedGitOrgs, err)
	}
	lowerFullNS := strings.ToLower(fullNS)
	for _, allowed := range t.AllowedGitOrgs {
		lowerAllowed := strings.ToLower(strings.Trim(strings.TrimSpace(allowed), "/"))
		if lowerAllowed == "" {
			continue
		}
		if lowerFullNS == lowerAllowed || strings.HasPrefix(lowerFullNS, lowerAllowed+"/") {
			return nil
		}
	}
	return fmt.Errorf("repo_url %q (namespace %q) is outside tenant %q allowed_git_orgs %v", repoURL, fullNS, t.Slug, t.AllowedGitOrgs)
}

type GitTopology string

const (
	GitTopologyRepoPerCluster GitTopology = "repo-per-cluster"
	GitTopologyMonoRepo       GitTopology = "mono-repo"
	GitTopologyHubOfHubs      GitTopology = "hub-of-hubs"
)

type GitProviderType string

const (
	GitProviderGitHub GitProviderType = "github"
	GitProviderGitLab GitProviderType = "gitlab"
	GitProviderLocal  GitProviderType = "local"
)

type PolicyScope string

const (
	PolicyScopeGlobal        PolicyScope = "global"
	PolicyScopeCluster       PolicyScope = "cluster"
	PolicyScopeNamespace     PolicyScope = "namespace"
	PolicyScopeLabelSelector PolicyScope = "label-selector"
)

type PolicyEffect string

const (
	PolicyEffectDeny             PolicyEffect = "deny"
	PolicyEffectPropose          PolicyEffect = "propose"
	PolicyEffectAutoGit          PolicyEffect = "auto-git"
	PolicyEffectRuntimeAllowlist PolicyEffect = "runtime-allowlist"
)

type Severity string

const (
	SeverityInfo     Severity = "info"
	SeverityLow      Severity = "low"
	SeverityMedium   Severity = "medium"
	SeverityHigh     Severity = "high"
	SeverityCritical Severity = "critical"
)

func SeverityRank(s Severity) int {
	switch s {
	case SeverityInfo:
		return 1
	case SeverityLow:
		return 2
	case SeverityMedium:
		return 3
	case SeverityHigh:
		return 4
	case SeverityCritical:
		return 5
	default:
		return 0
	}
}

type ProposalStatus string

const (
	ProposalStatusDenied     ProposalStatus = "denied"
	ProposalStatusProposed   ProposalStatus = "proposed"
	ProposalStatusMerging    ProposalStatus = "merging"
	ProposalStatusApproved   ProposalStatus = "approved"
	ProposalStatusSynced     ProposalStatus = "synced"
	ProposalStatusRejected   ProposalStatus = "rejected"
	ProposalStatusFailed     ProposalStatus = "failed"
	ProposalStatusRolledBack ProposalStatus = "rolled_back"
)

type CAPIClusterSpec struct {
	InfraProvider     string `json:"infra_provider" yaml:"infra_provider"` // aws, azure, gcp, vsphere, docker
	KubernetesVersion string `json:"kubernetes_version" yaml:"kubernetes_version"`
	ControlPlaneNodes int    `json:"control_plane_nodes" yaml:"control_plane_nodes"`
	WorkerNodes       int    `json:"worker_nodes" yaml:"worker_nodes"`
	Region            string `json:"region,omitempty" yaml:"region,omitempty"`
	InstanceType      string `json:"instance_type,omitempty" yaml:"instance_type,omitempty"`
	ClusterClassName  string `json:"cluster_class_name" yaml:"cluster_class_name"`
	Namespace         string `json:"namespace,omitempty" yaml:"namespace,omitempty"`
}

type Cluster struct {
	ID                string            `json:"id" yaml:"id"`
	TenantID          string            `json:"tenant_id,omitempty" yaml:"tenant_id,omitempty"`
	Name              string            `json:"name" yaml:"name"`
	Distribution      string            `json:"distribution" yaml:"distribution"` // eks, aks, gke, openshift, rke2, k3s, vanilla
	Environment       string            `json:"environment" yaml:"environment"`   // production, staging, dev
	APIServerURL      string            `json:"api_server_url,omitempty" yaml:"api_server_url,omitempty"`
	Labels            map[string]string `json:"labels,omitempty" yaml:"labels,omitempty"`
	OnboardingPath    string            `json:"onboarding_path" yaml:"onboarding_path"` // import, capi, or rancher
	RancherClusterID  string            `json:"rancher_cluster_id,omitempty" yaml:"rancher_cluster_id,omitempty"`
	RancherUIURL      string            `json:"rancher_ui_url,omitempty" yaml:"rancher_ui_url,omitempty"`
	MonitoringURL     string            `json:"monitoring_url,omitempty" yaml:"monitoring_url,omitempty"`
	PrometheusURL     string            `json:"prometheus_url,omitempty" yaml:"prometheus_url,omitempty"`
	Status            string            `json:"status" yaml:"status"` // pending-agent, provisioning, healthy, degraded
	CAPISpec          *CAPIClusterSpec  `json:"capi_spec,omitempty" yaml:"capi_spec,omitempty"`
	CreatedAt         time.Time         `json:"created_at" yaml:"created_at"`
	UpdatedAt         time.Time         `json:"updated_at" yaml:"updated_at"`
	AgentStatus       *AgentStatus      `json:"agent_status,omitempty" yaml:"agent_status,omitempty"`
	GitBinding        *GitBinding       `json:"git_binding,omitempty" yaml:"git_binding,omitempty"`
	ArgoBinding       *ArgoBinding      `json:"argo_binding,omitempty" yaml:"argo_binding,omitempty"`
}

func (c *Cluster) Validate() error {
	if strings.TrimSpace(c.Name) == "" {
		return errors.New("cluster name is required")
	}
	if strings.TrimSpace(c.TenantID) == "" {
		c.TenantID = DefaultTenantID
	} else {
		c.TenantID = strings.ToLower(strings.TrimSpace(c.TenantID))
		if err := ValidateDNS1123Label(c.TenantID); err != nil {
			return fmt.Errorf("tenant_id: %w", err)
		}
	}
	if strings.TrimSpace(c.Distribution) == "" {
		c.Distribution = "kubernetes"
	}
	if strings.TrimSpace(c.Environment) == "" {
		c.Environment = "production"
	}
	if strings.TrimSpace(c.OnboardingPath) == "" {
		c.OnboardingPath = "import"
	}
	if c.OnboardingPath != "import" && c.OnboardingPath != "capi" && c.OnboardingPath != "rancher" {
		return fmt.Errorf("unsupported onboarding_path %q: must be 'import', 'capi', or 'rancher'", c.OnboardingPath)
	}
	if c.OnboardingPath == "rancher" && strings.TrimSpace(c.RancherClusterID) == "" {
		return errors.New("rancher_cluster_id is required when onboarding_path is 'rancher'")
	}
	if rid := strings.TrimSpace(c.RancherClusterID); rid != "" {
		if rid == "." || rid == ".." || strings.ContainsAny(rid, "/\\") {
			return fmt.Errorf("invalid rancher_cluster_id %q", rid)
		}
		for _, r := range rid {
			if r <= 0x20 || r == 0x7f {
				return fmt.Errorf("invalid rancher_cluster_id %q: contains whitespace or control characters", rid)
			}
		}
		c.RancherClusterID = rid
	}
	if err := ValidateHTTPURL(c.APIServerURL); err != nil {
		return fmt.Errorf("api_server_url: %w", err)
	}
	if err := ValidateHTTPURL(c.RancherUIURL); err != nil {
		return fmt.Errorf("rancher_ui_url: %w", err)
	}
	if err := ValidateHTTPURL(c.MonitoringURL); err != nil {
		return fmt.Errorf("monitoring_url: %w", err)
	}
	if err := ValidateHTTPURL(c.PrometheusURL); err != nil {
		return fmt.Errorf("prometheus_url: %w", err)
	}
	return nil
}

type GitBinding struct {
	ID            string          `json:"id" yaml:"id"`
	ClusterID     string          `json:"cluster_id" yaml:"cluster_id"`
	Provider      GitProviderType `json:"provider" yaml:"provider"`
	Topology      GitTopology     `json:"topology" yaml:"topology"`
	RepoURL       string          `json:"repo_url" yaml:"repo_url"`
	RepoOwner     string          `json:"repo_owner,omitempty" yaml:"repo_owner,omitempty"`
	RepoName      string          `json:"repo_name,omitempty" yaml:"repo_name,omitempty"`
	LocalPath     string          `json:"local_path,omitempty" yaml:"local_path,omitempty"`
	BaseBranch    string          `json:"base_branch" yaml:"base_branch"`
	ManifestRoot  string          `json:"manifest_root" yaml:"manifest_root"`
	PolicyRepoURL string          `json:"policy_repo_url,omitempty" yaml:"policy_repo_url,omitempty"`
	AppIdentity   string          `json:"app_identity" yaml:"app_identity"`
	CreatedAt     time.Time       `json:"created_at" yaml:"created_at"`
}

func (g *GitBinding) Validate() error {
	if strings.TrimSpace(g.ClusterID) == "" {
		return errors.New("git binding cluster_id is required")
	}
	if g.Topology == "" {
		g.Topology = GitTopologyRepoPerCluster
	}
	switch g.Topology {
	case GitTopologyRepoPerCluster, GitTopologyMonoRepo, GitTopologyHubOfHubs:
	default:
		return fmt.Errorf("invalid git topology %q", g.Topology)
	}
	if g.Provider == "" {
		g.Provider = GitProviderGitHub
	}
	switch g.Provider {
	case GitProviderGitHub, GitProviderGitLab, GitProviderLocal:
	default:
		return fmt.Errorf("invalid git provider %q", g.Provider)
	}
	if strings.TrimSpace(g.BaseBranch) == "" {
		g.BaseBranch = "main"
	}
	if err := ValidateGitBranchName(g.BaseBranch); err != nil {
		return fmt.Errorf("base_branch: %w", err)
	}
	if strings.TrimSpace(g.ManifestRoot) == "" {
		g.ManifestRoot = "workloads"
	}
	if err := ValidateRelativePath(g.ManifestRoot); err != nil {
		return fmt.Errorf("manifest_root: %w", err)
	}
	if g.Provider == GitProviderLocal && strings.TrimSpace(g.LocalPath) == "" && strings.TrimSpace(g.RepoURL) == "" {
		return errors.New("local git binding requires local_path or repo_url")
	}
	if g.Provider != GitProviderLocal && strings.TrimSpace(g.RepoURL) == "" {
		return errors.New("git binding repo_url is required")
	}
	if strings.TrimSpace(g.RepoURL) != "" {
		if _, _, err := ExtractGitRepoOrgForProvider(g.RepoURL, g.Provider); err != nil {
			return fmt.Errorf("repo_url: %w", err)
		}
	}
	if strings.TrimSpace(g.PolicyRepoURL) != "" {
		if _, _, err := ExtractGitRepoOrgForProvider(g.PolicyRepoURL, g.Provider); err != nil {
			return fmt.Errorf("policy_repo_url: %w", err)
		}
	}
	return nil
}

type ArgoBinding struct {
	ID              string    `json:"id" yaml:"id"`
	ClusterID       string    `json:"cluster_id" yaml:"cluster_id"`
	Mode            string    `json:"mode" yaml:"mode"` // byo or hub-managed
	ServerURL       string    `json:"server_url,omitempty" yaml:"server_url,omitempty"`
	ApplicationName string    `json:"application_name" yaml:"application_name"`
	AppProject      string    `json:"app_project" yaml:"app_project"`
	SyncStatus      string    `json:"sync_status" yaml:"sync_status"`     // Synced, OutOfSync, Pending, Unknown
	HealthStatus    string    `json:"health_status" yaml:"health_status"` // Healthy, Progressing, Degraded, Unknown
	LastSyncedRev   string    `json:"last_synced_rev,omitempty" yaml:"last_synced_rev,omitempty"`
	ArgoUIURL       string    `json:"argo_ui_url,omitempty" yaml:"argo_ui_url,omitempty"`
	UpdatedAt       time.Time `json:"updated_at" yaml:"updated_at"`
}

func (a *ArgoBinding) Validate() error {
	if strings.TrimSpace(a.ClusterID) == "" {
		return errors.New("argo binding cluster_id is required")
	}
	a.Mode = strings.ToLower(strings.TrimSpace(a.Mode))
	if a.Mode == "" {
		a.Mode = "byo"
	}
	if a.Mode != "byo" && a.Mode != "hub-managed" {
		return fmt.Errorf("unsupported argo mode %q: only 'byo' and 'hub-managed' are permitted", a.Mode)
	}
	if _, err := validateBaseServerHTTPURL(a.ServerURL); err != nil {
		return fmt.Errorf("argo_server_url: %w", err)
	}
	if err := ValidateHTTPURL(a.ArgoUIURL); err != nil {
		return fmt.Errorf("argo_ui_url: %w", err)
	}
	return nil
}

type PolicyMatch struct {
	Signals    []string          `json:"signals,omitempty" yaml:"signals,omitempty"`
	Actions    []string          `json:"actions,omitempty" yaml:"actions,omitempty"`
	Resources  []string          `json:"resources,omitempty" yaml:"resources,omitempty"`
	Severities []Severity        `json:"severities,omitempty" yaml:"severities,omitempty"`
	Namespaces []string          `json:"namespaces,omitempty" yaml:"namespaces,omitempty"`
	Labels     map[string]string `json:"labels,omitempty" yaml:"labels,omitempty"`
}

type CrossClusterConstraints struct {
	Enabled                  bool `json:"enabled" yaml:"enabled"`
	MaxClusters              int  `json:"max_clusters,omitempty" yaml:"max_clusters,omitempty"`
	CanaryFirst              bool `json:"canary_first,omitempty" yaml:"canary_first,omitempty"`
	AllowCrossClusterAutoGit bool `json:"allow_cross_cluster_auto_git,omitempty" yaml:"allow_cross_cluster_auto_git,omitempty"`
	RequiredQuorumReviewers  int  `json:"required_quorum_reviewers,omitempty" yaml:"required_quorum_reviewers,omitempty"`
}

type PolicyConstraints struct {
	MaxReplicaDelta       int                     `json:"max_replica_delta,omitempty" yaml:"max_replica_delta,omitempty"`
	MaxNamespaces         int                     `json:"max_namespaces,omitempty" yaml:"max_namespaces,omitempty"`
	AllowlistedNamespaces []string                `json:"allowlisted_namespaces,omitempty" yaml:"allowlisted_namespaces,omitempty"`
	RequiredReviewers     int                     `json:"required_reviewers,omitempty" yaml:"required_reviewers,omitempty"`
	AllowedStartUTC       string                  `json:"allowed_start_utc,omitempty" yaml:"allowed_start_utc,omitempty"` // HH:MM
	AllowedEndUTC         string                  `json:"allowed_end_utc,omitempty" yaml:"allowed_end_utc,omitempty"`     // HH:MM
	AllowlistedRunbooks   []string                `json:"allowlisted_runbooks,omitempty" yaml:"allowlisted_runbooks,omitempty"`
	MinConfidence         float64                 `json:"min_confidence,omitempty" yaml:"min_confidence,omitempty"`
	RequireSignedRunbook  bool                    `json:"require_signed_runbook,omitempty" yaml:"require_signed_runbook,omitempty"`
	CrossCluster          CrossClusterConstraints `json:"cross_cluster,omitempty" yaml:"cross_cluster,omitempty"`
}

type GuardrailPolicy struct {
	ID          string            `json:"id" yaml:"id"`
	TenantID    string            `json:"tenant_id,omitempty" yaml:"tenant_id,omitempty"`
	Name        string            `json:"name" yaml:"name"`
	Description string            `json:"description,omitempty" yaml:"description,omitempty"`
	Scope       PolicyScope       `json:"scope" yaml:"scope"`
	ClusterID   string            `json:"cluster_id,omitempty" yaml:"cluster_id,omitempty"`
	Namespace   string            `json:"namespace,omitempty" yaml:"namespace,omitempty"`
	Priority    int               `json:"priority" yaml:"priority"` // higher wins; deny breaks ties
	Match       PolicyMatch       `json:"match" yaml:"match"`
	Effect      PolicyEffect      `json:"effect" yaml:"effect"`
	Constraints PolicyConstraints `json:"constraints" yaml:"constraints"`
	Escalation  string            `json:"escalation,omitempty" yaml:"escalation,omitempty"`
	CreatedAt   time.Time         `json:"created_at" yaml:"created_at"`
	UpdatedAt   time.Time         `json:"updated_at" yaml:"updated_at"`
}

func (p *GuardrailPolicy) ValidateV1() error {
	if strings.TrimSpace(p.Name) == "" {
		return errors.New("policy name is required")
	}
	if p.Priority < 0 {
		return errors.New("policy priority must be >= 0")
	}
	if p.Scope == "" {
		p.Scope = PolicyScopeCluster
	}
	switch p.Scope {
	case PolicyScopeGlobal, PolicyScopeCluster, PolicyScopeNamespace, PolicyScopeLabelSelector:
	default:
		return fmt.Errorf("invalid policy scope %q", p.Scope)
	}
	if p.Scope == PolicyScopeCluster && strings.TrimSpace(p.ClusterID) == "" {
		return errors.New("cluster-scoped policy requires cluster_id")
	}
	if p.Scope == PolicyScopeNamespace && strings.TrimSpace(p.Namespace) == "" {
		return errors.New("namespace-scoped policy requires namespace")
	}
	if p.Scope == PolicyScopeLabelSelector && len(p.Match.Labels) == 0 {
		return errors.New("label-selector policy requires non-empty match.labels")
	}
	switch p.Effect {
	case PolicyEffectDeny, PolicyEffectPropose:
	case PolicyEffectAutoGit, PolicyEffectRuntimeAllowlist:
		return fmt.Errorf("effect %q is disabled in OpenCube V1: only 'deny' and 'propose' are permitted", p.Effect)
	default:
		return fmt.Errorf("invalid policy effect %q", p.Effect)
	}
	if p.Constraints.MaxReplicaDelta < 0 {
		return errors.New("constraints.max_replica_delta must be >= 0")
	}
	if p.Constraints.MaxNamespaces < 0 {
		return errors.New("constraints.max_namespaces must be >= 0")
	}
	if p.Constraints.RequiredReviewers < 0 {
		return errors.New("constraints.required_reviewers must be >= 0")
	}
	if (p.Constraints.AllowedStartUTC != "") != (p.Constraints.AllowedEndUTC != "") {
		return errors.New("constraints.allowed_start_utc and constraints.allowed_end_utc must both be specified together")
	}
	if p.Constraints.AllowedStartUTC != "" {
		if err := ValidateHHMM(p.Constraints.AllowedStartUTC); err != nil {
			return fmt.Errorf("constraints.allowed_start_utc: %w", err)
		}
		if err := ValidateHHMM(p.Constraints.AllowedEndUTC); err != nil {
			return fmt.Errorf("constraints.allowed_end_utc: %w", err)
		}
	}
	return nil
}

// ValidateV2 validates GuardrailPolicy for OpenCube V2:
// permits deny, propose, and single-cluster/namespace auto-git with explicit allowlisted_runbooks.
// Cross-cluster auto-git (global or label-selector scope) is deferred to V3 per Architecture Spec §14.2.
func (p *GuardrailPolicy) ValidateV2() error {
	if strings.TrimSpace(p.Name) == "" {
		return errors.New("policy name is required")
	}
	if p.Priority < 0 {
		return errors.New("policy priority must be >= 0")
	}
	if p.Scope == "" {
		p.Scope = PolicyScopeCluster
	}
	switch p.Scope {
	case PolicyScopeGlobal, PolicyScopeCluster, PolicyScopeNamespace, PolicyScopeLabelSelector:
	default:
		return fmt.Errorf("invalid policy scope %q", p.Scope)
	}
	if p.Scope == PolicyScopeCluster && strings.TrimSpace(p.ClusterID) == "" {
		return errors.New("cluster-scoped policy requires cluster_id")
	}
	if p.Scope == PolicyScopeNamespace && strings.TrimSpace(p.Namespace) == "" {
		return errors.New("namespace-scoped policy requires namespace")
	}
	if p.Scope == PolicyScopeLabelSelector && len(p.Match.Labels) == 0 {
		return errors.New("label-selector policy requires non-empty match.labels")
	}

	switch p.Effect {
	case PolicyEffectDeny, PolicyEffectPropose:
	case PolicyEffectAutoGit:
		if p.Scope == PolicyScopeGlobal || p.Scope == PolicyScopeLabelSelector {
			return fmt.Errorf("effect %q is forbidden on %q scope in OpenCube V2: cross-cluster auto-git is deferred to V3 (use 'cluster' or 'namespace' scope)", p.Effect, p.Scope)
		}
		if strings.TrimSpace(p.ClusterID) == "" {
			return fmt.Errorf("effect %q requires cluster_id on %q scope in OpenCube V2: cross-cluster auto-git is deferred to V3", p.Effect, p.Scope)
		}
		var cleaned []string
		for _, rb := range p.Constraints.AllowlistedRunbooks {
			rb = strings.TrimSpace(rb)
			if rb == "*" {
				return errors.New("constraints.allowlisted_runbooks must list explicit runbook actions or rule IDs; wildcard '*' is forbidden")
			}
			if rb != "" {
				cleaned = append(cleaned, rb)
			}
		}
		if len(cleaned) == 0 {
			return errors.New("effect \"auto-git\" requires non-empty constraints.allowlisted_runbooks")
		}
		p.Constraints.AllowlistedRunbooks = cleaned
	case PolicyEffectRuntimeAllowlist:
		return fmt.Errorf("effect %q is disabled in OpenCube V2: only 'deny', 'propose', and 'auto-git' are permitted", p.Effect)
	default:
		return fmt.Errorf("invalid policy effect %q", p.Effect)
	}

	if p.Constraints.MaxReplicaDelta < 0 {
		return errors.New("constraints.max_replica_delta must be >= 0")
	}
	if p.Constraints.MaxNamespaces < 0 {
		return errors.New("constraints.max_namespaces must be >= 0")
	}
	if p.Constraints.RequiredReviewers < 0 {
		return errors.New("constraints.required_reviewers must be >= 0")
	}
	if math.IsNaN(p.Constraints.MinConfidence) || math.IsInf(p.Constraints.MinConfidence, 0) || p.Constraints.MinConfidence < 0 || p.Constraints.MinConfidence > 1.0 {
		return errors.New("constraints.min_confidence must be between 0.0 and 1.0")
	}
	if (p.Constraints.AllowedStartUTC != "") != (p.Constraints.AllowedEndUTC != "") {
		return errors.New("constraints.allowed_start_utc and constraints.allowed_end_utc must both be specified together")
	}
	if p.Constraints.AllowedStartUTC != "" {
		if err := ValidateHHMM(p.Constraints.AllowedStartUTC); err != nil {
			return fmt.Errorf("constraints.allowed_start_utc: %w", err)
		}
		if err := ValidateHHMM(p.Constraints.AllowedEndUTC); err != nil {
			return fmt.Errorf("constraints.allowed_end_utc: %w", err)
		}
	}
	return nil
}

// ValidateV3 validates GuardrailPolicy for OpenCube V3:
// permits deny, propose, single-cluster/namespace auto-git, and explicitly guarded cross-cluster auto-git
// (requiring CrossCluster.Enabled, AllowCrossClusterAutoGit, MaxClusters > 0, AllowlistedRunbooks,
// RequireSignedRunbook, and MinConfidence >= 0.90).
func (p *GuardrailPolicy) ValidateV3() error {
	if strings.TrimSpace(p.Name) == "" {
		return errors.New("policy name is required")
	}
	if strings.TrimSpace(p.TenantID) == "" {
		p.TenantID = DefaultTenantID
	} else {
		p.TenantID = strings.ToLower(strings.TrimSpace(p.TenantID))
		if err := ValidateDNS1123Label(p.TenantID); err != nil {
			return fmt.Errorf("tenant_id: %w", err)
		}
	}
	if p.Priority < 0 {
		return errors.New("policy priority must be >= 0")
	}
	if p.Scope == "" {
		p.Scope = PolicyScopeCluster
	}
	switch p.Scope {
	case PolicyScopeGlobal, PolicyScopeCluster, PolicyScopeNamespace, PolicyScopeLabelSelector:
	default:
		return fmt.Errorf("invalid policy scope %q", p.Scope)
	}
	if p.Scope == PolicyScopeCluster && strings.TrimSpace(p.ClusterID) == "" {
		return errors.New("cluster-scoped policy requires cluster_id")
	}
	if p.Scope == PolicyScopeNamespace && strings.TrimSpace(p.Namespace) == "" {
		return errors.New("namespace-scoped policy requires namespace")
	}
	if p.Scope == PolicyScopeLabelSelector && len(p.Match.Labels) == 0 {
		return errors.New("label-selector policy requires non-empty match.labels")
	}

	if p.Constraints.MaxReplicaDelta < 0 {
		return errors.New("constraints.max_replica_delta must be >= 0")
	}
	if p.Constraints.MaxNamespaces < 0 {
		return errors.New("constraints.max_namespaces must be >= 0")
	}
	if p.Constraints.RequiredReviewers < 0 {
		return errors.New("constraints.required_reviewers must be >= 0")
	}
	if p.Constraints.CrossCluster.MaxClusters < 0 {
		return errors.New("constraints.cross_cluster.max_clusters must be >= 0")
	}
	if p.Constraints.CrossCluster.RequiredQuorumReviewers < 0 {
		return errors.New("constraints.cross_cluster.required_quorum_reviewers must be >= 0")
	}
	if p.Constraints.CrossCluster.Enabled && p.Constraints.CrossCluster.MaxClusters <= 0 {
		return errors.New("constraints.cross_cluster.max_clusters must be > 0 when cross_cluster.enabled is true")
	}
	if math.IsNaN(p.Constraints.MinConfidence) || math.IsInf(p.Constraints.MinConfidence, 0) || p.Constraints.MinConfidence < 0 || p.Constraints.MinConfidence > 1.0 {
		return errors.New("constraints.min_confidence must be between 0.0 and 1.0")
	}
	if (p.Constraints.AllowedStartUTC != "") != (p.Constraints.AllowedEndUTC != "") {
		return errors.New("constraints.allowed_start_utc and constraints.allowed_end_utc must both be specified together")
	}
	if p.Constraints.AllowedStartUTC != "" {
		if err := ValidateHHMM(p.Constraints.AllowedStartUTC); err != nil {
			return fmt.Errorf("constraints.allowed_start_utc: %w", err)
		}
		if err := ValidateHHMM(p.Constraints.AllowedEndUTC); err != nil {
			return fmt.Errorf("constraints.allowed_end_utc: %w", err)
		}
	}

	switch p.Effect {
	case PolicyEffectDeny, PolicyEffectPropose:
	case PolicyEffectAutoGit:
		var cleaned []string
		for _, rb := range p.Constraints.AllowlistedRunbooks {
			rb = strings.TrimSpace(rb)
			if rb == "*" {
				return errors.New("constraints.allowlisted_runbooks must list explicit runbook actions or rule IDs; wildcard '*' is forbidden")
			}
			if rb != "" {
				cleaned = append(cleaned, rb)
			}
		}
		if len(cleaned) == 0 {
			return errors.New("effect \"auto-git\" requires non-empty constraints.allowlisted_runbooks")
		}
		p.Constraints.AllowlistedRunbooks = cleaned

		isCrossCluster := p.Scope == PolicyScopeGlobal || p.Scope == PolicyScopeLabelSelector || strings.TrimSpace(p.ClusterID) == ""
		if isCrossCluster {
			cc := p.Constraints.CrossCluster
			if !cc.Enabled || !cc.AllowCrossClusterAutoGit || cc.MaxClusters <= 0 {
				return fmt.Errorf("cross-cluster effect %q on scope %q requires constraints.cross_cluster.enabled=true, allow_cross_cluster_auto_git=true, and max_clusters > 0", p.Effect, p.Scope)
			}
			if !p.Constraints.RequireSignedRunbook {
				return fmt.Errorf("cross-cluster effect %q requires constraints.require_signed_runbook=true", p.Effect)
			}
			if p.Constraints.MinConfidence < 0.90 {
				return fmt.Errorf("cross-cluster effect %q requires constraints.min_confidence >= 0.90 (got %.2f)", p.Effect, p.Constraints.MinConfidence)
			}
		}
	case PolicyEffectRuntimeAllowlist:
		return fmt.Errorf("effect %q is disabled in OpenCube V3: only 'deny', 'propose', and 'auto-git' are permitted", p.Effect)
	default:
		return fmt.Errorf("invalid policy effect %q", p.Effect)
	}

	return nil
}

type AgentStatus struct {
	AgentID         string    `json:"agent_id" yaml:"agent_id"`
	ClusterID       string    `json:"cluster_id" yaml:"cluster_id"`
	Version         string    `json:"version" yaml:"version"`
	ServiceAccount  string    `json:"service_account" yaml:"service_account"`
	SPIFFEID        string    `json:"spiffe_id,omitempty" yaml:"spiffe_id,omitempty"`
	Status          string    `json:"status" yaml:"status"` // healthy, stale, degraded
	K8sVersion      string    `json:"k8s_version,omitempty" yaml:"k8s_version,omitempty"`
	NodeCount       int       `json:"node_count" yaml:"node_count"`
	WatchedSignals  []string  `json:"watched_signals,omitempty" yaml:"watched_signals,omitempty"`
	LastHeartbeatAt time.Time `json:"last_heartbeat_at" yaml:"last_heartbeat_at"`
}

type Signal struct {
	ID            string            `json:"id" yaml:"id"`
	ClusterID     string            `json:"cluster_id" yaml:"cluster_id"`
	Source        string            `json:"source" yaml:"source"` // k8s-events, prometheus
	Type          string            `json:"type" yaml:"type"`     // OOMKilled, CrashLoopBackOff, HighSaturation, ProbeUnhealthy, etc.
	Severity      Severity          `json:"severity" yaml:"severity"`
	Namespace     string            `json:"namespace" yaml:"namespace"`
	Kind          string            `json:"kind" yaml:"kind"` // Deployment, StatefulSet, Pod
	ResourceName  string            `json:"resource_name" yaml:"resource_name"`
	ContainerName string            `json:"container_name,omitempty" yaml:"container_name,omitempty"`
	Message       string            `json:"message" yaml:"message"`
	Metrics       map[string]float64 `json:"metrics,omitempty" yaml:"metrics,omitempty"`
	Labels        map[string]string `json:"labels,omitempty" yaml:"labels,omitempty"`
	MonitoringURL string            `json:"monitoring_url,omitempty" yaml:"monitoring_url,omitempty"`
	ActorID       string            `json:"actor_id" yaml:"actor_id"`
	ObservedAt    time.Time         `json:"observed_at" yaml:"observed_at"`
}

type RCAToolStep struct {
	Turn          int    `json:"turn" yaml:"turn"`
	Tool          string `json:"tool" yaml:"tool"`
	ArgsSummary   string `json:"args_summary,omitempty" yaml:"args_summary,omitempty"`
	OutputPreview string `json:"output_preview,omitempty" yaml:"output_preview,omitempty"`
	OutputBytes   int    `json:"output_bytes" yaml:"output_bytes"`
	DurationMS    int64  `json:"duration_ms" yaml:"duration_ms"`
	Truncated     bool   `json:"truncated,omitempty" yaml:"truncated,omitempty"`
	Error         string `json:"error,omitempty" yaml:"error,omitempty"`
}

type RCAReport struct {
	RootCause         string        `json:"root_cause" yaml:"root_cause"`
	Confidence        float64       `json:"confidence" yaml:"confidence"`
	RecommendedAction string        `json:"recommended_action" yaml:"recommended_action"`
	Summary           string        `json:"summary" yaml:"summary"`
	Provider          string        `json:"provider" yaml:"provider"`
	Model             string        `json:"model" yaml:"model"`
	AnalyzedAt        time.Time     `json:"analyzed_at" yaml:"analyzed_at"`
	ToolTrace         []RCAToolStep `json:"tool_trace,omitempty" yaml:"tool_trace,omitempty"`
}

type Incident struct {
	ID            string     `json:"id" yaml:"id"`
	ClusterID     string     `json:"cluster_id" yaml:"cluster_id"`
	Namespace     string     `json:"namespace" yaml:"namespace"`
	ResourceKind  string     `json:"resource_kind" yaml:"resource_kind"`
	ResourceName  string     `json:"resource_name" yaml:"resource_name"`
	SignalType    string     `json:"signal_type" yaml:"signal_type"`
	Severity      Severity   `json:"severity" yaml:"severity"`
	Status        string     `json:"status" yaml:"status"` // open, proposed, resolved
	Summary       string     `json:"summary" yaml:"summary"`
	SignalCount   int        `json:"signal_count" yaml:"signal_count"`
	MonitoringURL string     `json:"monitoring_url,omitempty" yaml:"monitoring_url,omitempty"`
	ProposalID    string     `json:"proposal_id,omitempty" yaml:"proposal_id,omitempty"`
	RCA           *RCAReport `json:"rca,omitempty" yaml:"rca,omitempty"`
	CreatedAt     time.Time  `json:"created_at" yaml:"created_at"`
	UpdatedAt     time.Time  `json:"updated_at" yaml:"updated_at"`
}

type Proposal struct {
	ID                string         `json:"id" yaml:"id"`
	TenantID          string         `json:"tenant_id,omitempty" yaml:"tenant_id,omitempty"`
	ClusterID         string         `json:"cluster_id" yaml:"cluster_id"`
	CoordinationID    string         `json:"coordination_id,omitempty" yaml:"coordination_id,omitempty"`
	IsCanary          bool           `json:"is_canary,omitempty" yaml:"is_canary,omitempty"`
	IncidentID        string         `json:"incident_id" yaml:"incident_id"`
	SignalID          string         `json:"signal_id" yaml:"signal_id"`
	RuleID            string         `json:"rule_id" yaml:"rule_id"`
	Action            string         `json:"action" yaml:"action"` // rightsize-memory, rollback-image, scale-replicas, tune-probe
	Title             string         `json:"title" yaml:"title"`
	Rationale         string         `json:"rationale" yaml:"rationale"`
	Namespace         string         `json:"namespace" yaml:"namespace"`
	ResourceKind      string         `json:"resource_kind" yaml:"resource_kind"`
	ResourceName      string         `json:"resource_name" yaml:"resource_name"`
	Severity          Severity       `json:"severity" yaml:"severity"`
	ReplicaDelta      int            `json:"replica_delta,omitempty" yaml:"replica_delta,omitempty"`
	Confidence        float64        `json:"confidence,omitempty" yaml:"confidence,omitempty"`
	RCASummary        string         `json:"rca_summary,omitempty" yaml:"rca_summary,omitempty"`
	FilePath          string         `json:"file_path" yaml:"file_path"`
	ProposedManifest  string         `json:"proposed_manifest" yaml:"proposed_manifest"`
	UnifiedDiff       string         `json:"unified_diff" yaml:"unified_diff"`
	PolicyID          string         `json:"policy_id" yaml:"policy_id"`
	PolicyName        string         `json:"policy_name" yaml:"policy_name"`
	Effect            PolicyEffect   `json:"effect" yaml:"effect"`
	DecisionReason    string         `json:"decision_reason" yaml:"decision_reason"`
	RequiredReviewers int            `json:"required_reviewers" yaml:"required_reviewers"`
	Approvals         []string       `json:"approvals,omitempty" yaml:"approvals,omitempty"`
	Status            ProposalStatus `json:"status" yaml:"status"`
	GitBranch         string         `json:"git_branch,omitempty" yaml:"git_branch,omitempty"`
	GitCommitSHA      string         `json:"git_commit_sha,omitempty" yaml:"git_commit_sha,omitempty"`
	PRNumber          int            `json:"pr_number,omitempty" yaml:"pr_number,omitempty"`
	PRURL             string         `json:"pr_url,omitempty" yaml:"pr_url,omitempty"`
	ApprovedBy        string         `json:"approved_by,omitempty" yaml:"approved_by,omitempty"`
	ArgoSyncResult    string         `json:"argo_sync_result,omitempty" yaml:"argo_sync_result,omitempty"`
	MonitoringURL     string         `json:"monitoring_url,omitempty" yaml:"monitoring_url,omitempty"`
	ArgoUIURL         string         `json:"argo_ui_url,omitempty" yaml:"argo_ui_url,omitempty"`
	ActorID           string         `json:"actor_id" yaml:"actor_id"`
	MergedAt          *time.Time     `json:"merged_at,omitempty" yaml:"merged_at,omitempty"`
	SoakUntil         *time.Time     `json:"soak_until,omitempty" yaml:"soak_until,omitempty"`
	VerifiedAt        *time.Time     `json:"verified_at,omitempty" yaml:"verified_at,omitempty"`
	VerifiedBy        string         `json:"verified_by,omitempty" yaml:"verified_by,omitempty"`
	RolledBackAt      *time.Time     `json:"rolled_back_at,omitempty" yaml:"rolled_back_at,omitempty"`
	RollbackCommitSHA string         `json:"rollback_commit_sha,omitempty" yaml:"rollback_commit_sha,omitempty"`
	RollbackPRURL     string         `json:"rollback_pr_url,omitempty" yaml:"rollback_pr_url,omitempty"`
	RollbackReason    string         `json:"rollback_reason,omitempty" yaml:"rollback_reason,omitempty"`
	CreatedAt         time.Time      `json:"created_at" yaml:"created_at"`
	UpdatedAt         time.Time      `json:"updated_at" yaml:"updated_at"`
}

// Runbook defines a declarative, tenant-scoped custom remediation rule that can be
// cryptographically signed via HMAC-SHA256 for RequireSignedRunbook enforcement.
type Runbook struct {
	ID                string            `json:"id" yaml:"id,omitempty"`
	TenantID          string            `json:"tenant_id,omitempty" yaml:"tenant_id,omitempty"`
	Name              string            `json:"name" yaml:"name"`
	Description       string            `json:"description,omitempty" yaml:"description,omitempty"`
	ClusterID         string            `json:"cluster_id,omitempty" yaml:"cluster_id,omitempty"`
	SignalTypes       []string          `json:"signal_types" yaml:"signal_types"`
	NamespacePattern  string            `json:"namespace_pattern,omitempty" yaml:"namespace_pattern,omitempty"`
	Action            string            `json:"action" yaml:"action"`
	PatchStrategy     string            `json:"patch_strategy,omitempty" yaml:"patch_strategy,omitempty"`
	PatchParams       map[string]string `json:"patch_params,omitempty" yaml:"patch_params,omitempty"`
	Confidence        float64           `json:"confidence,omitempty" yaml:"confidence,omitempty"`
	Priority          int               `json:"priority,omitempty" yaml:"priority,omitempty"`
	Signature         string            `json:"signature,omitempty" yaml:"signature,omitempty"`
	SignatureVerified bool              `json:"signature_verified" yaml:"-"`
	Enabled           bool              `json:"enabled" yaml:"enabled"`
	CreatedBy         string            `json:"created_by,omitempty" yaml:"created_by,omitempty"`
	CreatedAt         time.Time         `json:"created_at" yaml:"created_at,omitempty"`
	UpdatedAt         time.Time         `json:"updated_at" yaml:"updated_at,omitempty"`
}

var validRunbookActions = map[string]bool{
	"rightsize-memory":      true,
	"scale-replicas":        true,
	"rollback-image":        true,
	"tune-probe":            true,
	"set-env":               true,
	"annotate-pod-template": true,
}

var validRunbookPatchStrategies = map[string]bool{
	"":               true,
	"auto":           true,
	"plain-manifest": true,
	"helm-values":    true,
	"kustomize":      true,
}

var sensitiveRunbookParamKeys = []string{
	"SECRET", "PASSWORD", "PASSWD", "TOKEN", "API_KEY", "APIKEY", "PRIVATE_KEY",
	"AUTH", "CREDENTIAL", "DATABASE_URL", "AWS_", "JWT", "BEARER", "SIGNING",
	"CONNECTION_STRING", "CONN_STR", "DSN",
}

var (
	runbookEnvKeyRe   = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)
	runbookImageTagRe = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$`)
	runbookCredURIRe  = regexp.MustCompile(`(?i)[a-z][a-z0-9+.-]*://[^/\s:@]+:[^/\s@]+@`)
	runbookSecretValRe = regexp.MustCompile(`(?:-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----|\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{20,}|\bgithub_pat_[A-Za-z0-9_]{20,}|\bglpat-[A-Za-z0-9_-]{16,}|\bsk-[A-Za-z0-9_-]{16,}|\bAKIA[0-9A-Z]{16}\b|\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})`)
)

func isSensitiveRunbookEnvKey(key string) bool {
	upper := strings.ToUpper(strings.TrimSpace(key))
	for _, needle := range sensitiveRunbookParamKeys {
		if strings.Contains(upper, needle) {
			return true
		}
	}
	return false
}

func isSensitiveRunbookEnvValue(val string) bool {
	v := strings.TrimSpace(val)
	if v == "" {
		return false
	}
	if runbookSecretValRe.MatchString(v) || runbookCredURIRe.MatchString(v) {
		return true
	}
	if strings.HasPrefix(strings.ToLower(v), "bearer ") {
		return true
	}
	return false
}

func (rb *Runbook) Validate() error {
	if rb == nil {
		return errors.New("runbook is required")
	}
	rb.Name = strings.TrimSpace(rb.Name)
	if err := ValidateDNS1123Subdomain(rb.Name); err != nil {
		return fmt.Errorf("runbook name: %w", err)
	}
	if strings.TrimSpace(rb.TenantID) == "" {
		rb.TenantID = DefaultTenantID
	} else {
		rb.TenantID = strings.ToLower(strings.TrimSpace(rb.TenantID))
		if err := ValidateDNS1123Label(rb.TenantID); err != nil {
			return fmt.Errorf("runbook tenant_id: %w", err)
		}
	}
	rb.ClusterID = strings.TrimSpace(rb.ClusterID)
	rb.Description = strings.TrimSpace(rb.Description)
	if len(rb.Description) > 512 {
		return errors.New("runbook description exceeds maximum length of 512 characters")
	}

	cleanedSignals := make([]string, 0, len(rb.SignalTypes))
	for _, st := range rb.SignalTypes {
		st = strings.TrimSpace(st)
		if st == "" {
			continue
		}
		if len(st) > 128 {
			return fmt.Errorf("runbook signal_type %q exceeds 128 characters", st)
		}
		for _, r := range st {
			if r < 0x20 || r == 0x7f {
				return fmt.Errorf("runbook signal_type %q contains control characters", st)
			}
		}
		cleanedSignals = append(cleanedSignals, st)
	}
	if len(cleanedSignals) == 0 {
		return errors.New("runbook signal_types must contain at least one signal type")
	}
	rb.SignalTypes = cleanedSignals

	rb.NamespacePattern = strings.TrimSpace(rb.NamespacePattern)
	if rb.NamespacePattern != "" {
		if len(rb.NamespacePattern) > 128 {
			return errors.New("runbook namespace_pattern exceeds 128 characters")
		}
		if strings.ContainsAny(rb.NamespacePattern, "/\\ \t\r\n") {
			return fmt.Errorf("runbook namespace_pattern %q contains forbidden characters", rb.NamespacePattern)
		}
		for _, r := range rb.NamespacePattern {
			if r < 0x20 || r == 0x7f {
				return fmt.Errorf("runbook namespace_pattern %q contains control characters", rb.NamespacePattern)
			}
		}
		if _, err := path.Match(rb.NamespacePattern, "default"); err != nil {
			return fmt.Errorf("invalid runbook namespace_pattern %q: %w", rb.NamespacePattern, err)
		}
	}

	rb.Action = strings.ToLower(strings.TrimSpace(rb.Action))
	if !validRunbookActions[rb.Action] {
		return fmt.Errorf("unsupported runbook action %q: must be one of rightsize-memory, scale-replicas, rollback-image, tune-probe, set-env, annotate-pod-template", rb.Action)
	}

	rb.PatchStrategy = strings.ToLower(strings.TrimSpace(rb.PatchStrategy))
	if !validRunbookPatchStrategies[rb.PatchStrategy] {
		return fmt.Errorf("unsupported runbook patch_strategy %q: must be auto, plain-manifest, helm-values, or kustomize", rb.PatchStrategy)
	}
	if rb.PatchStrategy == "" {
		rb.PatchStrategy = "auto"
	}

	if len(rb.PatchParams) > 32 {
		return errors.New("runbook patch_params exceeds maximum of 32 entries")
	}
	for k, v := range rb.PatchParams {
		tk := strings.TrimSpace(k)
		if tk == "" || len(tk) > 128 || len(v) > 512 {
			return fmt.Errorf("invalid runbook patch_params entry %q", k)
		}
		for _, r := range tk + v {
			if r < 0x20 || r == 0x7f {
				return fmt.Errorf("runbook patch_params %q contains control characters", k)
			}
		}
	}

	if raw := strings.TrimSpace(rb.PatchParams["memory_bump_percent"]); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v < 10 || v > 200 {
			return fmt.Errorf("runbook patch_params.memory_bump_percent must be an integer between 10 and 200")
		}
	}
	if raw := strings.TrimSpace(rb.PatchParams["max_memory_mi"]); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v < 64 || v > 16384 {
			return fmt.Errorf("runbook patch_params.max_memory_mi must be an integer between 64 and 16384")
		}
	}
	if raw := strings.TrimSpace(rb.PatchParams["replica_delta"]); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v == 0 || v < -10 || v > 10 {
			return fmt.Errorf("runbook patch_params.replica_delta must be a non-zero integer between -10 and 10")
		}
	}
	if raw := strings.TrimSpace(rb.PatchParams["probe_delay_seconds"]); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v < 1 || v > 600 {
			return fmt.Errorf("runbook patch_params.probe_delay_seconds must be an integer between 1 and 600")
		}
	}
	if raw := strings.TrimSpace(rb.PatchParams["target_image_tag"]); raw != "" {
		if !runbookImageTagRe.MatchString(raw) {
			return fmt.Errorf("runbook patch_params.target_image_tag %q is invalid", raw)
		}
	}
	if rb.Action == "set-env" {
		ek := strings.TrimSpace(rb.PatchParams["env_key"])
		if ek == "" {
			return errors.New("runbook action 'set-env' requires patch_params.env_key")
		}
		if !runbookEnvKeyRe.MatchString(ek) {
			return fmt.Errorf("runbook patch_params.env_key %q must be a valid POSIX environment variable identifier", ek)
		}
		if isSensitiveRunbookEnvKey(ek) {
			return fmt.Errorf("runbook patch_params.env_key %q is forbidden: runbooks must never inject secrets or credentials", ek)
		}
		if isSensitiveRunbookEnvValue(rb.PatchParams["env_value"]) {
			return errors.New("runbook patch_params.env_value is forbidden: appears to contain embedded credentials or secret material")
		}
	}
	if rb.Action == "annotate-pod-template" {
		if strings.TrimSpace(rb.PatchParams["annotation_key"]) == "" {
			return errors.New("runbook action 'annotate-pod-template' requires patch_params.annotation_key")
		}
	}

	if math.IsNaN(rb.Confidence) || math.IsInf(rb.Confidence, 0) || rb.Confidence < 0 || rb.Confidence > 1.0 {
		return errors.New("runbook confidence must be between 0.0 and 1.0")
	}
	if rb.Confidence == 0 {
		rb.Confidence = 0.90
	}
	if rb.Priority < 0 {
		return errors.New("runbook priority must be >= 0")
	}
	if rb.Priority == 0 {
		rb.Priority = 100
	}
	return nil
}

type runbookCanonicalPayload struct {
	TenantID         string            `json:"tenant_id"`
	Name             string            `json:"name"`
	ClusterID        string            `json:"cluster_id,omitempty"`
	SignalTypes      []string          `json:"signal_types"`
	NamespacePattern string            `json:"namespace_pattern,omitempty"`
	Action           string            `json:"action"`
	PatchStrategy    string            `json:"patch_strategy"`
	PatchParams      map[string]string `json:"patch_params,omitempty"`
	Confidence       float64           `json:"confidence"`
	Priority         int               `json:"priority"`
	Enabled          bool              `json:"enabled"`
}

func runbookSigningBytes(rb *Runbook) []byte {
	tid := strings.ToLower(strings.TrimSpace(rb.TenantID))
	if tid == "" {
		tid = DefaultTenantID
	}
	strat := strings.ToLower(strings.TrimSpace(rb.PatchStrategy))
	if strat == "" {
		strat = "auto"
	}
	conf := rb.Confidence
	if conf == 0 {
		conf = 0.90
	}
	prio := rb.Priority
	if prio == 0 {
		prio = 100
	}
	payload := runbookCanonicalPayload{
		TenantID:         tid,
		Name:             strings.TrimSpace(rb.Name),
		ClusterID:        strings.TrimSpace(rb.ClusterID),
		SignalTypes:      rb.SignalTypes,
		NamespacePattern: strings.TrimSpace(rb.NamespacePattern),
		Action:           strings.ToLower(strings.TrimSpace(rb.Action)),
		PatchStrategy:    strat,
		PatchParams:      rb.PatchParams,
		Confidence:       conf,
		Priority:         prio,
		Enabled:          rb.Enabled,
	}
	raw, _ := json.Marshal(payload)
	return raw
}

// SignRunbook computes an HMAC-SHA256 signature ("hmac-sha256:<hex>") over the canonical
// behavioral specification of a Runbook using the provided Hub signing secret.
func SignRunbook(rb *Runbook, secret []byte) string {
	if rb == nil || len(secret) == 0 {
		return ""
	}
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write(runbookSigningBytes(rb))
	return "hmac-sha256:" + hex.EncodeToString(mac.Sum(nil))
}

// VerifyRunbookSignature verifies rb.Signature against the canonical HMAC-SHA256 digest
// using constant-time comparison.
func VerifyRunbookSignature(rb *Runbook, secret []byte) bool {
	if rb == nil || len(secret) == 0 {
		return false
	}
	sig := strings.TrimSpace(rb.Signature)
	if !strings.HasPrefix(sig, "hmac-sha256:") {
		return false
	}
	expected := SignRunbook(rb, secret)
	return hmac.Equal([]byte(expected), []byte(sig))
}

type SidecarBinding struct {
	ID             string    `json:"id" yaml:"id"`
	ClusterID      string    `json:"cluster_id" yaml:"cluster_id"`
	Namespace      string    `json:"namespace" yaml:"namespace"`
	WorkloadKind   string    `json:"workload_kind" yaml:"workload_kind"` // Deployment, StatefulSet, DaemonSet
	WorkloadName   string    `json:"workload_name" yaml:"workload_name"`
	Enabled        bool      `json:"enabled" yaml:"enabled"`
	MetricsPort    int       `json:"metrics_port" yaml:"metrics_port"`
	LogTailLines   int       `json:"log_tail_lines" yaml:"log_tail_lines"`
	ServiceAccount string    `json:"service_account,omitempty" yaml:"service_account,omitempty"`
	ManifestYAML   string    `json:"manifest_yaml,omitempty" yaml:"-"`
	CreatedAt      time.Time `json:"created_at" yaml:"created_at"`
	UpdatedAt      time.Time `json:"updated_at" yaml:"updated_at"`
}

func (s *SidecarBinding) Validate() error {
	if strings.TrimSpace(s.ClusterID) == "" {
		return errors.New("sidecar binding cluster_id is required")
	}
	if strings.TrimSpace(s.Namespace) == "" {
		s.Namespace = "default"
	}
	if err := ValidateDNS1123Label(s.Namespace); err != nil {
		return fmt.Errorf("namespace: %w", err)
	}
	if strings.TrimSpace(s.WorkloadKind) == "" {
		s.WorkloadKind = "Deployment"
	}
	switch s.WorkloadKind {
	case "Deployment", "StatefulSet", "DaemonSet", "Pod":
	default:
		return fmt.Errorf("unsupported workload_kind %q: must be Deployment, StatefulSet, DaemonSet, or Pod", s.WorkloadKind)
	}
	if strings.TrimSpace(s.WorkloadName) == "" {
		return errors.New("sidecar binding workload_name is required")
	}
	if err := ValidateDNS1123Subdomain(s.WorkloadName); err != nil {
		return fmt.Errorf("workload_name: %w", err)
	}
	if s.MetricsPort == 0 {
		s.MetricsPort = 9090
	}
	if s.MetricsPort < 1 || s.MetricsPort > 65535 {
		return fmt.Errorf("metrics_port %d must be between 1 and 65535", s.MetricsPort)
	}
	if s.LogTailLines == 0 {
		s.LogTailLines = 200
	}
	if s.LogTailLines < 1 || s.LogTailLines > 10000 {
		return fmt.Errorf("log_tail_lines %d must be between 1 and 10000", s.LogTailLines)
	}
	if sa := strings.TrimSpace(s.ServiceAccount); sa != "" {
		if err := ValidateDNS1123Subdomain(sa); err != nil {
			return fmt.Errorf("service_account: %w", err)
		}
		if sa == "opencube-agent" || sa == "opencube-hub" {
			return fmt.Errorf("service_account %q is a privileged OpenCube control-plane identity and cannot be bound to workload sidecars", sa)
		}
		s.ServiceAccount = sa
	}
	return nil
}

type AuditEvent struct {
	Seq            int64        `json:"seq,omitempty" yaml:"seq,omitempty"`
	ID             string       `json:"id" yaml:"id"`
	TenantID       string       `json:"tenant_id,omitempty" yaml:"tenant_id,omitempty"`
	Timestamp      time.Time    `json:"timestamp" yaml:"timestamp"`
	ActorID        string       `json:"actor_id" yaml:"actor_id"`
	ActorType      string       `json:"actor_type" yaml:"actor_type"` // user, agent, hub, guardrails
	EventType      string       `json:"event_type" yaml:"event_type"` // cluster.imported, policy.applied, guardrails.evaluated, proposal.pr_opened, proposal.approved, proposal.rejected, argo.synced
	ClusterID      string       `json:"cluster_id,omitempty" yaml:"cluster_id,omitempty"`
	ProposalID     string       `json:"proposal_id,omitempty" yaml:"proposal_id,omitempty"`
	PolicyID       string       `json:"policy_id,omitempty" yaml:"policy_id,omitempty"`
	Effect         PolicyEffect `json:"effect,omitempty" yaml:"effect,omitempty"`
	Evidence       string       `json:"evidence" yaml:"evidence"`
	GitRef         string       `json:"git_ref,omitempty" yaml:"git_ref,omitempty"`
	PRURL          string       `json:"pr_url,omitempty" yaml:"pr_url,omitempty"`
	ArgoSyncResult string       `json:"argo_sync_result,omitempty" yaml:"argo_sync_result,omitempty"`
}

type HubOverview struct {
	HubMode           HubMode `json:"hub_mode"`
	Version           string  `json:"version"`
	TotalTenants      int     `json:"total_tenants,omitempty"`
	TotalClusters     int     `json:"total_clusters"`
	RancherClusters   int     `json:"rancher_clusters,omitempty"`
	HealthyAgents     int     `json:"healthy_agents"`
	SyncedClusters    int     `json:"synced_clusters"`
	OpenIncidents     int     `json:"open_incidents"`
	PendingProposals  int     `json:"pending_proposals"`
	DeniedProposals   int     `json:"denied_proposals"`
	SyncedProposals   int     `json:"synced_proposals"`
	ActivePolicies    int     `json:"active_policies"`
	EnabledSidecars   int     `json:"enabled_sidecars"`
	TotalAuditEvents  int     `json:"total_audit_events"`
}
