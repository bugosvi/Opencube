package domain

import (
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
	if u.Host == "" {
		return fmt.Errorf("invalid URL %q: missing host", raw)
	}
	return nil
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
)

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
	ProposalStatusDenied   ProposalStatus = "denied"
	ProposalStatusProposed ProposalStatus = "proposed"
	ProposalStatusMerging  ProposalStatus = "merging"
	ProposalStatusApproved ProposalStatus = "approved"
	ProposalStatusSynced   ProposalStatus = "synced"
	ProposalStatusRejected ProposalStatus = "rejected"
	ProposalStatusFailed   ProposalStatus = "failed"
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
	Name              string            `json:"name" yaml:"name"`
	Distribution      string            `json:"distribution" yaml:"distribution"` // eks, aks, gke, openshift, rke2, k3s, vanilla
	Environment       string            `json:"environment" yaml:"environment"`   // production, staging, dev
	APIServerURL      string            `json:"api_server_url,omitempty" yaml:"api_server_url,omitempty"`
	Labels            map[string]string `json:"labels,omitempty" yaml:"labels,omitempty"`
	OnboardingPath    string            `json:"onboarding_path" yaml:"onboarding_path"` // import or capi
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
	if strings.TrimSpace(c.Distribution) == "" {
		c.Distribution = "kubernetes"
	}
	if strings.TrimSpace(c.Environment) == "" {
		c.Environment = "production"
	}
	if strings.TrimSpace(c.OnboardingPath) == "" {
		c.OnboardingPath = "import"
	}
	if c.OnboardingPath != "import" && c.OnboardingPath != "capi" {
		return fmt.Errorf("unsupported onboarding_path %q: must be 'import' or 'capi'", c.OnboardingPath)
	}
	if err := ValidateHTTPURL(c.APIServerURL); err != nil {
		return fmt.Errorf("api_server_url: %w", err)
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
	if err := ValidateHTTPURL(g.RepoURL); err != nil {
		return fmt.Errorf("repo_url: %w", err)
	}
	if err := ValidateHTTPURL(g.PolicyRepoURL); err != nil {
		return fmt.Errorf("policy_repo_url: %w", err)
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
	if err := ValidateHTTPURL(a.ServerURL); err != nil {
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

type PolicyConstraints struct {
	MaxReplicaDelta       int      `json:"max_replica_delta,omitempty" yaml:"max_replica_delta,omitempty"`
	MaxNamespaces         int      `json:"max_namespaces,omitempty" yaml:"max_namespaces,omitempty"`
	AllowlistedNamespaces []string `json:"allowlisted_namespaces,omitempty" yaml:"allowlisted_namespaces,omitempty"`
	RequiredReviewers     int      `json:"required_reviewers,omitempty" yaml:"required_reviewers,omitempty"`
	AllowedStartUTC       string   `json:"allowed_start_utc,omitempty" yaml:"allowed_start_utc,omitempty"` // HH:MM
	AllowedEndUTC         string   `json:"allowed_end_utc,omitempty" yaml:"allowed_end_utc,omitempty"`     // HH:MM
	AllowlistedRunbooks   []string `json:"allowlisted_runbooks,omitempty" yaml:"allowlisted_runbooks,omitempty"`
	MinConfidence         float64  `json:"min_confidence,omitempty" yaml:"min_confidence,omitempty"`
	RequireSignedRunbook  bool     `json:"require_signed_runbook,omitempty" yaml:"require_signed_runbook,omitempty"`
}

type GuardrailPolicy struct {
	ID          string            `json:"id" yaml:"id"`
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

type AgentStatus struct {
	AgentID         string    `json:"agent_id" yaml:"agent_id"`
	ClusterID       string    `json:"cluster_id" yaml:"cluster_id"`
	Version         string    `json:"version" yaml:"version"`
	ServiceAccount  string    `json:"service_account" yaml:"service_account"`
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

type RCAReport struct {
	RootCause         string    `json:"root_cause" yaml:"root_cause"`
	Confidence        float64   `json:"confidence" yaml:"confidence"`
	RecommendedAction string    `json:"recommended_action" yaml:"recommended_action"`
	Summary           string    `json:"summary" yaml:"summary"`
	Provider          string    `json:"provider" yaml:"provider"`
	Model             string    `json:"model" yaml:"model"`
	AnalyzedAt        time.Time `json:"analyzed_at" yaml:"analyzed_at"`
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
	ClusterID         string         `json:"cluster_id" yaml:"cluster_id"`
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
	CreatedAt         time.Time      `json:"created_at" yaml:"created_at"`
	UpdatedAt         time.Time      `json:"updated_at" yaml:"updated_at"`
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
	TotalClusters     int     `json:"total_clusters"`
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
