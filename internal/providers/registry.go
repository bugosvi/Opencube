package providers

import (
	"strings"
)

type Status string

const (
	StatusActive    Status = "active"
	StatusAvailable Status = "available"
	StatusDisabled  Status = "disabled"
)

type ProviderEntry struct {
	ID           string            `json:"id"`
	Name         string            `json:"name"`
	Category     string            `json:"category"`
	Status       Status            `json:"status"`
	Capabilities []string          `json:"capabilities"`
	Metadata     map[string]string `json:"metadata,omitempty"`
	Notes        string            `json:"notes,omitempty"`
}

type CompatibilityEntry struct {
	Component         string `json:"component"`
	SupportedVersions string `json:"supported_versions"`
	IntegrationRole   string `json:"integration_role"`
	Constraints       string `json:"constraints,omitempty"`
}

type Catalog struct {
	HubVersion          string               `json:"hub_version"`
	SignalAdapters      []ProviderEntry      `json:"signal_adapters"`
	GitProviders        []ProviderEntry      `json:"git_providers"`
	CAPIProviders       []ProviderEntry      `json:"capi_providers"`
	LLMProviders        []ProviderEntry      `json:"llm_providers"`
	LifecycleAdapters   []ProviderEntry      `json:"lifecycle_adapters"`
	IdentityProviders   []ProviderEntry      `json:"identity_providers"`
	CompatibilityMatrix []CompatibilityEntry `json:"compatibility_matrix"`
}

type Config struct {
	HubVersion        string
	LLMConfigured     bool
	LLMProviderName   string
	LLMModel          string
	RancherConfigured bool
	RancherServerURL  string // pre-sanitized URL without credentials
	OIDCProviders     []string
	SPIFFEConfigured  bool
	SPIFFETrustDomain string
	DevOIDCEnabled    bool
	GitHubTokenSet    bool
	GitLabTokenSet    bool
}

type Registry struct {
	cfg Config
}

func NewRegistry(cfg Config) *Registry {
	if strings.TrimSpace(cfg.HubVersion) == "" {
		cfg.HubVersion = "v0.4.0"
	}
	return &Registry{cfg: cfg}
}

func (r *Registry) Snapshot() Catalog {
	llmStatus := StatusAvailable
	llmMeta := map[string]string{}
	if r.cfg.LLMConfigured {
		llmStatus = StatusActive
		if r.cfg.LLMModel != "" {
			llmMeta["model"] = r.cfg.LLMModel
		}
		if r.cfg.LLMProviderName != "" {
			llmMeta["adapter"] = r.cfg.LLMProviderName
		}
	}
	if len(llmMeta) == 0 {
		llmMeta = nil
	}

	rancherStatus := StatusAvailable
	var rancherMeta map[string]string
	if r.cfg.RancherConfigured {
		rancherStatus = StatusActive
		if r.cfg.RancherServerURL != "" {
			rancherMeta = map[string]string{"server_url": r.cfg.RancherServerURL}
		}
	}

	oidcStatus := StatusAvailable
	var oidcMeta map[string]string
	if len(r.cfg.OIDCProviders) > 0 {
		oidcStatus = StatusActive
		oidcMeta = map[string]string{"providers": strings.Join(r.cfg.OIDCProviders, ",")}
	}

	spiffeStatus := StatusAvailable
	var spiffeMeta map[string]string
	if r.cfg.SPIFFEConfigured {
		spiffeStatus = StatusActive
		spiffeMeta = map[string]string{"trust_domain": r.cfg.SPIFFETrustDomain}
	}

	devOIDCStatus := StatusDisabled
	if r.cfg.DevOIDCEnabled {
		devOIDCStatus = StatusActive
	}

	ghStatus := StatusAvailable
	if r.cfg.GitHubTokenSet {
		ghStatus = StatusActive
	}
	glStatus := StatusAvailable
	if r.cfg.GitLabTokenSet {
		glStatus = StatusActive
	}

	return Catalog{
		HubVersion: r.cfg.HubVersion,
		SignalAdapters: []ProviderEntry{
			{
				ID:           "k8s-events",
				Name:         "Kubernetes Events Baseline",
				Category:     "signals",
				Status:       StatusActive,
				Capabilities: []string{"oomkilled", "crashloopbackoff", "probe-unhealthy", "imagepullbackoff"},
			},
			{
				ID:           "prometheus",
				Name:         "Prometheus HTTP Query Adapter",
				Category:     "signals",
				Status:       StatusActive,
				Capabilities: []string{"cpu-saturation", "container-restarts", "deep-link"},
			},
			{
				ID:           "alertmanager",
				Name:         "Prometheus Alertmanager Webhook",
				Category:     "signals",
				Status:       StatusActive,
				Capabilities: []string{"webhook-push", "batch-ingestion", "resolved-filtering"},
				Metadata:     map[string]string{"endpoint": "/api/v1/signals/alertmanager"},
			},
			{
				ID:           "opentelemetry",
				Name:         "OpenTelemetry Collector Signal Adapter",
				Category:     "signals",
				Status:       StatusActive,
				Capabilities: []string{"otlp-json", "metrics", "log-anomalies"},
				Metadata:     map[string]string{"endpoint": "/api/v1/signals/otel"},
			},
			{
				ID:           "datadog",
				Name:         "Datadog Monitor Webhook Adapter",
				Category:     "signals",
				Status:       StatusActive,
				Capabilities: []string{"webhook-push", "kube-tags-mapping", "recovery-filtering"},
				Metadata:     map[string]string{"endpoint": "/api/v1/signals/datadog"},
			},
			{
				ID:           "cloudwatch",
				Name:         "AWS CloudWatch Alarm & SNS Adapter",
				Category:     "signals",
				Status:       StatusActive,
				Capabilities: []string{"cloudwatch-alarm", "sns-envelope", "eks-container-insights"},
				Metadata:     map[string]string{"endpoint": "/api/v1/signals/cloudwatch"},
			},
			{
				ID:           "sidecar",
				Name:         "Opt-In OpenCube Workload Sidecar",
				Category:     "signals",
				Status:       StatusActive,
				Capabilities: []string{"per-workload-opt-in", "gitops-managed", "non-root-read-only"},
			},
		},
		GitProviders: []ProviderEntry{
			{
				ID:           "local",
				Name:         "Local / Air-Gapped Git Repository",
				Category:     "git",
				Status:       StatusActive,
				Capabilities: []string{"branch", "commit", "auto-git-merge", "airgap-offline"},
			},
			{
				ID:           "github",
				Name:         "GitHub / GitHub Enterprise",
				Category:     "git",
				Status:       ghStatus,
				Capabilities: []string{"pull-request", "squash-merge", "org-boundary-check"},
			},
			{
				ID:           "gitlab",
				Name:         "GitLab / Self-Managed GitLab",
				Category:     "git",
				Status:       glStatus,
				Capabilities: []string{"merge-request", "auto-git-merge", "org-boundary-check"},
			},
		},
		CAPIProviders: []ProviderEntry{
			{
				ID:           "aws",
				Name:         "Cluster API Provider AWS (CAPA)",
				Category:     "capi",
				Status:       StatusActive,
				Capabilities: []string{"AWSManagedControlPlane", "EKS", "MachineDeployment"},
			},
			{
				ID:           "azure",
				Name:         "Cluster API Provider Azure (CAPZ)",
				Category:     "capi",
				Status:       StatusActive,
				Capabilities: []string{"AzureManagedControlPlane", "AKS", "MachineDeployment"},
			},
			{
				ID:           "gcp",
				Name:         "Cluster API Provider GCP (CAPG)",
				Category:     "capi",
				Status:       StatusActive,
				Capabilities: []string{"GCPManagedControlPlane", "GKE", "MachineDeployment"},
			},
			{
				ID:           "vsphere",
				Name:         "Cluster API Provider vSphere (CAPV)",
				Category:     "capi",
				Status:       StatusActive,
				Capabilities: []string{"VSphereCluster", "KubeadmControlPlane", "on-prem"},
			},
			{
				ID:           "docker",
				Name:         "Cluster API Provider Docker (CAPD)",
				Category:     "capi",
				Status:       StatusActive,
				Capabilities: []string{"DockerCluster", "dev-test"},
			},
		},
		LLMProviders: []ProviderEntry{
			{
				ID:           "deterministic-fallback",
				Name:         "Deterministic Rule & Runbook RCA Engine",
				Category:     "llm",
				Status:       StatusActive,
				Capabilities: []string{"offline", "zero-external-calls", "signed-runbooks"},
			},
			{
				ID:           "openai-compatible",
				Name:         "BYO OpenAI-Compatible Hub LLM Adapter",
				Category:     "llm",
				Status:       llmStatus,
				Capabilities: []string{"hub-only-credentials", "pii-secret-redaction", "rca-enrichment"},
				Metadata:     llmMeta,
			},
		},
		LifecycleAdapters: []ProviderEntry{
			{
				ID:           "argocd",
				Name:         "Argo CD GitOps Delivery Engine",
				Category:     "gitops",
				Status:       StatusActive,
				Capabilities: []string{"byo-argocd", "hub-managed-argocd", "appproject-scoping", "hub-of-hubs"},
				Notes:        "Argo CD is the sole supported GitOps reconciliation engine in OpenCube.",
			},
			{
				ID:           "rancher",
				Name:         "Rancher Cluster Inventory Adapter (Optional)",
				Category:     "lifecycle",
				Status:       rancherStatus,
				Capabilities: []string{"v3-cluster-discovery", "explorer-deep-link", "argocd-onboarding"},
				Metadata:     rancherMeta,
				Notes:        "Soft dependency for cluster inventory and deep links only; Rancher Fleet is never used.",
			},
		},
		IdentityProviders: []ProviderEntry{
			{
				ID:           "oidc",
				Name:         "Multi-IdP OpenID Connect (RS256/ES256 JWKS)",
				Category:     "identity",
				Status:       oidcStatus,
				Capabilities: []string{"multi-idp", "group-to-role-mapping", "tenant-claim-isolation"},
				Metadata:     oidcMeta,
			},
			{
				ID:           "spiffe",
				Name:         "SPIFFE/SPIRE Workload Identity (JWT-SVID)",
				Category:     "identity",
				Status:       spiffeStatus,
				Capabilities: []string{"jwt-svid", "short-lived-agent-identity", "cluster-scope-binding"},
				Metadata:     spiffeMeta,
			},
			{
				ID:           "dev-oidc",
				Name:         "Local Development OIDC Emulator",
				Category:     "identity",
				Status:       devOIDCStatus,
				Capabilities: []string{"local-quickstart-only"},
				Notes:        "Disabled by default in multi-cluster and air-gapped production deployments.",
			},
		},
		CompatibilityMatrix: []CompatibilityEntry{
			{
				Component:         "Kubernetes",
				SupportedVersions: "1.28 - 1.32",
				IntegrationRole:   "Hub & Managed Workload Clusters (EKS, AKS, GKE, RKE2, k3s, OpenShift, kubeadm)",
			},
			{
				Component:         "Argo CD",
				SupportedVersions: "v2.10 - v2.14",
				IntegrationRole:   "Sole GitOps Continuous Delivery & Drift Reconciler",
				Constraints:       "BYO per-cluster or Hub-managed Application/AppProject",
			},
			{
				Component:         "Cluster API (CAPI)",
				SupportedVersions: "v1beta1 (v1.7 - v1.9)",
				IntegrationRole:   "Declarative Day-0/Day-2 Cluster Provisioning via Git PRs",
			},
			{
				Component:         "Rancher Server",
				SupportedVersions: "v2.8 - v2.10",
				IntegrationRole:   "Optional /v3/clusters Inventory Discovery & UI Deep Links",
				Constraints:       "Soft integration only; Rancher Fleet is explicitly unsupported",
			},
			{
				Component:         "SPIFFE / SPIRE",
				SupportedVersions: "v1.9 - v1.11",
				IntegrationRole:   "Zero-Static-Secret Cluster Agent JWT-SVID Attestation",
				Constraints:       "Requires spiffe://<trust-domain>/ns/opencube-system/sa/opencube-agent/cluster/<id>",
			},
			{
				Component:         "Observability Sources",
				SupportedVersions: "Prometheus 2.45+, Alertmanager 0.26+, OTel 1.x, Datadog v1/v2, CloudWatch/SNS",
				IntegrationRole:   "BYO Signal Ingestion (Zero Mandatory Collector Lock-in)",
			},
		},
	}
}
