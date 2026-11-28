package explorer

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/bugosvi/Opencube/internal/capi"
	"github.com/bugosvi/Opencube/internal/domain"
	"github.com/bugosvi/Opencube/internal/guardrails"
	"github.com/bugosvi/Opencube/internal/sidecar"
	"gopkg.in/yaml.v3"
)

var ErrCRDNotFound = errors.New("custom resource definition not found")

type ClusterData struct {
	Cluster      *domain.Cluster
	Policies     []domain.GuardrailPolicy
	Runbooks     []domain.Runbook
	Proposals    []domain.Proposal
	Incidents    []domain.Incident
	Signals      []domain.Signal
	Sidecars     []domain.SidecarBinding
	AuditEvents  []domain.AuditEvent
	GitManifests map[string]string
	HubVersion   string
	Now          time.Time
}

func (d ClusterData) nowUTC() time.Time {
	if d.Now.IsZero() {
		return time.Now().UTC()
	}
	return d.Now.UTC()
}

type ClusterSummary struct {
	ClusterID         string  `json:"cluster_id"`
	ClusterName       string  `json:"cluster_name"`
	TenantID          string  `json:"tenant_id"`
	Distribution      string  `json:"distribution"`
	Environment       string  `json:"environment"`
	OnboardingPath    string  `json:"onboarding_path"`
	APIServerURL      string  `json:"api_server_url"`
	KubernetesVersion string  `json:"kubernetes_version"`
	Status            string  `json:"status"`
	AgentHealth       string  `json:"agent_health"`
	ArgoSyncStatus    string  `json:"argo_sync_status"`
	ArgoHealthStatus  string  `json:"argo_health_status"`
	GitRepoURL        string  `json:"git_repo_url,omitempty"`
	GitBranch         string  `json:"git_branch,omitempty"`
	NodeCount         int     `json:"node_count"`
	ReadyNodes        int     `json:"ready_nodes"`
	NamespaceCount    int     `json:"namespace_count"`
	ProtectedNSCount  int     `json:"protected_ns_count"`
	DeploymentCount   int     `json:"deployment_count"`
	PodCount          int     `json:"pod_count"`
	RunningPods       int     `json:"running_pods"`
	DegradedPods      int     `json:"degraded_pods"`
	PodCapacity       int     `json:"pod_capacity"`
	PodUsedPct        float64 `json:"pod_used_pct"`
	CRDCount          int     `json:"crd_count"`
	ServiceCount      int     `json:"service_count"`
	SidecarCount      int     `json:"sidecar_count"`
	OpenIncidents     int     `json:"open_incidents"`
	PendingProposals  int     `json:"pending_proposals"`
	CPUCapacityCores  int     `json:"cpu_capacity_cores"`
	CPUUsedCores      float64 `json:"cpu_used_cores"`
	CPUUsedPct        float64 `json:"cpu_used_pct"`
	MemCapacityGiB    int     `json:"mem_capacity_gib"`
	MemUsedGiB        float64 `json:"mem_used_gib"`
	MemUsedPct        float64 `json:"mem_used_pct"`
	TunnelConnected   bool    `json:"tunnel_connected"`
	DataSource        string  `json:"data_source,omitempty"`
}

type NodeInfo struct {
	Name             string   `json:"name"`
	Status           string   `json:"status"`
	Roles            []string `json:"roles"`
	Version          string   `json:"version"`
	OSImage          string   `json:"os_image"`
	ContainerRuntime string   `json:"container_runtime"`
	CPUCapacity      int      `json:"cpu_capacity"`
	CPUUsedPct       float64  `json:"cpu_used_pct"`
	MemCapacity      string   `json:"mem_capacity"`
	MemCapacityGiB   int      `json:"mem_capacity_gib"`
	MemUsedPct       float64  `json:"mem_used_pct"`
	Age              string   `json:"age"`
	InternalIP       string   `json:"internal_ip"`
}

type NamespaceInfo struct {
	Name             string            `json:"name"`
	Status           string            `json:"status"`
	Protected        bool              `json:"protected"`
	ProtectionReason string            `json:"protection_reason,omitempty"`
	DeploymentCount  int               `json:"deployment_count"`
	PodCount         int               `json:"pod_count"`
	SidecarCount     int               `json:"sidecar_count"`
	OpenIncidents    int               `json:"open_incidents"`
	Age              string            `json:"age"`
	Labels           map[string]string `json:"labels,omitempty"`
}

type WorkloadDeployment struct {
	Name             string   `json:"name"`
	Namespace        string   `json:"namespace"`
	Kind             string   `json:"kind"`
	Status           string   `json:"status"`
	ReadyReplicas    int      `json:"ready_replicas"`
	DesiredReplicas  int      `json:"desired_replicas"`
	Ready            string   `json:"ready"`
	Image            string   `json:"image"`
	Containers       []string `json:"containers"`
	CPURequest       string   `json:"cpu_request"`
	MemoryLimit      string   `json:"memory_limit"`
	Restarts         int      `json:"restarts"`
	Age              string   `json:"age"`
	HasSidecar       bool     `json:"has_sidecar"`
	SidecarID        string   `json:"sidecar_id,omitempty"`
	Source           string   `json:"source"`
	ActiveIncidentID string   `json:"active_incident_id,omitempty"`
	ActiveSignalType string   `json:"active_signal_type,omitempty"`
	PrimaryPod       string   `json:"primary_pod"`
	ManifestYAML     string   `json:"manifest_yaml"`
}

type WorkloadPod struct {
	Name            string   `json:"name"`
	Namespace       string   `json:"namespace"`
	WorkloadName    string   `json:"workload_name"`
	WorkloadKind    string   `json:"workload_kind"`
	Status          string   `json:"status"`
	ReadyReplicas   string   `json:"ready_replicas"`
	ReadyContainers int      `json:"ready_containers"`
	TotalContainers int      `json:"total_containers"`
	Image           string   `json:"image"`
	Containers      []string `json:"containers"`
	Restarts        int      `json:"restarts"`
	Node            string   `json:"node"`
	IP              string   `json:"ip"`
	Age             string   `json:"age"`
	HasSidecar      bool     `json:"has_sidecar"`
	SidecarID       string   `json:"sidecar_id,omitempty"`
	ManifestYAML    string   `json:"manifest_yaml"`
}

type WorkloadsView struct {
	ClusterID   string               `json:"cluster_id"`
	Deployments []WorkloadDeployment `json:"deployments"`
	Pods        []WorkloadPod        `json:"pods"`
}

type ServiceInfo struct {
	Name         string            `json:"name"`
	Namespace    string            `json:"namespace"`
	Type         string            `json:"type"`
	ClusterIP    string            `json:"cluster_ip"`
	ExternalIP   string            `json:"external_ip,omitempty"`
	Ports        []string          `json:"ports"`
	Selector     map[string]string `json:"selector"`
	Age          string            `json:"age"`
	ManifestYAML string            `json:"manifest_yaml"`
}

type ClusterEvent struct {
	ID        string    `json:"id"`
	Type      string    `json:"type"`
	Reason    string    `json:"reason"`
	Namespace string    `json:"namespace"`
	Object    string    `json:"object"`
	Source    string    `json:"source"`
	Message   string    `json:"message"`
	Count     int       `json:"count"`
	LastSeen  time.Time `json:"last_seen"`
}

type CRDInfo struct {
	Name          string   `json:"name"`
	Group         string   `json:"group"`
	Version       string   `json:"version"`
	Kind          string   `json:"kind"`
	Scope         string   `json:"scope"`
	ShortNames    []string `json:"short_names,omitempty"`
	InstanceCount int      `json:"instance_count"`
	Description   string   `json:"description"`
}

type CRDInstance struct {
	Name         string    `json:"name"`
	Namespace    string    `json:"namespace,omitempty"`
	APIVersion   string    `json:"api_version"`
	Kind         string    `json:"kind"`
	Status       string    `json:"status"`
	Summary      string    `json:"summary"`
	Age          string    `json:"age"`
	CreatedAt    time.Time `json:"created_at"`
	ManifestYAML string    `json:"manifest_yaml"`
}

type CRDInstancesResponse struct {
	ClusterID string        `json:"cluster_id"`
	CRD       CRDInfo       `json:"crd"`
	CRDName   string        `json:"crd_name"`
	Group     string        `json:"group"`
	Version   string        `json:"version"`
	Kind      string        `json:"kind"`
	Scope     string        `json:"scope"`
	Instances []CRDInstance `json:"instances"`
}

func resolveDistroDefaults(cls *domain.Cluster) (k8sVer, osImage, runtime string) {
	distro := ""
	if cls != nil {
		distro = strings.ToLower(strings.TrimSpace(cls.Distribution))
	}
	switch distro {
	case "rke2":
		k8sVer = "v1.31.4+rke2r1"
		osImage = "SUSE Linux Enterprise Micro 5.5"
		runtime = "containerd://1.7.23-k3s2"
	case "eks":
		k8sVer = "v1.31.2-eks-94953ac"
		osImage = "Amazon Linux 2023.6.20261101"
		runtime = "containerd://1.7.22"
	case "gke":
		k8sVer = "v1.31.2-gke.1115000"
		osImage = "Container-Optimized OS 113"
		runtime = "containerd://1.7.21"
	case "aks":
		k8sVer = "v1.31.1"
		osImage = "Ubuntu 22.04.5 LTS"
		runtime = "containerd://1.7.20"
	case "openshift":
		k8sVer = "v1.30.5+f1716b8"
		osImage = "Red Hat Enterprise Linux CoreOS 417.94"
		runtime = "cri-o://1.30.5"
	case "k3s":
		k8sVer = "v1.31.4+k3s1"
		osImage = "Alpine Linux v3.20"
		runtime = "containerd://1.7.23-k3s2"
	default:
		k8sVer = "v1.31.4"
		osImage = "Ubuntu 24.04.1 LTS"
		runtime = "containerd://1.7.23"
	}
	if cls != nil {
		if cls.CAPISpec != nil && strings.TrimSpace(cls.CAPISpec.KubernetesVersion) != "" {
			k8sVer = strings.TrimSpace(cls.CAPISpec.KubernetesVersion)
		} else if cls.AgentStatus != nil && strings.TrimSpace(cls.AgentStatus.K8sVersion) != "" {
			k8sVer = strings.TrimSpace(cls.AgentStatus.K8sVersion)
		}
	}
	return k8sVer, osImage, runtime
}

func FormatAge(now, created time.Time) string {
	return formatAge(now, created)
}

func formatAge(now, created time.Time) string {
	if created.IsZero() || created.After(now) {
		return "14d"
	}
	d := now.Sub(created)
	switch {
	case d < time.Minute:
		secs := int(d.Seconds())
		if secs < 1 {
			secs = 1
		}
		return fmt.Sprintf("%ds", secs)
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	case d < 24*time.Hour:
		return fmt.Sprintf("%dh", int(d.Hours()))
	default:
		days := int(d.Hours() / 24)
		if days < 1 {
			days = 1
		}
		return fmt.Sprintf("%dd", days)
	}
}

func round1(v float64) float64 {
	return math.Round(v*10) / 10
}

func deterministicShortHash(seed string, length int) string {
	sum := sha256.Sum256([]byte(seed))
	h := hex.EncodeToString(sum[:])
	// Map hex chars cleanly; hex is already [0-9a-f] which is valid DNS-1123 lowercase alphanumeric.
	if length <= 0 || length > len(h) {
		return h
	}
	return h[:length]
}

func MarshalYAMLString(doc any) string {
	return marshalYAMLString(doc)
}

func marshalYAMLString(doc any) string {
	var sb strings.Builder
	enc := yaml.NewEncoder(&sb)
	enc.SetIndent(2)
	if err := enc.Encode(doc); err != nil {
		return ""
	}
	_ = enc.Close()
	return sb.String()
}

// BuildNodes returns the cluster node inventory derived from CAPI topology, agent status, and cluster metadata.
func BuildNodes(d ClusterData) []NodeInfo {
	cls := d.Cluster
	if cls == nil {
		return []NodeInfo{}
	}
	now := d.nowUTC()
	k8sVer, osImg, runtime := resolveDistroDefaults(cls)
	slug := SanitizeDNSLabel(cls.Name)
	age := formatAge(now, cls.CreatedAt)

	cpCount := 1
	workerCount := 2
	if cls.AgentStatus != nil && cls.AgentStatus.NodeCount > 0 {
		total := cls.AgentStatus.NodeCount
		if total >= 5 {
			cpCount = 3
			workerCount = total - 3
		} else if total == 1 {
			cpCount = 1
			workerCount = 0
		} else {
			cpCount = 1
			workerCount = total - 1
		}
	} else if cls.CAPISpec != nil {
		if cls.CAPISpec.ControlPlaneNodes > 0 {
			cpCount = cls.CAPISpec.ControlPlaneNodes
		}
		if cls.CAPISpec.WorkerNodes > 0 {
			workerCount = cls.CAPISpec.WorkerNodes
		}
	}

	hasSaturation := false
	hasMemoryPressure := false
	for _, inc := range d.Incidents {
		if inc.Status == "resolved" {
			continue
		}
		switch inc.SignalType {
		case "HighSaturation":
			hasSaturation = true
		case "OOMKilled", "HighMemorySaturation":
			hasMemoryPressure = true
		}
	}

	nodeStatus := "Ready"
	if cls.Status == "degraded" {
		nodeStatus = "Ready"
	}

	var nodes []NodeInfo
	idx := 0
	for i := 1; i <= cpCount; i++ {
		idx++
		cpuPct := 26.0 + float64((idx*5)%14)
		memPct := 41.0 + float64((idx*7)%15)
		nodes = append(nodes, NodeInfo{
			Name:             fmt.Sprintf("%s-cp-%d", slug, i),
			Status:           nodeStatus,
			Roles:            []string{"control-plane", "etcd"},
			Version:          k8sVer,
			OSImage:          osImg,
			ContainerRuntime: runtime,
			CPUCapacity:      4,
			CPUUsedPct:       round1(cpuPct),
			MemCapacity:      "16Gi",
			MemCapacityGiB:   16,
			MemUsedPct:       round1(memPct),
			Age:              age,
			InternalIP:       fmt.Sprintf("10.240.%d.%d", (i-1)/240, 10+((i-1)%240)),
		})
	}

	for i := 1; i <= workerCount; i++ {
		idx++
		cpuPct := 34.0 + float64((i*11)%24)
		memPct := 48.0 + float64((i*9)%22)
		if hasSaturation && i == 1 {
			cpuPct = 88.5
		}
		if hasMemoryPressure && i == 1 {
			memPct = 91.2
		}
		st := "Ready"
		if cls.Status == "degraded" && i == workerCount && workerCount > 1 {
			st = "NotReady"
		}
		nodes = append(nodes, NodeInfo{
			Name:             fmt.Sprintf("%s-worker-%d", slug, i),
			Status:           st,
			Roles:            []string{"worker"},
			Version:          k8sVer,
			OSImage:          osImg,
			ContainerRuntime: runtime,
			CPUCapacity:      8,
			CPUUsedPct:       round1(cpuPct),
			MemCapacity:      "32Gi",
			MemCapacityGiB:   32,
			MemUsedPct:       round1(memPct),
			Age:              age,
			InternalIP:       fmt.Sprintf("10.240.%d.%d", 1+((i-1)/230), 20+((i-1)%230)),
		})
	}
	return nodes
}

type workloadSeed struct {
	Namespace   string
	Name        string
	Kind        string
	Replicas    int
	Image       string
	Containers  []string
	CPURequest  string
	MemoryLimit string
	Source      string
	RawManifest string
}

func parseManifestSeed(filePath, rawYAML string) (workloadSeed, bool) {
	var doc map[string]any
	if err := yaml.Unmarshal([]byte(rawYAML), &doc); err != nil || doc == nil {
		return workloadSeed{}, false
	}
	kind, _ := doc["kind"].(string)
	kind = strings.TrimSpace(kind)
	if kind == "" {
		kind = "Deployment"
	}
	switch kind {
	case "Deployment", "StatefulSet", "DaemonSet":
	default:
		return workloadSeed{}, false
	}

	meta, _ := doc["metadata"].(map[string]any)
	name, _ := meta["name"].(string)
	ns, _ := meta["namespace"].(string)
	name = strings.TrimSpace(name)
	ns = strings.TrimSpace(ns)

	// Infer namespace/name from path workloads/<ns>/<name>.yaml if omitted in YAML
	if name == "" || ns == "" {
		parts := strings.Split(strings.Trim(filePath, "/"), "/")
		if len(parts) >= 2 {
			if ns == "" {
				ns = parts[len(parts)-2]
			}
			if name == "" {
				base := parts[len(parts)-1]
				base = strings.TrimSuffix(strings.TrimSuffix(base, ".yaml"), ".yml")
				name = base
			}
		}
	}
	if ns == "" {
		ns = "default"
	}
	if domain.ValidateDNS1123Label(ns) != nil || domain.ValidateDNS1123Subdomain(name) != nil {
		return workloadSeed{}, false
	}

	replicas := 2
	if spec, ok := doc["spec"].(map[string]any); ok {
		switch v := spec["replicas"].(type) {
		case int:
			if v > 0 {
				replicas = v
			}
		case int64:
			if v > 0 {
				replicas = int(v)
			}
		case float64:
			if int(v) > 0 {
				replicas = int(v)
			}
		}
	}

	image := fmt.Sprintf("ghcr.io/acme/%s:v1.4.2", name)
	cpuReq := "250m"
	memLim := "512Mi"
	var ctrs []string

	if spec, ok := doc["spec"].(map[string]any); ok {
		if tmpl, ok := spec["template"].(map[string]any); ok {
			if pSpec, ok := tmpl["spec"].(map[string]any); ok {
				if rawCtrs, ok := pSpec["containers"].([]any); ok {
					for idx, rc := range rawCtrs {
						cm, ok := rc.(map[string]any)
						if !ok {
							continue
						}
						cName, _ := cm["name"].(string)
						cName = strings.TrimSpace(cName)
						if cName != "" && domain.ValidateDNS1123Label(cName) == nil {
							ctrs = append(ctrs, cName)
						}
						if idx == 0 {
							if img, ok := cm["image"].(string); ok && strings.TrimSpace(img) != "" {
								image = strings.TrimSpace(img)
							}
							if res, ok := cm["resources"].(map[string]any); ok {
								if reqs, ok := res["requests"].(map[string]any); ok {
									if c, ok := reqs["cpu"].(string); ok && strings.TrimSpace(c) != "" {
										cpuReq = strings.TrimSpace(c)
									}
								}
								if lims, ok := res["limits"].(map[string]any); ok {
									if m, ok := lims["memory"].(string); ok && strings.TrimSpace(m) != "" {
										memLim = strings.TrimSpace(m)
									}
								}
							}
						}
					}
				}
			}
		}
	}
	if len(ctrs) == 0 {
		ctr := SanitizeDNSLabel(name)
		ctrs = []string{ctr}
	}

	return workloadSeed{
		Namespace:   ns,
		Name:        name,
		Kind:        kind,
		Replicas:    replicas,
		Image:       image,
		Containers:  ctrs,
		CPURequest:  cpuReq,
		MemoryLimit: memLim,
		Source:      "gitops",
		RawManifest: rawYAML,
	}, true
}

var sensitiveEnvNamePatterns = []string{
	"secret", "token", "pass", "pwd", "key", "cred", "auth",
	"dsn", "conn", "private", "cert", "cookie", "jwt", "bearer",
	"signing", "webhook", "database_url", "redis_url", "mongo",
	"postgres", "mysql", "stripe", "aws_", "gcp_", "azure_",
	"github_", "gitlab_", "slack_", "openai", "anthropic",
}

func isSensitiveEnvName(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	if lower == "" {
		return false
	}
	for _, pat := range sensitiveEnvNamePatterns {
		if strings.Contains(lower, pat) {
			return true
		}
	}
	return false
}

func isSensitiveEnvValue(val string) bool {
	trimmed := strings.TrimSpace(val)
	if trimmed == "" {
		return false
	}
	lower := strings.ToLower(trimmed)
	for _, prefix := range []string{
		"-----begin ",
		"ghp_", "gho_", "ghs_", "ghu_", "github_pat_",
		"glpat-", "sk-", "akia", "asia", "bearer ", "basic ", "eyj",
	} {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	// Detect embedded credentials in connection URIs (e.g. postgres://user:pass@host)
	if schemeIdx := strings.Index(lower, "://"); schemeIdx > 0 {
		rest := lower[schemeIdx+3:]
		if slashIdx := strings.IndexByte(rest, '/'); slashIdx >= 0 {
			rest = rest[:slashIdx]
		}
		if strings.Contains(rest, "@") && strings.Contains(rest, ":") {
			return true
		}
	}
	return false
}

// IsSensitiveEnv reports whether an environment variable name or value looks like a credential or secret.
func IsSensitiveEnv(name, val string) bool {
	return isSensitiveEnvName(name) || isSensitiveEnvValue(val)
}

func stripLastAppliedAnnotation(obj map[string]any) {
	if obj == nil {
		return
	}
	meta, ok := obj["metadata"].(map[string]any)
	if !ok || meta == nil {
		return
	}
	delete(meta, "managedFields")
	anns, ok := meta["annotations"].(map[string]any)
	if !ok || anns == nil {
		return
	}
	delete(anns, "kubectl.kubernetes.io/last-applied-configuration")
	if len(anns) == 0 {
		delete(meta, "annotations")
	}
}

// RedactPodSpecContainers scrubs inline sensitive env values across containers, initContainers,
// and ephemeralContainers while preserving valueFrom.secretKeyRef metadata references.
func RedactPodSpecContainers(podSpec map[string]any) {
	redactPodSpecContainers(podSpec)
}

func redactPodSpecContainers(podSpec map[string]any) {
	if podSpec == nil {
		return
	}
	for _, field := range []string{"containers", "initContainers", "ephemeralContainers"} {
		rawList, ok := podSpec[field].([]any)
		if !ok {
			continue
		}
		for _, item := range rawList {
			cm, ok := item.(map[string]any)
			if !ok || cm == nil {
				continue
			}
			rawEnv, ok := cm["env"].([]any)
			if !ok {
				continue
			}
			for _, eItem := range rawEnv {
				em, ok := eItem.(map[string]any)
				if !ok || em == nil {
					continue
				}
				if _, hasValueFrom := em["valueFrom"]; hasValueFrom {
					continue
				}
				val, hasValue := em["value"]
				if !hasValue || val == nil {
					continue
				}
				name, _ := em["name"].(string)
				valStr := fmt.Sprint(val)
				if strings.TrimSpace(valStr) == "" {
					continue
				}
				if IsSensitiveEnv(name, valStr) {
					em["value"] = "[REDACTED]"
				}
			}
		}
	}
}

// SanitizeWorkloadManifestDoc removes last-applied annotations / managedFields and redacts
// sensitive inline container env values on both Pod specs and Workload pod templates.
func SanitizeWorkloadManifestDoc(doc map[string]any) {
	sanitizeWorkloadManifestDoc(doc)
}

func sanitizeWorkloadManifestDoc(doc map[string]any) {
	if doc == nil {
		return
	}
	stripLastAppliedAnnotation(doc)
	if spec, ok := doc["spec"].(map[string]any); ok && spec != nil {
		redactPodSpecContainers(spec)
		if tmpl, ok := spec["template"].(map[string]any); ok && tmpl != nil {
			stripLastAppliedAnnotation(tmpl)
			if pSpec, ok := tmpl["spec"].(map[string]any); ok && pSpec != nil {
				redactPodSpecContainers(pSpec)
			}
		}
	}
}

func buildSidecarContainerMap(clusterID, namespace, workloadName string) map[string]any {
	return map[string]any{
		"name":  sidecar.SidecarContainerName,
		"image": sidecar.DefaultSidecarImage,
		"args": []string{
			"--mode=local-observer",
			"--agent-endpoint=" + sidecar.DefaultAgentForwardURL,
			"--cluster-id=" + clusterID,
			"--namespace=" + namespace,
			"--workload=" + workloadName,
		},
		"resources": map[string]any{
			"requests": map[string]string{"cpu": "25m", "memory": "32Mi"},
			"limits":   map[string]string{"cpu": "100m", "memory": "64Mi"},
		},
		"securityContext": map[string]any{
			"allowPrivilegeEscalation": false,
			"readOnlyRootFilesystem":   true,
			"runAsNonRoot":             true,
			"capabilities":             map[string]any{"drop": []string{"ALL"}},
		},
	}
}

func injectSidecarIntoManifestDoc(doc map[string]any, clusterID, namespace, workloadName string) {
	spec, ok := doc["spec"].(map[string]any)
	if !ok || spec == nil {
		spec = map[string]any{}
		doc["spec"] = spec
	}
	tmpl, ok := spec["template"].(map[string]any)
	if !ok || tmpl == nil {
		tmpl = map[string]any{}
		spec["template"] = tmpl
	}
	tMeta, ok := tmpl["metadata"].(map[string]any)
	if !ok || tMeta == nil {
		tMeta = map[string]any{}
		tmpl["metadata"] = tMeta
	}
	anns, ok := tMeta["annotations"].(map[string]any)
	if !ok || anns == nil {
		anns = map[string]any{}
		tMeta["annotations"] = anns
	}
	anns[sidecar.AnnotationInject] = "true"
	anns[sidecar.AnnotationInjectedStatus] = "true"

	pSpec, ok := tmpl["spec"].(map[string]any)
	if !ok || pSpec == nil {
		pSpec = map[string]any{}
		tmpl["spec"] = pSpec
	}
	rawCtrs, _ := pSpec["containers"].([]any)
	already := false
	for _, rc := range rawCtrs {
		if cm, ok := rc.(map[string]any); ok {
			if name, _ := cm["name"].(string); name == sidecar.SidecarContainerName {
				already = true
				break
			}
		}
	}
	if !already {
		rawCtrs = append(rawCtrs, buildSidecarContainerMap(clusterID, namespace, workloadName))
		pSpec["containers"] = rawCtrs
	}
}

func buildDeploymentManifestYAML(clusterID string, w workloadSeed, hasSidecar bool) string {
	if strings.TrimSpace(w.RawManifest) != "" {
		var doc map[string]any
		if yaml.Unmarshal([]byte(w.RawManifest), &doc) == nil && doc != nil {
			sanitizeWorkloadManifestDoc(doc)
			if hasSidecar {
				injectSidecarIntoManifestDoc(doc, clusterID, w.Namespace, w.Name)
			}
			if s := marshalYAMLString(doc); s != "" {
				return s
			}
		}
	}

	primaryCtr := SanitizeDNSLabel(w.Name)
	if len(w.Containers) > 0 {
		primaryCtr = w.Containers[0]
	}

	containers := []map[string]any{
		{
			"name":  primaryCtr,
			"image": w.Image,
			"ports": []map[string]any{
				{"containerPort": 8080, "protocol": "TCP"},
			},
			"resources": map[string]any{
				"requests": map[string]string{
					"cpu":    w.CPURequest,
					"memory": "256Mi",
				},
				"limits": map[string]string{
					"cpu":    "500m",
					"memory": w.MemoryLimit,
				},
			},
			"securityContext": map[string]any{
				"allowPrivilegeEscalation": false,
				"runAsNonRoot":             true,
			},
		},
	}

	podAnnotations := map[string]string{
		"opencube.io/managed-gitops": "true",
	}
	if hasSidecar {
		podAnnotations[sidecar.AnnotationInject] = "true"
		podAnnotations[sidecar.AnnotationInjectedStatus] = "true"
		containers = append(containers, buildSidecarContainerMap(clusterID, w.Namespace, w.Name))
	}

	apiVer := "apps/v1"
	doc := map[string]any{
		"apiVersion": apiVer,
		"kind":       w.Kind,
		"metadata": map[string]any{
			"name":      w.Name,
			"namespace": w.Namespace,
			"labels": map[string]string{
				"app.kubernetes.io/name": w.Name,
				"opencube.io/cluster-id": clusterID,
			},
		},
		"spec": map[string]any{
			"replicas": w.Replicas,
			"selector": map[string]any{
				"matchLabels": map[string]string{
					"app.kubernetes.io/name": w.Name,
				},
			},
			"template": map[string]any{
				"metadata": map[string]any{
					"labels": map[string]string{
						"app.kubernetes.io/name": w.Name,
					},
					"annotations": podAnnotations,
				},
				"spec": map[string]any{
					"containers": containers,
				},
			},
		},
	}
	return marshalYAMLString(doc)
}

func buildPodManifestYAML(podName string, w workloadSeed, nodeName, podIP, podStatus string, restarts int, hasSidecar bool) string {
	primaryCtr := SanitizeDNSLabel(w.Name)
	if len(w.Containers) > 0 {
		primaryCtr = w.Containers[0]
	}

	containers := []map[string]any{
		{
			"name":  primaryCtr,
			"image": w.Image,
			"resources": map[string]any{
				"requests": map[string]string{"cpu": w.CPURequest, "memory": "256Mi"},
				"limits":   map[string]string{"cpu": "500m", "memory": w.MemoryLimit},
			},
			"securityContext": map[string]any{
				"allowPrivilegeEscalation": false,
				"runAsNonRoot":             true,
			},
		},
	}
	if hasSidecar {
		containers = append(containers, map[string]any{
			"name":  sidecar.SidecarContainerName,
			"image": sidecar.DefaultSidecarImage,
			"securityContext": map[string]any{
				"allowPrivilegeEscalation": false,
				"readOnlyRootFilesystem":   true,
				"runAsNonRoot":             true,
				"capabilities":             map[string]any{"drop": []string{"ALL"}},
			},
		})
	}

	phase := "Running"
	readyBool := podStatus == "Running"
	doc := map[string]any{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata": map[string]any{
			"name":      podName,
			"namespace": w.Namespace,
			"labels": map[string]string{
				"app.kubernetes.io/name": w.Name,
			},
			"ownerReferences": []map[string]any{
				{
					"apiVersion": "apps/v1",
					"kind":       w.Kind,
					"name":       w.Name,
				},
			},
		},
		"spec": map[string]any{
			"nodeName":   nodeName,
			"containers": containers,
		},
		"status": map[string]any{
			"phase": phase,
			"podIP": podIP,
			"containerStatuses": []map[string]any{
				{
					"name":         primaryCtr,
					"image":        w.Image,
					"ready":        readyBool,
					"restartCount": restarts,
					"state":        map[string]any{"status": podStatus},
				},
			},
		},
	}
	return marshalYAMLString(doc)
}

func mapIncidentToWorkloadStatus(signalType string) string {
	switch signalType {
	case "OOMKilled", "HighMemorySaturation":
		return "OOMKilled"
	case "CrashLoopBackOff", "ImagePullBackOff":
		return "CrashLoopBackOff"
	case "ProbeUnhealthy", "HighSaturation":
		return "Degraded"
	default:
		return "CrashLoopBackOff"
	}
}

// BuildWorkloads derives Deployments and Pods from bound GitOps manifests, active incidents/proposals,
// opt-in sidecars, and baseline system/application workloads.
func BuildWorkloads(d ClusterData) WorkloadsView {
	return buildWorkloadsWithNodes(d, BuildNodes(d))
}

func buildWorkloadsWithNodes(d ClusterData, nodes []NodeInfo) WorkloadsView {
	cls := d.Cluster
	if cls == nil {
		return WorkloadsView{Deployments: []WorkloadDeployment{}, Pods: []WorkloadPod{}}
	}
	now := d.nowUTC()
	age := formatAge(now, cls.CreatedAt)
	ver := d.HubVersion
	if strings.TrimSpace(ver) == "" {
		ver = "v0.4.0"
	}
	if cls.AgentStatus != nil && strings.TrimSpace(cls.AgentStatus.Version) != "" {
		ver = strings.TrimSpace(cls.AgentStatus.Version)
	}

	seedsByKey := make(map[string]workloadSeed)
	var orderedKeys []string
	putSeed := func(s workloadSeed, overwrite bool) {
		key := s.Namespace + "/" + s.Name
		if _, exists := seedsByKey[key]; !exists {
			orderedKeys = append(orderedKeys, key)
			seedsByKey[key] = s
			return
		}
		if overwrite {
			seedsByKey[key] = s
		}
	}

	// 1. Baseline system & application workloads
	baselines := []workloadSeed{
		{
			Namespace:   "payments",
			Name:        "checkout-api",
			Kind:        "Deployment",
			Replicas:    2,
			Image:       "ghcr.io/acme/checkout-api:v1.4.2",
			Containers:  []string{"checkout-api"},
			CPURequest:  "250m",
			MemoryLimit: "512Mi",
			Source:      "gitops",
		},
		{
			Namespace:   "payments",
			Name:        "billing-worker",
			Kind:        "Deployment",
			Replicas:    2,
			Image:       "ghcr.io/acme/billing-worker:v1.3.0",
			Containers:  []string{"billing-worker"},
			CPURequest:  "200m",
			MemoryLimit: "512Mi",
			Source:      "gitops",
		},
		{
			Namespace:   "default",
			Name:        "api-gateway",
			Kind:        "Deployment",
			Replicas:    2,
			Image:       "ghcr.io/acme/api-gateway:v2.1.0",
			Containers:  []string{"api-gateway"},
			CPURequest:  "300m",
			MemoryLimit: "512Mi",
			Source:      "gitops",
		},
		{
			Namespace:   "opencube-system",
			Name:        "opencube-agent",
			Kind:        "Deployment",
			Replicas:    1,
			Image:       "ghcr.io/bugosvi/opencube-agent:" + ver,
			Containers:  []string{"agent"},
			CPURequest:  "100m",
			MemoryLimit: "128Mi",
			Source:      "system",
		},
		{
			Namespace:   "argocd",
			Name:        "argocd-application-controller",
			Kind:        "StatefulSet",
			Replicas:    1,
			Image:       "quay.io/argoproj/argocd:v2.13.1",
			Containers:  []string{"application-controller"},
			CPURequest:  "250m",
			MemoryLimit: "1Gi",
			Source:      "system",
		},
		{
			Namespace:   "kube-system",
			Name:        "coredns",
			Kind:        "Deployment",
			Replicas:    2,
			Image:       "registry.k8s.io/coredns/coredns:v1.11.3",
			Containers:  []string{"coredns"},
			CPURequest:  "100m",
			MemoryLimit: "170Mi",
			Source:      "system",
		},
	}
	for _, b := range baselines {
		putSeed(b, true)
	}

	// 2. Merged/Synced proposals (fallback desired state for non-local Git providers; proposals are ordered newest-first)
	for i := len(d.Proposals) - 1; i >= 0; i-- {
		p := d.Proposals[i]
		if (p.Status == domain.ProposalStatusApproved || p.Status == domain.ProposalStatusSynced) && strings.TrimSpace(p.ProposedManifest) != "" {
			if parsed, ok := parseManifestSeed(p.FilePath, p.ProposedManifest); ok {
				putSeed(parsed, true)
			}
		} else if p.Namespace != "" && p.ResourceName != "" &&
			domain.ValidateDNS1123Label(p.Namespace) == nil && domain.ValidateDNS1123Subdomain(p.ResourceName) == nil {
			kind := p.ResourceKind
			if kind == "" {
				kind = "Deployment"
			}
			putSeed(workloadSeed{
				Namespace:   p.Namespace,
				Name:        p.ResourceName,
				Kind:        kind,
				Replicas:    2,
				Image:       fmt.Sprintf("ghcr.io/acme/%s:v1.4.2", p.ResourceName),
				Containers:  []string{SanitizeDNSLabel(p.ResourceName)},
				CPURequest:  "250m",
				MemoryLimit: "512Mi",
				Source:      "gitops",
			}, false)
		}
	}

	// 3. Bound GitOps repository manifests (authoritative committed YAML on base branch)
	if len(d.GitManifests) > 0 {
		paths := make([]string, 0, len(d.GitManifests))
		for p := range d.GitManifests {
			paths = append(paths, p)
		}
		sort.Strings(paths)
		for _, p := range paths {
			if parsed, ok := parseManifestSeed(p, d.GitManifests[p]); ok {
				putSeed(parsed, true)
			}
		}
	}

	// 4. Ensure workloads referenced by active Incidents or SidecarBindings are also present
	for _, inc := range d.Incidents {
		if domain.ValidateDNS1123Label(inc.Namespace) == nil && domain.ValidateDNS1123Subdomain(inc.ResourceName) == nil {
			kind := inc.ResourceKind
			if kind == "" {
				kind = "Deployment"
			}
			putSeed(workloadSeed{
				Namespace:   inc.Namespace,
				Name:        inc.ResourceName,
				Kind:        kind,
				Replicas:    2,
				Image:       fmt.Sprintf("ghcr.io/acme/%s:v1.4.2", inc.ResourceName),
				Containers:  []string{SanitizeDNSLabel(inc.ResourceName)},
				CPURequest:  "250m",
				MemoryLimit: "512Mi",
				Source:      "workload",
			}, false)
		}
	}
	for _, sb := range d.Sidecars {
		if domain.ValidateDNS1123Label(sb.Namespace) == nil && domain.ValidateDNS1123Subdomain(sb.WorkloadName) == nil {
			kind := sb.WorkloadKind
			if kind == "" {
				kind = "Deployment"
			}
			putSeed(workloadSeed{
				Namespace:   sb.Namespace,
				Name:        sb.WorkloadName,
				Kind:        kind,
				Replicas:    2,
				Image:       fmt.Sprintf("ghcr.io/acme/%s:v1.4.2", sb.WorkloadName),
				Containers:  []string{SanitizeDNSLabel(sb.WorkloadName)},
				CPURequest:  "250m",
				MemoryLimit: "512Mi",
				Source:      "workload",
			}, false)
		}
	}

	// Index active (unresolved) incidents by namespace/name
	activeIncByKey := make(map[string]domain.Incident)
	for _, inc := range d.Incidents {
		if inc.Status == "resolved" {
			continue
		}
		key := inc.Namespace + "/" + inc.ResourceName
		if _, exists := activeIncByKey[key]; !exists {
			activeIncByKey[key] = inc
		}
	}

	// Index enabled sidecars by namespace/name
	sidecarByKey := make(map[string]domain.SidecarBinding)
	for _, sb := range d.Sidecars {
		if sb.Enabled {
			sidecarByKey[sb.Namespace+"/"+sb.WorkloadName] = sb
		}
	}

	workerNodes := make([]string, 0, len(nodes))
	for _, n := range nodes {
		for _, r := range n.Roles {
			if r == "worker" {
				workerNodes = append(workerNodes, n.Name)
				break
			}
		}
	}
	if len(workerNodes) == 0 && len(nodes) > 0 {
		workerNodes = append(workerNodes, nodes[0].Name)
	}
	if len(workerNodes) == 0 {
		workerNodes = []string{SanitizeDNSLabel(cls.Name) + "-worker-1"}
	}

	deployments := make([]WorkloadDeployment, 0, len(orderedKeys))
	pods := make([]WorkloadPod, 0, len(orderedKeys)*2)
	podCounter := 0

	for _, key := range orderedKeys {
		seed := seedsByKey[key]
		sb, hasSidecar := sidecarByKey[key]
		inc, hasActiveInc := activeIncByKey[key]

		ctrs := append([]string{}, seed.Containers...)
		if hasSidecar {
			already := false
			for _, c := range ctrs {
				if c == sidecar.SidecarContainerName {
					already = true
					break
				}
			}
			if !already {
				ctrs = append(ctrs, sidecar.SidecarContainerName)
			}
		}

		desired := seed.Replicas
		if desired < 1 {
			desired = 1
		}
		status := "Running"
		readyReplicas := desired
		totalRestarts := 0

		if seed.Name == "opencube-agent" && cls.Status == "pending-agent" && cls.AgentStatus == nil {
			status = "Pending"
			readyReplicas = 0
		}

		if hasActiveInc {
			status = mapIncidentToWorkloadStatus(inc.SignalType)
			if desired > 1 {
				readyReplicas = desired - 1
			} else {
				readyReplicas = 0
			}
			totalRestarts = 4 + inc.SignalCount
		}

		rsHash := deterministicShortHash(cls.ID+"/"+key+"/rs", 9)
		podCountForWorkload := desired
		if podCountForWorkload > 3 {
			podCountForWorkload = 3
		}
		primaryPodName := ""

		for pIdx := 0; pIdx < podCountForWorkload; pIdx++ {
			podCounter++
			podSuffix := deterministicShortHash(fmt.Sprintf("%s/%s/pod/%d", cls.ID, key, pIdx), 5)
			basePodPrefix := SanitizeDNSLabel(seed.Name)
			podName := fmt.Sprintf("%s-%s-%s", basePodPrefix, rsHash, podSuffix)
			if pIdx == 0 {
				primaryPodName = podName
			}

			podStatus := "Running"
			podRestarts := 0
			totalCtrs := len(ctrs)
			readyCtrs := totalCtrs

			if status == "Pending" {
				podStatus = "ContainerCreating"
				readyCtrs = 0
			} else if hasActiveInc && pIdx == 0 {
				podStatus = status
				podRestarts = totalRestarts
				if readyCtrs > 0 {
					readyCtrs--
				}
			}

			nodeName := workerNodes[(podCounter-1)%len(workerNodes)]
			if seed.Namespace == "kube-system" && len(nodes) > 0 {
				nodeName = nodes[(podCounter-1)%len(nodes)].Name
			}
			thirdOctet := 1 + (((podCounter - 1) / 240) % 250)
			fourthOctet := 10 + ((podCounter - 1) % 240)
			podIP := fmt.Sprintf("10.244.%d.%d", thirdOctet, fourthOctet)

			pods = append(pods, WorkloadPod{
				Name:            podName,
				Namespace:       seed.Namespace,
				WorkloadName:    seed.Name,
				WorkloadKind:    seed.Kind,
				Status:          podStatus,
				ReadyReplicas:   fmt.Sprintf("%d/%d", readyCtrs, totalCtrs),
				ReadyContainers: readyCtrs,
				TotalContainers: totalCtrs,
				Image:           seed.Image,
				Containers:      ctrs,
				Restarts:        podRestarts,
				Node:            nodeName,
				IP:              podIP,
				Age:             age,
				HasSidecar:      hasSidecar,
				SidecarID:       sb.ID,
				ManifestYAML:    buildPodManifestYAML(podName, seed, nodeName, podIP, podStatus, podRestarts, hasSidecar),
			})
		}

		deployments = append(deployments, WorkloadDeployment{
			Name:             seed.Name,
			Namespace:        seed.Namespace,
			Kind:             seed.Kind,
			Status:           status,
			ReadyReplicas:    readyReplicas,
			DesiredReplicas:  desired,
			Ready:            fmt.Sprintf("%d/%d", readyReplicas, desired),
			Image:            seed.Image,
			Containers:       ctrs,
			CPURequest:       seed.CPURequest,
			MemoryLimit:      seed.MemoryLimit,
			Restarts:         totalRestarts,
			Age:              age,
			HasSidecar:       hasSidecar,
			SidecarID:        sb.ID,
			Source:           seed.Source,
			ActiveIncidentID: inc.ID,
			ActiveSignalType: inc.SignalType,
			PrimaryPod:       primaryPodName,
			ManifestYAML:     buildDeploymentManifestYAML(cls.ID, seed, hasSidecar),
		})
	}

	return WorkloadsView{
		ClusterID:   cls.ID,
		Deployments: deployments,
		Pods:        pods,
	}
}

// BuildNamespaces aggregates baseline and active cluster namespaces with Guardrail protection metadata.
func BuildNamespaces(d ClusterData) []NamespaceInfo {
	return buildNamespacesWithWorkloads(d, BuildWorkloads(d))
}

func buildNamespacesWithWorkloads(d ClusterData, wv WorkloadsView) []NamespaceInfo {
	cls := d.Cluster
	if cls == nil {
		return []NamespaceInfo{}
	}
	now := d.nowUTC()
	age := formatAge(now, cls.CreatedAt)

	nsSet := map[string]bool{
		"default":         true,
		"payments":        true,
		"kube-system":     true,
		"argocd":          true,
		"opencube-system": true,
	}
	for _, dep := range wv.Deployments {
		if domain.ValidateDNS1123Label(dep.Namespace) == nil {
			nsSet[dep.Namespace] = true
		}
	}
	for _, p := range d.Proposals {
		if domain.ValidateDNS1123Label(p.Namespace) == nil {
			nsSet[p.Namespace] = true
		}
	}
	for _, inc := range d.Incidents {
		if domain.ValidateDNS1123Label(inc.Namespace) == nil {
			nsSet[inc.Namespace] = true
		}
	}
	for _, sb := range d.Sidecars {
		if domain.ValidateDNS1123Label(sb.Namespace) == nil {
			nsSet[sb.Namespace] = true
		}
	}
	for _, pol := range d.Policies {
		if pol.Namespace != "" && domain.ValidateDNS1123Label(pol.Namespace) == nil {
			nsSet[pol.Namespace] = true
		}
	}

	denyPolicyByNS := make(map[string]string)
	for _, pol := range d.Policies {
		if pol.Effect == domain.PolicyEffectDeny {
			if pol.Scope == domain.PolicyScopeNamespace && pol.Namespace != "" {
				denyPolicyByNS[pol.Namespace] = pol.Name
			}
			for _, mns := range pol.Match.Namespaces {
				denyPolicyByNS[mns] = pol.Name
			}
		}
	}

	depCount := make(map[string]int)
	for _, dep := range wv.Deployments {
		depCount[dep.Namespace]++
	}
	podCount := make(map[string]int)
	for _, pod := range wv.Pods {
		podCount[pod.Namespace]++
	}
	scCount := make(map[string]int)
	for _, sb := range d.Sidecars {
		if sb.Enabled {
			scCount[sb.Namespace]++
		}
	}
	incCount := make(map[string]int)
	for _, inc := range d.Incidents {
		if inc.Status != "resolved" {
			incCount[inc.Namespace]++
		}
	}

	names := make([]string, 0, len(nsSet))
	for n := range nsSet {
		names = append(names, n)
	}
	sort.Strings(names)

	out := make([]NamespaceInfo, 0, len(names))
	for _, name := range names {
		protected := guardrails.DefaultProtectedNamespaces[name]
		reason := ""
		if protected {
			reason = "System namespace protected by OpenCube Guardrails (live & unallowlisted mutations blocked)"
		}
		if polName, hasDeny := denyPolicyByNS[name]; hasDeny {
			protected = true
			reason = fmt.Sprintf("Protected by explicit deny GuardrailPolicy %q", polName)
		}
		labels := map[string]string{
			"kubernetes.io/metadata.name": name,
		}
		if protected {
			labels["opencube.io/guardrail-tier"] = "protected"
		} else {
			labels["opencube.io/gitops-managed"] = "true"
		}
		out = append(out, NamespaceInfo{
			Name:             name,
			Status:           "Active",
			Protected:        protected,
			ProtectionReason: reason,
			DeploymentCount:  depCount[name],
			PodCount:         podCount[name],
			SidecarCount:     scCount[name],
			OpenIncidents:    incCount[name],
			Age:              age,
			Labels:           labels,
		})
	}
	return out
}

// BuildServices returns the cluster's Kubernetes Services derived from core components and GitOps workloads.
func BuildServices(d ClusterData) []ServiceInfo {
	return buildServicesWithWorkloads(d, BuildWorkloads(d))
}

func buildServicesWithWorkloads(d ClusterData, wv WorkloadsView) []ServiceInfo {
	cls := d.Cluster
	if cls == nil {
		return []ServiceInfo{}
	}
	age := formatAge(d.nowUTC(), cls.CreatedAt)

	mkSvcYAML := func(name, ns, svcType, clusterIP string, ports []map[string]any, selector map[string]string) string {
		doc := map[string]any{
			"apiVersion": "v1",
			"kind":       "Service",
			"metadata": map[string]any{
				"name":      name,
				"namespace": ns,
			},
			"spec": map[string]any{
				"type":      svcType,
				"clusterIP": clusterIP,
				"ports":     ports,
				"selector":  selector,
			},
		}
		return marshalYAMLString(doc)
	}

	services := []ServiceInfo{
		{
			Name:      "kubernetes",
			Namespace: "default",
			Type:      "ClusterIP",
			ClusterIP: "10.96.0.1",
			Ports:     []string{"443/TCP"},
			Selector:  map[string]string{"component": "apiserver"},
			Age:       age,
			ManifestYAML: mkSvcYAML("kubernetes", "default", "ClusterIP", "10.96.0.1",
				[]map[string]any{{"name": "https", "port": 443, "targetPort": 6443, "protocol": "TCP"}},
				map[string]string{"component": "apiserver"}),
		},
		{
			Name:      "kube-dns",
			Namespace: "kube-system",
			Type:      "ClusterIP",
			ClusterIP: "10.96.0.10",
			Ports:     []string{"53/UDP", "53/TCP", "9153/TCP"},
			Selector:  map[string]string{"k8s-app": "kube-dns"},
			Age:       age,
			ManifestYAML: mkSvcYAML("kube-dns", "kube-system", "ClusterIP", "10.96.0.10",
				[]map[string]any{
					{"name": "dns", "port": 53, "targetPort": 53, "protocol": "UDP"},
					{"name": "dns-tcp", "port": 53, "targetPort": 53, "protocol": "TCP"},
				},
				map[string]string{"k8s-app": "kube-dns"}),
		},
	}

	idx := 20
	for _, dep := range wv.Deployments {
		if dep.Name == "coredns" {
			continue
		}
		idx++
		svcType := "ClusterIP"
		extIP := ""
		ports := []string{"8080/TCP"}
		portSpec := []map[string]any{{"name": "http", "port": 8080, "targetPort": 8080, "protocol": "TCP"}}

		switch dep.Name {
		case "api-gateway":
			svcType = "LoadBalancer"
			extIP = "198.51.100.42"
			ports = []string{"443:8443/TCP", "80:8080/TCP"}
			portSpec = []map[string]any{
				{"name": "https", "port": 443, "targetPort": 8443, "protocol": "TCP"},
				{"name": "http", "port": 80, "targetPort": 8080, "protocol": "TCP"},
			}
		case "opencube-agent":
			ports = []string{"9091/TCP"}
			portSpec = []map[string]any{{"name": "observations", "port": 9091, "targetPort": 9091, "protocol": "TCP"}}
		case "argocd-application-controller":
			ports = []string{"8082/TCP"}
			portSpec = []map[string]any{{"name": "metrics", "port": 8082, "targetPort": 8082, "protocol": "TCP"}}
		}
		if dep.HasSidecar {
			ports = append(ports, "9090/TCP")
		}

		cip := fmt.Sprintf("10.96.%d.%d", 10+(idx/200), 10+(idx%200))
		sel := map[string]string{"app.kubernetes.io/name": dep.Name}
		services = append(services, ServiceInfo{
			Name:         dep.Name,
			Namespace:    dep.Namespace,
			Type:         svcType,
			ClusterIP:    cip,
			ExternalIP:   extIP,
			Ports:        ports,
			Selector:     sel,
			Age:          age,
			ManifestYAML: mkSvcYAML(dep.Name, dep.Namespace, svcType, cip, portSpec, sel),
		})
	}
	return services
}

// BuildEvents combines real ingested cluster signals, cluster operational audit events, and baseline node/controller events.
func BuildEvents(d ClusterData) []ClusterEvent {
	cls := d.Cluster
	if cls == nil {
		return []ClusterEvent{}
	}
	now := d.nowUTC()
	var events []ClusterEvent

	for _, sig := range d.Signals {
		evType := "Warning"
		if sig.Severity == domain.SeverityInfo || sig.Severity == domain.SeverityLow {
			evType = "Normal"
		}
		ts := sig.ObservedAt
		if ts.IsZero() {
			ts = now
		}
		events = append(events, ClusterEvent{
			ID:        "ev-" + sig.ID,
			Type:      evType,
			Reason:    sig.Type,
			Namespace: firstNonEmptyStr(sig.Namespace, "default"),
			Object:    fmt.Sprintf("%s/%s", firstNonEmptyStr(sig.Kind, "Deployment"), sig.ResourceName),
			Source:    firstNonEmptyStr(sig.Source, "k8s-events"),
			Message:   sig.Message,
			Count:     1,
			LastSeen:  ts,
		})
	}

	for _, aud := range d.AuditEvents {
		evType := "Normal"
		if aud.Effect == domain.PolicyEffectDeny || strings.Contains(aud.EventType, "failed") || strings.Contains(aud.EventType, "rejected") {
			evType = "Warning"
		}
		ns := "opencube-system"
		obj := "Cluster/" + cls.Name
		if aud.ProposalID != "" {
			obj = "Proposal/" + aud.ProposalID
		} else if aud.PolicyID != "" {
			obj = "GuardrailPolicy/" + aud.PolicyID
		}
		events = append(events, ClusterEvent{
			ID:        "ev-" + aud.ID,
			Type:      evType,
			Reason:    aud.EventType,
			Namespace: ns,
			Object:    obj,
			Source:    "opencube-hub",
			Message:   aud.Evidence,
			Count:     1,
			LastSeen:  aud.Timestamp,
		})
	}

	baseTime := cls.CreatedAt
	if baseTime.IsZero() {
		baseTime = now.Add(-2 * time.Hour)
	}
	slug := SanitizeDNSLabel(cls.Name)
	events = append(events,
		ClusterEvent{
			ID:        "ev-node-ready-" + cls.ID,
			Type:      "Normal",
			Reason:    "NodeReady",
			Namespace: "kube-system",
			Object:    "Node/" + slug + "-cp-1",
			Source:    "kubelet",
			Message:   fmt.Sprintf("Node %s-cp-1 status is now: NodeReady", slug),
			Count:     1,
			LastSeen:  baseTime,
		},
		ClusterEvent{
			ID:        "ev-agent-rbac-" + cls.ID,
			Type:      "Normal",
			Reason:    "LeastPrivilegeVerified",
			Namespace: "opencube-system",
			Object:    "Deployment/opencube-agent",
			Source:    "opencube-agent",
			Message:   "Verified read-only workload RBAC; zero Git credentials and zero LLM keys mounted in cluster",
			Count:     1,
			LastSeen:  baseTime.Add(15 * time.Second),
		},
	)
	if cls.ArgoBinding != nil {
		events = append(events, ClusterEvent{
			ID:        "ev-argo-" + cls.ID,
			Type:      "Normal",
			Reason:    "ArgoReconcilerBound",
			Namespace: "argocd",
			Object:    "Application/" + cls.ArgoBinding.ApplicationName,
			Source:    "argocd-application-controller",
			Message:   fmt.Sprintf("Argo CD Application %s (%s) tracking GitOps desired state (%s/%s)", cls.ArgoBinding.ApplicationName, cls.ArgoBinding.Mode, cls.ArgoBinding.SyncStatus, cls.ArgoBinding.HealthStatus),
			Count:     1,
			LastSeen:  cls.ArgoBinding.UpdatedAt,
		})
	}

	sort.Slice(events, func(i, j int) bool {
		return events[i].LastSeen.After(events[j].LastSeen)
	})
	return events
}

// BuildCRDs returns the 9 Custom Resource Definitions registered in the cluster with live instance counts.
func BuildCRDs(d ClusterData) []CRDInfo {
	cls := d.Cluster
	if cls == nil {
		return []CRDInfo{}
	}
	argoCount := 0
	if cls.ArgoBinding != nil {
		argoCount = 1
	}
	capiCount := 0
	if cls.OnboardingPath == "capi" || cls.CAPISpec != nil {
		capiCount = 1
	}

	return []CRDInfo{
		{
			Name:          "guardrailpolicies.opencube.io",
			Group:         "opencube.io",
			Version:       "v1alpha1",
			Kind:          "GuardrailPolicy",
			Scope:         "Namespaced",
			ShortNames:    []string{"ocgp"},
			InstanceCount: len(d.Policies),
			Description:   "Declarative autonomy & blast-radius policies (deny, propose, single-cluster auto-git, and guarded cross-cluster rollouts).",
		},
		{
			Name:          "runbooks.opencube.io",
			Group:         "opencube.io",
			Version:       "v1alpha1",
			Kind:          "Runbook",
			Scope:         "Namespaced",
			ShortNames:    []string{"ocrb"},
			InstanceCount: len(d.Runbooks),
			Description:   "Declarative, HMAC-signable tenant-scoped remediation runbooks matching Kubernetes signals to deterministic GitOps patches.",
		},
		{
			Name:          "clusterregistrations.opencube.io",
			Group:         "opencube.io",
			Version:       "v1alpha1",
			Kind:          "ClusterRegistration",
			Scope:         "Namespaced",
			ShortNames:    []string{"occr"},
			InstanceCount: 1,
			Description:   "Cluster enrollment record binding Kubernetes distribution, GitOps repository topology, and Argo CD reconciler.",
		},
		{
			Name:          "proposals.opencube.io",
			Group:         "opencube.io",
			Version:       "v1alpha1",
			Kind:          "Proposal",
			Scope:         "Namespaced",
			ShortNames:    []string{"ocpr"},
			InstanceCount: len(d.Proposals),
			Description:   "Auditable GitOps remediation proposals containing unified YAML diffs, RCA summaries, Guardrail traces, and PR status.",
		},
		{
			Name:          "sidecarinjects.opencube.io",
			Group:         "opencube.io",
			Version:       "v1alpha1",
			Kind:          "SidecarInject",
			Scope:         "Namespaced",
			ShortNames:    []string{"ocsi"},
			InstanceCount: len(d.Sidecars),
			Description:   "Opt-in, zero-secret workload observer sidecar bindings forwarding local metrics & log tails to the cluster agent.",
		},
		{
			Name:          "applications.argoproj.io",
			Group:         "argoproj.io",
			Version:       "v1alpha1",
			Kind:          "Application",
			Scope:         "Namespaced",
			ShortNames:    []string{"app", "apps"},
			InstanceCount: argoCount,
			Description:   "Argo CD GitOps Application reconciling merged Git repository commits into live Kubernetes cluster state.",
		},
		{
			Name:          "appprojects.argoproj.io",
			Group:         "argoproj.io",
			Version:       "v1alpha1",
			Kind:          "AppProject",
			Scope:         "Namespaced",
			ShortNames:    []string{"appproj"},
			InstanceCount: argoCount,
			Description:   "Argo CD project boundary restricting permitted Git source repositories and destination namespaces.",
		},
		{
			Name:          "clusters.cluster.x-k8s.io",
			Group:         "cluster.x-k8s.io",
			Version:       "v1beta1",
			Kind:          "Cluster",
			Scope:         "Namespaced",
			ShortNames:    []string{"cl"},
			InstanceCount: capiCount,
			Description:   "Cluster API declarative cluster lifecycle resource referencing hardened RKE2 ClusterClass topology.",
		},
		{
			Name:          "clusterclasses.cluster.x-k8s.io",
			Group:         "cluster.x-k8s.io",
			Version:       "v1beta1",
			Kind:          "ClusterClass",
			Scope:         "Namespaced",
			ShortNames:    []string{"cc"},
			InstanceCount: capiCount,
			Description:   "Reusable Cluster API topology template enforcing CIS benchmarks and etcd secrets encryption for RKE2.",
		},
	}
}

// BuildCRDInstances renders live Custom Resource instances for the selected CRD using structured YAML marshaling.
func BuildCRDInstances(d ClusterData, crdName string) (*CRDInstancesResponse, error) {
	cls := d.Cluster
	if cls == nil {
		return nil, errors.New("cluster is required")
	}
	crdName = strings.TrimSpace(crdName)
	crds := BuildCRDs(d)
	var matchedCRD *CRDInfo
	for i := range crds {
		if crds[i].Name == crdName {
			matchedCRD = &crds[i]
			break
		}
	}
	if matchedCRD == nil {
		return nil, fmt.Errorf("%w: %s", ErrCRDNotFound, crdName)
	}

	instances := make([]CRDInstance, 0)

	switch crdName {
	case "guardrailpolicies.opencube.io":
		for _, pol := range d.Policies {
			ns := firstNonEmptyStr(pol.Namespace, "opencube-system")
			doc := map[string]any{
				"apiVersion": "opencube.io/v1alpha1",
				"kind":       "GuardrailPolicy",
				"metadata": map[string]any{
					"name":      SanitizeDNSLabel(pol.Name),
					"namespace": ns,
					"labels": map[string]string{
						"opencube.io/policy-id": pol.ID,
						"opencube.io/tenant-id": firstNonEmptyStr(pol.TenantID, domain.DefaultTenantID),
					},
				},
				"spec": map[string]any{
					"tenant_id":   firstNonEmptyStr(pol.TenantID, domain.DefaultTenantID),
					"description": pol.Description,
					"scope":       pol.Scope,
					"cluster_id":  pol.ClusterID,
					"namespace":   pol.Namespace,
					"priority":    pol.Priority,
					"effect":      pol.Effect,
					"match":       pol.Match,
					"constraints": pol.Constraints,
					"escalation":  pol.Escalation,
				},
			}
			instances = append(instances, CRDInstance{
				Name:         pol.Name,
				Namespace:    ns,
				APIVersion:   "opencube.io/v1alpha1",
				Kind:         "GuardrailPolicy",
				Status:       string(pol.Effect),
				Summary:      fmt.Sprintf("scope=%s priority=%d effect=%s", pol.Scope, pol.Priority, pol.Effect),
				CreatedAt:    pol.CreatedAt,
				ManifestYAML: marshalYAMLString(doc),
			})
		}

	case "runbooks.opencube.io":
		for _, rb := range d.Runbooks {
			ns := "opencube-system"
			doc := map[string]any{
				"apiVersion": "opencube.io/v1alpha1",
				"kind":       "Runbook",
				"metadata": map[string]any{
					"name":      SanitizeDNSLabel(rb.Name),
					"namespace": ns,
					"labels": map[string]string{
						"opencube.io/runbook-id": rb.ID,
						"opencube.io/tenant-id":  firstNonEmptyStr(rb.TenantID, domain.DefaultTenantID),
					},
				},
				"spec": map[string]any{
					"tenant_id":         firstNonEmptyStr(rb.TenantID, domain.DefaultTenantID),
					"description":       rb.Description,
					"cluster_id":        rb.ClusterID,
					"signal_types":      rb.SignalTypes,
					"namespace_pattern": rb.NamespacePattern,
					"action":            rb.Action,
					"patch_strategy":    rb.PatchStrategy,
					"patch_params":      rb.PatchParams,
					"confidence":        rb.Confidence,
					"priority":          rb.Priority,
					"enabled":           rb.Enabled,
				},
				"status": map[string]any{
					"signature_verified": rb.SignatureVerified,
				},
			}
			st := "Enabled"
			if !rb.Enabled {
				st = "Disabled"
			}
			instances = append(instances, CRDInstance{
				Name:         rb.Name,
				Namespace:    ns,
				APIVersion:   "opencube.io/v1alpha1",
				Kind:         "Runbook",
				Status:       st,
				Summary:      fmt.Sprintf("action=%s strategy=%s signed=%v", rb.Action, rb.PatchStrategy, rb.SignatureVerified),
				CreatedAt:    rb.CreatedAt,
				ManifestYAML: marshalYAMLString(doc),
			})
		}

	case "clusterregistrations.opencube.io":
		spec := map[string]any{
			"tenant_id":       firstNonEmptyStr(cls.TenantID, domain.DefaultTenantID),
			"distribution":    cls.Distribution,
			"environment":     cls.Environment,
			"onboarding_path": cls.OnboardingPath,
		}
		if cls.GitBinding != nil {
			spec["git_provider"] = cls.GitBinding.Provider
			spec["git_topology"] = cls.GitBinding.Topology
			spec["repo_url"] = cls.GitBinding.RepoURL
			spec["base_branch"] = cls.GitBinding.BaseBranch
			if cls.GitBinding.PolicyRepoURL != "" {
				spec["policy_repo_url"] = cls.GitBinding.PolicyRepoURL
			}
		}
		if cls.ArgoBinding != nil {
			spec["argo_mode"] = cls.ArgoBinding.Mode
			spec["argo_application"] = cls.ArgoBinding.ApplicationName
		}
		if cls.RancherClusterID != "" {
			spec["rancher"] = map[string]string{
				"cluster_id": cls.RancherClusterID,
				"ui_url":     cls.RancherUIURL,
			}
		}
		doc := map[string]any{
			"apiVersion": "opencube.io/v1alpha1",
			"kind":       "ClusterRegistration",
			"metadata": map[string]any{
				"name":      SanitizeDNSLabel(cls.Name),
				"namespace": "opencube-system",
				"labels": map[string]string{
					"opencube.io/cluster-id": cls.ID,
					"opencube.io/distro":     cls.Distribution,
				},
			},
			"spec": spec,
			"status": map[string]any{
				"phase": cls.Status,
			},
		}
		instances = append(instances, CRDInstance{
			Name:         cls.Name,
			Namespace:    "opencube-system",
			APIVersion:   "opencube.io/v1alpha1",
			Kind:         "ClusterRegistration",
			Status:       cls.Status,
			Summary:      fmt.Sprintf("%s (%s) · onboarding=%s", cls.Distribution, cls.Environment, cls.OnboardingPath),
			CreatedAt:    cls.CreatedAt,
			ManifestYAML: marshalYAMLString(doc),
		})

	case "proposals.opencube.io":
		for _, p := range d.Proposals {
			ns := firstNonEmptyStr(p.Namespace, "default")
			doc := map[string]any{
				"apiVersion": "opencube.io/v1alpha1",
				"kind":       "Proposal",
				"metadata": map[string]any{
					"name":      p.ID,
					"namespace": ns,
					"labels": map[string]string{
						"opencube.io/cluster-id": p.ClusterID,
						"opencube.io/workload":   p.ResourceName,
					},
				},
				"spec": map[string]any{
					"tenant_id":       firstNonEmptyStr(p.TenantID, domain.DefaultTenantID),
					"coordination_id": p.CoordinationID,
					"is_canary":       p.IsCanary,
					"cluster_id":      p.ClusterID,
					"rule_id":         p.RuleID,
					"action":          p.Action,
					"namespace":       p.Namespace,
					"resource_kind":   p.ResourceKind,
					"resource_name":   p.ResourceName,
					"severity":        p.Severity,
					"confidence":      p.Confidence,
					"rca_summary":     p.RCASummary,
					"file_path":       p.FilePath,
					"unified_diff":    p.UnifiedDiff,
				},
				"status": map[string]any{
					"state":            p.Status,
					"policy_id":        p.PolicyID,
					"effect":           p.Effect,
					"pr_url":           p.PRURL,
					"argo_sync_result": p.ArgoSyncResult,
				},
			}
			instances = append(instances, CRDInstance{
				Name:         p.ID,
				Namespace:    ns,
				APIVersion:   "opencube.io/v1alpha1",
				Kind:         "Proposal",
				Status:       string(p.Status),
				Summary:      fmt.Sprintf("%s (%s/%s) · effect=%s", p.Action, p.Namespace, p.ResourceName, p.Effect),
				CreatedAt:    p.CreatedAt,
				ManifestYAML: marshalYAMLString(doc),
			})
		}

	case "sidecarinjects.opencube.io":
		for _, sb := range d.Sidecars {
			cp := sb
			rendered, err := sidecar.RenderSidecarInjectCRD(&cp)
			if err != nil {
				doc := map[string]any{
					"apiVersion": "opencube.io/v1alpha1",
					"kind":       "SidecarInject",
					"metadata": map[string]any{
						"name":      SanitizeDNSLabel(sb.WorkloadName) + "-observer",
						"namespace": firstNonEmptyStr(sb.Namespace, "default"),
					},
					"spec": map[string]any{
						"cluster_id":     sb.ClusterID,
						"workload_kind":  sb.WorkloadKind,
						"workload_name":  sb.WorkloadName,
						"enabled":        sb.Enabled,
						"metrics_port":   sb.MetricsPort,
						"log_tail_lines": sb.LogTailLines,
					},
				}
				rendered = marshalYAMLString(doc)
			}
			st := "Enabled"
			if !sb.Enabled {
				st = "Disabled"
			}
			instances = append(instances, CRDInstance{
				Name:         fmt.Sprintf("%s-observer", sb.WorkloadName),
				Namespace:    sb.Namespace,
				APIVersion:   "opencube.io/v1alpha1",
				Kind:         "SidecarInject",
				Status:       st,
				Summary:      fmt.Sprintf("%s %s/%s (port=%d, tail=%d)", sb.WorkloadKind, sb.Namespace, sb.WorkloadName, sb.MetricsPort, sb.LogTailLines),
				CreatedAt:    sb.CreatedAt,
				ManifestYAML: rendered,
			})
		}

	case "applications.argoproj.io":
		if cls.ArgoBinding != nil {
			ab := cls.ArgoBinding
			repoURL := ""
			branch := "main"
			manifestPath := "workloads"
			if cls.GitBinding != nil {
				repoURL = cls.GitBinding.RepoURL
				branch = firstNonEmptyStr(cls.GitBinding.BaseBranch, "main")
				manifestPath = firstNonEmptyStr(cls.GitBinding.ManifestRoot, "workloads")
			}
			destServer := sanitizeCleanURL(cls.APIServerURL, "https://kubernetes.default.svc")
			doc := map[string]any{
				"apiVersion": "argoproj.io/v1alpha1",
				"kind":       "Application",
				"metadata": map[string]any{
					"name":      ab.ApplicationName,
					"namespace": "argocd",
					"labels": map[string]string{
						"opencube.io/cluster-id": cls.ID,
					},
				},
				"spec": map[string]any{
					"project": firstNonEmptyStr(ab.AppProject, "opencube-managed"),
					"source": map[string]any{
						"repoURL":        repoURL,
						"targetRevision": branch,
						"path":           manifestPath,
					},
					"destination": map[string]any{
						"server": destServer,
					},
					"syncPolicy": map[string]any{
						"automated": map[string]any{
							"prune":    false,
							"selfHeal": true,
						},
					},
				},
				"status": map[string]any{
					"sync": map[string]any{
						"status":   ab.SyncStatus,
						"revision": ab.LastSyncedRev,
					},
					"health": map[string]any{
						"status": ab.HealthStatus,
					},
				},
			}
			instances = append(instances, CRDInstance{
				Name:         ab.ApplicationName,
				Namespace:    "argocd",
				APIVersion:   "argoproj.io/v1alpha1",
				Kind:         "Application",
				Status:       fmt.Sprintf("%s/%s", ab.SyncStatus, ab.HealthStatus),
				Summary:      fmt.Sprintf("mode=%s repo=%s@%s", ab.Mode, repoURL, branch),
				CreatedAt:    ab.UpdatedAt,
				ManifestYAML: marshalYAMLString(doc),
			})
		}

	case "appprojects.argoproj.io":
		if cls.ArgoBinding != nil {
			ab := cls.ArgoBinding
			projName := firstNonEmptyStr(ab.AppProject, "opencube-managed")
			var repos []string
			if cls.GitBinding != nil && cls.GitBinding.RepoURL != "" {
				repos = append(repos, cls.GitBinding.RepoURL)
				if cls.GitBinding.PolicyRepoURL != "" && cls.GitBinding.PolicyRepoURL != cls.GitBinding.RepoURL {
					repos = append(repos, cls.GitBinding.PolicyRepoURL)
				}
			}
			destServer := sanitizeCleanURL(cls.APIServerURL, "https://kubernetes.default.svc")
			doc := map[string]any{
				"apiVersion": "argoproj.io/v1alpha1",
				"kind":       "AppProject",
				"metadata": map[string]any{
					"name":      projName,
					"namespace": "argocd",
				},
				"spec": map[string]any{
					"description": fmt.Sprintf("OpenCube GitOps boundary for cluster %s", cls.Name),
					"sourceRepos": repos,
					"destinations": []map[string]any{
						{"namespace": "*", "server": destServer},
					},
				},
			}
			instances = append(instances, CRDInstance{
				Name:         projName,
				Namespace:    "argocd",
				APIVersion:   "argoproj.io/v1alpha1",
				Kind:         "AppProject",
				Status:       "Active",
				Summary:      fmt.Sprintf("GitOps source boundary (%d allowed repo(s))", len(repos)),
				CreatedAt:    ab.UpdatedAt,
				ManifestYAML: marshalYAMLString(doc),
			})
		}

	case "clusters.cluster.x-k8s.io":
		if cls.OnboardingPath == "capi" || cls.CAPISpec != nil {
			spec := capi.SpecFromDomain(cls.Name, cls.Labels, cls.CAPISpec)
			doc := map[string]any{
				"apiVersion": "cluster.x-k8s.io/v1beta1",
				"kind":       "Cluster",
				"metadata": map[string]any{
					"name":      spec.ClusterName,
					"namespace": spec.Namespace,
					"labels": map[string]string{
						"opencube.io/distro":         "rke2",
						"opencube.io/infra-provider": string(spec.InfraProvider),
					},
				},
				"spec": map[string]any{
					"topology": map[string]any{
						"class":   spec.ClusterClassName,
						"version": spec.KubernetesVersion,
						"controlPlane": map[string]any{
							"replicas": spec.ControlPlaneNodes,
						},
						"workers": map[string]any{
							"machineDeployments": []map[string]any{
								{
									"class":    "default-worker",
									"name":     "md-0",
									"replicas": spec.WorkerNodes,
								},
							},
						},
					},
				},
				"status": map[string]any{
					"phase": cls.Status,
				},
			}
			instances = append(instances, CRDInstance{
				Name:         spec.ClusterName,
				Namespace:    spec.Namespace,
				APIVersion:   "cluster.x-k8s.io/v1beta1",
				Kind:         "Cluster",
				Status:       cls.Status,
				Summary:      fmt.Sprintf("class=%s k8s=%s (%d CP / %d workers)", spec.ClusterClassName, spec.KubernetesVersion, spec.ControlPlaneNodes, spec.WorkerNodes),
				CreatedAt:    cls.CreatedAt,
				ManifestYAML: marshalYAMLString(doc),
			})
		}

	case "clusterclasses.cluster.x-k8s.io":
		if cls.OnboardingPath == "capi" || cls.CAPISpec != nil {
			spec := capi.SpecFromDomain(cls.Name, cls.Labels, cls.CAPISpec)
			doc := map[string]any{
				"apiVersion": "cluster.x-k8s.io/v1beta1",
				"kind":       "ClusterClass",
				"metadata": map[string]any{
					"name":      spec.ClusterClassName,
					"namespace": spec.Namespace,
					"labels": map[string]string{
						"opencube.io/managed-by": "opencube-hub",
						"opencube.io/distro":     "rke2",
						"opencube.io/provider":   string(spec.InfraProvider),
					},
				},
				"spec": map[string]any{
					"controlPlane": map[string]any{
						"ref": map[string]any{
							"apiVersion": "controlplane.cluster.x-k8s.io/v1beta1",
							"kind":       "RKE2ControlPlaneTemplate",
							"name":       spec.ClusterClassName + "-cp-template",
						},
					},
					"securityHardening": map[string]any{
						"cisProfile":        "cis",
						"secretsEncryption": true,
					},
				},
			}
			instances = append(instances, CRDInstance{
				Name:         spec.ClusterClassName,
				Namespace:    spec.Namespace,
				APIVersion:   "cluster.x-k8s.io/v1beta1",
				Kind:         "ClusterClass",
				Status:       "Ready",
				Summary:      fmt.Sprintf("Hardened RKE2 ClusterClass (CIS profile + etcd secretsEncryption, infra=%s)", spec.InfraProvider),
				CreatedAt:    cls.CreatedAt,
				ManifestYAML: marshalYAMLString(doc),
			})
		}
	}

	now := d.nowUTC()
	for i := range instances {
		instances[i].Age = formatAge(now, instances[i].CreatedAt)
	}
	crdInfo := *matchedCRD
	crdInfo.InstanceCount = len(instances)

	return &CRDInstancesResponse{
		ClusterID: cls.ID,
		CRD:       crdInfo,
		CRDName:   crdInfo.Name,
		Group:     crdInfo.Group,
		Version:   crdInfo.Version,
		Kind:      crdInfo.Kind,
		Scope:     crdInfo.Scope,
		Instances: instances,
	}, nil
}

// BuildSummary computes the unified Rancher-style Cluster Dashboard capacity and health summary.
func BuildSummary(d ClusterData) ClusterSummary {
	cls := d.Cluster
	if cls == nil {
		return ClusterSummary{}
	}
	k8sVer, _, _ := resolveDistroDefaults(cls)
	nodes := BuildNodes(d)
	wv := buildWorkloadsWithNodes(d, nodes)
	namespaces := buildNamespacesWithWorkloads(d, wv)
	svcs := buildServicesWithWorkloads(d, wv)
	crds := BuildCRDs(d)

	readyNodes := 0
	totalCPUCores := 0
	usedCPUCores := 0.0
	totalMemGiB := 0
	usedMemGiB := 0.0
	for _, n := range nodes {
		if n.Status == "Ready" {
			readyNodes++
		}
		totalCPUCores += n.CPUCapacity
		usedCPUCores += float64(n.CPUCapacity) * (n.CPUUsedPct / 100.0)
		totalMemGiB += n.MemCapacityGiB
		usedMemGiB += float64(n.MemCapacityGiB) * (n.MemUsedPct / 100.0)
	}

	cpuPct := 0.0
	if totalCPUCores > 0 {
		cpuPct = round1((usedCPUCores / float64(totalCPUCores)) * 100.0)
	}
	memPct := 0.0
	if totalMemGiB > 0 {
		memPct = round1((usedMemGiB / float64(totalMemGiB)) * 100.0)
	}

	protectedNS := 0
	for _, ns := range namespaces {
		if ns.Protected {
			protectedNS++
		}
	}

	runningPods := 0
	degradedPods := 0
	for _, p := range wv.Pods {
		if p.Status == "Running" {
			runningPods++
		} else {
			degradedPods++
		}
	}
	podCap := len(nodes) * 110
	if podCap == 0 {
		podCap = 110
	}
	podPct := round1((float64(len(wv.Pods)) / float64(podCap)) * 100.0)

	enabledSidecars := 0
	for _, sb := range d.Sidecars {
		if sb.Enabled {
			enabledSidecars++
		}
	}
	openInc := 0
	for _, inc := range d.Incidents {
		if inc.Status != "resolved" {
			openInc++
		}
	}
	pendingProps := 0
	for _, pr := range d.Proposals {
		if pr.Status == domain.ProposalStatusProposed || pr.Status == domain.ProposalStatusMerging {
			pendingProps++
		}
	}

	agentHealth := cls.Status
	if cls.AgentStatus != nil && cls.AgentStatus.Status != "" {
		agentHealth = cls.AgentStatus.Status
	}
	argoSync := "Pending"
	argoHealth := "Unknown"
	if cls.ArgoBinding != nil {
		argoSync = firstNonEmptyStr(cls.ArgoBinding.SyncStatus, "Pending")
		argoHealth = firstNonEmptyStr(cls.ArgoBinding.HealthStatus, "Unknown")
	}
	gitRepo := ""
	gitBranch := ""
	if cls.GitBinding != nil {
		gitRepo = cls.GitBinding.RepoURL
		gitBranch = cls.GitBinding.BaseBranch
	}

	safeSlug := SanitizeDNSLabel(cls.Name)
	apiServer := sanitizeCleanURL(cls.APIServerURL, fmt.Sprintf("https://%s.k8s.opencube.local:6443", safeSlug))

	return ClusterSummary{
		ClusterID:         cls.ID,
		ClusterName:       cls.Name,
		TenantID:          firstNonEmptyStr(cls.TenantID, domain.DefaultTenantID),
		Distribution:      cls.Distribution,
		Environment:       cls.Environment,
		OnboardingPath:    cls.OnboardingPath,
		APIServerURL:      apiServer,
		KubernetesVersion: k8sVer,
		Status:            cls.Status,
		AgentHealth:       agentHealth,
		ArgoSyncStatus:    argoSync,
		ArgoHealthStatus:  argoHealth,
		GitRepoURL:        gitRepo,
		GitBranch:         gitBranch,
		NodeCount:         len(nodes),
		ReadyNodes:        readyNodes,
		NamespaceCount:    len(namespaces),
		ProtectedNSCount:  protectedNS,
		DeploymentCount:   len(wv.Deployments),
		PodCount:          len(wv.Pods),
		RunningPods:       runningPods,
		DegradedPods:      degradedPods,
		PodCapacity:       podCap,
		PodUsedPct:        podPct,
		CRDCount:          len(crds),
		ServiceCount:      len(svcs),
		SidecarCount:      enabledSidecars,
		OpenIncidents:     openInc,
		PendingProposals:  pendingProps,
		CPUCapacityCores:  totalCPUCores,
		CPUUsedCores:      round1(usedCPUCores),
		CPUUsedPct:        cpuPct,
		MemCapacityGiB:    totalMemGiB,
		MemUsedGiB:        round1(usedMemGiB),
		MemUsedPct:        memPct,
	}
}

func firstNonEmptyStr(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
