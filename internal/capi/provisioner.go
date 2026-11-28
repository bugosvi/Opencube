package capi

import (
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/bugosvi/Opencube/internal/domain"
	"gopkg.in/yaml.v3"
)

type InfraProvider string

const (
	InfraAWS     InfraProvider = "aws"
	InfraAzure   InfraProvider = "azure"
	InfraGCP     InfraProvider = "gcp"
	InfraVSphere InfraProvider = "vsphere"
	InfraDocker  InfraProvider = "docker"

	DefaultClusterClassName  = "rke2-hardened-default"
	DefaultKubernetesVersion = "v1.31.4+rke2r1"
	DefaultCAPINamespace     = "opencube-clusters"
)

var (
	k8sVersionRe    = regexp.MustCompile(`^v1\.(2[8-9]|3[0-9])\.[0-9]+(\+[a-zA-Z0-9._-]+)?$`)
	k8sLabelNameRe  = regexp.MustCompile(`^[A-Za-z0-9]([-A-Za-z0-9_.]*[A-Za-z0-9])?$`)
	k8sLabelValueRe = regexp.MustCompile(`^(([A-Za-z0-9][-A-Za-z0-9_.]*)?[A-Za-z0-9])?$`)
)

func validateK8sLabelKey(key string) error {
	if key == "" {
		return errors.New("label key must not be empty")
	}
	if containsControlChar(key) {
		return fmt.Errorf("label key %q contains control characters", key)
	}
	parts := strings.Split(key, "/")
	if len(parts) > 2 {
		return fmt.Errorf("invalid label key %q: too many '/' separators", key)
	}
	name := key
	if len(parts) == 2 {
		prefix := parts[0]
		name = parts[1]
		if err := domain.ValidateDNS1123Subdomain(prefix); err != nil {
			return fmt.Errorf("invalid label key prefix %q: %w", prefix, err)
		}
	}
	if len(name) == 0 || len(name) > 63 || !k8sLabelNameRe.MatchString(name) {
		return fmt.Errorf("invalid label key name %q: must be 1-63 alphanumeric characters (may contain '-', '_', '.')", name)
	}
	return nil
}

func validateK8sLabelValue(field, val string) error {
	if containsControlChar(val) {
		return fmt.Errorf("%s contains control characters", field)
	}
	if len(val) > 63 {
		return fmt.Errorf("%s exceeds maximum length of 63 characters", field)
	}
	if !k8sLabelValueRe.MatchString(val) {
		return fmt.Errorf("invalid %s %q: must match Kubernetes label value format", field, val)
	}
	return nil
}

func containsControlChar(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

type ProvisionSpec struct {
	ClusterName       string            `json:"cluster_name" yaml:"cluster_name"`
	Namespace         string            `json:"namespace,omitempty" yaml:"namespace,omitempty"`
	InfraProvider     InfraProvider     `json:"infra_provider" yaml:"infra_provider"`
	KubernetesVersion string            `json:"kubernetes_version" yaml:"kubernetes_version"`
	ControlPlaneNodes int               `json:"control_plane_nodes" yaml:"control_plane_nodes"`
	WorkerNodes       int               `json:"worker_nodes" yaml:"worker_nodes"`
	Region            string            `json:"region,omitempty" yaml:"region,omitempty"`
	InstanceType      string            `json:"instance_type,omitempty" yaml:"instance_type,omitempty"`
	ClusterClassName  string            `json:"cluster_class_name,omitempty" yaml:"cluster_class_name,omitempty"`
	Labels            map[string]string `json:"labels,omitempty" yaml:"labels,omitempty"`
}

func (s *ProvisionSpec) ApplyDefaults() {
	if strings.TrimSpace(s.Namespace) == "" {
		s.Namespace = DefaultCAPINamespace
	}
	if strings.TrimSpace(string(s.InfraProvider)) == "" {
		s.InfraProvider = InfraDocker
	}
	if strings.TrimSpace(s.KubernetesVersion) == "" {
		s.KubernetesVersion = DefaultKubernetesVersion
	}
	if s.ControlPlaneNodes == 0 {
		s.ControlPlaneNodes = 3
	}
	if s.WorkerNodes == 0 {
		s.WorkerNodes = 3
	}
	if strings.TrimSpace(s.ClusterClassName) == "" {
		s.ClusterClassName = DefaultClusterClassName
	}
}

func (s *ProvisionSpec) Validate() error {
	if strings.TrimSpace(s.ClusterName) == "" {
		return errors.New("cluster_name is required")
	}
	if err := domain.ValidateDNS1123Label(s.ClusterName); err != nil {
		return fmt.Errorf("cluster_name: %w", err)
	}
	ns := strings.TrimSpace(s.Namespace)
	if ns == "" {
		ns = DefaultCAPINamespace
	}
	if err := domain.ValidateDNS1123Label(ns); err != nil {
		return fmt.Errorf("namespace: %w", err)
	}
	s.Namespace = ns

	switch s.InfraProvider {
	case InfraAWS, InfraAzure, InfraGCP, InfraVSphere, InfraDocker:
	default:
		return fmt.Errorf("unsupported infra_provider %q: must be one of aws, azure, gcp, vsphere, docker", s.InfraProvider)
	}

	if !k8sVersionRe.MatchString(strings.TrimSpace(s.KubernetesVersion)) {
		return fmt.Errorf("invalid kubernetes_version %q: expected v1.28+ semver (e.g. %s)", s.KubernetesVersion, DefaultKubernetesVersion)
	}
	s.KubernetesVersion = strings.TrimSpace(s.KubernetesVersion)

	if s.ControlPlaneNodes < 1 || s.ControlPlaneNodes > 7 || s.ControlPlaneNodes%2 == 0 {
		return fmt.Errorf("control_plane_nodes %d must be an odd integer between 1 and 7 (1, 3, 5, or 7)", s.ControlPlaneNodes)
	}
	if s.WorkerNodes < 1 || s.WorkerNodes > 500 {
		return fmt.Errorf("worker_nodes %d must be between 1 and 500", s.WorkerNodes)
	}

	ccName := strings.TrimSpace(s.ClusterClassName)
	if ccName == "" {
		ccName = DefaultClusterClassName
	}
	if err := domain.ValidateDNS1123Subdomain(ccName); err != nil {
		return fmt.Errorf("cluster_class_name: %w", err)
	}
	s.ClusterClassName = ccName

	if s.Region != "" {
		if err := validateK8sLabelValue("region", s.Region); err != nil {
			return err
		}
	}
	if s.InstanceType != "" {
		if err := validateK8sLabelValue("instance_type", s.InstanceType); err != nil {
			return err
		}
	}

	for k, v := range s.Labels {
		if err := validateK8sLabelKey(k); err != nil {
			return fmt.Errorf("labels: %w", err)
		}
		if err := validateK8sLabelValue("label value for "+k, v); err != nil {
			return fmt.Errorf("labels: %w", err)
		}
	}
	return nil
}

func (s ProvisionSpec) ToDomainCAPISpec() *domain.CAPIClusterSpec {
	return &domain.CAPIClusterSpec{
		InfraProvider:     string(s.InfraProvider),
		KubernetesVersion: s.KubernetesVersion,
		ControlPlaneNodes: s.ControlPlaneNodes,
		WorkerNodes:       s.WorkerNodes,
		Region:            s.Region,
		InstanceType:      s.InstanceType,
		ClusterClassName:  s.ClusterClassName,
		Namespace:         s.Namespace,
	}
}

func SpecFromDomain(clusterName string, labels map[string]string, cs *domain.CAPIClusterSpec) ProvisionSpec {
	if cs == nil {
		spec := ProvisionSpec{ClusterName: clusterName, Labels: labels}
		spec.ApplyDefaults()
		return spec
	}
	spec := ProvisionSpec{
		ClusterName:       clusterName,
		Namespace:         cs.Namespace,
		InfraProvider:     InfraProvider(cs.InfraProvider),
		KubernetesVersion: cs.KubernetesVersion,
		ControlPlaneNodes: cs.ControlPlaneNodes,
		WorkerNodes:       cs.WorkerNodes,
		Region:            cs.Region,
		InstanceType:      cs.InstanceType,
		ClusterClassName:  cs.ClusterClassName,
		Labels:            labels,
	}
	spec.ApplyDefaults()
	return spec
}

func providerTemplateKinds(p InfraProvider) (clusterTemplateKind, machineTemplateKind string) {
	switch p {
	case InfraAWS:
		return "AWSClusterTemplate", "AWSMachineTemplate"
	case InfraAzure:
		return "AzureClusterTemplate", "AzureMachineTemplate"
	case InfraGCP:
		return "GCPClusterTemplate", "GCPMachineTemplate"
	case InfraVSphere:
		return "VSphereClusterTemplate", "VSphereMachineTemplate"
	default:
		return "DockerClusterTemplate", "DockerMachineTemplate"
	}
}

type Provisioner struct{}

func NewProvisioner() *Provisioner {
	return &Provisioner{}
}

// RenderClusterManifests generates consistent Cluster API managed-topology manifests:
// ClusterClass, RKE2ControlPlaneTemplate (CIS + etcd secretsEncryption), worker RKE2ConfigTemplate,
// worker infrastructure MachineTemplate, and Cluster with spec.topology — without emitting a
// conflicting standalone MachineDeployment.
func (p *Provisioner) RenderClusterManifests(spec ProvisionSpec) (string, error) {
	if err := spec.Validate(); err != nil {
		return "", err
	}

	infraClusterKind, infraMachineKind := providerTemplateKinds(spec.InfraProvider)
	cpTemplateName := fmt.Sprintf("%s-cp-template", spec.ClusterClassName)
	workerBootstrapName := fmt.Sprintf("%s-worker-bootstrap", spec.ClusterClassName)
	infraClusterTemplateName := fmt.Sprintf("%s-%s-cluster", spec.ClusterClassName, spec.InfraProvider)
	infraMachineTemplateName := fmt.Sprintf("%s-%s-worker-machine", spec.ClusterClassName, spec.InfraProvider)

	clusterClassSpec := map[string]any{
		"infrastructure": map[string]any{
			"ref": map[string]any{
				"apiVersion": "infrastructure.cluster.x-k8s.io/v1beta1",
				"kind":       infraClusterKind,
				"name":       infraClusterTemplateName,
				"namespace":  spec.Namespace,
			},
		},
		"controlPlane": map[string]any{
			"ref": map[string]any{
				"apiVersion": "controlplane.cluster.x-k8s.io/v1beta1",
				"kind":       "RKE2ControlPlaneTemplate",
				"name":       cpTemplateName,
				"namespace":  spec.Namespace,
			},
			"machineInfrastructure": map[string]any{
				"ref": map[string]any{
					"apiVersion": "infrastructure.cluster.x-k8s.io/v1beta1",
					"kind":       infraMachineKind,
					"name":       fmt.Sprintf("%s-%s-cp-machine", spec.ClusterClassName, spec.InfraProvider),
					"namespace":  spec.Namespace,
				},
			},
		},
		"workers": map[string]any{
			"machineDeployments": []map[string]any{
				{
					"class": "default-worker",
					"template": map[string]any{
						"bootstrap": map[string]any{
							"ref": map[string]any{
								"apiVersion": "bootstrap.cluster.x-k8s.io/v1beta1",
								"kind":       "RKE2ConfigTemplate",
								"name":       workerBootstrapName,
								"namespace":  spec.Namespace,
							},
						},
						"infrastructure": map[string]any{
							"ref": map[string]any{
								"apiVersion": "infrastructure.cluster.x-k8s.io/v1beta1",
								"kind":       infraMachineKind,
								"name":       infraMachineTemplateName,
								"namespace":  spec.Namespace,
							},
						},
					},
				},
			},
		},
	}

	clusterClassDoc := map[string]any{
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
		"spec": clusterClassSpec,
	}

	rke2CPTemplateDoc := map[string]any{
		"apiVersion": "controlplane.cluster.x-k8s.io/v1beta1",
		"kind":       "RKE2ControlPlaneTemplate",
		"metadata": map[string]any{
			"name":      cpTemplateName,
			"namespace": spec.Namespace,
		},
		"spec": map[string]any{
			"template": map[string]any{
				"spec": map[string]any{
					"serverConfig": map[string]any{
						"cisProfile":             "cis",
						"secretsEncryption":      true,
						"disableComponents":      map[string]any{"kubernetesComponents": []string{"cloudController"}},
						"kubeAPIServerExtraArgs": []string{"anonymous-auth=false", "audit-log-maxage=30"},
					},
					"agentConfig": map[string]any{
						"cisProfile":            "cis",
						"protectKernelDefaults": true,
					},
					"rolloutStrategy": map[string]any{
						"type": "RollingUpdate",
						"rollingUpdate": map[string]any{
							"maxSurge": 1,
						},
					},
				},
			},
		},
	}

	rke2WorkerBootstrapDoc := map[string]any{
		"apiVersion": "bootstrap.cluster.x-k8s.io/v1beta1",
		"kind":       "RKE2ConfigTemplate",
		"metadata": map[string]any{
			"name":      workerBootstrapName,
			"namespace": spec.Namespace,
		},
		"spec": map[string]any{
			"template": map[string]any{
				"spec": map[string]any{
					"agentConfig": map[string]any{
						"cisProfile":            "cis",
						"protectKernelDefaults": true,
					},
				},
			},
		},
	}

	workerInfraMeta := map[string]any{
		"name":      infraMachineTemplateName,
		"namespace": spec.Namespace,
		"labels": map[string]string{
			"opencube.io/managed-by": "opencube-hub",
			"opencube.io/provider":   string(spec.InfraProvider),
		},
	}
	workerInfraTemplateSpec := map[string]any{}
	if spec.InstanceType != "" {
		workerInfraMeta["annotations"] = map[string]string{
			"opencube.io/instance-type": spec.InstanceType,
		}
		workerInfraTemplateSpec["instanceType"] = spec.InstanceType
	}
	infraWorkerTemplateDoc := map[string]any{
		"apiVersion": "infrastructure.cluster.x-k8s.io/v1beta1",
		"kind":       infraMachineKind,
		"metadata":   workerInfraMeta,
		"spec": map[string]any{
			"template": map[string]any{
				"spec": workerInfraTemplateSpec,
			},
		},
	}

	// Copy user labels first, then apply reserved opencube.io/* and topology labels so user
	// inputs can never spoof or overwrite reserved platform metadata.
	clusterLabels := make(map[string]string, len(spec.Labels)+4)
	for k, v := range spec.Labels {
		clusterLabels[k] = v
	}
	clusterLabels["opencube.io/onboarding-path"] = "capi"
	clusterLabels["opencube.io/distro"] = "rke2"
	clusterLabels["opencube.io/infra-provider"] = string(spec.InfraProvider)
	if spec.Region != "" {
		clusterLabels["topology.kubernetes.io/region"] = spec.Region
	}

	clusterMeta := map[string]any{
		"name":      spec.ClusterName,
		"namespace": spec.Namespace,
		"labels":    clusterLabels,
	}
	if spec.InstanceType != "" {
		clusterMeta["annotations"] = map[string]string{
			"opencube.io/instance-type": spec.InstanceType,
		}
	}

	mdEntry := map[string]any{
		"class":    "default-worker",
		"name":     "md-0",
		"replicas": spec.WorkerNodes,
	}
	if spec.InstanceType != "" {
		mdEntry["metadata"] = map[string]any{
			"annotations": map[string]string{
				"opencube.io/instance-type": spec.InstanceType,
			},
		}
	}

	topology := map[string]any{
		"class":   spec.ClusterClassName,
		"version": spec.KubernetesVersion,
		"controlPlane": map[string]any{
			"replicas": spec.ControlPlaneNodes,
		},
		"workers": map[string]any{
			"machineDeployments": []map[string]any{mdEntry},
		},
	}
	var topoVars []map[string]any
	if spec.Region != "" {
		topoVars = append(topoVars, map[string]any{"name": "region", "value": spec.Region})
	}
	if spec.InstanceType != "" {
		topoVars = append(topoVars, map[string]any{"name": "workerInstanceType", "value": spec.InstanceType})
	}
	if len(topoVars) > 0 {
		topology["variables"] = topoVars
	}

	clusterDoc := map[string]any{
		"apiVersion": "cluster.x-k8s.io/v1beta1",
		"kind":       "Cluster",
		"metadata":   clusterMeta,
		"spec": map[string]any{
			"topology": topology,
		},
	}

	return marshalYAMLDocs(clusterClassDoc, rke2CPTemplateDoc, rke2WorkerBootstrapDoc, infraWorkerTemplateDoc, clusterDoc)
}

func marshalYAMLDocs(docs ...any) (string, error) {
	var parts []string
	for _, doc := range docs {
		var sb strings.Builder
		enc := yaml.NewEncoder(&sb)
		enc.SetIndent(2)
		if err := enc.Encode(doc); err != nil {
			return "", err
		}
		_ = enc.Close()
		parts = append(parts, strings.TrimRight(sb.String(), "\n"))
	}
	return strings.Join(parts, "\n---\n") + "\n", nil
}
