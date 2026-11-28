package sidecar

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/bugosvi/Opencube/internal/domain"
	"github.com/bugosvi/Opencube/internal/guardrails"
	"gopkg.in/yaml.v3"
)

const (
	AnnotationInject         = "opencube.io/sidecar-inject"
	AnnotationInjectedStatus = "opencube.io/sidecar-injected"
	AnnotationMetricsPort    = "opencube.io/sidecar-metrics-port"
	AnnotationLogTailLines   = "opencube.io/sidecar-log-tail-lines"
	SidecarContainerName     = "opencube-observer-sidecar"
	SidecarTmpVolumeName     = "opencube-sidecar-tmp"
	DefaultSidecarImage      = "ghcr.io/bugosvi/opencube-sidecar:v0.4.0"
	DefaultAgentForwardURL   = "http://opencube-agent.opencube-system.svc:9091/v1/observations"
)

var privilegedControlPlaneSAs = map[string]bool{
	"opencube-agent": true,
	"opencube-hub":   true,
}

type Config struct {
	SidecarImage    string
	AgentForwardURL string
}

type Injector struct {
	cfg Config
}

func NewInjector(cfg Config) *Injector {
	if strings.TrimSpace(cfg.SidecarImage) == "" {
		cfg.SidecarImage = DefaultSidecarImage
	}
	if strings.TrimSpace(cfg.AgentForwardURL) == "" {
		cfg.AgentForwardURL = DefaultAgentForwardURL
	}
	return &Injector{cfg: cfg}
}

type PodMetadata struct {
	Name            string            `json:"name,omitempty"`
	GenerateName    string            `json:"generateName,omitempty"`
	Namespace       string            `json:"namespace,omitempty"`
	Labels          map[string]string `json:"labels,omitempty"`
	Annotations     map[string]string `json:"annotations,omitempty"`
	OwnerReferences []struct {
		Kind string `json:"kind"`
		Name string `json:"name"`
	} `json:"ownerReferences,omitempty"`
}

type PodContainer struct {
	Name            string           `json:"name"`
	Image           string           `json:"image"`
	Args            []string         `json:"args,omitempty"`
	Env             []map[string]any `json:"env,omitempty"`
	Resources       map[string]any   `json:"resources,omitempty"`
	SecurityContext map[string]any   `json:"securityContext,omitempty"`
	VolumeMounts    []map[string]any `json:"volumeMounts,omitempty"`
}

type PodSpec struct {
	ServiceAccountName string           `json:"serviceAccountName,omitempty"`
	Containers         []PodContainer   `json:"containers"`
	Volumes            []map[string]any `json:"volumes,omitempty"`
}

type PodObject struct {
	APIVersion string      `json:"apiVersion,omitempty"`
	Kind       string      `json:"kind,omitempty"`
	Metadata   PodMetadata `json:"metadata"`
	Spec       PodSpec     `json:"spec"`
}

type JSONPatchOp struct {
	Op    string `json:"op"`
	Path  string `json:"path"`
	Value any    `json:"value,omitempty"`
}

type MutationDecision struct {
	Mutated   bool          `json:"mutated"`
	Reason    string        `json:"reason"`
	PatchOps  []JSONPatchOp `json:"patch_ops,omitempty"`
	Container *PodContainer `json:"container,omitempty"`
}

type AdmissionReviewRequest struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Request    *struct {
		UID       string          `json:"uid"`
		Namespace string          `json:"namespace"`
		Object    json.RawMessage `json:"object"`
	} `json:"request"`
}

type AdmissionReviewResponse struct {
	APIVersion string            `json:"apiVersion"`
	Kind       string            `json:"kind"`
	Response   AdmissionResponse `json:"response"`
}

type AdmissionResponse struct {
	UID       string            `json:"uid"`
	Allowed   bool              `json:"allowed"`
	PatchType string            `json:"patchType,omitempty"`
	Patch     string            `json:"patch,omitempty"` // base64-encoded RFC 6902 JSONPatch
	Status    *AdmissionMessage `json:"status,omitempty"`
}

type AdmissionMessage struct {
	Code    int    `json:"code,omitempty"`
	Message string `json:"message,omitempty"`
}

// AdmissionReviewError constructs a Kubernetes-formatted AdmissionReview denial response.
func AdmissionReviewError(apiVersion, uid string, code int, message string) *AdmissionReviewResponse {
	if strings.TrimSpace(apiVersion) == "" {
		apiVersion = "admission.k8s.io/v1"
	}
	if code <= 0 {
		code = 400
	}
	return &AdmissionReviewResponse{
		APIVersion: apiVersion,
		Kind:       "AdmissionReview",
		Response: AdmissionResponse{
			UID:     uid,
			Allowed: false,
			Status: &AdmissionMessage{
				Code:    code,
				Message: message,
			},
		},
	}
}

// EvaluatePod inspects a Kubernetes Pod and injects a strictly hardened, zero-secret observer sidecar
// ONLY when the pod explicitly opts in via annotation `opencube.io/sidecar-inject: "true"` or matches
// an enabled `SidecarBinding` for that cluster and namespace.
func (inj *Injector) EvaluatePod(clusterID string, pod PodObject, bindings []domain.SidecarBinding) MutationDecision {
	ns := strings.TrimSpace(pod.Metadata.Namespace)
	if ns == "" {
		ns = "default"
	}
	if err := domain.ValidateDNS1123Label(ns); err != nil {
		return MutationDecision{
			Mutated: false,
			Reason:  fmt.Sprintf("invalid pod namespace %q: %v; sidecar injection skipped", ns, err),
		}
	}

	if guardrails.DefaultProtectedNamespaces[ns] {
		return MutationDecision{
			Mutated: false,
			Reason:  fmt.Sprintf("namespace %q is a protected system namespace; sidecar injection skipped", ns),
		}
	}

	existingSA := strings.TrimSpace(pod.Spec.ServiceAccountName)
	if privilegedControlPlaneSAs[existingSA] {
		return MutationDecision{
			Mutated: false,
			Reason:  fmt.Sprintf("pod uses privileged control-plane serviceAccountName %q; sidecar injection refused", existingSA),
		}
	}

	for _, c := range pod.Spec.Containers {
		if c.Name == SidecarContainerName {
			return MutationDecision{
				Mutated: false,
				Reason:  "sidecar container already present on pod",
			}
		}
	}

	annVal := strings.TrimSpace(pod.Metadata.Annotations[AnnotationInject])
	if strings.EqualFold(annVal, "false") {
		return MutationDecision{
			Mutated: false,
			Reason:  "pod explicitly opted out via opencube.io/sidecar-inject=false",
		}
	}

	workloadName := inferWorkloadName(pod)
	metricsPort := 9090
	logTailLines := 200
	scopedSA := ""
	optedIn := false
	optReason := ""

	for _, b := range bindings {
		if !b.Enabled {
			continue
		}
		if clusterID != "" && b.ClusterID != "" && b.ClusterID != clusterID {
			continue
		}
		if b.Namespace != ns {
			continue
		}
		if matchesBindingWorkload(pod, workloadName, b) {
			optedIn = true
			optReason = fmt.Sprintf("matched enabled SidecarBinding %s (%s/%s)", b.ID, b.Namespace, b.WorkloadName)
			workloadName = b.WorkloadName
			if b.MetricsPort > 0 {
				metricsPort = b.MetricsPort
			}
			if b.LogTailLines > 0 {
				logTailLines = b.LogTailLines
			}
			scopedSA = strings.TrimSpace(b.ServiceAccount)
			break
		}
	}

	if strings.EqualFold(annVal, "true") {
		if !optedIn {
			optedIn = true
			optReason = "opted in via pod annotation opencube.io/sidecar-inject=true"
		}
	}

	if !optedIn {
		return MutationDecision{
			Mutated: false,
			Reason:  "no sidecar opt-in annotation or enabled SidecarBinding matched; pod untouched",
		}
	}

	// Explicit pod-level annotations override binding defaults cleanly when present and valid.
	if rawPort := strings.TrimSpace(pod.Metadata.Annotations[AnnotationMetricsPort]); rawPort != "" {
		if p, err := strconv.Atoi(rawPort); err == nil && p >= 1 && p <= 65535 {
			metricsPort = p
		}
	}
	if rawLines := strings.TrimSpace(pod.Metadata.Annotations[AnnotationLogTailLines]); rawLines != "" {
		if l, err := strconv.Atoi(rawLines); err == nil && l >= 1 && l <= 10000 {
			logTailLines = l
		}
	}

	// Validate workloadName before embedding in container args.
	workloadName = strings.TrimSpace(workloadName)
	if workloadName != "" {
		if err := domain.ValidateDNS1123Subdomain(workloadName); err != nil {
			return MutationDecision{
				Mutated: false,
				Reason:  fmt.Sprintf("invalid workload name %q: %v; sidecar injection skipped", workloadName, err),
			}
		}
	}

	cleanClusterID := strings.TrimSpace(clusterID)
	for _, r := range cleanClusterID {
		if r <= 0x20 || r == 0x7f {
			return MutationDecision{
				Mutated: false,
				Reason:  "invalid cluster_id containing control or whitespace characters; sidecar injection skipped",
			}
		}
	}

	// Build least-privilege observer sidecar:
	// - Read-only rootfs, drop ALL capabilities, non-root, RuntimeDefault seccomp
	// - ZERO Git credentials, ZERO LLM provider API keys
	// - Forwards observations strictly to in-cluster OpenCube Agent
	sidecarCtr := PodContainer{
		Name:  SidecarContainerName,
		Image: inj.cfg.SidecarImage,
		Args: []string{
			"--mode=local-observer",
			"--agent-endpoint=" + inj.cfg.AgentForwardURL,
			"--cluster-id=" + cleanClusterID,
			"--namespace=" + ns,
			"--workload=" + workloadName,
			fmt.Sprintf("--metrics-port=%d", metricsPort),
			fmt.Sprintf("--log-tail-lines=%d", logTailLines),
		},
		Env: []map[string]any{
			{
				"name": "OPENCUBE_POD_NAME",
				"valueFrom": map[string]any{
					"fieldRef": map[string]any{"fieldPath": "metadata.name"},
				},
			},
			{
				"name": "OPENCUBE_POD_NAMESPACE",
				"valueFrom": map[string]any{
					"fieldRef": map[string]any{"fieldPath": "metadata.namespace"},
				},
			},
		},
		Resources: map[string]any{
			"requests": map[string]string{"cpu": "25m", "memory": "32Mi"},
			"limits":   map[string]string{"cpu": "100m", "memory": "64Mi"},
		},
		SecurityContext: map[string]any{
			"allowPrivilegeEscalation": false,
			"readOnlyRootFilesystem":   true,
			"runAsNonRoot":             true,
			"seccompProfile": map[string]string{
				"type": "RuntimeDefault",
			},
			"capabilities": map[string]any{
				"drop": []string{"ALL"},
			},
		},
		VolumeMounts: []map[string]any{
			{
				"name":      SidecarTmpVolumeName,
				"mountPath": "/tmp",
			},
		},
	}

	var ops []JSONPatchOp

	// Only patch /spec/serviceAccountName when an explicit, DNS-1123-validated non-privileged
	// SidecarBinding.ServiceAccount is configured. Never invent a nonexistent <workload>-sidecar-sa.
	if scopedSA != "" {
		if privilegedControlPlaneSAs[scopedSA] {
			return MutationDecision{
				Mutated: false,
				Reason:  fmt.Sprintf("SidecarBinding requests privileged serviceAccountName %q; sidecar injection refused", scopedSA),
			}
		}
		if err := domain.ValidateDNS1123Subdomain(scopedSA); err != nil {
			return MutationDecision{
				Mutated: false,
				Reason:  fmt.Sprintf("SidecarBinding service_account %q is invalid: %v; sidecar injection refused", scopedSA, err),
			}
		}
		if existingSA != scopedSA {
			ops = append(ops, JSONPatchOp{
				Op:    "add",
				Path:  "/spec/serviceAccountName",
				Value: scopedSA,
			})
		}
	}

	if len(pod.Spec.Containers) == 0 {
		ops = append(ops, JSONPatchOp{
			Op:    "add",
			Path:  "/spec/containers",
			Value: []PodContainer{sidecarCtr},
		})
	} else {
		ops = append(ops, JSONPatchOp{
			Op:    "add",
			Path:  "/spec/containers/-",
			Value: sidecarCtr,
		})
	}

	if !hasVolume(pod.Spec.Volumes, SidecarTmpVolumeName) {
		tmpVol := map[string]any{
			"name":     SidecarTmpVolumeName,
			"emptyDir": map[string]any{"sizeLimit": "16Mi"},
		}
		if len(pod.Spec.Volumes) == 0 {
			ops = append(ops, JSONPatchOp{
				Op:    "add",
				Path:  "/spec/volumes",
				Value: []map[string]any{tmpVol},
			})
		} else {
			ops = append(ops, JSONPatchOp{
				Op:    "add",
				Path:  "/spec/volumes/-",
				Value: tmpVol,
			})
		}
	}

	if pod.Metadata.Annotations == nil {
		ops = append(ops, JSONPatchOp{
			Op:    "add",
			Path:  "/metadata/annotations",
			Value: map[string]string{AnnotationInjectedStatus: "true"},
		})
	} else {
		ops = append(ops, JSONPatchOp{
			Op:    "add",
			Path:  "/metadata/annotations/opencube.io~1sidecar-injected",
			Value: "true",
		})
	}

	return MutationDecision{
		Mutated:   true,
		Reason:    optReason,
		PatchOps:  ops,
		Container: &sidecarCtr,
	}
}

// MutateAdmissionReview processes a Kubernetes admission.k8s.io/v1 AdmissionReview request.
func (inj *Injector) MutateAdmissionReview(clusterID string, review AdmissionReviewRequest, bindings []domain.SidecarBinding) (*AdmissionReviewResponse, error) {
	apiVer := review.APIVersion
	if apiVer == "" {
		apiVer = "admission.k8s.io/v1"
	}
	if review.Request == nil || len(review.Request.Object) == 0 {
		return nil, fmt.Errorf("admission review request object is required")
	}

	var pod PodObject
	if err := json.Unmarshal(review.Request.Object, &pod); err != nil {
		return nil, fmt.Errorf("decode pod from admission request: %w", err)
	}
	if pod.Metadata.Namespace == "" && review.Request.Namespace != "" {
		pod.Metadata.Namespace = review.Request.Namespace
	}

	dec := inj.EvaluatePod(clusterID, pod, bindings)
	resp := &AdmissionReviewResponse{
		APIVersion: apiVer,
		Kind:       "AdmissionReview",
		Response: AdmissionResponse{
			UID:     review.Request.UID,
			Allowed: true,
			Status: &AdmissionMessage{
				Code:    200,
				Message: dec.Reason,
			},
		},
	}
	if dec.Mutated && len(dec.PatchOps) > 0 {
		rawPatch, err := json.Marshal(dec.PatchOps)
		if err != nil {
			return nil, fmt.Errorf("marshal json patch: %w", err)
		}
		resp.Response.PatchType = "JSONPatch"
		resp.Response.Patch = base64.StdEncoding.EncodeToString(rawPatch)
	}
	return resp, nil
}

// RenderSidecarInjectCRD renders a structured Kubernetes SidecarInject (sidecarinjects.opencube.io) manifest
// strictly using yaml.Encoder/Marshal to prevent YAML injection.
func RenderSidecarInjectCRD(sb *domain.SidecarBinding) (string, error) {
	if sb == nil {
		return "", fmt.Errorf("sidecar binding is nil")
	}
	if err := sb.Validate(); err != nil {
		return "", err
	}
	spec := map[string]any{
		"cluster_id":     sb.ClusterID,
		"workload_kind":  sb.WorkloadKind,
		"workload_name":  sb.WorkloadName,
		"enabled":        sb.Enabled,
		"metrics_port":   sb.MetricsPort,
		"log_tail_lines": sb.LogTailLines,
		"forward_to":     DefaultAgentForwardURL,
	}
	if strings.TrimSpace(sb.ServiceAccount) != "" {
		spec["service_account"] = strings.TrimSpace(sb.ServiceAccount)
	}
	doc := map[string]any{
		"apiVersion": "opencube.io/v1alpha1",
		"kind":       "SidecarInject",
		"metadata": map[string]any{
			"name":      fmt.Sprintf("%s-observer", sb.WorkloadName),
			"namespace": sb.Namespace,
			"labels": map[string]string{
				"opencube.io/cluster-id": sb.ClusterID,
				"opencube.io/workload":   sb.WorkloadName,
			},
		},
		"spec": spec,
	}
	var buf strings.Builder
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(doc); err != nil {
		return "", err
	}
	_ = enc.Close()
	return buf.String(), nil
}

func hasVolume(volumes []map[string]any, target string) bool {
	for _, v := range volumes {
		if name, ok := v["name"].(string); ok && name == target {
			return true
		}
	}
	return false
}

func isLowerAlnum(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
			return false
		}
	}
	return true
}

func isReplicaSetHash(s string) bool {
	return len(s) >= 8 && len(s) <= 10 && isLowerAlnum(s)
}

func isPodHashSuffix(s string) bool {
	return len(s) == 5 && isLowerAlnum(s)
}

func inferDeploymentFromPodName(pod string) string {
	parts := strings.Split(pod, "-")
	if len(parts) >= 3 && isPodHashSuffix(parts[len(parts)-1]) && isReplicaSetHash(parts[len(parts)-2]) {
		return strings.Join(parts[:len(parts)-2], "-")
	}
	return pod
}

func inferWorkloadName(pod PodObject) string {
	if v := strings.TrimSpace(pod.Metadata.Labels["app.kubernetes.io/name"]); v != "" {
		return v
	}
	if v := strings.TrimSpace(pod.Metadata.Labels["app"]); v != "" {
		return v
	}
	for _, ref := range pod.Metadata.OwnerReferences {
		if strings.EqualFold(ref.Kind, "ReplicaSet") && ref.Name != "" {
			if idx := strings.LastIndex(ref.Name, "-"); idx > 0 && isReplicaSetHash(ref.Name[idx+1:]) {
				return ref.Name[:idx]
			}
			return ref.Name
		}
		if (strings.EqualFold(ref.Kind, "StatefulSet") || strings.EqualFold(ref.Kind, "DaemonSet") || strings.EqualFold(ref.Kind, "Deployment")) && ref.Name != "" {
			return ref.Name
		}
	}
	if pod.Metadata.GenerateName != "" {
		trimmed := strings.TrimRight(pod.Metadata.GenerateName, "-")
		if idx := strings.LastIndex(trimmed, "-"); idx > 0 && isReplicaSetHash(trimmed[idx+1:]) {
			return trimmed[:idx]
		}
		return trimmed
	}
	if pod.Metadata.Name != "" {
		return inferDeploymentFromPodName(pod.Metadata.Name)
	}
	return ""
}

func ownerMatchesWorkloadKind(pod PodObject, bindingKind string) bool {
	if bindingKind == "" || len(pod.Metadata.OwnerReferences) == 0 {
		return true
	}
	for _, ref := range pod.Metadata.OwnerReferences {
		switch bindingKind {
		case "Deployment":
			if strings.EqualFold(ref.Kind, "ReplicaSet") || strings.EqualFold(ref.Kind, "Deployment") {
				return true
			}
		case "StatefulSet":
			if strings.EqualFold(ref.Kind, "StatefulSet") {
				return true
			}
		case "DaemonSet":
			if strings.EqualFold(ref.Kind, "DaemonSet") {
				return true
			}
		case "Pod":
			if strings.EqualFold(ref.Kind, "Pod") {
				return true
			}
		default:
			if strings.EqualFold(ref.Kind, bindingKind) {
				return true
			}
		}
	}
	return false
}

func matchesBindingWorkload(pod PodObject, inferredWorkload string, b domain.SidecarBinding) bool {
	if !ownerMatchesWorkloadKind(pod, b.WorkloadKind) {
		return false
	}
	if inferredWorkload != "" && inferredWorkload == b.WorkloadName {
		return true
	}
	if pod.Metadata.Name != "" && pod.Metadata.Name == b.WorkloadName {
		return true
	}
	return false
}
