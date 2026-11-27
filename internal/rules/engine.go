package rules

import (
	"fmt"
	"math"
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/bugosvi/Opencube/internal/domain"
	"gopkg.in/yaml.v3"
)

// ManifestReader optionally loads the current workload manifest from the bound Git repository.
type ManifestReader func(relPath string) (string, bool)

type RemediationPlan struct {
	RuleID           string
	Action           string
	Title            string
	Rationale        string
	ReplicaDelta     int
	FilePath         string
	OriginalManifest string
	ProposedManifest string
	UnifiedDiff      string
}

type Engine struct{}

func NewEngine() *Engine {
	return &Engine{}
}

// Evaluate matches a normalized Signal against deterministic V1 remediation rules and builds a Git manifest proposal.
func (e *Engine) Evaluate(sig domain.Signal, manifestRoot string, readManifest ManifestReader) (*RemediationPlan, bool) {
	if strings.TrimSpace(manifestRoot) == "" {
		manifestRoot = "workloads"
	}
	if err := domain.ValidateRelativePath(manifestRoot); err != nil {
		return nil, false
	}
	ns := sig.Namespace
	if ns == "" {
		ns = "default"
	}
	if err := domain.ValidateDNS1123Label(ns); err != nil {
		return nil, false
	}
	kind := sig.Kind
	if kind == "" {
		kind = "Deployment"
	}
	name := sig.ResourceName
	if err := domain.ValidateDNS1123Subdomain(name); err != nil {
		return nil, false
	}
	container := sig.ContainerName
	if container == "" {
		container = name
	}

	targetPath := path.Join(manifestRoot, ns, fmt.Sprintf("%s.yaml", strings.ToLower(name)))
	if err := domain.ValidateRelativePath(targetPath); err != nil {
		return nil, false
	}
	var existing string
	var exists bool
	if readManifest != nil {
		existing, exists = readManifest(targetPath)
	}
	if !exists || strings.TrimSpace(existing) == "" {
		var err error
		existing, err = baselineDeploymentYAML(ns, name, container)
		if err != nil {
			return nil, false
		}
	}

	switch sig.Type {
	case "OOMKilled", "HighMemorySaturation":
		proposed, oldMem, newMem, err := bumpContainerMemory(existing, container)
		if err != nil {
			return nil, false
		}
		diff := buildUnifiedDiff(targetPath, existing, proposed)
		return &RemediationPlan{
			RuleID:           "rule-oom-memory-rightsize",
			Action:           "rightsize-memory",
			Title:            fmt.Sprintf("Rightsize memory limit for %s/%s (%s → %s)", ns, name, oldMem, newMem),
			Rationale:        fmt.Sprintf("Deterministic rule matched %s on %s/%s (%s). Proposing declarative memory bump from %s to %s via GitOps PR instead of live cluster mutation.", sig.Type, kind, name, sig.Message, oldMem, newMem),
			ReplicaDelta:     0,
			FilePath:         targetPath,
			OriginalManifest: existing,
			ProposedManifest: proposed,
			UnifiedDiff:      diff,
		}, true

	case "CrashLoopBackOff", "ImagePullBackOff":
		proposed, oldImg, newImg, err := rollbackContainerImage(existing, container)
		if err != nil {
			return nil, false
		}
		diff := buildUnifiedDiff(targetPath, existing, proposed)
		return &RemediationPlan{
			RuleID:           "rule-crashloop-image-rollback",
			Action:           "rollback-image",
			Title:            fmt.Sprintf("Rollback %s/%s image (%s → %s)", ns, name, oldImg, newImg),
			Rationale:        fmt.Sprintf("Deterministic rule matched %s on %s/%s (%s). Proposing declarative image pin rollback to last stable tag (%s) in Git.", sig.Type, kind, name, sig.Message, newImg),
			ReplicaDelta:     0,
			FilePath:         targetPath,
			OriginalManifest: existing,
			ProposedManifest: proposed,
			UnifiedDiff:      diff,
		}, true

	case "HighSaturation":
		delta := 2
		proposed, oldRep, newRep, err := scaleReplicas(existing, delta)
		if err != nil {
			return nil, false
		}
		diff := buildUnifiedDiff(targetPath, existing, proposed)
		return &RemediationPlan{
			RuleID:           "rule-saturation-scale-out",
			Action:           "scale-replicas",
			Title:            fmt.Sprintf("Scale %s/%s replicas (%d → %d)", ns, name, oldRep, newRep),
			Rationale:        fmt.Sprintf("Deterministic rule matched %s on %s/%s (%s). Proposing horizontal replica increase (+%d) in Git manifest.", sig.Type, kind, name, sig.Message, delta),
			ReplicaDelta:     delta,
			FilePath:         targetPath,
			OriginalManifest: existing,
			ProposedManifest: proposed,
			UnifiedDiff:      diff,
		}, true

	case "ProbeUnhealthy":
		proposed, oldDelay, newDelay, err := tuneProbeInitialDelay(existing, container)
		if err != nil {
			return nil, false
		}
		diff := buildUnifiedDiff(targetPath, existing, proposed)
		return &RemediationPlan{
			RuleID:           "rule-probe-initial-delay-tune",
			Action:           "tune-probe",
			Title:            fmt.Sprintf("Increase livenessProbe initialDelaySeconds for %s/%s (%ds → %ds)", ns, name, oldDelay, newDelay),
			Rationale:        fmt.Sprintf("Deterministic rule matched %s on %s/%s (%s). Proposing declarative probe delay adjustment in Git.", sig.Type, kind, name, sig.Message),
			ReplicaDelta:     0,
			FilePath:         targetPath,
			OriginalManifest: existing,
			ProposedManifest: proposed,
			UnifiedDiff:      diff,
		}, true
	default:
		return nil, false
	}
}

func baselineDeploymentYAML(ns, name, container string) (string, error) {
	doc := map[string]any{
		"apiVersion": "apps/v1",
		"kind":       "Deployment",
		"metadata": map[string]any{
			"name":      name,
			"namespace": ns,
			"labels": map[string]any{
				"app.kubernetes.io/name": name,
			},
		},
		"spec": map[string]any{
			"replicas": 2,
			"selector": map[string]any{
				"matchLabels": map[string]any{
					"app.kubernetes.io/name": name,
				},
			},
			"template": map[string]any{
				"metadata": map[string]any{
					"labels": map[string]any{
						"app.kubernetes.io/name": name,
					},
					"annotations": map[string]any{
						"opencube.io/previous-stable-image": fmt.Sprintf("ghcr.io/acme/%s:v1.4.1", name),
					},
				},
				"spec": map[string]any{
					"containers": []any{
						map[string]any{
							"name":  container,
							"image": fmt.Sprintf("ghcr.io/acme/%s:v1.4.2", name),
							"resources": map[string]any{
								"requests": map[string]any{
									"cpu":    "250m",
									"memory": "256Mi",
								},
								"limits": map[string]any{
									"cpu":    "500m",
									"memory": "512Mi",
								},
							},
							"livenessProbe": map[string]any{
								"httpGet": map[string]any{
									"path": "/healthz",
									"port": 8080,
								},
								"initialDelaySeconds": 15,
								"periodSeconds":       10,
							},
						},
					},
				},
			},
		},
	}
	return marshalYAML(doc)
}

const maxMemoryBumpMi = 4096

func bumpContainerMemory(rawYAML, containerName string) (string, string, string, error) {
	var doc map[string]any
	if err := yaml.Unmarshal([]byte(rawYAML), &doc); err != nil {
		return "", "", "", err
	}
	containers := extractContainers(doc)
	if len(containers) == 0 {
		return "", "", "", fmt.Errorf("no containers in manifest")
	}
	target := selectContainer(containers, containerName)
	res, _ := target["resources"].(map[string]any)
	if res == nil {
		res = map[string]any{}
		target["resources"] = res
	}
	limits, _ := res["limits"].(map[string]any)
	if limits == nil {
		limits = map[string]any{}
		res["limits"] = limits
	}
	requests, _ := res["requests"].(map[string]any)
	if requests == nil {
		requests = map[string]any{}
		res["requests"] = requests
	}

	oldLim := quantityString(limits["memory"])
	var curMi int
	if oldLim == "" {
		oldLim = "512Mi"
		curMi = 512
	} else {
		var err error
		curMi, err = parseMemoryMi(oldLim)
		if err != nil {
			return "", "", "", fmt.Errorf("cannot parse existing memory limit %q: %w", oldLim, err)
		}
	}

	// Never downgrade or emit a no-op commit when already at or above the cap.
	if curMi >= maxMemoryBumpMi {
		return "", "", "", fmt.Errorf("memory limit %s (%dMi) is already at or above cap (%dMi)", oldLim, curMi, maxMemoryBumpMi)
	}
	newLimMi := minInt(curMi*2, maxMemoryBumpMi)
	if newLimMi <= curMi {
		return "", "", "", fmt.Errorf("cannot bump memory limit from %dMi", curMi)
	}

	newReqMi := maxInt(newLimMi/2, 256)
	if oldReq := quantityString(requests["memory"]); oldReq != "" {
		if existingReqMi, err := parseMemoryMi(oldReq); err == nil && existingReqMi > newReqMi {
			newReqMi = minInt(existingReqMi, newLimMi)
		}
	}

	newLim := fmt.Sprintf("%dMi", newLimMi)
	limits["memory"] = newLim
	requests["memory"] = fmt.Sprintf("%dMi", newReqMi)

	out, err := marshalYAML(doc)
	if err != nil {
		return "", "", "", err
	}
	return out, oldLim, newLim, nil
}

var semverTagRe = regexp.MustCompile(`^(v?\d+\.\d+\.)(\d+)$`)

// splitImageRef parses container image references preserving registry ports (e.g. registry:5000/app:v1)
// and optional @sha256:... digests.
func splitImageRef(img string) (repo, tag, digest string) {
	s := strings.TrimSpace(img)
	if at := strings.Index(s, "@"); at != -1 {
		digest = s[at+1:]
		s = s[:at]
	}
	lastSlash := strings.LastIndex(s, "/")
	lastColon := strings.LastIndex(s, ":")
	if lastColon > lastSlash {
		repo = s[:lastColon]
		tag = s[lastColon+1:]
	} else {
		repo = s
	}
	return repo, tag, digest
}

func extractPodTemplateAnnotations(doc map[string]any) map[string]any {
	spec, _ := doc["spec"].(map[string]any)
	if spec == nil {
		return nil
	}
	tmpl, _ := spec["template"].(map[string]any)
	if tmpl == nil {
		return nil
	}
	meta, _ := tmpl["metadata"].(map[string]any)
	if meta == nil {
		return nil
	}
	ann, _ := meta["annotations"].(map[string]any)
	return ann
}

func rollbackContainerImage(rawYAML, containerName string) (string, string, string, error) {
	var doc map[string]any
	if err := yaml.Unmarshal([]byte(rawYAML), &doc); err != nil {
		return "", "", "", err
	}
	containers := extractContainers(doc)
	if len(containers) == 0 {
		return "", "", "", fmt.Errorf("no containers in manifest")
	}
	target := selectContainer(containers, containerName)
	oldImg, _ := target["image"].(string)
	if oldImg == "" {
		oldImg = fmt.Sprintf("ghcr.io/acme/%s:v1.4.2", containerName)
	}

	newImg := ""
	if ann := extractPodTemplateAnnotations(doc); ann != nil {
		if prev, ok := ann["opencube.io/previous-stable-image"].(string); ok && strings.TrimSpace(prev) != "" && prev != oldImg {
			newImg = strings.TrimSpace(prev)
		}
	}
	if newImg == "" {
		if meta, ok := doc["metadata"].(map[string]any); ok {
			if ann, ok := meta["annotations"].(map[string]any); ok {
				if prev, ok := ann["opencube.io/previous-stable-image"].(string); ok && strings.TrimSpace(prev) != "" && prev != oldImg {
					newImg = strings.TrimSpace(prev)
				}
			}
		}
	}
	if newImg == "" {
		repo, tag, _ := splitImageRef(oldImg)
		if repo == "" {
			return "", "", "", fmt.Errorf("invalid container image %q", oldImg)
		}
		if m := semverTagRe.FindStringSubmatch(tag); len(m) == 3 {
			patch, err := strconv.Atoi(m[2])
			if err == nil && patch > 0 {
				newImg = fmt.Sprintf("%s:%s%d", repo, m[1], patch-1)
			}
		}
		if newImg == "" {
			newImg = repo + ":stable"
		}
	}
	if newImg == oldImg {
		return "", "", "", fmt.Errorf("no distinct rollback image available for %q", oldImg)
	}
	target["image"] = newImg
	out, err := marshalYAML(doc)
	return out, oldImg, newImg, err
}

func scaleReplicas(rawYAML string, delta int) (string, int, int, error) {
	var doc map[string]any
	if err := yaml.Unmarshal([]byte(rawYAML), &doc); err != nil {
		return "", 0, 0, err
	}
	spec, _ := doc["spec"].(map[string]any)
	if spec == nil {
		spec = map[string]any{}
		doc["spec"] = spec
	}
	oldRep := 2
	switch v := spec["replicas"].(type) {
	case int:
		oldRep = v
	case int64:
		oldRep = int(v)
	case float64:
		oldRep = int(v)
	}
	newRep := oldRep + delta
	spec["replicas"] = newRep
	out, err := marshalYAML(doc)
	return out, oldRep, newRep, err
}

func tuneProbeInitialDelay(rawYAML, containerName string) (string, int, int, error) {
	var doc map[string]any
	if err := yaml.Unmarshal([]byte(rawYAML), &doc); err != nil {
		return "", 0, 0, err
	}
	containers := extractContainers(doc)
	if len(containers) == 0 {
		return "", 0, 0, fmt.Errorf("no containers in manifest")
	}
	target := selectContainer(containers, containerName)
	lp, _ := target["livenessProbe"].(map[string]any)
	if lp == nil {
		return "", 0, 0, fmt.Errorf("container %q has no livenessProbe configured", containerName)
	}
	hasHandler := false
	for _, key := range []string{"httpGet", "exec", "tcpSocket", "grpc"} {
		if v, ok := lp[key]; ok && v != nil {
			hasHandler = true
			break
		}
	}
	if !hasHandler {
		return "", 0, 0, fmt.Errorf("livenessProbe on container %q has no valid handler (httpGet/exec/tcpSocket/grpc)", containerName)
	}
	oldDelay := 0
	switch v := lp["initialDelaySeconds"].(type) {
	case int:
		oldDelay = v
	case int64:
		oldDelay = int(v)
	case float64:
		oldDelay = int(v)
	}
	newDelay := oldDelay + 20
	lp["initialDelaySeconds"] = newDelay
	out, err := marshalYAML(doc)
	return out, oldDelay, newDelay, err
}

func extractContainers(doc map[string]any) []map[string]any {
	spec, _ := doc["spec"].(map[string]any)
	if spec == nil {
		return nil
	}
	tmpl, _ := spec["template"].(map[string]any)
	if tmpl == nil {
		return nil
	}
	podSpec, _ := tmpl["spec"].(map[string]any)
	if podSpec == nil {
		return nil
	}
	rawList, _ := podSpec["containers"].([]any)
	var out []map[string]any
	for _, item := range rawList {
		if m, ok := item.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
}

func selectContainer(containers []map[string]any, name string) map[string]any {
	for _, c := range containers {
		if n, _ := c["name"].(string); n == name {
			return c
		}
	}
	return containers[0]
}

var memQuantityRe = regexp.MustCompile(`^([0-9]+(?:\.[0-9]+)?)(Ki|Mi|Gi|Ti|Pi|Ei|k|K|M|G|T|P|E|m)?$`)

func quantityString(v any) string {
	switch t := v.(type) {
	case string:
		return strings.TrimSpace(t)
	case int:
		return strconv.Itoa(t)
	case int64:
		return strconv.FormatInt(t, 10)
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	default:
		return ""
	}
}

// parseMemoryMi parses Kubernetes memory quantities (Ki, Mi, Gi, Ti, Pi, Ei, k/K, M, G, T, P, E, plain bytes, fractional)
// and returns the rounded-up value in MiB.
func parseMemoryMi(s string) (int, error) {
	s = strings.TrimSpace(s)
	m := memQuantityRe.FindStringSubmatch(s)
	if len(m) != 3 {
		return 0, fmt.Errorf("invalid memory quantity %q", s)
	}
	val, err := strconv.ParseFloat(m[1], 64)
	if err != nil || val <= 0 || math.IsNaN(val) || math.IsInf(val, 0) {
		return 0, fmt.Errorf("invalid memory quantity value %q", s)
	}
	var bytes float64
	switch m[2] {
	case "":
		bytes = val
	case "m":
		bytes = val * 1e-3
	case "Ki":
		bytes = val * 1024
	case "Mi":
		bytes = val * 1024 * 1024
	case "Gi":
		bytes = val * 1024 * 1024 * 1024
	case "Ti":
		bytes = val * 1024 * 1024 * 1024 * 1024
	case "Pi":
		bytes = val * 1024 * 1024 * 1024 * 1024 * 1024
	case "Ei":
		bytes = val * 1024 * 1024 * 1024 * 1024 * 1024 * 1024
	case "k", "K":
		bytes = val * 1e3
	case "M":
		bytes = val * 1e6
	case "G":
		bytes = val * 1e9
	case "T":
		bytes = val * 1e12
	case "P":
		bytes = val * 1e15
	case "E":
		bytes = val * 1e18
	default:
		return 0, fmt.Errorf("unsupported memory unit %q", m[2])
	}
	mi := int(math.Ceil(bytes / (1024.0 * 1024.0)))
	if mi <= 0 {
		mi = 1
	}
	return mi, nil
}

func marshalYAML(doc map[string]any) (string, error) {
	var sb strings.Builder
	enc := yaml.NewEncoder(&sb)
	enc.SetIndent(2)
	if err := enc.Encode(doc); err != nil {
		return "", err
	}
	_ = enc.Close()
	return sb.String(), nil
}

// buildUnifiedDiff renders a clean git-style unified diff for review in UI, CLI, and PR descriptions.
func buildUnifiedDiff(filePath, before, after string) string {
	// Normalize before through YAML roundtrip when valid so formatting noise doesn't obscure the semantic change.
	var normDoc map[string]any
	if err := yaml.Unmarshal([]byte(before), &normDoc); err == nil {
		if normStr, err2 := marshalYAML(normDoc); err2 == nil {
			before = normStr
		}
	}
	aLines := strings.Split(strings.TrimRight(before, "\n"), "\n")
	bLines := strings.Split(strings.TrimRight(after, "\n"), "\n")

	// LCS table for crisp minimal unified diff
	m, n := len(aLines), len(bLines)
	dp := make([][]int, m+1)
	for i := range dp {
		dp[i] = make([]int, n+1)
	}
	for i := m - 1; i >= 0; i-- {
		for j := n - 1; j >= 0; j-- {
			if aLines[i] == bLines[j] {
				dp[i][j] = dp[i+1][j+1] + 1
			} else if dp[i+1][j] >= dp[i][j+1] {
				dp[i][j] = dp[i+1][j]
			} else {
				dp[i][j] = dp[i][j+1]
			}
		}
	}

	var sb strings.Builder
	fmt.Fprintf(&sb, "--- a/%s\n+++ b/%s\n@@ -1,%d +1,%d @@\n", filePath, filePath, m, n)
	i, j := 0, 0
	for i < m || j < n {
		if i < m && j < n && aLines[i] == bLines[j] {
			sb.WriteString(" " + aLines[i] + "\n")
			i++
			j++
		} else if i < m && (j == n || dp[i+1][j] >= dp[i][j+1]) {
			sb.WriteString("-" + aLines[i] + "\n")
			i++
		} else {
			sb.WriteString("+" + bLines[j] + "\n")
			j++
		}
	}
	return sb.String()
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
