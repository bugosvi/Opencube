package rules

import (
	"fmt"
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
	ns := sig.Namespace
	if ns == "" {
		ns = "default"
	}
	kind := sig.Kind
	if kind == "" {
		kind = "Deployment"
	}
	name := sig.ResourceName
	if name == "" {
		return nil, false
	}
	container := sig.ContainerName
	if container == "" {
		container = name
	}

	targetPath := path.Join(manifestRoot, ns, fmt.Sprintf("%s.yaml", strings.ToLower(name)))
	var existing string
	var exists bool
	if readManifest != nil {
		existing, exists = readManifest(targetPath)
	}
	if !exists || strings.TrimSpace(existing) == "" {
		existing = baselineDeploymentYAML(ns, name, container)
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

func baselineDeploymentYAML(ns, name, container string) string {
	return fmt.Sprintf(`apiVersion: apps/v1
kind: Deployment
metadata:
  name: %s
  namespace: %s
  labels:
    app.kubernetes.io/name: %s
spec:
  replicas: 2
  selector:
    matchLabels:
      app.kubernetes.io/name: %s
  template:
    metadata:
      labels:
        app.kubernetes.io/name: %s
    spec:
      containers:
        - name: %s
          image: ghcr.io/acme/%s:v1.4.2
          annotations:
            opencube.io/previous-stable-image: ghcr.io/acme/%s:v1.4.1
          resources:
            requests:
              cpu: 250m
              memory: 256Mi
            limits:
              cpu: 500m
              memory: 512Mi
          livenessProbe:
            httpGet:
              path: /healthz
              port: 8080
            initialDelaySeconds: 15
            periodSeconds: 10
`, name, ns, name, name, name, container, name, name)
}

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

	oldLim, _ := limits["memory"].(string)
	if oldLim == "" {
		oldLim = "512Mi"
	}
	newLimMi := minInt(parseMi(oldLim)*2, 4096)
	newReqMi := maxInt(newLimMi/2, 256)
	newLim := fmt.Sprintf("%dMi", newLimMi)
	limits["memory"] = newLim
	requests["memory"] = fmt.Sprintf("%dMi", newReqMi)

	out, err := marshalYAML(doc)
	return out, oldLim, newLim, err
}

var semverSuffixRe = regexp.MustCompile(`^(.*:v?\d+\.\d+\.)(\d+)$`)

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
	if ann, ok := target["annotations"].(map[string]any); ok {
		if prev, ok := ann["opencube.io/previous-stable-image"].(string); ok && prev != "" && prev != oldImg {
			newImg = prev
		}
	}
	if newImg == "" {
		if m := semverSuffixRe.FindStringSubmatch(oldImg); len(m) == 3 {
			patch, _ := strconv.Atoi(m[2])
			if patch > 0 {
				newImg = fmt.Sprintf("%s%d", m[1], patch-1)
			}
		}
	}
	if newImg == "" {
		parts := strings.Split(oldImg, ":")
		newImg = parts[0] + ":stable"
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
		lp = map[string]any{}
		target["livenessProbe"] = lp
	}
	oldDelay := 15
	if v, ok := lp["initialDelaySeconds"].(int); ok {
		oldDelay = v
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

func parseMi(s string) int {
	s = strings.TrimSpace(s)
	if strings.HasSuffix(s, "Gi") {
		n, err := strconv.Atoi(strings.TrimSuffix(s, "Gi"))
		if err == nil && n > 0 {
			return n * 1024
		}
	}
	if strings.HasSuffix(s, "Mi") {
		n, err := strconv.Atoi(strings.TrimSuffix(s, "Mi"))
		if err == nil && n > 0 {
			return n
		}
	}
	return 512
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
