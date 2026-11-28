package gitbridge

import (
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/bugosvi/Opencube/internal/domain"
	"gopkg.in/yaml.v3"
)

type WorkloadLayoutType string

const (
	LayoutPlainManifest WorkloadLayoutType = "plain-manifest"
	LayoutHelmValues    WorkloadLayoutType = "helm-values"
	LayoutKustomize     WorkloadLayoutType = "kustomize"
)

const (
	maxValidatedReplicas   = 1000
	defaultMaxMemoryCapMi  = 4096
	maxAllowedMemoryCapMi  = 16384
)

type WorkloadLayout struct {
	Type         WorkloadLayoutType `json:"type"`
	RelativePath string             `json:"relative_path"`
	ExistingYAML string             `json:"-"`
}

type PatchMutation struct {
	Action            string
	ResourceKind      string
	ResourceName      string
	Namespace         string
	ContainerName     string
	MemoryBumpPercent int // e.g. 50 -> +50%, 100 -> 2x (default 100 for compatibility)
	MaxMemoryMi       int // default 4096
	ReplicaDelta      int // default 2 when 0 for scale-replicas
	MaxReplicaCap     int // optional upper bound
	TargetImageTag    string
	ProbeDelaySeconds int // delta seconds to add (default 20)
	EnvKey            string
	EnvValue          string
	AnnotationKey     string
	AnnotationValue   string
}

// InferLayoutFromPath determines the expected manifest layout from a repository-relative file path.
func InferLayoutFromPath(filePath string) WorkloadLayoutType {
	base := strings.ToLower(path.Base(strings.TrimSpace(filePath)))
	switch {
	case base == "kustomization.yaml" || base == "kustomization.yml":
		return LayoutKustomize
	case base == "values.yaml" || base == "values.yml" ||
		(strings.HasPrefix(base, "values-") && (strings.HasSuffix(base, ".yaml") || strings.HasSuffix(base, ".yml"))):
		return LayoutHelmValues
	default:
		return LayoutPlainManifest
	}
}

// DetectWorkloadLayout inspects a local repository directory for Helm, Kustomize, or plain K8s manifest layout.
func DetectWorkloadLayout(repoDir, manifestRoot, namespace, resourceName string) WorkloadLayout {
	read := func(relPath string) (string, bool) {
		if strings.TrimSpace(repoDir) == "" {
			return "", false
		}
		if err := domain.ValidateRelativePath(relPath); err != nil {
			return "", false
		}
		full := filepath.Join(repoDir, filepath.FromSlash(relPath))
		raw, err := os.ReadFile(full)
		if err != nil {
			return "", false
		}
		return string(raw), true
	}
	return DetectWorkloadLayoutWithReader(manifestRoot, namespace, resourceName, "auto", read)
}

// DetectWorkloadLayoutWithReader auto-detects plain-manifest, helm-values, or kustomize layout
// using any ManifestReader (local Git, GitHub, GitLab, or in-memory test map).
func DetectWorkloadLayoutWithReader(manifestRoot, namespace, resourceName, preferredStrategy string, read func(relPath string) (string, bool)) WorkloadLayout {
	root := strings.TrimSpace(manifestRoot)
	if root == "" {
		root = "workloads"
	}
	ns := strings.TrimSpace(namespace)
	if ns == "" {
		ns = "default"
	}
	name := strings.ToLower(strings.TrimSpace(resourceName))
	fallback := WorkloadLayout{
		Type:         LayoutPlainManifest,
		RelativePath: path.Join(root, ns, fmt.Sprintf("%s.yaml", name)),
	}
	if err := domain.ValidateRelativePath(root); err != nil {
		return fallback
	}
	if err := domain.ValidateDNS1123Label(ns); err != nil {
		return fallback
	}
	if err := domain.ValidateDNS1123Subdomain(name); err != nil {
		return fallback
	}
	if read == nil {
		return fallback
	}

	tryHelm := func() (WorkloadLayout, bool) {
		helmCandidates := [][2]string{
			{path.Join(root, ns, name, "Chart.yaml"), path.Join(root, ns, name, "values.yaml")},
			{path.Join(root, ns, name, "Chart.yaml"), path.Join(root, ns, name, "values.yml")},
			{path.Join(root, "charts", name, "Chart.yaml"), path.Join(root, "charts", name, "values.yaml")},
			{path.Join(root, "charts", name, "Chart.yaml"), path.Join(root, "charts", name, "values.yml")},
			{path.Join(root, name, "Chart.yaml"), path.Join(root, name, "values.yaml")},
			{path.Join(root, ns, "Chart.yaml"), path.Join(root, ns, fmt.Sprintf("values-%s.yaml", name))},
			{path.Join(root, "Chart.yaml"), path.Join(root, "values.yaml")},
			{path.Join(root, "Chart.yaml"), path.Join(root, "values.yml")},
		}
		for _, pair := range helmCandidates {
			if chartContent, hasChart := read(pair[0]); hasChart && looksLikeHelmChartYAML(chartContent) {
				if valContent, hasVals := read(pair[1]); hasVals && !looksLikeK8sWorkloadYAML(valContent) {
					return WorkloadLayout{
						Type:         LayoutHelmValues,
						RelativePath: pair[1],
						ExistingYAML: valContent,
					}, true
				}
			}
		}
		return WorkloadLayout{}, false
	}

	tryKustomize := func() (WorkloadLayout, bool) {
		kustCandidates := []string{
			path.Join(root, ns, name, "kustomization.yaml"),
			path.Join(root, ns, name, "kustomization.yml"),
			path.Join(root, "overlays", ns, "kustomization.yaml"),
			path.Join(root, "overlays", ns, "kustomization.yml"),
			path.Join(root, ns, "kustomization.yaml"),
			path.Join(root, ns, "kustomization.yml"),
			path.Join(root, "kustomization.yaml"),
			path.Join(root, "kustomization.yml"),
		}
		for _, cand := range kustCandidates {
			if raw, ok := read(cand); ok && looksLikeKustomizationYAML(raw) {
				return WorkloadLayout{
					Type:         LayoutKustomize,
					RelativePath: cand,
					ExistingYAML: raw,
				}, true
			}
		}
		return WorkloadLayout{}, false
	}

	tryPlain := func() (WorkloadLayout, bool) {
		plainCandidates := []string{
			path.Join(root, ns, fmt.Sprintf("%s.yaml", name)),
			path.Join(root, ns, fmt.Sprintf("%s.yml", name)),
			path.Join(root, fmt.Sprintf("%s.yaml", name)),
			path.Join(root, fmt.Sprintf("%s.yml", name)),
		}
		for _, cand := range plainCandidates {
			if raw, ok := read(cand); ok && strings.TrimSpace(raw) != "" {
				return WorkloadLayout{
					Type:         LayoutPlainManifest,
					RelativePath: cand,
					ExistingYAML: raw,
				}, true
			}
		}
		return WorkloadLayout{}, false
	}

	switch strings.ToLower(strings.TrimSpace(preferredStrategy)) {
	case string(LayoutHelmValues):
		if l, ok := tryHelm(); ok {
			return l
		}
	case string(LayoutKustomize):
		if l, ok := tryKustomize(); ok {
			return l
		}
	case string(LayoutPlainManifest):
		if l, ok := tryPlain(); ok {
			return l
		}
		return fallback
	}

	// Auto-detection order:
	// 1. Workload-specific Helm chart (Chart.yaml + values.yaml)
	// 2. Kustomize overlay/workload kustomization.yaml
	// 3. Direct plain K8s manifest (<root>/<ns>/<name>.yaml)
	// 4. Default plain manifest fallback path
	if l, ok := tryHelm(); ok {
		return l
	}
	if l, ok := tryKustomize(); ok {
		return l
	}
	if l, ok := tryPlain(); ok {
		return l
	}
	return fallback
}

// PatchHelmValues applies a structured declarative remediation mutation to a Helm values.yaml document.
func PatchHelmValues(existingYAML string, mut PatchMutation) (string, string, int, error) {
	var doc map[string]any
	if strings.TrimSpace(existingYAML) == "" {
		doc = map[string]any{}
	} else if err := yaml.Unmarshal([]byte(existingYAML), &doc); err != nil {
		return "", "", 0, fmt.Errorf("parse helm values.yaml: %w", err)
	}
	if doc == nil {
		doc = map[string]any{}
	}

	// Support chart values scoped under a workload subkey if present (e.g. checkout-api: {resources: ...}).
	target := doc
	if sub, ok := doc[mut.ResourceName].(map[string]any); ok && sub != nil {
		target = sub
	}

	switch strings.ToLower(strings.TrimSpace(mut.Action)) {
	case "rightsize-memory":
		res := ensureMap(target, "resources")
		limits := ensureMap(res, "limits")
		requests := ensureMap(res, "requests")

		oldLim := quantityString(limits["memory"])
		curMi := 512
		if oldLim == "" {
			oldLim = "512Mi"
		} else {
			var err error
			curMi, err = ParseMemoryMi(oldLim)
			if err != nil {
				return "", "", 0, fmt.Errorf("parse helm memory limit %q: %w", oldLim, err)
			}
		}
		newLimMi, newReqMi, err := computeBumpedMemoryMi(curMi, quantityString(requests["memory"]), mut.MemoryBumpPercent, mut.MaxMemoryMi)
		if err != nil {
			return "", "", 0, err
		}
		newLim := fmt.Sprintf("%dMi", newLimMi)
		limits["memory"] = newLim
		requests["memory"] = fmt.Sprintf("%dMi", newReqMi)
		out, err := marshalStructuredYAML(doc)
		if err != nil {
			return "", "", 0, err
		}
		return out, fmt.Sprintf("Helm values memory %s → %s", oldLim, newLim), 0, nil

	case "scale-replicas":
		delta := mut.ReplicaDelta
		if delta == 0 {
			delta = 2
		}
		repKey := "replicaCount"
		if _, hasReplicas := target["replicas"]; hasReplicas {
			if _, hasReplicaCount := target["replicaCount"]; !hasReplicaCount {
				repKey = "replicas"
			}
		}
		oldRep := 2
		if v, ok := asInt(target[repKey]); ok && v > 0 {
			oldRep = v
		}
		newRep := oldRep + delta
		if newRep < 1 {
			return "", "", 0, fmt.Errorf("resulting replica count %d must be >= 1", newRep)
		}
		if mut.MaxReplicaCap > 0 && newRep > mut.MaxReplicaCap {
			newRep = mut.MaxReplicaCap
		}
		actualDelta := newRep - oldRep
		if actualDelta == 0 {
			return "", "", 0, fmt.Errorf("replica count already at target %d", oldRep)
		}
		target[repKey] = newRep
		out, err := marshalStructuredYAML(doc)
		if err != nil {
			return "", "", 0, err
		}
		return out, fmt.Sprintf("Helm %s %d → %d", repKey, oldRep, newRep), actualDelta, nil

	case "rollback-image":
		img := ensureMap(target, "image")
		oldTag := strings.TrimSpace(fmt.Sprint(img["tag"]))
		if img["tag"] == nil || oldTag == "" {
			oldTag = "v1.4.2"
		}
		newTag := strings.TrimSpace(mut.TargetImageTag)
		if newTag == "" {
			if prev, ok := img["previousTag"].(string); ok && strings.TrimSpace(prev) != "" && strings.TrimSpace(prev) != oldTag {
				newTag = strings.TrimSpace(prev)
			}
		}
		if newTag == "" {
			newTag = computeRollbackTag(oldTag)
		}
		if newTag == "" || newTag == oldTag {
			return "", "", 0, fmt.Errorf("no distinct rollback image tag available for %q", oldTag)
		}
		img["tag"] = newTag
		out, err := marshalStructuredYAML(doc)
		if err != nil {
			return "", "", 0, err
		}
		return out, fmt.Sprintf("Helm image.tag %s → %s", oldTag, newTag), 0, nil

	case "tune-probe":
		probeKey := "livenessProbe"
		if _, hasLive := target["livenessProbe"]; !hasLive {
			if _, hasStart := target["startupProbe"]; hasStart {
				probeKey = "startupProbe"
			}
		}
		probe := ensureMap(target, probeKey)
		oldDelay := 15
		if v, ok := asInt(probe["initialDelaySeconds"]); ok && v >= 0 {
			oldDelay = v
		}
		bump := mut.ProbeDelaySeconds
		if bump <= 0 {
			bump = 20
		}
		newDelay := oldDelay + bump
		probe["initialDelaySeconds"] = newDelay
		out, err := marshalStructuredYAML(doc)
		if err != nil {
			return "", "", 0, err
		}
		return out, fmt.Sprintf("Helm %s.initialDelaySeconds %ds → %ds", probeKey, oldDelay, newDelay), 0, nil

	case "set-env":
		key := strings.TrimSpace(mut.EnvKey)
		if key == "" {
			return "", "", 0, errors.New("set-env requires env_key")
		}
		switch existing := target["env"].(type) {
		case []any:
			updated := false
			for _, item := range existing {
				if m, ok := item.(map[string]any); ok {
					if name, _ := m["name"].(string); name == key {
						delete(m, "valueFrom")
						m["value"] = mut.EnvValue
						updated = true
						break
					}
				}
			}
			if !updated {
				existing = append(existing, map[string]any{"name": key, "value": mut.EnvValue})
				target["env"] = existing
			}
		default:
			envMap := ensureMap(target, "env")
			envMap[key] = mut.EnvValue
		}
		out, err := marshalStructuredYAML(doc)
		if err != nil {
			return "", "", 0, err
		}
		return out, fmt.Sprintf("Helm env %s updated", key), 0, nil

	case "annotate-pod-template":
		key := strings.TrimSpace(mut.AnnotationKey)
		if key == "" {
			return "", "", 0, errors.New("annotate-pod-template requires annotation_key")
		}
		anns := ensureMap(target, "podAnnotations")
		anns[key] = mut.AnnotationValue
		out, err := marshalStructuredYAML(doc)
		if err != nil {
			return "", "", 0, err
		}
		return out, fmt.Sprintf("Helm podAnnotations[%s] updated", key), 0, nil

	default:
		return "", "", 0, fmt.Errorf("unsupported helm patch action %q", mut.Action)
	}
}

// PatchKustomizeOverlay applies a structured declarative remediation mutation to a kustomization.yaml document.
func PatchKustomizeOverlay(existingYAML string, mut PatchMutation) (string, string, int, error) {
	var doc map[string]any
	if strings.TrimSpace(existingYAML) == "" {
		doc = map[string]any{
			"apiVersion": "kustomize.config.k8s.io/v1beta1",
			"kind":       "Kustomization",
			"resources":  []any{},
		}
	} else if err := yaml.Unmarshal([]byte(existingYAML), &doc); err != nil {
		return "", "", 0, fmt.Errorf("parse kustomization.yaml: %w", err)
	}
	if doc == nil {
		doc = map[string]any{}
	}

	kind := strings.TrimSpace(mut.ResourceKind)
	if kind == "" {
		kind = "Deployment"
	}
	name := strings.TrimSpace(mut.ResourceName)
	if name == "" {
		return "", "", 0, errors.New("kustomize patch requires resource_name")
	}
	container := strings.TrimSpace(mut.ContainerName)
	if container == "" {
		container = name
	}

	switch strings.ToLower(strings.TrimSpace(mut.Action)) {
	case "scale-replicas":
		delta := mut.ReplicaDelta
		if delta == 0 {
			delta = 2
		}
		rawReps, _ := doc["replicas"].([]any)
		oldRep := 2
		foundIdx := -1
		for i, item := range rawReps {
			if m, ok := item.(map[string]any); ok {
				if n, _ := m["name"].(string); n == name {
					foundIdx = i
					if c, ok := asInt(m["count"]); ok && c > 0 {
						oldRep = c
					}
					break
				}
			}
		}
		newRep := oldRep + delta
		if newRep < 1 {
			return "", "", 0, fmt.Errorf("resulting replica count %d must be >= 1", newRep)
		}
		if mut.MaxReplicaCap > 0 && newRep > mut.MaxReplicaCap {
			newRep = mut.MaxReplicaCap
		}
		actualDelta := newRep - oldRep
		if actualDelta == 0 {
			return "", "", 0, fmt.Errorf("kustomize replica count already at %d", oldRep)
		}
		if foundIdx >= 0 {
			rawReps[foundIdx].(map[string]any)["count"] = newRep
		} else {
			rawReps = append(rawReps, map[string]any{
				"name":  name,
				"count": newRep,
			})
		}
		doc["replicas"] = rawReps
		out, err := marshalStructuredYAML(doc)
		if err != nil {
			return "", "", 0, err
		}
		return out, fmt.Sprintf("Kustomize replicas for %s (%d → %d)", name, oldRep, newRep), actualDelta, nil

	case "rollback-image":
		rawImgs, _ := doc["images"].([]any)
		oldTag := "v1.4.2"
		foundIdx := -1
		for i, item := range rawImgs {
			if m, ok := item.(map[string]any); ok {
				n, _ := m["name"].(string)
				if n == name || strings.HasSuffix(n, "/"+name) {
					foundIdx = i
					if t, ok := m["newTag"].(string); ok && strings.TrimSpace(t) != "" {
						oldTag = strings.TrimSpace(t)
					}
					break
				}
			}
		}
		newTag := strings.TrimSpace(mut.TargetImageTag)
		if newTag == "" {
			newTag = computeRollbackTag(oldTag)
		}
		if newTag == "" || newTag == oldTag {
			return "", "", 0, fmt.Errorf("no distinct rollback image tag available for %q", oldTag)
		}
		if foundIdx >= 0 {
			rawImgs[foundIdx].(map[string]any)["newTag"] = newTag
		} else {
			rawImgs = append(rawImgs, map[string]any{
				"name":   fmt.Sprintf("ghcr.io/acme/%s", name),
				"newTag": newTag,
			})
		}
		doc["images"] = rawImgs
		out, err := marshalStructuredYAML(doc)
		if err != nil {
			return "", "", 0, err
		}
		return out, fmt.Sprintf("Kustomize image tag for %s (%s → %s)", name, oldTag, newTag), 0, nil

	case "rightsize-memory":
		curMi := 512
		existingPatch, patchIdx := findKustomizeInlinePatch(doc, kind, name, mut.Namespace)
		if existingPatch != nil {
			if prevMem := extractMemoryFromPatchDoc(existingPatch, container); prevMem != "" {
				if parsed, err := ParseMemoryMi(prevMem); err == nil {
					curMi = parsed
				}
			}
		}
		newLimMi, newReqMi, err := computeBumpedMemoryMi(curMi, "", mut.MemoryBumpPercent, mut.MaxMemoryMi)
		if err != nil {
			return "", "", 0, err
		}
		newLim := fmt.Sprintf("%dMi", newLimMi)
		newReq := fmt.Sprintf("%dMi", newReqMi)
		patchDoc := initKustomizePatchBase(existingPatch, kind, name, mut.Namespace)
		ctr := ensureKustomizePatchContainer(patchDoc, container)
		res := ensureMap(ctr, "resources")
		ensureMap(res, "requests")["memory"] = newReq
		ensureMap(res, "limits")["memory"] = newLim
		if err := upsertKustomizeInlinePatch(doc, kind, name, mut.Namespace, patchDoc, patchIdx); err != nil {
			return "", "", 0, err
		}
		out, err := marshalStructuredYAML(doc)
		if err != nil {
			return "", "", 0, err
		}
		return out, fmt.Sprintf("Kustomize memory patch for %s (%dMi → %s)", name, curMi, newLim), 0, nil

	case "tune-probe":
		bump := mut.ProbeDelaySeconds
		if bump <= 0 {
			bump = 20
		}
		oldDelay := 15
		existingPatch, patchIdx := findKustomizeInlinePatch(doc, kind, name, mut.Namespace)
		if existingPatch != nil {
			if prev := extractProbeDelayFromPatchDoc(existingPatch, container); prev >= 0 {
				oldDelay = prev
			}
		}
		newDelay := oldDelay + bump
		patchDoc := initKustomizePatchBase(existingPatch, kind, name, mut.Namespace)
		ctr := ensureKustomizePatchContainer(patchDoc, container)
		ensureMap(ctr, "livenessProbe")["initialDelaySeconds"] = newDelay
		if err := upsertKustomizeInlinePatch(doc, kind, name, mut.Namespace, patchDoc, patchIdx); err != nil {
			return "", "", 0, err
		}
		out, err := marshalStructuredYAML(doc)
		if err != nil {
			return "", "", 0, err
		}
		return out, fmt.Sprintf("Kustomize livenessProbe delay for %s (%ds → %ds)", name, oldDelay, newDelay), 0, nil

	case "set-env":
		key := strings.TrimSpace(mut.EnvKey)
		if key == "" {
			return "", "", 0, errors.New("set-env requires env_key")
		}
		existingPatch, patchIdx := findKustomizeInlinePatch(doc, kind, name, mut.Namespace)
		patchDoc := initKustomizePatchBase(existingPatch, kind, name, mut.Namespace)
		ctr := ensureKustomizePatchContainer(patchDoc, container)
		rawEnv, _ := ctr["env"].([]any)
		updated := false
		for _, item := range rawEnv {
			if em, ok := item.(map[string]any); ok {
				if n, _ := em["name"].(string); n == key {
					delete(em, "valueFrom")
					em["value"] = mut.EnvValue
					updated = true
					break
				}
			}
		}
		if !updated {
			rawEnv = append(rawEnv, map[string]any{"name": key, "value": mut.EnvValue})
			ctr["env"] = rawEnv
		}
		if err := upsertKustomizeInlinePatch(doc, kind, name, mut.Namespace, patchDoc, patchIdx); err != nil {
			return "", "", 0, err
		}
		out, err := marshalStructuredYAML(doc)
		if err != nil {
			return "", "", 0, err
		}
		return out, fmt.Sprintf("Kustomize env patch %s on %s", key, name), 0, nil

	case "annotate-pod-template":
		key := strings.TrimSpace(mut.AnnotationKey)
		if key == "" {
			return "", "", 0, errors.New("annotate-pod-template requires annotation_key")
		}
		existingPatch, patchIdx := findKustomizeInlinePatch(doc, kind, name, mut.Namespace)
		patchDoc := initKustomizePatchBase(existingPatch, kind, name, mut.Namespace)
		spec := ensureMap(patchDoc, "spec")
		tmpl := ensureMap(spec, "template")
		meta := ensureMap(tmpl, "metadata")
		anns := ensureMap(meta, "annotations")
		anns[key] = mut.AnnotationValue
		if err := upsertKustomizeInlinePatch(doc, kind, name, mut.Namespace, patchDoc, patchIdx); err != nil {
			return "", "", 0, err
		}
		out, err := marshalStructuredYAML(doc)
		if err != nil {
			return "", "", 0, err
		}
		return out, fmt.Sprintf("Kustomize pod annotation %s on %s", key, name), 0, nil

	default:
		return "", "", 0, fmt.Errorf("unsupported kustomize patch action %q", mut.Action)
	}
}

func initKustomizePatchBase(existing map[string]any, kind, name, namespace string) map[string]any {
	patchDoc := existing
	if patchDoc == nil {
		patchDoc = map[string]any{}
	}
	if _, ok := patchDoc["apiVersion"]; !ok {
		patchDoc["apiVersion"] = "apps/v1"
	}
	if _, ok := patchDoc["kind"]; !ok {
		patchDoc["kind"] = kind
	}
	meta := ensureMap(patchDoc, "metadata")
	if _, ok := meta["name"]; !ok {
		meta["name"] = name
	}
	if ns := strings.TrimSpace(namespace); ns != "" {
		if _, ok := meta["namespace"]; !ok {
			meta["namespace"] = ns
		}
	}
	return patchDoc
}

func ensureKustomizePatchContainer(patchDoc map[string]any, container string) map[string]any {
	spec := ensureMap(patchDoc, "spec")
	tmpl := ensureMap(spec, "template")
	pSpec := ensureMap(tmpl, "spec")
	rawCtrs, _ := pSpec["containers"].([]any)
	for _, item := range rawCtrs {
		if cm, ok := item.(map[string]any); ok {
			if n, _ := cm["name"].(string); n == container {
				return cm
			}
		}
	}
	cm := map[string]any{"name": container}
	rawCtrs = append(rawCtrs, cm)
	pSpec["containers"] = rawCtrs
	return cm
}

func findKustomizeInlinePatch(doc map[string]any, kind, name, namespace string) (map[string]any, int) {
	ns := strings.TrimSpace(namespace)
	rawPatches, _ := doc["patches"].([]any)
	for i, item := range rawPatches {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		tgt, _ := m["target"].(map[string]any)
		if tgt == nil {
			continue
		}
		tKind, _ := tgt["kind"].(string)
		tName, _ := tgt["name"].(string)
		tNS, _ := tgt["namespace"].(string)
		if !strings.EqualFold(tKind, kind) || tName != name {
			continue
		}
		if ns != "" && strings.TrimSpace(tNS) != "" && strings.TrimSpace(tNS) != ns {
			continue
		}
		if ps, ok := m["patch"].(string); ok {
			var parsed map[string]any
			if yaml.Unmarshal([]byte(ps), &parsed) == nil && parsed != nil {
				return parsed, i
			}
		}
	}
	return nil, -1
}

func upsertKustomizeInlinePatch(doc map[string]any, kind, name, namespace string, patchDoc map[string]any, existingIdx int) error {
	patchYAML, err := marshalStructuredYAML(patchDoc)
	if err != nil {
		return err
	}
	target := map[string]any{
		"kind": kind,
		"name": name,
	}
	if ns := strings.TrimSpace(namespace); ns != "" {
		target["namespace"] = ns
	}
	rawPatches, _ := doc["patches"].([]any)
	if existingIdx >= 0 && existingIdx < len(rawPatches) {
		if existingEntry, ok := rawPatches[existingIdx].(map[string]any); ok {
			if existingTgt, ok := existingEntry["target"].(map[string]any); ok {
				for k, v := range existingTgt {
					if _, exists := target[k]; !exists {
						target[k] = v
					}
				}
			}
		}
		rawPatches[existingIdx] = map[string]any{
			"target": target,
			"patch":  patchYAML,
		}
	} else {
		rawPatches = append(rawPatches, map[string]any{
			"target": target,
			"patch":  patchYAML,
		})
	}
	doc["patches"] = rawPatches
	return nil
}

func extractMemoryFromPatchDoc(doc map[string]any, container string) string {
	spec, _ := doc["spec"].(map[string]any)
	tmpl, _ := spec["template"].(map[string]any)
	pSpec, _ := tmpl["spec"].(map[string]any)
	rawCtrs, _ := pSpec["containers"].([]any)
	for _, item := range rawCtrs {
		cm, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if n, _ := cm["name"].(string); n == container || len(rawCtrs) == 1 {
			if res, ok := cm["resources"].(map[string]any); ok {
				if lim, ok := res["limits"].(map[string]any); ok {
					return quantityString(lim["memory"])
				}
			}
		}
	}
	return ""
}

func extractProbeDelayFromPatchDoc(doc map[string]any, container string) int {
	spec, _ := doc["spec"].(map[string]any)
	tmpl, _ := spec["template"].(map[string]any)
	pSpec, _ := tmpl["spec"].(map[string]any)
	rawCtrs, _ := pSpec["containers"].([]any)
	for _, item := range rawCtrs {
		cm, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if n, _ := cm["name"].(string); n == container || len(rawCtrs) == 1 {
			if lp, ok := cm["livenessProbe"].(map[string]any); ok {
				if v, ok := asInt(lp["initialDelaySeconds"]); ok {
					return v
				}
			}
		}
	}
	return -1
}

// ValidateManifestDryRun performs strict pre-PR dry-run validation on plain Kubernetes YAML documents.
func ValidateManifestDryRun(content string) error {
	return ValidateManifestDryRunForLayout(LayoutPlainManifest, "", content)
}

// ValidateManifestDryRunForLayout validates YAML syntax, schema invariants, K8s resource quantities,
// probe bounds, and security escalation denylists across plain manifests, Helm values, and Kustomize overlays.
func ValidateManifestDryRunForLayout(layout WorkloadLayoutType, filePath, content string) error {
	if strings.TrimSpace(content) == "" {
		return errors.New("manifest dry-run validation failed: empty YAML content")
	}
	if layout == "" && strings.TrimSpace(filePath) != "" {
		layout = InferLayoutFromPath(filePath)
	}
	if layout == "" {
		layout = LayoutPlainManifest
	}

	dec := yaml.NewDecoder(strings.NewReader(content))
	docCount := 0
	for {
		var raw any
		err := dec.Decode(&raw)
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("manifest dry-run validation failed: malformed YAML: %w", err)
		}
		if raw == nil {
			continue
		}
		doc, ok := raw.(map[string]any)
		if !ok {
			return fmt.Errorf("manifest dry-run validation failed: YAML document #%d must be a mapping", docCount+1)
		}
		docCount++

		// Mandatory security escalation denylist across ALL layouts.
		if err := checkForbiddenEscalations(doc, ""); err != nil {
			return fmt.Errorf("manifest dry-run security violation: %w", err)
		}

		switch layout {
		case LayoutPlainManifest:
			if err := validatePlainK8sDoc(doc, docCount); err != nil {
				return err
			}
		case LayoutHelmValues:
			if err := validateHelmValuesDoc(doc); err != nil {
				return err
			}
		case LayoutKustomize:
			if err := validateKustomizeDoc(doc); err != nil {
				return err
			}
		default:
			return fmt.Errorf("manifest dry-run validation failed: unsupported layout %q", layout)
		}
	}

	if docCount == 0 {
		return errors.New("manifest dry-run validation failed: YAML contains no documents")
	}
	return nil
}

func validatePlainK8sDoc(doc map[string]any, docNum int) error {
	apiVer, _ := doc["apiVersion"].(string)
	kind, _ := doc["kind"].(string)
	if strings.TrimSpace(apiVer) == "" {
		return fmt.Errorf("manifest dry-run validation failed: document #%d missing required apiVersion", docNum)
	}
	if strings.TrimSpace(kind) == "" {
		return fmt.Errorf("manifest dry-run validation failed: document #%d missing required kind", docNum)
	}
	meta, _ := doc["metadata"].(map[string]any)
	if meta == nil {
		return fmt.Errorf("manifest dry-run validation failed: document #%d (%s) missing required metadata", docNum, kind)
	}
	name, _ := meta["name"].(string)
	if strings.TrimSpace(name) == "" {
		return fmt.Errorf("manifest dry-run validation failed: document #%d (%s) missing required metadata.name", docNum, kind)
	}
	if err := domain.ValidateDNS1123Subdomain(strings.TrimSpace(name)); err != nil {
		return fmt.Errorf("manifest dry-run validation failed: invalid metadata.name %q: %w", name, err)
	}

	if spec, ok := doc["spec"].(map[string]any); ok && spec != nil {
		if rawRep, exists := spec["replicas"]; exists && rawRep != nil {
			rep, ok := asInt(rawRep)
			if !ok || rep < 1 || rep > maxValidatedReplicas {
				return fmt.Errorf("manifest dry-run validation failed: spec.replicas must be an integer between 1 and %d (got %v)", maxValidatedReplicas, rawRep)
			}
		}
		if err := validatePodSpecContainerFields(spec); err != nil {
			return err
		}
		if tmpl, ok := spec["template"].(map[string]any); ok && tmpl != nil {
			if pSpec, ok := tmpl["spec"].(map[string]any); ok && pSpec != nil {
				if err := validatePodSpecContainerFields(pSpec); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func validatePodSpecContainerFields(podSpec map[string]any) error {
	for _, listKey := range []string{"containers", "initContainers", "ephemeralContainers"} {
		rawList, ok := podSpec[listKey].([]any)
		if !ok {
			continue
		}
		for _, item := range rawList {
			cm, ok := item.(map[string]any)
			if !ok {
				continue
			}
			if res, ok := cm["resources"].(map[string]any); ok && res != nil {
				if err := validateResourceRequirements(res); err != nil {
					return err
				}
			}
			for _, probeKey := range []string{"livenessProbe", "readinessProbe", "startupProbe"} {
				if p, ok := cm[probeKey].(map[string]any); ok && p != nil {
					if err := validateProbeFields(probeKey, p); err != nil {
						return err
					}
				}
			}
		}
	}
	return nil
}

func validateHelmValuesDoc(doc map[string]any) error {
	for _, rk := range []string{"replicaCount", "replicas"} {
		if raw, exists := doc[rk]; exists && raw != nil {
			rep, ok := asInt(raw)
			if !ok || rep < 1 || rep > maxValidatedReplicas {
				return fmt.Errorf("manifest dry-run validation failed: helm %s must be an integer between 1 and %d (got %v)", rk, maxValidatedReplicas, raw)
			}
		}
	}
	if res, ok := doc["resources"].(map[string]any); ok && res != nil {
		if err := validateResourceRequirements(res); err != nil {
			return err
		}
	}
	for _, probeKey := range []string{"livenessProbe", "readinessProbe", "startupProbe"} {
		if p, ok := doc[probeKey].(map[string]any); ok && p != nil {
			if err := validateProbeFields(probeKey, p); err != nil {
				return err
			}
		}
	}
	for k, v := range doc {
		switch k {
		case "resources", "livenessProbe", "readinessProbe", "startupProbe", "env", "annotations", "podAnnotations", "labels", "podLabels":
			continue
		}
		if sub, ok := v.(map[string]any); ok && sub != nil {
			if err := validateHelmValuesDoc(sub); err != nil {
				return err
			}
		}
	}
	return nil
}

func validateKustomizeDoc(doc map[string]any) error {
	hasKnownKey := false
	for _, k := range []string{"resources", "patches", "replicas", "images", "bases", "components", "patchesStrategicMerge", "patchesJson6902"} {
		if _, exists := doc[k]; exists {
			hasKnownKey = true
			break
		}
	}
	if !hasKnownKey {
		return errors.New("manifest dry-run validation failed: kustomization.yaml must define at least one of resources, patches, replicas, or images")
	}
	if rawReps, ok := doc["replicas"].([]any); ok {
		for _, item := range rawReps {
			if m, ok := item.(map[string]any); ok {
				if c, exists := m["count"]; exists {
					rep, ok := asInt(c)
					if !ok || rep < 1 || rep > maxValidatedReplicas {
						return fmt.Errorf("manifest dry-run validation failed: kustomize replicas.count must be between 1 and %d (got %v)", maxValidatedReplicas, c)
					}
				}
			}
		}
	}
	if rawPatches, ok := doc["patches"].([]any); ok {
		for idx, item := range rawPatches {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			ps, ok := m["patch"].(string)
			if !ok || strings.TrimSpace(ps) == "" {
				continue
			}
			var pDoc map[string]any
			if err := yaml.Unmarshal([]byte(ps), &pDoc); err != nil {
				return fmt.Errorf("manifest dry-run validation failed: kustomize patches[%d].patch malformed YAML: %w", idx, err)
			}
			if pDoc == nil {
				continue
			}
			if err := checkForbiddenEscalations(pDoc, fmt.Sprintf("patches[%d].patch", idx)); err != nil {
				return fmt.Errorf("manifest dry-run security violation: %w", err)
			}
			if spec, ok := pDoc["spec"].(map[string]any); ok && spec != nil {
				if tmpl, ok := spec["template"].(map[string]any); ok && tmpl != nil {
					if pSpec, ok := tmpl["spec"].(map[string]any); ok && pSpec != nil {
						if err := validatePodSpecContainerFields(pSpec); err != nil {
							return err
						}
					}
				}
			}
		}
	}
	return nil
}

func validateResourceRequirements(res map[string]any) error {
	for _, section := range []string{"requests", "limits"} {
		m, ok := res[section].(map[string]any)
		if !ok || m == nil {
			continue
		}
		if rawMem, exists := m["memory"]; exists && rawMem != nil {
			memStr := quantityString(rawMem)
			if _, err := ParseMemoryMi(memStr); err != nil {
				return fmt.Errorf("manifest dry-run validation failed: invalid resources.%s.memory %q: %w", section, memStr, err)
			}
		}
		if rawCPU, exists := m["cpu"]; exists && rawCPU != nil {
			cpuStr := quantityString(rawCPU)
			if !cpuQuantityRe.MatchString(cpuStr) {
				return fmt.Errorf("manifest dry-run validation failed: invalid resources.%s.cpu %q", section, cpuStr)
			}
		}
	}
	return nil
}

func validateProbeFields(probeKey string, probe map[string]any) error {
	for _, field := range []string{"initialDelaySeconds", "periodSeconds", "timeoutSeconds", "successThreshold", "failureThreshold"} {
		raw, exists := probe[field]
		if !exists || raw == nil {
			continue
		}
		val, ok := asInt(raw)
		if !ok || val < 0 {
			return fmt.Errorf("manifest dry-run validation failed: %s.%s must be a non-negative integer (got %v)", probeKey, field, raw)
		}
		if (field == "periodSeconds" || field == "timeoutSeconds" || field == "successThreshold" || field == "failureThreshold") && val == 0 {
			return fmt.Errorf("manifest dry-run validation failed: %s.%s must be >= 1 (got %v)", probeKey, field, raw)
		}
	}
	return nil
}

var forbiddenBoolKeys = map[string]bool{
	"privileged":               true,
	"allowprivilegeescalation": true,
	"hostpid":                  true,
	"hostnetwork":              true,
	"hostipc":                  true,
}

var forbiddenCapabilities = map[string]bool{
	"ALL":          true,
	"SYS_ADMIN":    true,
	"SYS_PTRACE":   true,
	"SYS_MODULE":   true,
	"NET_ADMIN":    true,
	"DAC_OVERRIDE": true,
}

func isForbiddenHostPath(p string) bool {
	clean := path.Clean(strings.TrimSpace(p))
	lower := strings.ToLower(clean)
	if clean == "/" || clean == "/etc" || clean == "/root" || clean == "/proc" || clean == "/sys" || clean == "/var/run" || clean == "/run" {
		return true
	}
	for _, sub := range []string{"docker.sock", "containerd.sock", "crio.sock", "kubelet", "/etc/kubernetes", "/var/lib/kubelet"} {
		if strings.Contains(lower, sub) {
			return true
		}
	}
	return false
}

func checkForbiddenEscalations(node any, prefix string) error {
	switch t := node.(type) {
	case map[string]any:
		for k, v := range t {
			lowerKey := strings.ToLower(strings.TrimSpace(k))
			fieldPath := k
			if prefix != "" {
				fieldPath = prefix + "." + k
			}
			if forbiddenBoolKeys[lowerKey] {
				if isTruthyBool(v) {
					return fmt.Errorf("forbidden privilege escalation %s=true", fieldPath)
				}
			}
			if lowerKey == "hostpath" {
				if hp, ok := v.(map[string]any); ok {
					if pStr, _ := hp["path"].(string); isForbiddenHostPath(pStr) {
						return fmt.Errorf("forbidden hostPath mount %q at %s", pStr, fieldPath)
					}
				}
			}
			if lowerKey == "capabilities" {
				if caps, ok := v.(map[string]any); ok {
					if added, ok := caps["add"].([]any); ok {
						for _, item := range added {
							if cs, ok := item.(string); ok && forbiddenCapabilities[strings.ToUpper(strings.TrimSpace(cs))] {
								return fmt.Errorf("forbidden capability %q at %s.add", cs, fieldPath)
							}
						}
					}
				}
			}
			if err := checkForbiddenEscalations(v, fieldPath); err != nil {
				return err
			}
		}
	case []any:
		for i, item := range t {
			if err := checkForbiddenEscalations(item, fmt.Sprintf("%s[%d]", prefix, i)); err != nil {
				return err
			}
		}
	}
	return nil
}

func isTruthyBool(v any) bool {
	switch b := v.(type) {
	case bool:
		return b
	case string:
		return strings.EqualFold(strings.TrimSpace(b), "true")
	default:
		return false
	}
}

var (
	memQuantityRe = regexp.MustCompile(`^([0-9]+(?:\.[0-9]+)?)(Ki|Mi|Gi|Ti|Pi|Ei|k|K|M|G|T|P|E|m)?$`)
	cpuQuantityRe = regexp.MustCompile(`^([0-9]+(?:\.[0-9]+)?)(m)?$`)
	semverTagRe   = regexp.MustCompile(`^(v?\d+\.\d+\.)(\d+)$`)
)

// ParseMemoryMi parses a Kubernetes memory quantity string and returns the rounded-up value in MiB.
func ParseMemoryMi(s string) (int, error) {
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

func computeBumpedMemoryMi(curMi int, existingReq string, bumpPct, maxCapMi int) (int, int, error) {
	capMi := maxCapMi
	if capMi <= 0 {
		capMi = defaultMaxMemoryCapMi
	}
	if capMi > maxAllowedMemoryCapMi {
		capMi = maxAllowedMemoryCapMi
	}
	if curMi >= capMi {
		return 0, 0, fmt.Errorf("memory limit (%dMi) is already at or above cap (%dMi)", curMi, capMi)
	}
	pct := bumpPct
	if pct <= 0 {
		pct = 100 // default 2x bump preserving V1-V3 behavior
	}
	newLimMi := int(math.Ceil(float64(curMi) * (1.0 + float64(pct)/100.0)))
	if newLimMi > capMi {
		newLimMi = capMi
	}
	if newLimMi <= curMi {
		return 0, 0, fmt.Errorf("cannot bump memory limit from %dMi", curMi)
	}
	newReqMi := newLimMi / 2
	if newReqMi < 256 {
		newReqMi = 256
	}
	if newReqMi > newLimMi {
		newReqMi = newLimMi
	}
	if existingReq != "" {
		if existingReqMi, err := ParseMemoryMi(existingReq); err == nil && existingReqMi > newReqMi {
			newReqMi = existingReqMi
			if newReqMi > newLimMi {
				newReqMi = newLimMi
			}
		}
	}
	return newLimMi, newReqMi, nil
}

func computeRollbackTag(oldTag string) string {
	if m := semverTagRe.FindStringSubmatch(oldTag); len(m) == 3 {
		patch, err := strconv.Atoi(m[2])
		if err == nil && patch > 0 {
			return fmt.Sprintf("%s%d", m[1], patch-1)
		}
	}
	if oldTag != "stable" {
		return "stable"
	}
	return ""
}

func ensureMap(parent map[string]any, key string) map[string]any {
	if m, ok := parent[key].(map[string]any); ok && m != nil {
		return m
	}
	m := map[string]any{}
	parent[key] = m
	return m
}

func asInt(v any) (int, bool) {
	switch t := v.(type) {
	case int:
		return t, true
	case int64:
		return int(t), true
	case uint64:
		return int(t), true
	case float64:
		if math.Trunc(t) == t {
			return int(t), true
		}
		return 0, false
	case string:
		iv, err := strconv.Atoi(strings.TrimSpace(t))
		if err == nil {
			return iv, true
		}
		return 0, false
	default:
		return 0, false
	}
}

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

func marshalStructuredYAML(doc map[string]any) (string, error) {
	var sb strings.Builder
	enc := yaml.NewEncoder(&sb)
	enc.SetIndent(2)
	if err := enc.Encode(doc); err != nil {
		return "", err
	}
	_ = enc.Close()
	return sb.String(), nil
}

func looksLikeK8sWorkloadYAML(raw string) bool {
	var doc map[string]any
	if err := yaml.Unmarshal([]byte(raw), &doc); err != nil || doc == nil {
		return false
	}
	kind, _ := doc["kind"].(string)
	switch strings.TrimSpace(kind) {
	case "Deployment", "StatefulSet", "DaemonSet", "Pod", "Job", "CronJob", "ReplicaSet":
		return true
	default:
		return false
	}
}

func looksLikeHelmChartYAML(raw string) bool {
	var doc map[string]any
	if err := yaml.Unmarshal([]byte(raw), &doc); err != nil || doc == nil {
		return false
	}
	if _, hasKind := doc["kind"]; hasKind {
		return false
	}
	name, _ := doc["name"].(string)
	apiVer, _ := doc["apiVersion"].(string)
	return strings.TrimSpace(name) != "" && (strings.TrimSpace(apiVer) != "" || doc["version"] != nil)
}

func looksLikeKustomizationYAML(raw string) bool {
	var doc map[string]any
	if err := yaml.Unmarshal([]byte(raw), &doc); err != nil || doc == nil {
		return false
	}
	if looksLikeK8sWorkloadYAML(raw) {
		return false
	}
	if kind, _ := doc["kind"].(string); strings.EqualFold(strings.TrimSpace(kind), "Kustomization") {
		return true
	}
	for _, k := range []string{"resources", "patches", "replicas", "images", "bases", "components", "patchesStrategicMerge"} {
		if _, ok := doc[k]; ok {
			return true
		}
	}
	return false
}
