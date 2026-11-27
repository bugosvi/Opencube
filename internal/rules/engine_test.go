package rules

import (
	"strings"
	"testing"

	"github.com/bugosvi/Opencube/internal/domain"
	"gopkg.in/yaml.v3"
)

func TestDeterministicRemediationRules(t *testing.T) {
	eng := NewEngine()

	// 1. OOMKilled -> memory bump
	oomPlan, ok := eng.Evaluate(domain.Signal{
		ClusterID:    "cls-1",
		Type:         "OOMKilled",
		Severity:     domain.SeverityHigh,
		Namespace:    "payments",
		Kind:         "Deployment",
		ResourceName: "checkout-api",
		Message:      "Container checkout-api was OOMKilled",
	}, "workloads", nil)
	if !ok {
		t.Fatalf("expected OOM rule match")
	}
	if !strings.Contains(oomPlan.UnifiedDiff, "memory: 512Mi") || !strings.Contains(oomPlan.UnifiedDiff, "+              memory: 1024Mi") {
		t.Fatalf("unexpected OOM unified diff:\n%s", oomPlan.UnifiedDiff)
	}

	// Verify baseline manifest puts previous-stable-image under spec.template.metadata.annotations (valid K8s schema)
	var doc map[string]any
	if err := yaml.Unmarshal([]byte(oomPlan.ProposedManifest), &doc); err != nil {
		t.Fatalf("unmarshal proposed manifest: %v", err)
	}
	ann := extractPodTemplateAnnotations(doc)
	if ann == nil || ann["opencube.io/previous-stable-image"] != "ghcr.io/acme/checkout-api:v1.4.1" {
		t.Fatalf("expected opencube.io/previous-stable-image on spec.template.metadata.annotations, got %+v", ann)
	}
	containers := extractContainers(doc)
	if _, hasBadField := containers[0]["annotations"]; hasBadField {
		t.Fatalf("containers[0] must not have invalid Kubernetes field 'annotations'")
	}

	// 2. CrashLoopBackOff -> image rollback
	crashPlan, ok := eng.Evaluate(domain.Signal{
		ClusterID:    "cls-1",
		Type:         "CrashLoopBackOff",
		Severity:     domain.SeverityCritical,
		Namespace:    "payments",
		Kind:         "Deployment",
		ResourceName: "checkout-api",
		Message:      "Back-off restarting failed container",
	}, "workloads", nil)
	if !ok {
		t.Fatalf("expected CrashLoopBackOff rule match")
	}
	if !strings.Contains(crashPlan.UnifiedDiff, "+        - image: ghcr.io/acme/checkout-api:v1.4.1") {
		t.Fatalf("unexpected rollback unified diff:\n%s", crashPlan.UnifiedDiff)
	}
}

func TestRulesPathTraversalAndValidationRejected(t *testing.T) {
	eng := NewEngine()
	cases := []struct {
		name         string
		manifestRoot string
		ns           string
		resource     string
	}{
		{"traversal namespace", "workloads", "../kube-system", "app"},
		{"slash resource", "workloads", "payments", "../../etc/passwd"},
		{"invalid uppercase resource", "workloads", "payments", "CheckoutAPI"},
		{"traversal manifest root", "../escape", "payments", "checkout-api"},
		{"absolute manifest root", "/etc", "payments", "checkout-api"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, ok := eng.Evaluate(domain.Signal{
				ClusterID:    "cls-1",
				Type:         "OOMKilled",
				Namespace:    tc.ns,
				ResourceName: tc.resource,
			}, tc.manifestRoot, nil); ok {
				t.Fatalf("expected invalid input %+v to be rejected", tc)
			}
		})
	}
}

func TestRulesMemoryQuantityEdgeCases(t *testing.T) {
	eng := NewEngine()

	manifestWithMem := func(mem string) string {
		return "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: svc\n  namespace: payments\nspec:\n  template:\n    spec:\n      containers:\n        - name: svc\n          image: app:v1.0.1\n          resources:\n            limits:\n              memory: " + mem + "\n"
	}

	// 1.5Gi (1536Mi) -> 3072Mi
	plan, ok := eng.Evaluate(domain.Signal{
		ClusterID:    "cls-1",
		Type:         "OOMKilled",
		Namespace:    "payments",
		ResourceName: "svc",
	}, "workloads", func(string) (string, bool) { return manifestWithMem("1.5Gi"), true })
	if !ok || !strings.Contains(plan.ProposedManifest, "memory: 3072Mi") {
		t.Fatalf("expected 1.5Gi -> 3072Mi, got ok=%v plan=%+v", ok, plan)
	}

	// 524288Ki (512Mi) -> 1024Mi
	planKi, ok := eng.Evaluate(domain.Signal{
		ClusterID:    "cls-1",
		Type:         "OOMKilled",
		Namespace:    "payments",
		ResourceName: "svc",
	}, "workloads", func(string) (string, bool) { return manifestWithMem("524288Ki"), true })
	if !ok || !strings.Contains(planKi.ProposedManifest, "memory: 1024Mi") {
		t.Fatalf("expected 524288Ki -> 1024Mi, got ok=%v plan=%+v", ok, planKi)
	}

	// Decimal 500M (~477Mi) -> 954Mi
	planDec, ok := eng.Evaluate(domain.Signal{
		ClusterID:    "cls-1",
		Type:         "OOMKilled",
		Namespace:    "payments",
		ResourceName: "svc",
	}, "workloads", func(string) (string, bool) { return manifestWithMem("500M"), true })
	if !ok || !strings.Contains(planDec.ProposedManifest, "memory: 954Mi") {
		t.Fatalf("expected 500M -> 954Mi, got ok=%v plan=%+v", ok, planDec)
	}

	// Already >= 4096Mi (e.g. 8Gi or 4096Mi) -> NEVER downgrade, return matched=false
	for _, highMem := range []string{"4096Mi", "8Gi", "1Ti"} {
		if _, ok := eng.Evaluate(domain.Signal{
			ClusterID:    "cls-1",
			Type:         "OOMKilled",
			Namespace:    "payments",
			ResourceName: "svc",
		}, "workloads", func(string) (string, bool) { return manifestWithMem(highMem), true }); ok {
			t.Fatalf("expected memory %s not to downgrade and return matched=false", highMem)
		}
	}
}

func TestRulesImageReferenceAndProbeEdgeCases(t *testing.T) {
	eng := NewEngine()

	manifestWithImg := func(img string) string {
		return "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: svc\n  namespace: payments\nspec:\n  template:\n    spec:\n      containers:\n        - name: svc\n          image: " + img + "\n"
	}

	cases := []struct {
		in   string
		want string
	}{
		{"registry:5000/app:v1.2.3", "registry:5000/app:v1.2.2"},
		{"registry:5000/app:latest", "registry:5000/app:stable"},
		{"registry:5000/app@sha256:abcdef0123456789", "registry:5000/app:stable"},
		{"registry:5000/org/app:v2.0.5@sha256:deadbeef", "registry:5000/org/app:v2.0.4"},
	}
	for _, tc := range cases {
		plan, ok := eng.Evaluate(domain.Signal{
			ClusterID:    "cls-1",
			Type:         "CrashLoopBackOff",
			Namespace:    "payments",
			ResourceName: "svc",
		}, "workloads", func(string) (string, bool) { return manifestWithImg(tc.in), true })
		if !ok || !strings.Contains(plan.ProposedManifest, "image: "+tc.want) {
			t.Fatalf("rollback %q: want %q, got ok=%v manifest:\n%s", tc.in, tc.want, ok, func() string {
				if plan != nil {
					return plan.ProposedManifest
				}
				return ""
			}())
		}
	}

	// ProbeUnhealthy must return matched=false when no livenessProbe handler exists
	noProbeManifest := manifestWithImg("ghcr.io/acme/svc:v1.0.0")
	if _, ok := eng.Evaluate(domain.Signal{
		ClusterID:    "cls-1",
		Type:         "ProbeUnhealthy",
		Namespace:    "payments",
		ResourceName: "svc",
	}, "workloads", func(string) (string, bool) { return noProbeManifest, true }); ok {
		t.Fatalf("expected ProbeUnhealthy without livenessProbe handler to return matched=false")
	}

	emptyProbeManifest := noProbeManifest + "          livenessProbe:\n            initialDelaySeconds: 10\n"
	if _, ok := eng.Evaluate(domain.Signal{
		ClusterID:    "cls-1",
		Type:         "ProbeUnhealthy",
		Namespace:    "payments",
		ResourceName: "svc",
	}, "workloads", func(string) (string, bool) { return emptyProbeManifest, true }); ok {
		t.Fatalf("expected ProbeUnhealthy with handlerless livenessProbe to return matched=false")
	}
}
