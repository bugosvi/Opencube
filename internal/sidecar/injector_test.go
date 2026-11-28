package sidecar_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/bugosvi/Opencube/internal/domain"
	"github.com/bugosvi/Opencube/internal/sidecar"
	"gopkg.in/yaml.v3"
)

func TestInjectorStrictlyOptInAndLeastPrivilege(t *testing.T) {
	inj := sidecar.NewInjector(sidecar.Config{
		AgentForwardURL: "http://opencube-agent.opencube-system.svc:9091/v1/observations",
	})

	basePod := func(ns, name string, ann map[string]string) sidecar.PodObject {
		return sidecar.PodObject{
			APIVersion: "v1",
			Kind:       "Pod",
			Metadata: sidecar.PodMetadata{
				Name:        name,
				Namespace:   ns,
				Labels:      map[string]string{"app": "checkout-api"},
				Annotations: ann,
			},
			Spec: sidecar.PodSpec{
				Containers: []sidecar.PodContainer{
					{Name: "app", Image: "ghcr.io/acme/checkout-api:v1.2.0"},
				},
			},
		}
	}

	// 1. No annotation and no SidecarBinding -> ZERO mutation
	decNoOpt := inj.EvaluatePod("cls-1", basePod("payments", "checkout-api-7f9b8-abc", nil), nil)
	if decNoOpt.Mutated || len(decNoOpt.PatchOps) != 0 {
		t.Fatalf("expected zero mutation without opt-in annotation or binding, got %+v", decNoOpt)
	}

	// 2. Disabled SidecarBinding -> ZERO mutation
	disabledBinding := domain.SidecarBinding{
		ID:           "sc-disabled",
		ClusterID:    "cls-1",
		Namespace:    "payments",
		WorkloadKind: "Deployment",
		WorkloadName: "checkout-api",
		Enabled:      false,
	}
	decDisabled := inj.EvaluatePod("cls-1", basePod("payments", "checkout-api-7f9b8-abc", nil), []domain.SidecarBinding{disabledBinding})
	if decDisabled.Mutated {
		t.Fatalf("expected disabled binding not to mutate, got %+v", decDisabled)
	}

	// 3. Protected namespace (kube-system) -> ZERO mutation even if annotated true
	decSys := inj.EvaluatePod("cls-1", basePod("kube-system", "coredns-123", map[string]string{sidecar.AnnotationInject: "true"}), nil)
	if decSys.Mutated {
		t.Fatalf("expected kube-system pod never to be mutated, got %+v", decSys)
	}

	// 4. Explicit opt-out annotation ("false") overrides enabled binding -> ZERO mutation
	enabledBinding := domain.SidecarBinding{
		ID:             "sc-checkout",
		ClusterID:      "cls-1",
		Namespace:      "payments",
		WorkloadKind:   "Deployment",
		WorkloadName:   "checkout-api",
		Enabled:        true,
		MetricsPort:    9102,
		LogTailLines:   300,
		ServiceAccount: "checkout-observer-sa",
	}
	decOptOut := inj.EvaluatePod("cls-1", basePod("payments", "checkout-api-optout", map[string]string{sidecar.AnnotationInject: "false"}), []domain.SidecarBinding{enabledBinding})
	if decOptOut.Mutated {
		t.Fatalf("expected explicit opt-out annotation to prevent mutation, got %+v", decOptOut)
	}

	// 5. Opt-in via enabled SidecarBinding -> injects hardened observer sidecar with ZERO Git/LLM credentials
	decOpt := inj.EvaluatePod("cls-1", basePod("payments", "checkout-api-7f9b8-xyz", nil), []domain.SidecarBinding{enabledBinding})
	if !decOpt.Mutated || decOpt.Container == nil {
		t.Fatalf("expected opt-in binding to mutate pod, got %+v", decOpt)
	}

	foundSAPatch := false
	for _, op := range decOpt.PatchOps {
		if op.Path == "/spec/serviceAccountName" && op.Value == "checkout-observer-sa" {
			foundSAPatch = true
		}
	}
	if !foundSAPatch {
		t.Fatalf("expected workload-scoped serviceAccountName patch op, got %+v", decOpt.PatchOps)
	}

	sc := decOpt.Container
	if sc.Name != sidecar.SidecarContainerName {
		t.Fatalf("unexpected sidecar container name: %v", sc.Name)
	}
	secCtx := sc.SecurityContext
	if secCtx["readOnlyRootFilesystem"] != true || secCtx["allowPrivilegeEscalation"] != false || secCtx["runAsNonRoot"] != true {
		t.Fatalf("sidecar securityContext missing strict hardening: %+v", secCtx)
	}
	caps := secCtx["capabilities"].(map[string]any)["drop"].([]string)
	if len(caps) != 1 || caps[0] != "ALL" {
		t.Fatalf("expected capabilities.drop=[\"ALL\"], got %+v", caps)
	}

	// Verify ZERO Git credentials and ZERO LLM keys in env or args
	for _, e := range sc.Env {
		k := strings.ToUpper(e["name"].(string))
		if strings.Contains(k, "GIT") || strings.Contains(k, "LLM") || strings.Contains(k, "OPENAI") || strings.Contains(k, "TOKEN") || strings.Contains(k, "KEY") {
			t.Fatalf("forbidden credential env var %q found in sidecar container", k)
		}
	}
	for _, arg := range sc.Args {
		upper := strings.ToUpper(arg)
		if strings.Contains(upper, "GIT") || strings.Contains(upper, "LLM") || strings.Contains(upper, "TOKEN") || strings.Contains(upper, "KEY") {
			t.Fatalf("forbidden credential arg %q found in sidecar container", arg)
		}
	}

	// 6. Idempotency: evaluating a pod that already has the sidecar container performs zero mutation
	alreadyInjected := basePod("payments", "checkout-api-7f9b8-xyz", nil)
	alreadyInjected.Spec.Containers = append(alreadyInjected.Spec.Containers, *sc)
	decSecond := inj.EvaluatePod("cls-1", alreadyInjected, []domain.SidecarBinding{enabledBinding})
	if decSecond.Mutated {
		t.Fatalf("expected idempotent no-op on already-injected pod, got %+v", decSecond)
	}
}

func TestAdmissionReviewWebhookAndSidecarInjectCRDSafety(t *testing.T) {
	inj := sidecar.NewInjector(sidecar.Config{})

	rawPod, _ := json.Marshal(map[string]any{
		"metadata": map[string]any{
			"name":      "checkout-api-pod",
			"namespace": "payments",
			"annotations": map[string]string{
				sidecar.AnnotationInject: "true",
			},
		},
		"spec": map[string]any{
			"containers": []any{
				map[string]any{"name": "app", "image": "nginx:1.27"},
			},
		},
	})

	admReq := sidecar.AdmissionReviewRequest{
		APIVersion: "admission.k8s.io/v1",
		Kind:       "AdmissionReview",
		Request: &struct {
			UID       string          `json:"uid"`
			Namespace string          `json:"namespace"`
			Object    json.RawMessage `json:"object"`
		}{
			UID:       "req-uid-001",
			Namespace: "payments",
			Object:    rawPod,
		},
	}

	resp, err := inj.MutateAdmissionReview("cls-1", admReq, nil)
	if err != nil {
		t.Fatalf("MutateAdmissionReview: %v", err)
	}
	if !resp.Response.Allowed || resp.Response.PatchType != "JSONPatch" || resp.Response.Patch == "" {
		t.Fatalf("expected allowed JSONPatch AdmissionReview response, got %+v", resp)
	}
	patchBytes, err := base64.StdEncoding.DecodeString(resp.Response.Patch)
	if err != nil || !strings.Contains(string(patchBytes), sidecar.SidecarContainerName) {
		t.Fatalf("expected base64 RFC6902 JSONPatch adding sidecar, got %q (err=%v)", string(patchBytes), err)
	}

	// Structured YAML safety check on RenderSidecarInjectCRD
	crdYAML, err := sidecar.RenderSidecarInjectCRD(&domain.SidecarBinding{
		ID:             "sc-1",
		ClusterID:      "cls-1",
		Namespace:      "payments",
		WorkloadKind:   "Deployment",
		WorkloadName:   "checkout-api",
		Enabled:        true,
		MetricsPort:    9090,
		LogTailLines:   200,
		ServiceAccount: "sa-safe",
	})
	if err != nil {
		t.Fatalf("RenderSidecarInjectCRD: %v", err)
	}
	var parsed map[string]any
	if err := yaml.NewDecoder(bytes.NewReader([]byte(crdYAML))).Decode(&parsed); err != nil {
		t.Fatalf("RenderSidecarInjectCRD invalid YAML: %v", err)
	}
	if parsed["kind"] != "SidecarInject" || parsed["apiVersion"] != "opencube.io/v1alpha1" {
		t.Fatalf("unexpected CRD header: %+v", parsed)
	}
}

func TestInjectorSecurityHardeningPrefixSAPreservationDuplicateVolumeAndAnnotations(t *testing.T) {
	inj := sidecar.NewInjector(sidecar.Config{})

	apiBinding := domain.SidecarBinding{
		ID:           "sc-api",
		ClusterID:    "cls-1",
		Namespace:    "payments",
		WorkloadKind: "Deployment",
		WorkloadName: "api",
		Enabled:      true,
		MetricsPort:  9090,
		LogTailLines: 200,
	}

	// 1. Prefix collision: binding for "api" MUST NOT match "api-gateway-7b9d85c4f-k9m2z" or GenerateName "api-gateway-7b9d85c4f-"
	apiGatewayPod := sidecar.PodObject{
		Metadata: sidecar.PodMetadata{
			Name:         "api-gateway-7b9d85c4f-k9m2z",
			GenerateName: "api-gateway-7b9d85c4f-",
			Namespace:    "payments",
		},
		Spec: sidecar.PodSpec{
			ServiceAccountName: "default",
			Containers:         []sidecar.PodContainer{{Name: "gw", Image: "ghcr.io/acme/gw:v1"}},
		},
	}
	decCollision := inj.EvaluatePod("cls-1", apiGatewayPod, []domain.SidecarBinding{apiBinding})
	if decCollision.Mutated {
		t.Fatalf("expected binding for 'api' NOT to match 'api-gateway' pod, got %+v", decCollision)
	}

	// 2. OwnerReferences kind check: Deployment binding MUST NOT match a StatefulSet-owned pod of the same name
	stsPod := sidecar.PodObject{
		Metadata: sidecar.PodMetadata{
			Name:      "api-0",
			Namespace: "payments",
			Labels:    map[string]string{"app": "api"},
			OwnerReferences: []struct {
				Kind string `json:"kind"`
				Name string `json:"name"`
			}{{Kind: "StatefulSet", Name: "api"}},
		},
		Spec: sidecar.PodSpec{
			Containers: []sidecar.PodContainer{{Name: "api", Image: "ghcr.io/acme/api:v1"}},
		},
	}
	if decSts := inj.EvaluatePod("cls-1", stsPod, []domain.SidecarBinding{apiBinding}); decSts.Mutated {
		t.Fatalf("expected Deployment binding NOT to match StatefulSet-owned pod, got %+v", decSts)
	}

	// 3. Preserve 'default' ServiceAccount when SidecarBinding.ServiceAccount is empty (never invent nonexistent <workload>-sidecar-sa)
	apiPod := sidecar.PodObject{
		Metadata: sidecar.PodMetadata{
			Name:      "api-7b9d85c4f-k9m2z",
			Namespace: "payments",
			Annotations: map[string]string{
				sidecar.AnnotationMetricsPort:  "9444",
				sidecar.AnnotationLogTailLines: "450",
			},
		},
		Spec: sidecar.PodSpec{
			ServiceAccountName: "default",
			Containers:         []sidecar.PodContainer{{Name: "api", Image: "ghcr.io/acme/api:v1"}},
		},
	}
	decDefaultSA := inj.EvaluatePod("cls-1", apiPod, []domain.SidecarBinding{apiBinding})
	if !decDefaultSA.Mutated {
		t.Fatalf("expected api pod to be mutated by api binding, got %+v", decDefaultSA)
	}
	for _, op := range decDefaultSA.PatchOps {
		if op.Path == "/spec/serviceAccountName" {
			t.Fatalf("expected default ServiceAccount to be preserved without patching /spec/serviceAccountName, got op %+v", op)
		}
	}
	// Verify explicit pod annotations override binding defaults
	joinedArgs := strings.Join(decDefaultSA.Container.Args, " ")
	if !strings.Contains(joinedArgs, "--metrics-port=9444") || !strings.Contains(joinedArgs, "--log-tail-lines=450") {
		t.Fatalf("expected explicit pod annotations to override binding defaults, got args: %s", joinedArgs)
	}

	// 4. Refuse injection on pods running privileged opencube-agent / opencube-hub ServiceAccount
	for _, privSA := range []string{"opencube-agent", "opencube-hub"} {
		privPod := sidecar.PodObject{
			Metadata: sidecar.PodMetadata{
				Name:        "agent-like-pod",
				Namespace:   "payments",
				Annotations: map[string]string{sidecar.AnnotationInject: "true"},
			},
			Spec: sidecar.PodSpec{
				ServiceAccountName: privSA,
				Containers:         []sidecar.PodContainer{{Name: "app", Image: "alpine:3.20"}},
			},
		}
		if decPriv := inj.EvaluatePod("cls-1", privPod, nil); decPriv.Mutated {
			t.Fatalf("expected injection to be refused for privileged SA %q, got %+v", privSA, decPriv)
		}
	}

	// 5. Duplicate volume check: do NOT append opencube-sidecar-tmp when pod already has it
	dupVolPod := sidecar.PodObject{
		Metadata: sidecar.PodMetadata{
			Name:        "my-app-cache",
			Namespace:   "payments",
			Annotations: map[string]string{sidecar.AnnotationInject: "true"},
		},
		Spec: sidecar.PodSpec{
			Containers: []sidecar.PodContainer{{Name: "app", Image: "redis:7"}},
			Volumes: []map[string]any{
				{"name": sidecar.SidecarTmpVolumeName, "emptyDir": map[string]any{}},
			},
		},
	}
	decDupVol := inj.EvaluatePod("cls-1", dupVolPod, nil)
	if !decDupVol.Mutated {
		t.Fatalf("expected opted-in pod with existing tmp volume to mutate, got %+v", decDupVol)
	}
	for _, op := range decDupVol.PatchOps {
		if strings.HasPrefix(op.Path, "/spec/volumes") {
			t.Fatalf("expected no duplicate volume patch when %s already exists, got op %+v", sidecar.SidecarTmpVolumeName, op)
		}
	}
	// Verify my-app-cache was not falsely stripped to "my"
	if !strings.Contains(strings.Join(decDupVol.Container.Args, " "), "--workload=my-app-cache") {
		t.Fatalf("expected my-app-cache workload name preserved intact, got args: %v", decDupVol.Container.Args)
	}
}
