package capi_test

import (
	"bytes"
	"io"
	"strings"
	"testing"

	"github.com/bugosvi/Opencube/internal/capi"
	"gopkg.in/yaml.v3"
)

func TestProvisionerRenderHardenedRKE2ClusterClass(t *testing.T) {
	prov := capi.NewProvisioner()

	expectedInfraMachineKind := map[capi.InfraProvider]string{
		capi.InfraDocker:  "DockerMachineTemplate",
		capi.InfraAWS:     "AWSMachineTemplate",
		capi.InfraAzure:   "AzureMachineTemplate",
		capi.InfraGCP:     "GCPMachineTemplate",
		capi.InfraVSphere: "VSphereMachineTemplate",
	}

	for _, infra := range []capi.InfraProvider{
		capi.InfraDocker,
		capi.InfraAWS,
		capi.InfraAzure,
		capi.InfraGCP,
		capi.InfraVSphere,
	} {
		spec := capi.ProvisionSpec{
			ClusterName:       "rke2-prod-" + string(infra),
			InfraProvider:     infra,
			KubernetesVersion: "v1.31.4+rke2r1",
			ControlPlaneNodes: 3,
			WorkerNodes:       4,
			Region:            "eu-central-1",
			InstanceType:      "m6i.xlarge",
			Labels: map[string]string{
				"team":                  "platform",
				"opencube.io/distro":    "spoofed", // must be overridden by reserved opencube.io/* labels
			},
		}
		spec.ApplyDefaults()
		out, err := prov.RenderClusterManifests(spec)
		if err != nil {
			t.Fatalf("RenderClusterManifests(%s): %v", infra, err)
		}
		if !strings.Contains(out, capi.DefaultClusterClassName) {
			t.Fatalf("expected %s ClusterClass in output for %s", capi.DefaultClusterClassName, infra)
		}

		dec := yaml.NewDecoder(bytes.NewReader([]byte(out)))
		var docs []map[string]any
		var kinds []string
		for {
			var doc map[string]any
			err := dec.Decode(&doc)
			if err == io.EOF {
				break
			}
			if err != nil {
				t.Fatalf("invalid YAML for %s: %v\n%s", infra, err, out)
			}
			k, _ := doc["kind"].(string)
			kinds = append(kinds, k)
			docs = append(docs, doc)
		}
		wantKinds := []string{
			"ClusterClass",
			"RKE2ControlPlaneTemplate",
			"RKE2ConfigTemplate",
			expectedInfraMachineKind[infra],
			"Cluster",
		}
		if len(kinds) != len(wantKinds) {
			t.Fatalf("expected %v, got %v", wantKinds, kinds)
		}
		for i, wk := range wantKinds {
			if kinds[i] != wk {
				t.Fatalf("doc[%d]: expected kind %q, got %q (all: %v)", i, wk, kinds[i], kinds)
			}
		}

		// Verify RKE2ControlPlaneTemplate enables etcd secretsEncryption
		cpSpec := docs[1]["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)
		srvCfg := cpSpec["serverConfig"].(map[string]any)
		if srvCfg["secretsEncryption"] != true {
			t.Fatalf("expected serverConfig.secretsEncryption=true for %s, got %+v", infra, srvCfg)
		}

		// Verify Cluster reserved opencube.io/* labels were NOT spoofed by user labels
		clsMeta := docs[4]["metadata"].(map[string]any)
		clsLabels := clsMeta["labels"].(map[string]any)
		if clsLabels["opencube.io/distro"] != "rke2" || clsLabels["team"] != "platform" {
			t.Fatalf("expected reserved opencube.io/distro=rke2 and user team=platform, got %+v", clsLabels)
		}
		clsAnn := clsMeta["annotations"].(map[string]any)
		if clsAnn["opencube.io/instance-type"] != "m6i.xlarge" {
			t.Fatalf("expected opencube.io/instance-type on Cluster metadata.annotations, got %+v", clsAnn)
		}
	}
}

func TestProvisionerValidationAndYAMLInjectionSafety(t *testing.T) {
	prov := capi.NewProvisioner()

	badCases := []struct {
		name string
		spec capi.ProvisionSpec
	}{
		{
			name: "non-DNS-1123 cluster name",
			spec: capi.ProvisionSpec{ClusterName: "../Evil_Cluster", InfraProvider: capi.InfraDocker, KubernetesVersion: "v1.31.4+rke2r1", ControlPlaneNodes: 3, WorkerNodes: 2},
		},
		{
			name: "unsupported infra provider",
			spec: capi.ProvisionSpec{ClusterName: "valid-cluster", InfraProvider: "linode-custom", KubernetesVersion: "v1.31.4+rke2r1", ControlPlaneNodes: 3, WorkerNodes: 2},
		},
		{
			name: "even control plane nodes",
			spec: capi.ProvisionSpec{ClusterName: "valid-cluster", InfraProvider: capi.InfraDocker, KubernetesVersion: "v1.31.4+rke2r1", ControlPlaneNodes: 2, WorkerNodes: 2},
		},
		{
			name: "invalid k8s version",
			spec: capi.ProvisionSpec{ClusterName: "valid-cluster", InfraProvider: capi.InfraDocker, KubernetesVersion: "latest; rm -rf /", ControlPlaneNodes: 3, WorkerNodes: 2},
		},
		{
			name: "region with newline injection",
			spec: capi.ProvisionSpec{ClusterName: "valid-cluster", InfraProvider: capi.InfraAWS, KubernetesVersion: "v1.31.4+rke2r1", ControlPlaneNodes: 3, WorkerNodes: 2, Region: "us-east-1\n---\nkind: ClusterRoleBinding"},
		},
		{
			name: "instance type with control chars",
			spec: capi.ProvisionSpec{ClusterName: "valid-cluster", InfraProvider: capi.InfraAWS, KubernetesVersion: "v1.31.4+rke2r1", ControlPlaneNodes: 3, WorkerNodes: 2, InstanceType: "m6i.large\nprivileged: true"},
		},
		{
			name: "region exceeding 63 chars",
			spec: capi.ProvisionSpec{ClusterName: "valid-cluster", InfraProvider: capi.InfraAWS, KubernetesVersion: "v1.31.4+rke2r1", ControlPlaneNodes: 3, WorkerNodes: 2, Region: strings.Repeat("a", 64)},
		},
		{
			name: "label key with invalid characters",
			spec: capi.ProvisionSpec{ClusterName: "valid-cluster", InfraProvider: capi.InfraAWS, KubernetesVersion: "v1.31.4+rke2r1", ControlPlaneNodes: 3, WorkerNodes: 2, Labels: map[string]string{"bad key!": "ok"}},
		},
		{
			name: "label value exceeding 63 chars",
			spec: capi.ProvisionSpec{ClusterName: "valid-cluster", InfraProvider: capi.InfraAWS, KubernetesVersion: "v1.31.4+rke2r1", ControlPlaneNodes: 3, WorkerNodes: 2, Labels: map[string]string{"env": strings.Repeat("v", 64)}},
		},
	}

	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			tc.spec.ApplyDefaults()
			if _, err := prov.RenderClusterManifests(tc.spec); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}
}
