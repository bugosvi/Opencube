# OpenCube

OpenCube is an open-source **autonomous container infrastructure platform**: a layered multi-cluster control plane with GitOps delivery and a policy-governed agentic management layer.

**Current Release:** **V2 ("Policy Autonomy + Intelligence")** — full Go control plane (`opencube-hub`), least-privilege cluster agent (`opencube-agent`), opt-in workload observer sidecar injector (`internal/sidecar`), BYO LLM hybrid Root-Cause Analysis (`internal/llm`), CAPI hardened RKE2 `ClusterClass` provisioner (`internal/capi`), operator CLI (`opencube`), embedded multi-cluster React console (`ui/`), and Kubernetes CRD/RBAC/CAPI manifests (`deploy/`).

## Documentation

- **Full Vision Architecture Spec:** [`docs/superpowers/specs/2026-11-25-opencube-architecture-design.md`](docs/superpowers/specs/2026-11-25-opencube-architecture-design.md)
- **V1 Implementation Plan:** [`docs/superpowers/plans/2026-11-28-opencube-v1-implementation-plan.md`](docs/superpowers/plans/2026-11-28-opencube-v1-implementation-plan.md)
- **V2 Implementation Plan:** [`docs/superpowers/plans/2026-11-28-opencube-v2-implementation-plan.md`](docs/superpowers/plans/2026-11-28-opencube-v2-implementation-plan.md)

## V1 + V2 Capabilities

- **Import-First & CAPI Provisioning:** Adopt existing EKS, GKE, AKS, OpenShift, RKE2, or vanilla Kubernetes clusters, or provision greenfield clusters via Cluster API using the hardened `rke2-hardened-default` `ClusterClass` (`aws`, `azure`, `gcp`, `vsphere`, `docker`).
- **Guardrails `auto-git` for Allowlisted Runbooks:** Supports `deny`, `propose`, and single-cluster/namespace `auto-git` (always bound to an explicit `cluster_id`) with explicit `allowlisted_runbooks`, `min_confidence` thresholds, `require_signed_runbook`, post-merge cooldown, and UTC maintenance windows (cross-cluster `auto-git` remains deferred to V3 per Spec §14.2). Built-in deterministic remediation rules carry compiled-in runbook attestation (`SignedRunbook: true`), whereas LLM-synthesized fallback proposals are treated as unsigned (`SignedRunbook: false`) and always downgrade to `propose` when `require_signed_runbook: true`.
- **BYO LLM Investigator & Hybrid RCA:** Fast-path deterministic rules (`0.92` confidence) paired with Hub-scoped OpenAI-compatible Chat Completions (`--llm-endpoint`, `--llm-api-key`, `--llm-model`) and a deterministic offline fallback analyzer. LLM keys never leave the Hub.
- **Opt-In Workload Sidecars:** Strictly opt-in (`opencube.io/sidecar-inject: "true"` or explicit `SidecarBinding`) observer sidecars with read-only rootfs, `ALL` capabilities dropped, zero Git credentials, and zero LLM keys, preserving `sidecar -> cluster-agent -> hub` attribution.
- **Pluggable Signal Adapters:** Native Kubernetes Warning Events, Prometheus, Alertmanager webhooks (`/api/v1/signals/alertmanager`), and OpenTelemetry payloads (`/api/v1/signals/otel`).
- **Git Bridge & Argo CD Adapter:** Opens branches and PRs/MRs across GitHub, GitLab, or local GitOps repositories, supports human quorum or allowlisted `auto-git` merges, and verifies Argo CD sync status.

## Quickstart

### 1. Build Binaries (including Embedded Web UI)

```bash
make build
```

This compiles:
- `bin/opencube-hub` — Self-hosted Hub API + embedded Web UI
- `bin/opencube-agent` — Scoped least-privilege cluster agent
- `bin/opencube` — Operator CLI (`--json` supported on every command)

### 2. Start OpenCube Hub

```bash
./bin/opencube-hub --listen=127.0.0.1:8080 --hub-mode=multi --enable-dev-oidc=true
```

Open `http://127.0.0.1:8080` in your browser, or use the CLI:

```bash
./bin/opencube login --email sre@acme.io --role admin

# Import an existing cluster OR provision a hardened CAPI RKE2 cluster
./bin/opencube cluster import eks-prod-eu --distro eks --env production --git-topology repo-per-cluster
./bin/opencube cluster provision rke2-prod-us --infra docker --k8s-version v1.31.4+rke2r1 --workers 3

# Enable an opt-in workload observer sidecar & inspect its SidecarInject CRD
./bin/opencube sidecar enable checkout-api --cluster-id eks-prod-eu --namespace payments
./bin/opencube sidecar list

# Trigger a signal, run hybrid RCA, and inspect proposals & immutable audit trail
./bin/opencube signal emit --cluster-id eks-prod-eu --type OOMKilled --namespace payments --resource checkout-api
./bin/opencube incident list
./bin/opencube incident investigate <incident-id>
./bin/opencube proposal list
./bin/opencube audit list
```

## Kubernetes Deployment, CRDs & CAPI

- CRDs (`GuardrailPolicy`, `ClusterRegistration`, `Proposal`, `SidecarInject`): [`deploy/crds/opencube-v1-crds.yaml`](deploy/crds/opencube-v1-crds.yaml)
- Hardened RKE2 CAPI `ClusterClass`: [`deploy/capi/rke2-clusterclass.yaml`](deploy/capi/rke2-clusterclass.yaml)
- Self-hosted Hub manifest: [`deploy/hub/opencube-hub.yaml`](deploy/hub/opencube-hub.yaml)
- Least-privilege Agent RBAC: [`deploy/agent/opencube-agent-rbac.yaml`](deploy/agent/opencube-agent-rbac.yaml)
- Example Guardrail policies (including V2 single-namespace `auto-git`): [`examples/policies/guardrail-examples.yaml`](examples/policies/guardrail-examples.yaml)

## Testing

```bash
make test
```

## License

Apache License 2.0 — see [`LICENSE`](LICENSE).
