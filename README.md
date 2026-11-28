# OpenCube

OpenCube is an open-source **autonomous multi-cluster Kubernetes & GitOps platform**: a layered control plane combining **Cluster API / Rancher inventory**, **Argo CD GitOps delivery**, **policy-driven Guardrails**, **hybrid deterministic + BYO LLM Root-Cause Analysis (RCA)**, **opt-in workload sidecars**, and a **Rancher-inspired Cluster Explorer UI** (`v0.3.0`).

**Live Interactive Demo:** [https://opencube-demo.onrender.com](https://opencube-demo.onrender.com) *(Sign in on the Dev OIDC screen as `sre@opencube.io` / `admin`; Render free-tier instances wake up and auto-seed in ~30–50s after idle spin-down).*

---

## What OpenCube Does — and Does Not Do

OpenCube is designed around **GitOps-only mutations** and **least-privilege security boundaries**:

| OpenCube **DOES** | OpenCube **DOES NOT** |
|---|---|
| **Detect & correlate cluster/workload incidents** from K8s Events, Prometheus, Alertmanager, OpenTelemetry, Datadog, AWS CloudWatch, and opt-in sidecars | **Never runs imperative `kubectl apply`** from agents or sidecars against live clusters |
| **Perform Hybrid Root-Cause Analysis (RCA)** using fast-path deterministic rules plus an optional Hub-scoped BYO LLM (`OpenAI-compatible`) with structured JSON output and offline fallback | **Does not edit application source code** (e.g., fixing a memory leak in app code); instead, it stabilizes infrastructure declaratively and attaches a structured RCA report for engineers |
| **Propose or auto-merge declarative Kubernetes YAML fixes via Git PRs** (`rightsize-memory`, `rollback-image`, `scale-replicas`, `tune-probe`) reconciled exclusively by **Argo CD** | **Never stores Git tokens or LLM API keys inside workload clusters**, agents, or sidecars |
| **Enforce declarative `GuardrailPolicy` rules** (`deny`, `propose` with multi-reviewer quorum, single-cluster `auto-git`, and Canary-gated cross-cluster rollouts) | **Never uses Rancher Fleet** — Argo CD is the sole GitOps reconciler even when Rancher inventory is linked |
| **Provide Rancher-style Cluster Explorer operations** (Kubeconfig export, Nodes, Namespaces, Workloads & Pods, CRDs, Services, Events, Pod Logs, and Guarded Diagnostic Pod Shell) with every action recorded in an **immutable SQLite audit ledger** | **Blocks destructive live pod commands** in Pod Shell via a strict runtime diagnostic allowlist (`deny` + immutable audit event) |

---

## Capabilities (V1 → V2 → V3 + Cluster Explorer)

### V1 — Safe Propose on Existing Clusters
- **Import-First Adoption:** Onboard existing EKS, GKE, AKS, OpenShift, RKE2, or vanilla Kubernetes clusters (`repo-per-cluster`, `mono-repo`, `hub-of-hubs`) with default `propose-only` Guardrails.
- **Least-Privilege Cluster Agent (`opencube-agent`):** Read-only workload observation and scoped heartbeats; zero write RBAC on workloads, zero Git/LLM credentials.
- **Git Bridge & Argo CD Adapter:** Opens branches and PRs/MRs on GitHub, GitLab, or local GitOps repos, enforces multi-approver `RequiredReviewers` quorum with atomic merge claims, and tracks live Argo CD sync status.
- **Immutable Audit Trail:** Trigger-protected append-only SQLite `audit_events` ledger recording every login, import, policy, proposal, merge, kubeconfig export, and pod shell command.

### V2 — Policy Autonomy + Intelligence
- **Guardrails `auto-git` for Allowlisted Runbooks:** Supports `deny`, `propose`, and single-cluster/namespace `auto-git` gated by `allowlisted_runbooks`, `min_confidence`, `require_signed_runbook`, post-merge cooldown, UTC maintenance windows, and automatic downgrade to `propose` on merge failure or LLM disagreement.
- **Hybrid Rules + BYO LLM RCA (`internal/llm`):** Fast-path deterministic rules (`0.92` confidence, signed runbook) paired with Hub-scoped OpenAI-compatible Chat Completions (`--llm-endpoint`, `--llm-api-key`, `--llm-model`), SSRF/redirect refusal, prompt-injection hardening, and an offline deterministic fallback (`opencube-heuristic-v2`).
- **Opt-In Workload Sidecars (`internal/sidecar`):** Strictly opt-in (`opencube.io/sidecar-inject: "true"` or explicit `SidecarBinding`) via `SidecarInject` CRD and RFC 6902 mutating admission webhook (`readOnlyRootFilesystem`, `runAsNonRoot`, `ALL` capabilities dropped, zero Git/LLM keys).
- **CAPI Provisioning (`internal/capi`):** Provisions greenfield clusters with the hardened `rke2-hardened-default` `ClusterClass` (`aws`, `azure`, `gcp`, `vsphere`, `docker`) using structured YAML rendering.
- **Alertmanager & OpenTelemetry Signal Adapters:** `POST /api/v1/signals/alertmanager` and `POST /api/v1/signals/otel`.

### V3 — Platform Hardening & Ecosystem
- **Optional Rancher Inventory Adapter (`internal/rancher`):** Discovers and links Rancher clusters (`/api/v1/rancher/clusters`, `/api/v1/rancher/sync`) with deep links while keeping Argo CD as the sole GitOps reconciler.
- **SPIFFE / SPIRE Workload Identity (`internal/auth`):** JWT-SVID cluster-agent attestation (`--spiffe-trust-domain`, `--spiffe-jwks-url`) enforcing strict trust-domain, namespace, service-account, and cluster-ID scope.
- **Soft Multi-Tenancy & Hub-of-Hubs:** `tenants` isolation across APIs, policies, and audit trails with `allowed_git_orgs` and `max_clusters` quotas (`opencube tenant ...`).
- **Cross-Cluster Guardrails & Canary Rollouts:** `POST /api/v1/proposals/cross-cluster` with tightest `MaxClusters` ceiling, `min_confidence >= 0.90`, signed-runbook enforcement, and server-side Canary gate before follower approval.
- **Multi-IdP OIDC, Cloud Adapters, Provider Registry & Air-Gap Pack:** Multi-IdP group-to-role/tenant mapping, Datadog & AWS CloudWatch (including SNS) signal adapters, secret-free Provider Registry, and full Air-Gap manifests under [`deploy/airgap/`](deploy/airgap/).

### Rancher-Inspired UI & Cluster Explorer (`internal/explorer`, `ui/`)
- **Cluster Context Switcher & Dashboard:** Real-time CPU/Memory/Pods capacity rings, cluster health, Argo CD sync state, and recent cluster events.
- **Export Kubeconfig:** Structured OIDC kubeconfig export via API (`GET /api/v1/clusters/{id}/kubeconfig?download=1`), Web UI modal, and CLI (`opencube cluster kubeconfig <id> -o kubeconfig.yaml` with `0600` permissions).
- **Full Cluster Explorer:** Nodes, Namespaces, Workloads & Pods (with secret-redacted YAML viewer and sidecar badges), Services & Events, and **CRDs Explorer** with live Custom Resource instance YAML inspection.
- **Docked Pod Drawer — Logs & Guarded Pod Shell:** Filterable/downloadable Pod Logs plus an interactive **Execute Shell** (`POST /api/v1/clusters/{id}/explorer/pods/{ns}/{pod}/exec`) restricted to human operators/admins under a read-only diagnostic allowlist (`free`, `ps`, `df`, `env`, `curl`, etc.) while blocking mutating commands (`rm`, `sh -c`, pipes) and logging every attempt to the immutable audit trail.

---

## Architecture & Specifications

- **Full Vision Architecture Spec:** [`docs/superpowers/specs/2026-11-25-opencube-architecture-design.md`](docs/superpowers/specs/2026-11-25-opencube-architecture-design.md)
- **V1 Implementation Plan:** [`docs/superpowers/plans/2026-11-28-opencube-v1-implementation-plan.md`](docs/superpowers/plans/2026-11-28-opencube-v1-implementation-plan.md)
- **V2 Implementation Plan:** [`docs/superpowers/plans/2026-11-28-opencube-v2-implementation-plan.md`](docs/superpowers/plans/2026-11-28-opencube-v2-implementation-plan.md)
- **V3 Implementation Plan:** [`docs/superpowers/plans/2026-11-28-opencube-v3-implementation-plan.md`](docs/superpowers/plans/2026-11-28-opencube-v3-implementation-plan.md)

---

## Quickstart

### 1. Build Binaries (including Embedded Web UI)

```bash
make build
```

This builds:
- `bin/opencube-hub` — Self-hosted Hub API + embedded Rancher-style React UI (`ui/dist`)
- `bin/opencube-agent` — Scoped least-privilege cluster agent
- `bin/opencube` — Operator CLI (`--json` supported across commands)

### 2. Start OpenCube Hub

```bash
./bin/opencube-hub \
  --listen=127.0.0.1:8080 \
  --hub-mode=multi \
  --enable-dev-oidc=true
```

**Optional — Connect a BYO LLM for Live RCA** (any OpenAI-compatible Chat Completions endpoint; keys stay strictly in Hub memory):

```bash
export OPENCUBE_LLM_ENDPOINT="https://api.openai.com/v1/chat/completions"
export OPENCUBE_LLM_API_KEY="<your-api-key>"
export OPENCUBE_LLM_MODEL="gpt-4o-mini"
```

Open `http://127.0.0.1:8080` in your browser, or drive the platform from the CLI:

```bash
./bin/opencube login --email sre@opencube.io --role admin

# Multi-tenancy (V3)
./bin/opencube tenant create payments-team --name "Payments Platform" --max-clusters 5

# Import an existing cluster OR provision a hardened CAPI RKE2 cluster
./bin/opencube cluster import eks-payments-eu --distro eks --env production --git-topology repo-per-cluster
./bin/opencube cluster provision rke2-core-il --infra vsphere --k8s-version v1.31.4+rke2r1 --control-plane-nodes 3 --workers 4

# Export an OIDC kubeconfig (written atomically with 0600 permissions)
./bin/opencube cluster kubeconfig eks-payments-eu -o ./eks-payments-eu-kubeconfig.yaml

# Enable an opt-in workload observer sidecar & inspect its SidecarInject CRD
./bin/opencube sidecar enable --cluster-id eks-payments-eu --namespace payments --workload checkout-api
./bin/opencube sidecar list

# Emit a signal, run hybrid RCA, and inspect proposals & immutable audit trail
./bin/opencube signal emit --cluster-id eks-payments-eu --type OOMKilled --severity high --namespace payments --resource checkout-api
./bin/opencube incident list
./bin/opencube incident investigate <incident-id>
./bin/opencube proposal list
./bin/opencube audit list
```

---

## Kubernetes Deployment, CRDs, CAPI & Air-Gap

- CRDs (`GuardrailPolicy`, `ClusterRegistration`, `Proposal`, `SidecarInject`): [`deploy/crds/opencube-v1-crds.yaml`](deploy/crds/opencube-v1-crds.yaml)
- Hardened RKE2 CAPI `ClusterClass`: [`deploy/capi/rke2-clusterclass.yaml`](deploy/capi/rke2-clusterclass.yaml)
- Self-hosted Hub manifest: [`deploy/hub/opencube-hub.yaml`](deploy/hub/opencube-hub.yaml)
- Least-privilege Agent RBAC: [`deploy/agent/opencube-agent-rbac.yaml`](deploy/agent/opencube-agent-rbac.yaml)
- Air-Gap & SPIRE/SPIFFE Deployment Pack: [`deploy/airgap/`](deploy/airgap/)
- Example Guardrail policies: [`examples/policies/guardrail-examples.yaml`](examples/policies/guardrail-examples.yaml)

---

## Testing

```bash
make test
# Full race detector & vet verification
go test -count=1 -race ./... && go vet ./...
```

## License

Apache License 2.0 — see [`LICENSE`](LICENSE).
