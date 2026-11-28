# OpenCube

**OpenCube** (`v0.3.0`) is an open-source platform designed to turn Kubernetes and multi-cluster infrastructure operations into an **agentic, policy-governed GitOps workflow**.

Instead of manual firefighting or risky live cluster mutations, OpenCube pairs **autonomous operational agents** (deterministic rules + optional BYO LLM Root-Cause Analysis) with **declarative Guardrails**, **Git PRs & Argo CD reconciliation**, and a **Rancher-inspired Cluster Explorer UI** — so teams can move gradually from safe human-approved proposals to policy-bounded autonomy across their entire fleet.

**Live Interactive Demo:** [https://opencube-demo.onrender.com](https://opencube-demo.onrender.com) *(Sign in on the Dev OIDC screen as `sre@opencube.io` / `admin`; Render free-tier instances wake up and auto-seed in ~30–50s after idle spin-down).*

![OpenCube Cluster Explorer Dashboard](docs/screenshots/cluster-dashboard.png)

---

## The Agentic Loop: What OpenCube Does — and Does Not Do

OpenCube automates the operational loop (**Observe → Diagnose → Propose / Auto-Merge in Git → Reconcile via Argo CD → Audit**) while enforcing strict least-privilege boundaries:

| OpenCube **DOES** | OpenCube **DOES NOT** |
|---|---|
| **Turn incident response into an agentic workflow:** correlates signals from K8s Events, Prometheus, Alertmanager, OpenTelemetry, Datadog, AWS CloudWatch, and opt-in workload sidecars | **Never runs imperative `kubectl apply`** from agents or sidecars against live clusters |
| **Run Hybrid Root-Cause Analysis (RCA):** fast-path deterministic rules paired with an optional Hub-scoped BYO LLM (`OpenAI-compatible`) and offline heuristic fallback | **Does not modify application source code** — it stabilizes infrastructure declaratively and attaches a structured RCA report for developers |
| **Open or auto-merge declarative Kubernetes YAML PRs** (`rightsize-memory`, `rollback-image`, `scale-replicas`, `tune-probe`) reconciled exclusively by **Argo CD** | **Never stores Git tokens or LLM API keys inside workload clusters**, cluster agents, or sidecars |
| **Govern autonomy via `GuardrailPolicy` CRDs:** `deny`, `propose` (with multi-reviewer quorum), single-cluster `auto-git` for allowlisted runbooks, and Canary-gated cross-cluster rollouts | **Never uses Rancher Fleet** — Argo CD remains the sole GitOps reconciler even when Rancher inventory is linked |
| **Deliver day-2 Rancher-style Cluster Explorer operations:** Kubeconfig export, Nodes, Namespaces, Workloads & Pods, CRDs, Services, Events, Pod Logs, and Guarded Diagnostic Pod Shell | **Blocks destructive live pod commands** in Pod Shell via a strict read-only diagnostic allowlist (`deny` + immutable audit event) |

---

## Platform Capabilities

### Agentic Operations, Hybrid RCA & Guardrails
- **Policy-Bounded Autonomy (`GuardrailPolicy`):** Enforces `deny`, `propose` (with multi-approver `RequiredReviewers` quorum and atomic merge claims), single-cluster/namespace `auto-git` (gated by `allowlisted_runbooks`, `min_confidence`, `require_signed_runbook`, post-merge cooldown, and UTC maintenance windows), and Canary-gated cross-cluster rollouts (`POST /api/v1/proposals/cross-cluster`). Any merge failure or LLM disagreement safely downgrades to `propose`.
- **Hybrid Rules + BYO LLM RCA (`internal/llm`):** Fast-path deterministic remediation rules (`0.92` confidence, signed runbook) combined with Hub-scoped OpenAI-compatible Chat Completions (`--llm-endpoint`, `--llm-api-key`, `--llm-model`), SSRF/redirect refusal, prompt-injection hardening, and an offline deterministic fallback (`opencube-heuristic-v2`).
- **Opt-In Workload Sidecars (`internal/sidecar`):** Strictly opt-in (`opencube.io/sidecar-inject: "true"` or explicit `SidecarBinding`) via `SidecarInject` CRD and RFC 6902 mutating admission webhook (`readOnlyRootFilesystem`, `runAsNonRoot`, `ALL` capabilities dropped, zero Git/LLM credentials).
- **Pluggable Signal Bus (`internal/signals`):** Ingests Kubernetes Warning Events, Prometheus, Alertmanager webhooks (`/api/v1/signals/alertmanager`), OpenTelemetry (`/api/v1/signals/otel`), Datadog, and AWS CloudWatch (including SNS).

### Multi-Cluster Lifecycle & GitOps Delivery
- **Import-First & CAPI Provisioning (`internal/capi`):** Adopt existing EKS, GKE, AKS, OpenShift, RKE2, or vanilla Kubernetes clusters (`repo-per-cluster`, `mono-repo`, `hub-of-hubs`), or provision greenfield clusters using the hardened `rke2-hardened-default` Cluster API `ClusterClass` (`aws`, `azure`, `gcp`, `vsphere`, `docker`).
- **Git Bridge & Argo CD Adapter:** Opens branches and PRs/MRs across GitHub, GitLab, or local GitOps repositories and verifies live Argo CD sync status.
- **Optional Rancher Inventory Adapter (`internal/rancher`):** Discovers and links Rancher clusters (`/api/v1/rancher/clusters`, `/api/v1/rancher/sync`) with deep links while keeping Argo CD as the sole GitOps engine.

### Rancher-Inspired Cluster Explorer UI (`internal/explorer`, `ui/`)
- **Cluster Context Switcher & Dashboard:** Real-time CPU/Memory/Pods capacity gauges, cluster agent health, Argo CD sync state, and recent cluster events.
- **Export Kubeconfig:** Structured OIDC kubeconfig export via API (`GET /api/v1/clusters/{id}/kubeconfig?download=1`), Web UI modal, and CLI (`opencube cluster kubeconfig <id> -o kubeconfig.yaml` with `0600` permissions).
- **Full Resource Explorer:** Nodes, Namespaces, Workloads & Pods (with secret-redacted YAML viewer and sidecar badges), Services & Events, and a **CRDs Explorer** with live Custom Resource YAML inspection.
- **Docked Pod Drawer — Logs & Guarded Pod Shell:** Filterable/downloadable Pod Logs plus an interactive **Execute Shell** (`POST /api/v1/clusters/{id}/explorer/pods/{ns}/{pod}/exec`) restricted to human operators/admins under a read-only diagnostic allowlist (`free`, `ps`, `df`, `env`, `curl`, etc.) with every allowed and denied command logged to the immutable audit ledger.

### Enterprise Security, Multi-Tenancy & Air-Gap
- **Zero-Trust Identity:** Least-privilege read-only `opencube-agent`, SPIFFE/SPIRE JWT-SVID cluster-agent attestation (`--spiffe-trust-domain`, `--spiffe-jwks-url`), and multi-IdP OIDC with group-to-role/tenant mapping.
- **Soft Multi-Tenancy & Hub-of-Hubs:** Tenant-scoped isolation across APIs, policies, and audit trails with `allowed_git_orgs` and `max_clusters` quotas (`opencube tenant ...`).
- **Immutable Audit Trail & Air-Gap Ready:** Trigger-protected append-only SQLite `audit_events` ledger, secret-free Provider Registry, and full Air-Gap + SPIRE deployment manifests under [`deploy/airgap/`](deploy/airgap/).

---

## Screenshots

### Workloads, Pods & Guarded Diagnostic Pod Shell
Inspect pods, stream logs, run allowlisted read-only diagnostics (`free -m`), and see OpenCube Guardrails block destructive commands (`rm -rf /tmp`) in real time:

![Workloads and Guarded Diagnostic Pod Shell](docs/screenshots/guarded-pod-shell.png)

### CRDs Explorer & Live YAML Inspector
Browse registered `opencube.io`, `argoproj.io`, and `cluster.x-k8s.io` CRDs and inspect live Custom Resource manifests:

![CRDs Explorer and Live YAML Inspector](docs/screenshots/crds-explorer.png)

### Agentic GitOps Proposals & Unified YAML Diff
Review declarative remediation PRs with Hybrid RCA summaries, reviewer quorum enforcement, and Argo CD reconciliation status:

![Agentic GitOps Proposals and Unified YAML Diff](docs/screenshots/gitops-proposals-diff.png)

### Immutable Audit Trail
Every cluster import, CAPI provision, policy evaluation, `auto-git` merge, kubeconfig export, and diagnostic shell execution is recorded in a trigger-protected SQLite ledger:

![Immutable Audit Trail](docs/screenshots/immutable-audit-trail.png)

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

Open `http://127.0.0.1:8080` in your browser, or drive the agentic workflow from the CLI:

```bash
./bin/opencube login --email sre@opencube.io --role admin

# Create a tenant with Git org boundaries & cluster quota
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

## Architecture, Manifests & Testing

- **Architecture Design Spec:** [`docs/superpowers/specs/2026-11-25-opencube-architecture-design.md`](docs/superpowers/specs/2026-11-25-opencube-architecture-design.md)
- **CRDs (`GuardrailPolicy`, `ClusterRegistration`, `Proposal`, `SidecarInject`):** [`deploy/crds/opencube-v1-crds.yaml`](deploy/crds/opencube-v1-crds.yaml)
- **Hardened RKE2 CAPI `ClusterClass`:** [`deploy/capi/rke2-clusterclass.yaml`](deploy/capi/rke2-clusterclass.yaml)
- **Self-Hosted Hub & Agent RBAC:** [`deploy/hub/opencube-hub.yaml`](deploy/hub/opencube-hub.yaml) · [`deploy/agent/opencube-agent-rbac.yaml`](deploy/agent/opencube-agent-rbac.yaml)
- **Air-Gap & SPIRE Deployment Pack:** [`deploy/airgap/`](deploy/airgap/)
- **Example Guardrail Policies:** [`examples/policies/guardrail-examples.yaml`](examples/policies/guardrail-examples.yaml)

```bash
make test
go test -count=1 -race ./... && go vet ./...
```

## License

Apache License 2.0 — see [`LICENSE`](LICENSE).
