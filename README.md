# OpenCube

**OpenCube** (`v0.4.0`) is an open-source platform designed to turn Kubernetes and multi-cluster infrastructure operations into an **agentic, policy-governed GitOps workflow**.

Instead of manual firefighting or risky live cluster mutations, OpenCube pairs **live spoke-cluster observability** (outbound-only Agent Reverse Tunnel + SSE streaming), **autonomous operational agents** (deterministic rules, custom signed `Runbook` CRDs, and optional tool-calling BYO LLM Root-Cause Analysis), **declarative Guardrails**, **Git PRs & Argo CD reconciliation with post-merge soak verification & automatic Git rollback**, and a **Rancher-inspired Cluster Explorer UI** — so teams can move safely from human-approved proposals to policy-bounded autonomy across their entire fleet.

**Live Interactive Demo:** [https://opencube-demo.onrender.com](https://opencube-demo.onrender.com) *(Sign in on the Dev OIDC screen as `sre@opencube.io` / `admin`; Render free-tier instances wake up and auto-seed in ~30–50s after idle spin-down).*

![OpenCube Cluster Explorer Dashboard](docs/screenshots/cluster-dashboard.png)

---

## The Agentic Loop: What OpenCube Does — and Does Not Do

OpenCube automates the closed operational loop (**Observe → Diagnose with Read-Only Tools → Propose / Auto-Merge in Git → Reconcile via Argo CD → Soak-Verify / Auto-Rollback → Audit**) while enforcing strict least-privilege boundaries:

| OpenCube **DOES** | OpenCube **DOES NOT** |
|---|---|
| **Observe live clusters over an outbound-only Agent Reverse Tunnel:** streams live Nodes, Namespaces, Workloads, Pods, CRDs, Events, Pod Logs (SSE `Follow Logs`), and guarded diagnostic `pod_exec` (K8s WebSocket v5/v4), with automatic fallback to `gitops-projection` when an agent is offline | **Never requires inbound firewall openings to spoke clusters** — the Hub never initiates inbound connections to spoke Kubernetes APIs |
| **Run Hybrid & Tool-Calling Root-Cause Analysis (RCA):** fast-path deterministic rules paired with an optional Hub-scoped BYO LLM (`OpenAI-compatible`) executing a bounded read-only tool loop (`get_pod_logs`, `get_workload_manifest`, `get_recent_git_commits`, `get_cluster_events`) with secret scrubbing, `ToolTrace` timelines, and offline heuristic fallback | **Never runs imperative `kubectl apply` or live mutations** from agents or sidecars — every cluster state change goes exclusively through Git PRs / surgical Git reverts reconciled by **Argo CD** |
| **Patch plain YAML, Helm `values.yaml`, and Kustomize overlays:** supports `rightsize-memory`, `rollback-image`, `scale-replicas`, `tune-probe`, `set-env`, and `annotate-pod-template`, plus custom HMAC-signed `Runbook` CRDs (`runbooks.opencube.io`) and offline dry-run security validation | **Does not modify application source code** and **never stores Git tokens or LLM API keys inside workload clusters**, cluster agents, or sidecars |
| **Verify merges & auto-rollback regressions:** enforces a configurable post-merge soak window on `auto-git` merges and automatically opens/merges a surgical `git revert` on post-merge high/critical regressions (with rollback cooldown to prevent thrashing) | **Never reads Kubernetes `Secret` objects** (`opencube-agent` RBAC strictly excludes `secrets`, and Hub/Agent scrub sensitive env vars, PEM keys, Bearer tokens, and CRD secret fields before UI/LLM exposure) |
| **Govern autonomy via `GuardrailPolicy` CRDs & Enterprise Controls:** `deny`, `propose` (multi-reviewer quorum), single-cluster `auto-git`, Canary-gated cross-cluster rollouts, PostgreSQL HA, stateless OIDC PKCE (S256) SSO, ChatOps webhooks (Slack/Teams/Generic), and Prometheus `/metrics` | **Never uses Rancher Fleet**, **blocks destructive live pod commands** on both Hub and Agent independently, **blocks multi-replica SQLite HA** in Helm, and performs **offline** schema/security dry-run validation (not live `kubectl --dry-run=server`) |

---

## Platform Capabilities

### Track 1 — Live Kubernetes Agent Reverse Tunnel & Streaming Explorer (`internal/tunnel`, `internal/agent`, `internal/hub/sse.go`)
- **Outbound-Only Reverse Tunnel:** `opencube-agent` maintains an authenticated outbound HTTPS/SSE tunnel to Hub (`--enable-tunnel=true`), eliminating inbound spoke-cluster firewall rules while periodically reloading rotated Kubernetes ServiceAccount tokens.
- **Live Explorer with Graceful Fallback:** Nodes, Namespaces, Workloads, Pods, Events, CRDs, Pod Logs, and Guarded Pod Shell route over the live tunnel (`X-OpenCube-Data-Source: live-tunnel`) when connected and fall back seamlessly to `gitops-projection` when disconnected (displaying an explicit live/projection badge in the UI).
- **Bearer-Only SSE Streaming:** Tenant-isolated control-plane event stream (`/api/v1/stream/events`) and live `Follow Logs` pod log streaming (`/api/v1/clusters/{id}/explorer/pods/{ns}/{pod}/logs/stream`) enforce `Authorization: Bearer` headers (rejecting `?token=` query parameters) with per-cluster/per-user concurrency caps.
- **Defense-in-Depth Guarded Pod Shell:** Live K8s WebSocket v5/v4 `pod_exec` re-evaluates the read-only diagnostic command allowlist (`free`, `ps`, `df`, `env`, `printenv`, stdout-only `wget -qO-`, loopback `curl`, etc.) independently on **both** Hub and Agent, scrubs multi-line secret env vars, and logs every allowed/denied command to the immutable audit ledger.

### Track 2 — Agentic Autonomy, Helm/Kustomize, Signed Runbooks & Soak Auto-Rollback (`internal/llm`, `internal/gitbridge`, `internal/hub/verify_rollback.go`)
- **Bounded Tool-Calling BYO LLM RCA:** Hub-scoped OpenAI-compatible Chat Completions (`--llm-endpoint`, `--llm-api-key`, `--llm-model`) with SSRF/redirect refusal, read-only tool loop (`get_pod_logs`, `get_workload_manifest`, `get_recent_git_commits`, `get_cluster_events`), multi-line PEM/Bearer/credential redaction, collapsible `ToolTrace` in UI, and offline deterministic fallback (`opencube-heuristic-v2`).
- **Helm, Kustomize & Plain YAML Patchers + Dry-Run Security Validator:** Auto-detects plain manifests, Helm `values.yaml`, and Kustomize `kustomization.yaml` (deep-merging inline patches with namespace scoping). Offline `ValidateManifestDryRun` validates schemas and blocks privilege escalations (`privileged`, `allowPrivilegeEscalation`, `hostPID`/`hostNetwork`/`hostIPC`, dangerous capabilities, sensitive `hostPath` mounts).
- **Custom Signed `Runbook` CRDs (`runbooks.opencube.io`):** Tenant-scoped declarative remediation rules (`opencube runbook apply|list|get|delete` & Console UI) with HMAC-SHA256 signing (`?sign=true`, admin-only) binding enabled state and spec to prevent signature replay or unauthorized overrides.
- **Post-Merge Soak & Surgical Auto-Rollback:** `auto-git` merges stamp a soak window (`--soak-duration`, default `15m`). Post-merge high/critical regressions automatically trigger a surgical `git revert` (reverting only touched files on GitHub/GitLab/local Git), transition the proposal to `rolled_back`, activate cooldown, and record `proposal.auto_rolled_back`. Operators can also manually **Verify** or **Rollback** merged proposals.

### Track 3 — Enterprise HA, OIDC PKCE SSO, ChatOps & Multi-Tenancy (`internal/store`, `internal/auth`, `internal/notify`, `ui/`)
- **Dual Storage Engine (SQLite + PostgreSQL HA):** Zero-config SQLite for single-replica/dev deployments, plus full `PostgresStore` (`--db-driver=postgres`, `--database-url`) with `pg_advisory_lock`-serialized startup migrations, `FOR UPDATE` transactional concurrency locks, and an idempotent append-only `audit_events` immutability trigger.
- **Corporate OIDC PKCE (S256) Browser SSO:** Multi-IdP OIDC Authorization Code + PKCE (`/api/v1/auth/oidc/{config,login,callback,exchange}`) with AES-256-GCM stateless sealed flow cookies and short-lived handoff tokens — works seamlessly across HA Hub replicas and stays active even when `--enable-dev-oidc=false`.
- **SSRF-Hardened ChatOps Notifications:** Asynchronous bounded-queue webhooks for **Slack Block Kit**, **Microsoft Teams Adaptive Cards v1.4**, and **HMAC-SHA256 Generic webhooks** (`--chatops-webhook-url`, `/api/v1/notifications/{config,test}`) with private/loopback/metadata/NAT64 IP & DNS-rebinding protection.
- **Zero-Trust Identity & Soft Multi-Tenancy:** SPIFFE/SPIRE JWT-SVID cluster-agent attestation (`--spiffe-trust-domain`, `--spiffe-jwks-url`), tenant-scoped isolation with `allowed_git_orgs` and `max_clusters` quotas, CAPI `rke2-hardened-default` provisioning, opt-in workload observer sidecars (`SidecarInject` CRD), and optional Rancher inventory sync (keeping Argo CD as sole reconciler).

### Track 4 — Production Observability, Packaging & CI (`internal/telemetry`, `charts/opencube`, `.github/workflows/ci.yml`)
- **Zero-Dependency Prometheus `/metrics`:** Exposes Prometheus `0.0.4` metrics (`opencube_build_info`, HTTP request counters/histograms with strict bounded route normalization, signal/guardrail/proposal/RCA/audit/ChatOps counters, and live `opencube_agent_tunnels_active` gauge) with optional `--metrics-bearer-token`.
- **Hardened Non-Root Containers & Production Helm Chart:** Multi-stage non-root (`65532:65532`, `readOnlyRootFilesystem`, dropped `ALL` capabilities) [`Dockerfile.hub`](Dockerfile.hub) and [`Dockerfile.agent`](Dockerfile.agent), plus the [`charts/opencube/`](charts/opencube/) Helm chart featuring HPA, SSE-ready Ingress, NetworkPolicy, SPIFFE CSI support, and an HA safety guard blocking multi-replica SQLite or missing shared signing secrets.
- **End-to-End CI Pipeline:** [`.github/workflows/ci.yml`](.github/workflows/ci.yml) runs `ui` typecheck/build, `go vet`, `go test -count=1 -race ./...`, Helm lint + HA guard checks, Docker builds, and a live `kind` cluster smoke E2E deploying Hub + Agent via Helm and verifying `/metrics` and an active reverse tunnel.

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
Every cluster import, CAPI provision, policy evaluation, `auto-git` merge, rollback, kubeconfig export, and diagnostic shell execution is recorded in a trigger-protected SQLite or PostgreSQL ledger:

![Immutable Audit Trail](docs/screenshots/immutable-audit-trail.png)

---

## Quickstart

### 1. Build Binaries (including Embedded Web UI)

```bash
make build
```

This builds:
- `bin/opencube-hub` — Self-hosted Hub API + embedded Rancher-style React UI (`ui/dist`)
- `bin/opencube-agent` — Scoped least-privilege cluster agent with outbound reverse tunnel
- `bin/opencube` — Operator CLI (`--json` supported across commands)

### 2. Start OpenCube Hub

**Local / Single-Node (SQLite + Dev OIDC):**
```bash
./bin/opencube-hub \
  --listen=127.0.0.1:8080 \
  --hub-mode=multi \
  --enable-dev-oidc=true
```

**Production HA (PostgreSQL + OIDC PKCE + ChatOps + Metrics):**
```bash
./bin/opencube-hub \
  --listen=:8080 \
  --db-driver=postgres \
  --database-url="postgres://opencube:secret@postgres.internal:5432/opencube?sslmode=require" \
  --signing-secret="<shared-32+-byte-secret>" \
  --enable-dev-oidc=false \
  --oidc-issuer-url="https://idp.corp.example" \
  --oidc-client-id="opencube-web" \
  --chatops-webhook-url="https://hooks.slack.com/services/..." \
  --metrics-bearer-token="<prometheus-scrape-token>"
```

**Optional — Connect a BYO LLM for Live Tool-Calling RCA** (any OpenAI-compatible Chat Completions endpoint; keys stay strictly in Hub memory):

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

# Manage custom signed Runbooks
./bin/opencube runbook list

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

### 3. Deploy to Kubernetes with Helm

```bash
helm upgrade --install opencube charts/opencube \
  --namespace opencube-system --create-namespace \
  --set hub.db.driver=postgres \
  --set hub.databaseUrl="postgres://opencube:secret@postgres.internal:5432/opencube?sslmode=require" \
  --set hub.signingSecret="<shared-32+-byte-secret>" \
  --set hub.replicas=2
```

---

## Architecture, Manifests & Testing

- **Architecture Design Spec:** [`docs/superpowers/specs/2026-11-25-opencube-architecture-design.md`](docs/superpowers/specs/2026-11-25-opencube-architecture-design.md)
- **V4 Production Autonomy Plan:** [`docs/superpowers/plans/2026-11-28-opencube-v4-production-autonomy-plan.md`](docs/superpowers/plans/2026-11-28-opencube-v4-production-autonomy-plan.md)
- **CRDs (`GuardrailPolicy`, `ClusterRegistration`, `Proposal`, `SidecarInject`, `Runbook`):** [`deploy/crds/opencube-v1-crds.yaml`](deploy/crds/opencube-v1-crds.yaml)
- **Production Helm Chart & Dockerfiles:** [`charts/opencube/`](charts/opencube/) · [`Dockerfile.hub`](Dockerfile.hub) · [`Dockerfile.agent`](Dockerfile.agent)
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
