# OpenCube V1 Implementation Plan ("Safe Propose on Existing Clusters")

**Date:** 2026-11-28  
**Architecture Spec:** [`docs/superpowers/specs/2026-11-25-opencube-architecture-design.md`](../specs/2026-11-25-opencube-architecture-design.md)  
**Scope:** V1 delivery phase strictly (§14.1 of Architecture Design)

---

## 1. V1 Objective & Success Criteria

Enable an organization with existing Kubernetes clusters to onboard clusters into a self-hosted OpenCube Hub, run least-privilege cluster agents with deterministic remediation rules, evaluate actions against Guardrails (`deny` / `propose` only), open Git Pull Requests / Merge Requests via Git Bridge, reconcile via Argo CD (existing BYO or Hub-linked), and inspect/approve everything identically across **API, CLI, and Web UI** with an immutable audit chain.

**End-to-End Verification Gate:**
`cluster import → agent healthy → signal ingested → rule-driven proposal → Guardrails evaluation → Git PR opened → human approval → Argo CD sync tracked → immutable audit trail visible in API, CLI, and UI`.

**Explicitly Out of Scope in V1 (deferred to V2/V3 per spec):**
- `auto-git` autonomous merges (Guardrails strictly enforce `deny` or `propose` in V1)
- LLM investigator / RCA
- Workload sidecar injection
- CAPI cluster provisioning & deep Rancher adapter
- SPIFFE/SPIRE identity

---

## 2. Repository Layout

```text
Opencube/
├── cmd/
│   ├── opencube-hub/         # Self-hosted Hub server (API + embedded UI + orchestrator)
│   ├── opencube-agent/       # Least-privilege cluster agent (K8s events + Prometheus + heartbeats)
│   └── opencube/             # First-class operator CLI (--json and human tables)
├── internal/
│   ├── domain/               # Canonical V1 resource models & validation
│   ├── store/                # SQLite persistent state + append-only immutable audit log
│   ├── auth/                 # OIDC JWT verifier, dev OIDC issuer, scoped cluster-agent tokens
│   ├── guardrails/           # Policy evaluation (deny/propose, blast radius, forbidden ns, reviewers)
│   ├── signals/              # Signal normalization (K8s Events + Prometheus baseline) & incident correlation
│   ├── rules/                # Deterministic remediation rules + declarative K8s YAML patch/diff builder
│   ├── gitbridge/            # Git provider interface: GitHub API, GitLab API, and local Git repo engine
│   ├── argocd/               # Argo CD adapter (BYO HTTP API client + Application/AppProject manifest gen)
│   ├── hub/                  # /api/v1 HTTP server, onboarding orchestrator, proposal lifecycle
│   └── agent/                # Cluster agent runtime loop (K8s watcher, Prometheus poller, Hub reporter)
├── ui/                       # React + TypeScript + Vite + Tailwind multi-cluster console
├── deploy/
│   ├── crds/                 # GuardrailPolicy, ClusterRegistration, Proposal CRDs
│   ├── hub/                  # Self-hosted Hub Kubernetes manifests
│   └── agent/                # Least-privilege ServiceAccount + ClusterRole + Deployment template
├── examples/
│   └── policies/             # Sample GuardrailPolicy YAML manifests
└── Makefile                  # Build, test, lint, and local demo targets
```

---

## 3. Component Design & Contracts

### 3.1 Domain Resources & Persistent Store (`internal/domain`, `internal/store`)
- **Resources:** `Cluster`, `GitBinding`, `ArgoBinding`, `GuardrailPolicy`, `AgentStatus`, `Signal`, `Incident`, `Proposal`, `AuditEvent`.
- **Hub Modes:** `single` (manages local cluster) and `multi` (central hub managing imported spokes).
- **Git Topologies:** `repo-per-cluster` (default), `mono-repo`, `hub-of-hubs`.
- **Immutable Audit Chain:** Every state-changing API call, Guardrails evaluation, Git PR creation, human approval/rejection, and Argo sync update writes an append-only `AuditEvent` containing `actor_id`, `actor_type`, `cluster_id`, `evidence`, `policy_id`, `effect`, `proposal_id`, `git_ref`, `pr_url`, and `argo_sync_result`. SQLite triggers prevent `UPDATE` or `DELETE` on `audit_events`.

### 3.2 Authentication & Scoped Identity (`internal/auth`)
- **Human & Automation Auth:** OIDC Bearer JWTs validated against configured OIDC issuer JWKS (`--oidc-issuer-url`, `--oidc-client-id`), plus an opt-in local OIDC-compatible token issuer (`--enable-dev-oidc`) supporting `opencube login` and browser login in single-binary/POC setups.
- **Cluster Agent Identity:** Per-cluster scoped enrollment tokens / Kubernetes projected ServiceAccount tokens (`actor_id = system:agent:<cluster-id>`). An agent token issued for `cluster-a` is rejected if used to report heartbeats or signals for `cluster-b`.

### 3.3 Guardrails Engine (`internal/guardrails`)
- **V1 Effects:** `deny` and `propose` only. Submitting or evaluating a policy with `auto-git` returns a validation error in strict API creation or clamps to `propose` with an explicit V1 safety reason.
- **Default Onboarding Posture:** Importing any cluster automatically attaches a cluster-scoped `default-propose-only` policy unless a stricter `deny` rule matches.
- **Blast Radius Enforcement:**
  - Protected system namespaces (`kube-system`, `kube-public`, `kube-node-lease`, `opencube-system`, `argocd`) are denied unless explicitly listed in `constraints.allowlisted_namespaces`.
  - `max_replica_delta` caps horizontal scaling proposals.
  - `max_namespaces` caps multi-namespace proposals (V1 proposals target 1 namespace).
  - `high` and `critical` severities automatically enforce `required_reviewers >= 1`.

### 3.4 Signal Bus & Deterministic Rules (`internal/signals`, `internal/rules`)
- **Adapters:**
  1. Kubernetes Events (`OOMKilled`, `CrashLoopBackOff`, `ImagePullBackOff`, `Unhealthy`, `FailedScheduling`)
  2. Prometheus baseline (`container_memory_working_set_bytes`, `kube_pod_container_status_restarts_total`, HTTP 5xx / CPU saturation queries & alert payloads)
- **Built-in Deterministic Rules (no LLM):**
  1. `oom-memory-rightsize`: Bumps container memory limits/requests safely (+50% up to policy bound) in Workload Git manifest.
  2. `crashloop-image-pin-rollback`: Reverts unstable container image tag to previous known-good revision in Git manifest.
  3. `saturation-replica-scale`: Scales Deployment `replicas` within `max_replica_delta` in Git manifest.
  4. `probe-initial-delay-tune`: Extends `initialDelaySeconds` on recurring startup probe failures in Git manifest.
- **Safety Invariant:** Rules output pure declarative YAML changes + unified diffs targeting the cluster's bound Git repository path. Zero `kubectl apply` / cluster write calls exist in the agent or Hub.

### 3.5 Git Bridge & Argo CD Adapter (`internal/gitbridge`, `internal/argocd`)
- **Git Bridge Providers:**
  - `github`: GitHub REST v3 (branch ref creation, file commit, Pull Request creation, reviewer assignment, PR merge/close on operator approval/rejection).
  - `gitlab`: GitLab REST v4 (branch creation, commit actions, Merge Request creation, merge/close).
  - `local`: Real `git` repository engine creating branches, commits, and tracked local PR refs on disk—enabling deterministic, offline E2E verification with real Git history.
- **Repo Binding Enforcement:** Git Bridge verifies `proposal.ClusterID == gitBinding.ClusterID` before writing any branch or PR.
- **Argo CD Adapter:**
  - Supports BYO Argo CD server (`base_url` + bearer token) to query `/api/v1/applications/{name}` sync/health status and trigger refresh, plus offline/declarative mode generating `AppProject` and `Application` manifests and recording sync state transitions.

### 3.6 Unified Control Plane Surfaces (`cmd/opencube-hub`, `cmd/opencube`, `ui/`)
- **HTTP API (`/api/v1`):** Single source of business logic for clusters, policies, agents, signals, incidents, proposals, git-bindings, argo-bindings, and audit-events.
- **CLI (`opencube`):** Cobra CLI supporting `login`, `status`, `cluster import|list|get|agent-manifest`, `policy apply|list|get`, `agent list|status`, `signal emit`, `incident list`, `proposal list|show|approve|reject`, and `audit list`, with `--json` on every command.
- **Web UI (`ui/`):** React + TypeScript + Tailwind console embedded into `opencube-hub` binary. Provides Single/Multi cluster switcher, Cluster Import wizard + K8s manifest generator, Proposals review queue with unified YAML diff + Guardrails trace + deep links (PR, Argo CD, Prometheus/Grafana), Policies view, and immutable Audit Trail.

---

## 4. Implementation Sequence & Commits

1. **Step 1 (Plan):** Commit this V1 implementation plan and mark spec approved.
2. **Step 2 (Core & Auth):** Implement `internal/domain`, `internal/store` (SQLite + immutable audit triggers), and `internal/auth` (OIDC + scoped agent JWTs) with unit tests.
3. **Step 3 (Guardrails, Signals & Rules):** Implement `internal/guardrails`, `internal/signals`, and `internal/rules` with unit tests covering `deny`/`propose`, forbidden namespaces, blast radius, and YAML diffs.
4. **Step 4 (Git Bridge & Argo Adapter):** Implement `internal/gitbridge` (`github`, `gitlab`, `local`) and `internal/argocd` with tests against real local Git repos and mock GitHub/GitLab/Argo HTTP servers.
5. **Step 5 (Hub API, Agent & CLI):** Implement `internal/hub`, `internal/agent`, `cmd/opencube-hub`, `cmd/opencube-agent`, and `cmd/opencube` CLI + E2E lifecycle tests.
6. **Step 6 (Web UI & K8s Manifests):** Build `ui/` (React + TypeScript + Tailwind), embed into `opencube-hub`, and add `deploy/crds/`, `deploy/hub/`, `deploy/agent/`, and `examples/policies/`.
7. **Step 7 (Verification & Push):** Run full Go + UI test suites, run live Hub + Agent + CLI + Browser E2E walkthrough, record artifacts, commit, and push branch `cursor/opencube-v1-3789`.
