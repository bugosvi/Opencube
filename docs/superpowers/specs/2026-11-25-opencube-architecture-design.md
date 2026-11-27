# OpenCube Architecture Design

**Status:** Approved — V1 in implementation  
**Date:** 2026-11-25  
**Scope:** Full product vision (implementation is phased: V1 → V2 → V3)

---

## 1. Overview

OpenCube is an open-source **autonomous container infrastructure platform**: a layered multi-cluster control plane that combines hardened cluster lifecycle, GitOps delivery, and an agentic management layer under strict safety boundaries.

**Primary wedge:** unified multi-cluster governance with an intelligent agent layer—without requiring organizations to replace their existing Kubernetes, identity, monitoring, or GitOps tooling.

**Core safety invariant:** agents do not mutate live cluster desired-state directly. They propose or commit changes through Git; **Argo CD** reconciles desired state. Guardrails decide whether an action is denied, proposed for human review, or allowed to flow automatically into Git within explicit policy.

```
┌─────────────────────────────────────────────────────────┐
│  Surfaces: UI · CLI · API (same control plane)          │
├─────────────────────────────────────────────────────────┤
│  OpenCube Hub (self-hosted)                             │
│  Guardrails · Agent Orchestration · Policy · Audit      │
├──────────────────┬──────────────────────────────────────┤
│  Delivery        │  Cluster Lifecycle                   │
│  Argo CD         │  CAPI (core)                         │
│  (or existing    │  Rancher hub = recommended, optional │
│   Argo instance) │  Import existing clusters first-class│
├──────────────────┴──────────────────────────────────────┤
│  Workload plane: cluster agents + opt-in sidecars       │
│  Default distro template: RKE2 ClusterClass (not required)│
└─────────────────────────────────────────────────────────┘
```

---

## 2. Goals and Non-Goals

### Goals

- Let organizations with **existing technology** adopt OpenCube without a rip-and-replace.
- Provide a **self-hosted Hub** that runs in single-cluster or multi-cluster (hub-and-spoke) mode.
- Use **CAPI** as the standard cluster lifecycle abstraction; treat **Rancher** as a recommended but optional hub experience.
- Keep **RKE2** as the default ClusterClass / reference hardened distribution when provisioning new clusters—not as a hard requirement for imported clusters.
- Enforce **policy-driven autonomy** (Guardrails) across cluster, namespace, severity, and action.
- Run a **hybrid agent model**: deterministic rules for fast detection and known remediations; LLM assistance for investigation and complex proposals.
- Expose **UI, CLI, and API** as first-class equals over one control plane API.
- Support flexible Git topologies with a clear default (repo-per-cluster + central policy repo).

### Non-Goals (product-level)

- Replacing enterprise monitoring backends (Prometheus, Datadog, etc.) as a long-term metrics store.
- Replacing corporate IdP / SSO.
- Forcing Rancher, CAPI provisioning, or a new Argo CD instance on day one.
- Unbounded autonomous writes to production clusters outside GitOps + Guardrails.
- Building a full competing “Rancher/OpenShift clone”; OpenCube’s differentiation is **safe agentic GitOps governance** on multi-cluster estates.

---

## 3. Audiences

OpenCube targets all of the following; packaging and adapters differ, contracts stay the same:

| Audience | How they typically adopt |
|----------|---------------------------|
| Platform / SRE (enterprise) | Import existing clusters; BYO OIDC, Argo, Prometheus; often air-gapped later |
| Managed Kubernetes / private cloud providers | API-first Hub; CAPI providers; white-label-friendly control plane |
| Small–medium DevOps teams | Opinionated defaults: Hub + agent + Argo; optional Rancher; RKE2 when greenfield |

**Adoption principle:** *Adoption over greenfield.* Import path is first-class and must work before provisioning path.

---

## 4. Architectural Approach

**Chosen approach: Layered Platform**

1. **Base / lifecycle** — CAPI core; Rancher optional; RKE2 default ClusterClass for new clusters; import for existing.
2. **Delivery** — Argo CD as desired-state engine (BYO or Hub-managed).
3. **Control** — OpenCube Hub + Guardrails + audit.
4. **Agents** — Cluster agents always; workload sidecars opt-in but first-class in the model.
5. **Surfaces** — UI / CLI / API on one API.

### Alternatives considered

| Approach | Why not chosen |
|----------|----------------|
| Full-stack distribution only (mandatory RKE2+Argo+Hub) | Blocks organizations with existing clusters and managed Kubernetes |
| Thin agent framework only (BYO everything, no Hub product) | Weak multi-cluster product identity; harder enterprise governance story |

### Rancher and CAPI posture

| Component | Posture |
|-----------|---------|
| **CAPI** | Core abstraction for *new* cluster lifecycle |
| **Rancher** | Soft dependency — recommended hub UX/inventory when present; not required for OpenCube core |
| **RKE2** | Default provisioned distribution via ClusterClass; not required for imported clusters |
| **Argo CD** | Required *conceptually* as GitOps reconciler; instance may be existing or Hub-installed |
| **Fleet** | Out of scope as OpenCube’s GitOps engine (avoid dual sources of truth) |

**Responsibility split:** CAPI/Rancher = how clusters live; Argo + Agents + Guardrails = how desired state changes safely.

---

## 5. Core Components

| Component | Responsibility | Adoption notes |
|-----------────────────────|----------------|
| **OpenCube Hub** | API, UI backend, CLI backend, orchestration, audit store | Self-hosted; single or multi-cluster mode |
| **Guardrails Engine** | Autonomy decisions before any agent action | CRDs + evaluation pipeline |
| **Agent Runtime** | Rules engine + LLM investigator | Cluster-level agents; sidecars opt-in |
| **Git Bridge** | PRs/commits; maps outcomes back to proposals | GitHub, GitLab, Bitbucket, etc. |
| **Argo CD Adapter** | Sync/health; Application / AppProject registration | Hub-managed or BYO Argo |
| **CAPI Adapter** | Create/upgrade/delete clusters | Optional if import-only |
| **Rancher Adapter** | Inventory / deep links into Rancher when present | Soft dependency |
| **Cluster Importer** | kubeconfig / OIDC join for existing clusters | First-class path |
| **Signal Bus** | Normalizes events/alerts/metrics triggers for agents | Adapters to existing observability |

---

## 6. Data Flows

### 6.1 Safe remediation (primary)

```
Signal (metrics / logs / K8s events / alerts)
  → Rules (fast path) and/or LLM (investigate)
  → Guardrails: deny | propose | auto-git | (rare) runtime-allowlist
  → Git Bridge opens PR or commits to allowed branch
  → Argo CD syncs desired state
  → Hub records audit + outcome
```

Agents do **not** `kubectl apply` desired-state changes to the target cluster. Limited runtime diagnostics (read-only or allowlisted exec) may be permitted only when Guardrails explicitly allow and must be audited separately from the GitOps path.

### 6.2 Onboard existing cluster

```
Import (kubeconfig / OIDC)
  → Inventory + readiness checks
  → Install cluster agent (least privilege)
  → Bind Git repo (create or link)
  → Register Argo Application(s) / AppProject
  → Attach Guardrails profile (default: propose-only)
```

### 6.3 Provision new cluster (optional path)

```
Hub API/UI → CAPI Cluster (default RKE2 ClusterClass)
  → Cluster Ready → continue from agent install as in 6.2
```

### 6.4 Workload sidecar (opt-in)

- Enabled via annotation and/or CRD; mutating webhook / operator injects sidecar.
- Sidecar is a **local observer/assistant** (logs, probes, anomaly hints).
- Sidecar **never** talks to Git directly; it emits observations to the cluster agent / Hub.
- No annotation/CRD → no sidecar.

---

## 7. Agent Identity

**Principle:** strong, short-lived, auditable identity; no long-lived secrets in pods or Git for agent write paths.

| Agent type | In-cluster identity | External identity (Git / LLM / Hub) |
|------------|---------------------|--------------------------------------|
| **Cluster agent** | Dedicated ServiceAccount; read-heavy RBAC; write limited to OpenCube local CRDs | OIDC/workload identity to Hub; Git via dedicated app identity (e.g. GitHub App) scoped to bound repos |
| **Sidecar** | Per-workload or shared sidecar SA; permissions limited to that pod/namespace | **No** direct Git or LLM provider keys; forwards to cluster agent / Hub |
| **Hub controllers** | SAs on management cluster | Manage policy/audit; per-cluster credentials are scoped—not a global kubeconfig god-mode |

### Identity rollout

1. **Default (all versions that ship auth):** Kubernetes projected ServiceAccount tokens + OIDC to Hub; GitHub App / GitLab app identities for Git Bridge.
2. **Optional (later):** SPIFFE/SPIRE when the organization already runs it or opts into the air-gap hardening pack.
3. **LLM credentials:** held at Hub or tenant scope—never in sidecars.
4. **Audit chain:** every action carries `actor_id` along `sidecar → cluster-agent → guardrails → git-bridge`.

---

## 8. Workload Observability

**Principle:** OpenCube **consumes** signals from the organization’s stack; it does not replace that stack.

```
Existing stack (Prometheus · Loki/ELK · OTel · cloud metrics · Alertmanager)
        │  adapters (read / webhooks)
        ▼
 OpenCube Signal Bus  →  Rules (fast) / LLM (investigate)
        │
        ▼
  Incident / Proposal objects  →  GitOps path
```

| Layer | What is observed | Who collects |
|-------|------------------|--------------|
| Cluster | Node/API health, agent heartbeats | Cluster agent |
| Workload | Golden signals, events, log pointers | Metrics adapters + opt-in sidecar for deep context |
| GitOps | Argo sync/health, drift, failed sync | Argo adapter |
| Agent | Proposals, allow/deny, PR outcomes | Hub audit |

**Product boundary:** Hub provides incident/proposal timelines and **deep links** into existing Grafana/Datadog/etc. It does not become the system of record for long-term metrics storage in the full vision’s primary design (may be revisited only as an optional appliance later—not required).

**Adapter priority (vision):**

1. Kubernetes Events (required)
2. Prometheus (required baseline)
3. OpenTelemetry
4. Alertmanager webhooks
5. Optional: Datadog, CloudWatch, Azure Monitor, etc.

---

## 9. Guardrails and Autonomy

Guardrails are the decision layer before any agent effect.

### Policy model

```
GuardrailPolicy (scope: global | cluster | namespace | label-selector)
  ├── match: signals, actions, resources, severity
  ├── effect: deny | propose | auto-git | runtime-allowlist
  ├── constraints: time windows, blast radius, required reviewers
  └── escalation: on low confidence or policy miss
```

**Default for every new or imported cluster:** `propose-only`.

**`auto-git`** only after an explicit profile (for example: restart Deployment, rollback Argo Application in listed namespaces).

### Severity → typical effect

| Severity | Default effect |
|----------|----------------|
| info / low | observe; optional ticket |
| medium | propose (PR) |
| high | propose + required reviewers |
| critical | propose + page; auto only if a signed runbook policy matches |

### Blast radius controls

- Caps on namespaces touched, replica deltas, and forbidden system namespaces (unless allowlisted).
- Cross-cluster mutating actions remain `propose` (or deny) until a late, explicitly designed policy class exists.

### Audit (mandatory)

Every decision records: `actor → evidence → policy_id → effect → git_ref/pr → argo_sync_result` (when applicable).

---

## 10. Hub Modes and Onboarding

### Hub modes

- **Single:** Hub runs on the same cluster it manages (SMB / POC).
- **Multi:** Hub on a management cluster; spokes imported and/or CAPI-managed.

### Onboarding paths (all first-class)

| Path | When | Outcome |
|------|------|---------|
| **Import** | Existing cluster (EKS, AKS, GKE, OpenShift, RKE2, …) | Agent + Git bind + Argo register + Guardrails `propose-only` |
| **CAPI provision** | New cluster | Default RKE2 ClusterClass → same pipeline as import from agent install onward |
| **Rancher-linked** | Rancher already present | Inventory via adapter; OpenCube layer on top (soft) |

### Hub state

**Holds:** cluster registry, policy attachments, agent status, incident/proposal timeline, bindings to Git/Argo, audit events, deep links to monitoring.

**Does not require:** Rancher, CAPI provisioning, replacement of Argo/IdP/Prometheus.

---

## 11. Git Topology

OpenCube supports multiple layouts; organizations pick one per estate (or per tenant).

| Topology | Description |
|----------|-------------|
| **A. Mono-repo** | All clusters and policy in one repository |
| **B. Repo-per-cluster (default)** | One repo per cluster **plus** a central repo for Guardrails / global policy |
| **C. Hub-of-hubs** | Org-level global policy repo; team/env/cluster repos for workloads |

**Default recommendation:** **B**.

Git Bridge must enforce: agents only write to repos bound to that cluster/tenant; branch protection and required reviewers are respected when effect is `propose`.

---

## 12. Surfaces (API · CLI · UI)

All three are first-class and call the **same** control plane API. No UI-only business logic.

### API

- Versioned HTTP API (`/v1`), OIDC-protected.
- Primary resources: `Clusters`, `Policies`, `Agents`, `Signals`, `Incidents`, `Proposals`, `GitBindings`, `ArgoBindings`, `AuditEvents`.
- Every mutating call is authorized and audited.

### CLI (`opencube`)

- Examples: `login`, `cluster import|list`, `policy apply|get`, `proposal list|show|approve`, `agent status`, `sidecar enable`.
- Human output plus `--json` for automation.
- Same authz model as UI (OIDC / device flow).

### UI

- Multi-cluster views: agent health, sync/drift, incidents/proposals.
- Policy (Guardrails) management and audit timeline.
- Deep links to PRs, Argo CD, and existing monitoring UIs.
- Single- and multi-cluster modes share UX patterns with a cluster switcher.

| Action | API | CLI | UI |
|--------|-----|-----|-----|
| Import cluster | ✓ | ✓ | ✓ |
| Attach policy | ✓ | ✓ | ✓ |
| Review proposal | ✓ | ✓ | ✓ |
| Enable sidecar | ✓ | ✓ | ✓ |

---

## 13. Security Summary

- **Self-hosted** control plane; suitable for enterprise and air-gapped variants (air-gap pack in later phase).
- **BYO OIDC** IdP for humans.
- **Least-privilege** agent RBAC; sidecars narrower than cluster agents.
- **Git app identities** with least repo scope; no shared god tokens.
- **No direct desired-state mutation** by agents; GitOps reconcile path is mandatory for state changes.
- **Guardrails default deny-automation** (`propose-only`) until operators opt into autonomy.
- **Immutable audit** of proposals, policy decisions, and sync outcomes.
- Optional **SPIFFE/SPIRE** for stronger service identity in hardened deployments.

---

## 14. Roadmap: Full Vision vs Delivery Phases

The specification describes the **full vision**. Implementation is explicitly phased.

### V1 — Safe Propose on Existing Clusters

**Goal:** An organization with existing Kubernetes gets agents + GitOps proposals without replacing its stack.

| In scope | Out of scope (later) |
|----------|----------------------|
| Hub single/multi (basic) | CAPI provisioning |
| Cluster import | Deep Rancher adapter |
| Cluster agent: rules + propose → PR | LLM investigator |
| Guardrails: `deny` / `propose` only | `auto-git` |
| Argo adapter (install or BYO) | Sidecars |
| Git Bridge for GitHub/GitLab | Broad signal adapters beyond K8s Events + Prometheus baseline |
| API + CLI + minimal UI (clusters, proposals, policies) | Advanced policy editor UX |
| OIDC login + basic audit | SPIFFE |

**V1 success criteria:** import → agent healthy → rule-driven proposal → PR → Argo sync → audit trail visible in API/CLI/UI.

### V2 — Policy Autonomy + Intelligence

| In scope | Deferred to V3 |
|----------|----------------|
| Guardrails `auto-git` for allowlisted runbooks | Cross-cluster auto actions |
| LLM investigate / RCA (BYO LLM endpoint) | Built-in long-term metrics store |
| Sidecar opt-in (annotation/CRD) | Full Rancher extension-store UX |
| Additional adapters (Alertmanager, OTel, …) | |
| Richer UI: policy editor, incident timeline | |
| CAPI provision + default RKE2 ClusterClass | |

### V3 — Platform Hardening & Ecosystem

- Full Rancher-linked inventory UX
- SPIFFE/SPIRE integration
- Hub-of-hubs Git topology + soft multi-tenant isolation
- Cross-cluster policies (still Guardrails-bound)
- Provider marketplace adapters, additional IdPs, hardened air-gap pack

### Delivery order

```
Full spec (this document)
  → Implementation plan for V1
  → Implement & verify V1
  → Implementation plan for V2
  → …
```

---

## 15. Open Source Project Shape (vision)

- **License:** Apache-2.0 (enterprise-friendly; confirmed as the project default).
- **Repos:** Hub, agents, adapters, UI, CLI, docs, example Guardrails policies, example ClusterClasses.
- **Extension points:** signal adapters, Git providers, CAPI infrastructure providers, LLM providers, Rancher adapter.
- **Compatibility matrix:** documented per release for Kubernetes versions, Argo CD versions, optional Rancher/CAPI versions.

---

## 16. Decisions Log

| Decision | Choice | Rationale |
|----------|--------|-----------|
| Deliverable now | Full architecture spec; code later in V1/V2/V3 | Align vision before implementation |
| Product approach | Layered platform | Fits greenfield and existing estates |
| Multi-cluster wedge | Yes | Primary differentiator vs plain GitOps + AI-ops glue |
| Autonomy | Policy-driven Guardrails | Safe default; progressive autonomy |
| Hub | Self-hosted; single or multi | Enterprise + SMB |
| Intelligence | Hybrid rules + LLM | Fast path + deep investigation |
| Sidecars | Core model, opt-in per workload | First-class without forced injection |
| Surfaces | UI + CLI + API equal | Providers and humans |
| Git default | Repo-per-cluster + central policy repo | Isolation + global governance |
| Lifecycle | CAPI core; Rancher soft; RKE2 default Class | Standards + optional familiar hub |
| Existing tech | First-class import / BYO | Non-negotiable adoption requirement |
| GitOps engine | Argo CD (not Fleet) | Single desired-state story for agents |
| Observability | Consume existing stacks | Avoid rip-and-replace |
| Agent Git access | Only Git Bridge; sidecars no Git | Clear trust boundary |

---

## 17. Spec Follow-Ups (non-blocking for this document)

These are detailed in implementation plans, not required to accept this architecture:

- Exact CRD OpenAPI schemas for GuardrailPolicy, Proposal, ClusterRegistration, SidecarInject
- Concrete RBAC Role manifests per agent type
- Threat model document (STRIDE) for Hub and Git Bridge
- UI information architecture wireframes
- CNCF alignment discussion

---

## 18. Approval

- [x] Architecture overview approved  
- [x] Components, identity, observability approved  
- [x] Guardrails and Hub/onboarding approved  
- [x] Surfaces approved  
- [x] Phased roadmap (V1/V2/V3) approved  
- [x] This written spec reviewed for implementation planning  

**Next step after approval:** write the V1 implementation plan (`writing-plans`), then implement V1 only.
