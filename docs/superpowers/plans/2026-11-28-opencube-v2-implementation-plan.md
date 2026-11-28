# OpenCube V2 Implementation Plan ("Policy Autonomy + Intelligence")

**Date:** 2026-11-28  
**Architecture Spec:** [`docs/superpowers/specs/2026-11-25-opencube-architecture-design.md`](../specs/2026-11-25-opencube-architecture-design.md) (§6, §7, §8, §9, §10, §12, §14.2)  
**Builds On:** [`docs/superpowers/plans/2026-11-28-opencube-v1-implementation-plan.md`](2026-11-28-opencube-v1-implementation-plan.md)  
**Scope:** V2 delivery phase strictly (§14.2 of Architecture Design)

---

## 1. V2 Objective & Scope Boundaries

OpenCube V2 advances the platform from propose-only remediation on imported clusters to **policy-bounded single-cluster GitOps autonomy, hybrid deterministic + BYO LLM root-cause analysis, opt-in workload sidecars, multi-source signal adapters, and Cluster API (CAPI) RKE2 cluster provisioning**—while preserving every V1 safety and security invariant.

| In Scope for V2 (§14.2) | Explicitly Deferred to V3 (§14.2 / §14.3) |
|-------------------------|-------------------------------------------|
| Guardrails `auto-git` for allowlisted runbooks (`cluster` / `namespace` scope) | Cross-cluster `auto-git` (`global` / `label-selector` autonomous actions) |
| BYO LLM Investigator + Hybrid RCA (`internal/llm`, Hub-scoped credentials) | Built-in long-term metrics storage |
| Opt-in workload sidecars (`SidecarInject` CRD + pod annotation + mutating webhook) | Full Rancher extension-store UX |
| Alertmanager webhook & OpenTelemetry signal bus adapters | SPIFFE/SPIRE workload identity |
| CAPI cluster provisioning + hardened default RKE2 `ClusterClass` | Multi-tenant hub-of-hubs isolation & air-gap pack |
| V2 UI: Incidents & RCA timeline, `auto-git` policy editor, Sidecars manager, CAPI provisioner | |

---

## 2. Architecture & Component Additions

```text
Opencube/
├── internal/
│   ├── domain/               # Extended V2 models: PolicyConstraints, RCAReport, SidecarBinding, CAPISpec
│   ├── guardrails/           # V2 Evaluate: auto-git allowlist, confidence gate, single-cluster clamp
│   ├── gitbridge/            # OpenProposalPR + automated MergeProposalPR for Guardrails auto-git
│   ├── llm/                  # BYO OpenAI-compatible Investigator + deterministic structured RCA fallback
│   ├── sidecar/              # Opt-in Pod mutating webhook (RFC 6902 JSONPatch) + SidecarInject CRD builder
│   ├── signals/              # K8s Events, Prometheus, Alertmanager webhook, and OpenTelemetry adapters
│   ├── capi/                 # Hardened RKE2 ClusterClass, Cluster, RKE2ControlPlaneTemplate, MachineDeployment
│   ├── store/                # SQLite V2 schema: sidecar_bindings, incidents.rca_json, proposals.confidence
│   └── hub/                  # Unified /api/v1 control plane orchestrating V1 + V2 surfaces
├── deploy/
│   ├── crds/                 # GuardrailPolicy (V2), ClusterRegistration, Proposal, SidecarInject CRDs
│   └── capi/                 # Reference rke2-hardened-default ClusterClass & control-plane templates
├── cmd/opencube-hub/         # Adds --llm-endpoint, --llm-api-key, --llm-model (Hub-only scope)
├── cmd/opencube/             # Adds incident investigate, sidecar enable|list|disable|manifest, cluster provision
└── ui/                       # React + TypeScript V2 console (Incidents/RCA, Policies, Sidecars, CAPI)
```

---

## 3. Detailed Subsystem Contracts

### 3.1 Guardrails `auto-git` for Allowlisted Runbooks (`internal/domain`, `internal/guardrails`, `internal/gitbridge`, `internal/hub`)
- **Extended `PolicyConstraints`:**
  - `allowlisted_runbooks []string`: Explicit action names or rule IDs (e.g., `rightsize-memory`, `scale-replicas`, `rule-oom-memory-rightsize`). Wildcards are never matched implicitly.
  - `min_confidence float64`: Minimum confidence required for autonomous merge (`0.0`–`1.0`; defaults to `0.80` when unset).
  - `require_signed_runbook bool`: Requires compiled/signed deterministic runbooks before `auto-git` can trigger.
- **V2 Single-Cluster Autonomy Boundary (§9, §14.2):**
  - `GuardrailPolicy.ValidateV2()` permits `deny`, `propose`, and `auto-git` (`ValidateV1()` remains intact for backward compatibility).
  - Policies with `effect: auto-git` on `scope: global` or `scope: label-selector` are **rejected at validation** and **clamped to `propose` at evaluation**—cross-cluster `auto-git` is strictly deferred to V3.
  - `effect: auto-git` requires `scope: cluster` or `scope: namespace` AND a non-empty `allowlisted_runbooks` list.
- **Evaluation Order & Safe Downgrade:**
  1. Protected system namespaces (`kube-system`, `opencube-system`, `argocd`, `cattle-system`, `cert-manager`) → `deny` unless in `allowlisted_namespaces`.
  2. Blast radius breaches (`max_replica_delta`, `max_namespaces`) → `deny`.
  3. For `effect: auto-git`: verify single-cluster/namespace scope, UTC maintenance window (`allowed_start_utc`–`allowed_end_utc`), `require_signed_runbook`, `action` or `rule_id` membership in `allowlisted_runbooks`, and `confidence >= min_confidence` (default `0.80`). Failure on any of these checks **downgrades cleanly to `propose`** with a descriptive `DecisionReason`.
- **Execution Path (`hub.Server` + `gitbridge.Bridge`):**
  - Agents still never run `kubectl apply`. When Guardrails returns `auto-git`, Hub opens a tracked PR on the cluster's bound repository and immediately merges it to `base_branch` with `approvedBy = "guardrails:auto-git:<policy_id>"`, refreshes Argo CD status (`synced` when live Argo confirms sync, `approved` when no live Argo API is configured), marks the incident `resolved`, and appends immutable `proposal.auto_git_applied` audit evidence.

### 3.2 BYO LLM Investigator & Hybrid RCA (`internal/llm`, `internal/store`, `internal/hub`)
- **Hybrid Execution Model (§2, §6.1, §8):**
  - Known signals (`OOMKilled`, `CrashLoopBackOff`, `HighSaturation`, `ProbeUnhealthy`) execute deterministic remediation rules on the fast path (`confidence = 0.92`, `signed_runbook = true`).
  - `high`/`critical` incidents and unmatched anomaly signals invoke `llm.Investigator` to produce a structured `domain.RCAReport` (`root_cause`, `confidence`, `recommended_action`, `summary`, `provider`, `model`, `analyzed_at`).
  - Persisted in SQLite on `incidents.rca_json` and propagated to `proposals.confidence` + `proposals.rca_summary`.
- **BYO Endpoint & Deterministic Fallback:**
  - Configured on `opencube-hub` via `--llm-endpoint`, `--llm-api-key`, `--llm-model`.
  - Enforces HTTPS (or loopback `localhost` / `127.0.0.1` / `::1` for local inference servers like Ollama/vLLM) and bounds HTTP responses via `io.LimitReader` (1 MiB).
  - When `--llm-endpoint` is unconfigured, `Investigator` uses a deterministic structured heuristic analyzer so air-gapped and zero-LLM deployments retain full RCA timelines.
  - **Secret Boundary (§7):** LLM API keys live exclusively in Hub memory and are never transmitted to cluster agents, sidecars, Git repositories, or API responses.

### 3.3 Opt-In Workload Sidecars (`internal/sidecar`, `deploy/crds/`)
- **Strict Opt-In Invariant (§6.4):**
  - `sidecar.Injector` mutates a Pod **only** when `metadata.annotations["opencube.io/sidecar-inject"] == "true"` (and not `"false"`) OR when the workload matches an enabled `SidecarBinding` for that `(cluster_id, namespace, workload)`. Unannotated/unbound pods receive zero mutation (`Allowed: true`, empty patch).
- **Least-Privilege Container & Identity (§7):**
  - Container `opencube-observer-sidecar` enforces `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `runAsNonRoot: true`, `seccompProfile: RuntimeDefault`, and `capabilities.drop: ["ALL"]`.
  - Uses workload/namespace-scoped ServiceAccount; carries **zero Git credentials** and **zero LLM keys**.
  - Emits local anomaly hints through the Cluster Agent to Hub (`POST /api/v1/sidecars/observations`), preserving the verifiable audit actor chain `sidecar:<ns>/<workload>->system:agent:<cluster-id>->hub`.
- **Kubernetes Native Artifacts:**
  - `SidecarInject` CRD (`sidecarinjects.opencube.io/v1alpha1`) rendered via structured `yaml.Marshal` (immune to YAML injection).
  - `AdmissionReview` v1 mutating webhook handler (`POST /api/v1/sidecars/webhook/mutate`) returning base64-encoded RFC 6902 `JSONPatch`.

### 3.4 Signal Bus Adapters: Alertmanager & OpenTelemetry (`internal/signals`, `internal/hub`)
- **Alertmanager (`internal/signals/alertmanager.go`):**
  - `NormalizeAlertmanagerWebhook` filters resolved alerts, merges common/alert labels & annotations, maps firing alerts (`KubePodOOMKilled`, `KubePodCrashLooping`, `CPUThrottlingHigh`, `ProbeUnhealthy`, or custom alert names) into DNS-1123-validated `domain.Signal` records (`source = "alertmanager"`), and validates deep-link URLs (`http`/`https` only).
- **OpenTelemetry (`internal/signals/otel.go`):**
  - `NormalizeOTelPayload` maps OTel resource/record attributes (`k8s.namespace.name`, `k8s.deployment.name`, `k8s.pod.name`, `service.name`) and metric/log anomaly records into `domain.Signal` records (`source = "opentelemetry"`).
- **Hub Ingestion Endpoints:**
  - `POST /api/v1/signals/alertmanager` and `POST /api/v1/signals/otel` enforce `rolesSignal` (`RoleAgent`, `RoleOperator`, `RoleAdmin`; `RoleViewer` forbidden) plus `auth.VerifyClusterScope` for scoped agents, feeding directly into Incident → Rules/LLM → Guardrails → Git Bridge.

### 3.5 CAPI Provisioning & Default Hardened RKE2 `ClusterClass` (`internal/capi`, `deploy/capi/`)
- **Provisioner (`internal/capi/provisioner.go`):**
  - Validates DNS-1123 cluster name, Kubernetes/RKE2 semver (`v1.x.y`), odd control-plane node counts, worker counts, and infrastructure provider (`aws`, `azure`, `gcp`, `vsphere`, `docker`).
  - Generates structured YAML via `yaml.Marshal` for `ClusterClass` (`rke2-hardened-default`), `RKE2ControlPlaneTemplate` (CIS profile, kernel protection, etcd secret encryption, anonymous-auth disabled), `Cluster`, and `MachineDeployment`.
- **Onboarding Parity (§6.3, §10):**
  - `POST /api/v1/clusters/provision` registers the cluster with `onboarding_path: "capi"`, `distribution: "rke2"`, attaches Git + Argo bindings + default `propose-only` Guardrail policy, mints a cluster-scoped agent token, records `cluster.capi_provisioned` in the immutable audit log, and returns CAPI + Agent + Argo manifests.

---

## 4. V2 API & CLI Matrix

| Capability | HTTP API (`/api/v1`) | CLI (`opencube`) | Web UI (`ui/`) |
|------------|----------------------|------------------|----------------|
| Run LLM / Hybrid RCA | `POST /api/v1/incidents/{id}/investigate` | `opencube incident investigate <id>` | Incidents & RCA Timeline ("Run LLM RCA") |
| Apply `auto-git` Policy | `POST /api/v1/policies` | `opencube policy apply -f <file>` | Guardrail Policy Editor (`auto-git` + allowlist) |
| Manage Opt-In Sidecars | `GET/POST /api/v1/sidecars`, `DELETE /api/v1/sidecars/{id}` | `opencube sidecar enable\|list\|disable\|manifest` | Sidecars Tab + CRD Modal |
| Mutate & Forward Sidecar | `POST /api/v1/sidecars/webhook/mutate`, `POST /api/v1/sidecars/observations` | — (K8s webhook / agent runtime) | Reflected in Signals, Incidents & Audit |
| Ingest Alertmanager / OTel | `POST /api/v1/signals/alertmanager`, `POST /api/v1/signals/otel` | `opencube signal emit` | Reflected in Incidents & Proposals |
| Provision CAPI RKE2 Cluster | `POST /api/v1/clusters/provision`, `GET /api/v1/clusters/{id}/capi-manifest` | `opencube cluster provision <name>` | "Provision CAPI (RKE2)" Modal + CAPI YAML |

---

## 5. Security Invariants Maintained Across V1 + V2

1. **Zero Direct Live Cluster Mutation:** Agents and Hub never execute `kubectl apply` on workload state; `propose` and `auto-git` both flow exclusively through Git Bridge + Argo CD.
2. **Strict Single-Cluster `auto-git` Boundary:** Global and label-selector `auto-git` policies are rejected/clamped in V2; every `auto-git` action must match an explicit `allowlisted_runbooks` entry and meet `min_confidence`.
3. **Strict Credential Compartmentalization:** Sidecars hold zero Git tokens and zero LLM keys; Cluster Agents hold zero Git tokens and zero LLM keys; BYO LLM keys never leave Hub memory; BYO LLM endpoints require HTTPS (or loopback).
4. **Input & Output Hardening:** DNS-1123 validation on namespaces/workloads/clusters, repository path traversal confinement, structured `yaml.Marshal` for all K8s/Argo/Agent/Sidecar/CAPI manifests, `safeHttpUrl` in UI, explicit CORS allowlist (no `*`), and SQLite trigger-enforced immutable `audit_events`.
