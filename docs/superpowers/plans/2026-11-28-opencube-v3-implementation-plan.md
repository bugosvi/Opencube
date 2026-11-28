# OpenCube V3 Implementation Plan ("Platform Hardening & Ecosystem")

**Date:** 2026-11-28  
**Architecture Spec:** [`docs/superpowers/specs/2026-11-25-opencube-architecture-design.md`](../specs/2026-11-25-opencube-architecture-design.md) (§7, §9, §10, §11, §13, §14.3, §15)  
**Builds On:** [`docs/superpowers/plans/2026-11-28-opencube-v2-implementation-plan.md`](2026-11-28-opencube-v2-implementation-plan.md)  
**Scope:** V3 delivery phase strictly (§14.3 of Architecture Design)

---

## 1. V3 Objective & Scope Boundaries

OpenCube V3 completes the full architecture roadmap by delivering **Rancher-linked soft inventory onboarding, SPIFFE/SPIRE cryptographic workload identity, soft multi-tenant isolation with Hub-of-Hubs Git organization governance, Guardrails-bounded cross-cluster policies and canary rollouts, multi-IdP corporate OIDC with group-to-role mapping, cloud signal adapters (Datadog & AWS CloudWatch), an extensible Provider Registry, and a hardened air-gap deployment pack**—while preserving every V1 and V2 safety and security invariant.

| In Scope for V3 (§14.3) | Permanent Platform Non-Goals (§2) |
|-------------------------|-----------------------------------|
| Rancher-linked inventory adapter (`onboarding_path: "rancher"`, soft dependency, Argo CD only — never Fleet) | Replacing enterprise monitoring backends as a long-term metrics store |
| SPIFFE/SPIRE JWT-SVID workload identity (`spiffe://<trust-domain>/ns/opencube-system/sa/opencube-agent/cluster/<id>`) | Replacing corporate IdP / SSO |
| Soft multi-tenant isolation (`Tenant`, `tenant_id` scoping) + Hub-of-Hubs Git org boundaries | Forcing Rancher, CAPI provisioning, or a new Argo CD instance on day one |
| Guarded cross-cluster policies (`CrossClusterConstraints`, `MaxClusters`, `CanaryFirst`, quorum reviewers) | Direct live cluster desired-state mutation (`kubectl apply`) outside GitOps + Guardrails |
| Multi-IdP corporate OIDC (`OIDCProviders` with group-to-role & tenant claim mapping) | Using Rancher Fleet as a secondary GitOps engine |
| Datadog & AWS CloudWatch signal bus adapters, Provider Registry (`/api/v1/providers`), and hardened air-gap pack (`deploy/airgap/`) | |

---

## 2. Architecture & Component Additions

```text
Opencube/
├── internal/
│   ├── domain/               # V3 models: Tenant, Rancher cluster fields, SPIFFEID, CrossClusterConstraints, ValidateV3
│   ├── rancher/              # Optional Rancher v3 inventory adapter (/v3/clusters, SSRF/redirect/size hardened)
│   ├── auth/                 # SPIFFE JWT-SVID (RS256/ES256 + JWKS), Multi-IdP OIDC group-to-role, Principal.TenantID
│   ├── guardrails/           # V3 cross-cluster blast-radius cap, CanaryFirst staging, >=2 reviewer quorum, >=0.90 confidence gate
│   ├── signals/              # Cloud signal adapters: NormalizeDatadogWebhook & NormalizeCloudWatchAlarm
│   ├── providers/            # Provider Registry & release compatibility matrix (Spec §15)
│   ├── store/                # SQLite V3 schema: tenants table + idempotent PRAGMA table_info migrations & indexes
│   └── hub/                  # Unified /api/v1 v0.3.0 control plane: Rancher sync, Tenants, Cross-Cluster Proposals, Providers
├── deploy/
│   ├── crds/                 # Updated V3 OpenCube CRDs (cross_cluster, tenant_id, rancher)
│   └── airgap/               # Hardened offline deployment pack (images BOM, Hub + NetworkPolicy, SPIRE Agent, runbook)
├── cmd/opencube-hub/         # Adds --rancher-url, --rancher-token, --spiffe-trust-domain, --spiffe-jwks-url, --oidc-providers
├── cmd/opencube/             # Adds rancher list|sync, tenant list|create|delete, proposal cross-cluster, providers
└── ui/                       # React + TypeScript V3 console updates (Tenants, Rancher links, Cross-Cluster & Providers)
```

---

## 3. Detailed Subsystem Contracts

### 3.1 Full Rancher-Linked Inventory Adapter (`internal/rancher`, `internal/domain`, `internal/hub`, `cmd/opencube`)
- **Soft Dependency Posture (§4, §5, §10):**
  - Configured optionally via `--rancher-url` and `--rancher-token`. When unconfigured, OpenCube core import and CAPI paths operate with zero Rancher dependency.
  - Enforces strict endpoint validation: `https://` required for remote servers (`http://` allowed strictly on loopback `localhost` / `127.0.0.1` / `::1`), embedded userinfo rejected, cloud metadata hosts and link-local/unspecified IPs blocked, HTTP redirects refused (`http.ErrUseLastResponse`) so bearer tokens never leak across redirects, and response bodies capped (`io.LimitReader`).
- **Inventory Discovery & Deep Links:**
  - Queries `GET <rancher_url>/v3/clusters` and normalizes cluster ID, DNS-1123 name, provider/distribution (`rke2`, `eks`, `aks`, `gke`, `k3s`, `kubernetes`), state, node count, Kubernetes version, API server URL, labels, and Rancher Explorer deep link (`<rancher_url>/dashboard/c/<rancher_id>/explorer`).
- **GitOps Invariant — Argo CD Only, Never Fleet (§4, §16):**
  - `POST /api/v1/rancher/sync` links selected (or all unlinked) Rancher clusters with `onboarding_path: "rancher"`, attaches a Git binding + **Argo CD** `AppProject`/`Application` binding (explicitly rejecting `fleet` as a GitOps engine), attaches a default `propose-only` Guardrail policy, mints a cluster-scoped agent token, and records an immutable `cluster.rancher_linked` audit event.

### 3.2 SPIFFE/SPIRE Cryptographic Workload Identity (`internal/auth`, `internal/domain`, `internal/store`, `internal/hub`)
- **JWT-SVID Verification (§7, §13):**
  - `auth.Config` accepts optional `SPIFFETrustDomain` (e.g., `opencube.enterprise`), `SPIFFEJWKSURL` (HTTPS or loopback HTTP, redirect-blocked, cooldown-rate-limited), and `SPIFFESigningKeys` (`RS256` >= 2048-bit RSA and `ES256` P-256 ECDSA).
  - Strictly parses and validates `sub` URIs matching `spiffe://<trust-domain>/ns/opencube-system/sa/opencube-agent/cluster/<cluster-id>`.
  - Rejects mismatched trust domains, path traversal segments, query/fragment injection, non-agent namespaces or ServiceAccounts (including workload sidecar SAs), symmetric HMAC algorithms, and expired or wrong-audience (`opencube-hub`) tokens.
- **Automatic Cluster Confinement:**
  - Verified SVIDs populate `Principal{ActorID: spiffeID, Role: RoleAgent, ClusterID: clusterID, AuthMethod: "spiffe"}` so `auth.VerifyClusterScope` automatically confines every heartbeat, signal, and sidecar forwarding call to `<cluster-id>`.
  - `domain.AgentStatus.SPIFFEID` is cryptographically attested from the verified principal on heartbeat and persisted in SQLite (`agent_statuses.spiffe_id`).

### 3.3 Soft Multi-Tenant Isolation & Hub-of-Hubs Git Topology (`internal/domain`, `internal/store`, `internal/hub`, `cmd/opencube`)
- **Tenant Model & Migration (§10, §11):**
  - `Tenant` (`id`, `name`, `slug`, `global_policy_repo_url`, `allowed_git_orgs`, `max_clusters`, `created_at`) stored in `tenants`, with the `"default"` tenant seeded idempotently on migration.
  - Idempotent `PRAGMA table_info` migrations add `tenant_id` (default `'default'`) and composite indexes to `clusters`, `policies`, `proposals`, and `audit_events`.
- **Authorization & Scoping:**
  - `auth.Principal.TenantID` is populated from corporate OIDC `tenant` claims (or configured `TenantClaim`) and dev login `tenant_id`, defaulting to `"default"`.
  - Non-admin users (`operator`, `viewer`) can only list, inspect, or mutate resources in their bound `Principal.TenantID`; platform-wide global policies (`scope: "global"`, `tenant_id: "default"`) remain readable and evaluated across tenants, while non-default tenant policies never leak into other tenants.
  - `admin` users can manage tenants (`POST/DELETE /api/v1/tenants`, with deletion of `"default"` blocked) and filter control-plane listings via `?tenant_id=`.
- **Hub-of-Hubs Git Organization Governance (§11):**
  - When a tenant defines `allowed_git_orgs`, onboarding a cluster (`import`, `capi`, or `rancher`) validates that `repo_url` belongs to one of the tenant's allowed Git organizations/groups and enforces `max_clusters` quotas atomically inside the SQLite transaction.
  - When `git_topology: "hub-of-hubs"` is selected and `policy_repo_url` is omitted, the cluster binding automatically inherits the tenant's `global_policy_repo_url` and includes it in the rendered Argo CD `AppProject.spec.sourceRepos`.

### 3.4 Guarded Cross-Cluster Policies & Coordinated Proposals (`internal/domain`, `internal/guardrails`, `internal/hub`, `cmd/opencube`)
- **`CrossClusterConstraints` & `ValidateV3()` (§9, §14.3):**
  - Adds `enabled`, `max_clusters`, `canary_first`, `allow_cross_cluster_auto_git`, and `required_quorum_reviewers` to `PolicyConstraints`.
  - Keeps `ValidateV1()` and `ValidateV2()` intact. `ValidateV3()` permits cross-cluster `auto-git` (`scope: global` or `label-selector`, or cluster-unbound `namespace`) **only** when `CrossCluster.Enabled && CrossCluster.AllowCrossClusterAutoGit && CrossCluster.MaxClusters > 0 && len(AllowlistedRunbooks) > 0 && RequireSignedRunbook && MinConfidence >= 0.90`.
- **Blast Radius, Canary Staging & Quorum Evaluation:**
  - `guardrails.Engine.Evaluate` inspects `CandidateAction.AffectedClusters` (default `1`) and `IsCanary`:
    1. Denies immediately when `AffectedClusters > CrossCluster.MaxClusters`.
    2. Enforces `>= 2` human reviewers (or `RequiredQuorumReviewers` when higher) on all cross-cluster `propose` actions.
    3. When `CanaryFirst` is true on a multi-cluster `auto-git` policy, only the designated canary cluster (`IsCanary: true`) may auto-merge; remaining target clusters downgrade to `propose` with quorum review awaiting canary verification.
- **Coordinated Cross-Cluster Endpoint (`POST /api/v1/proposals/cross-cluster`):**
  - Resolves target clusters by explicit IDs or `label_selector` within the caller's authorized tenant, runs atomic pre-flight Guardrails blast-radius validation across all matched clusters, marks the first cluster as canary (`is_canary: true`), opens coordinated Git PRs via Git Bridge (never mutating live clusters), and appends a `proposal.cross_cluster_coordinated` audit event.

### 3.5 Multi-IdP OIDC, Cloud Signal Adapters, Provider Registry & Air-Gap Pack
- **Multi-IdP Corporate OIDC (`internal/auth`):**
  - `OIDCProviders []OIDCProviderConfig` enables simultaneous trust of multiple OIDC issuers (e.g., Okta, Microsoft Entra ID, Keycloak) with isolated per-issuer JWKS caches, configurable `RoleClaim`, `GroupsClaim`, `AdminGroups`, `OperatorGroups`, and `TenantClaim`. Unmapped authenticated users always default to `RoleViewer`, and OIDC tokens can never claim `RoleAgent`.
- **Cloud Signal Adapters (`internal/signals/cloud_adapters.go`):**
  - `NormalizeDatadogWebhook` and `NormalizeCloudWatchAlarm` (supporting direct EventBridge/CloudWatch JSON and SNS-wrapped alarm notifications) normalize firing workload alerts into DNS-1123-validated `domain.Signal` records via `POST /api/v1/signals/datadog` and `POST /api/v1/signals/cloudwatch`.
- **Provider Registry (`internal/providers/registry.go`):**
  - `GET /api/v1/providers` exposes active and available signal adapters, Git providers, CAPI infrastructure providers, LLM providers, Rancher/Argo lifecycle adapters, identity providers, and the V3 Kubernetes/RKE2/Argo/CAPI/Rancher/SPIRE compatibility matrix without exposing any secrets.
- **Hardened Air-Gap Pack (`deploy/airgap/`):**
  - Ships `images-manifest.yaml` (digest-pinned offline BOM), `opencube-airgap-hub.yaml` (offline Hub + default-deny egress `NetworkPolicy`), `spire-spiffe-agent.yaml` (SPIRE node/workload attestation for `opencube-agent`), and `README.md` operational runbook.

---

## 4. V3 API & CLI Matrix

| Capability | HTTP API (`/api/v1`) | CLI (`opencube`) | Web UI (`ui/`) |
|------------|----------------------|------------------|----------------|
| Preview Rancher Inventory | `GET /api/v1/rancher/clusters` | `opencube rancher list` | Clusters Tab (Rancher badge & deep link) |
| Sync Rancher Clusters | `POST /api/v1/rancher/sync` | `opencube rancher sync` | Clusters Tab ("Sync Rancher") |
| Manage Tenants | `GET/POST /api/v1/tenants`, `DELETE /api/v1/tenants/{id}` | `opencube tenant list\|create\|delete` | Header Tenant Switcher & Tenant Badge |
| Coordinated Cross-Cluster PRs | `POST /api/v1/proposals/cross-cluster` | `opencube proposal cross-cluster` | Proposals Tab (Canary & Coordination badges) |
| Cloud Signal Webhooks | `POST /api/v1/signals/datadog`, `POST /api/v1/signals/cloudwatch` | `opencube signal emit` | Incidents & Proposals Timeline |
| Inspect Ecosystem Providers | `GET /api/v1/providers` | `opencube providers` | Ecosystem / Overview Metadata |

---

## 5. Security Invariants Maintained Across V1 + V2 + V3

1. **Zero Direct Live Cluster Mutation:** Coordinated cross-cluster remediations, Rancher-linked spokes, and single-cluster actions exclusively produce Git commits/PRs reconciled by Argo CD—never live `kubectl apply` or dual-engine Fleet writes.
2. **Cryptographic & Scoped Agent Identity:** Both Hub HMAC tokens and SPIFFE JWT-SVIDs enforce `VerifyClusterScope` (`ns/opencube-system/sa/opencube-agent/cluster/<id>`); sidecars never hold Git, LLM, or cluster-agent SPIFFE credentials.
3. **SSRF & Credential Leak Prevention:** Rancher, BYO LLM, OIDC/SPIFFE JWKS, and Argo CD adapters enforce HTTPS (or loopback HTTP), forbid userinfo and link-local/metadata IPs, disable HTTP redirects (`http.ErrUseLastResponse`) when sending bearer credentials, and bound response sizes.
4. **Tenant & Repository Confinement:** Non-admin principals cannot read or mutate cross-tenant clusters, incidents, proposals, sidecars, policies, or audit events; Hub-of-Hubs `allowed_git_orgs` confines cluster Git bindings to approved organizations; SQLite `audit_events` remains trigger-immutable.
