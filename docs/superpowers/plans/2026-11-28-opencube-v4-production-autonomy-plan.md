# OpenCube V4 Implementation Plan ("Production Autonomy & Live Fleet")

**Date:** 2026-11-28  
**Architecture Spec:** [`docs/superpowers/specs/2026-11-25-opencube-architecture-design.md`](../specs/2026-11-25-opencube-architecture-design.md)  
**Prerequisites:** V1 (`a4f1881^`), V2 (`a4f1881`), V3 + Rancher Explorer (`6dec626`..`a78eba3`)  
**Target Version:** `v0.4.0` (`internal/hub/server.go` `Version = "v0.4.0"`)  
**Target Branch:** `cursor/opencube-v4-production-3789`

---

## 1. V4 Objective, Non-Negotiable Guardrails & Delivery Tracks

OpenCube V1–V3 established multi-cluster onboarding (`import`, `capi`, `rancher`), Guardrails (`deny`, `propose`, `auto-git`, cross-cluster canary/quorum), single-shot BYO LLM RCA, SPIFFE/SPIRE + multi-IdP OIDC JWT verification, and a GitOps-projected Rancher-style Cluster Explorer.

**OpenCube V4 ("Production Autonomy & Live Fleet")** upgrades OpenCube from a single-node SQLite / GitOps-projection control plane into a production-grade, horizontally scalable, live-streaming autonomous fleet platform across **4 sequential, independently testable tracks**:

| Track | Subsystem Focus | Core Deliverables |
| :--- | :--- | :--- |
| **Track 1** | **Live K8s Agent Reverse Tunnel & Streaming Explorer** | Outbound-only HTTP/SSE reverse control tunnel (`internal/tunnel/broker.go`), real K8s REST API & guarded exec proxy in `internal/agent/tunnel_client.go`, transparent `live-tunnel` vs `gitops-projection` Explorer routing, and tenant-scoped `Authorization: Bearer` SSE streams (`internal/hub/sse.go`). |
| **Track 2** | **Multi-Step Tool-Calling RCA, Helm/Kustomize Patchers, Custom Runbooks & Auto-Rollback** | Bounded 5-turn read-only tool-calling RCA loop (`internal/llm/investigator.go`), Helm `values.yaml` & Kustomize `kustomization.yaml` auto-detection/patchers + dry-run validator (`internal/gitbridge/patchers.go`), HMAC-SHA256 signed `Runbook` CRDs/API/CLI, and post-merge soak verification + automatic `git revert` rollback (`internal/hub/verify_rollback.go`). |
| **Track 3** | **Store Interface + PostgreSQL, Real OIDC PKCE Login, ChatOps & UI Upgrades** | `store.Store` interface (`internal/store/interface.go`), `PostgresStore` (`pgx/v5/stdlib` + `$1` rebinding + immutable `audit_events` triggers), OIDC Authorization Code + PKCE (`internal/auth/pkce.go`), SSRF-hardened Slack/Teams/Generic ChatOps (`internal/notify/chatops.go`), and React console upgrades (`ui/`). |
| **Track 4** | **Self-Observability (`/metrics`), Dockerfiles, Production Helm Chart & CI** | Pure-Go Prometheus `0.0.4` `/metrics` (`internal/telemetry/metrics.go`), multi-stage non-root `Dockerfile.hub` & `Dockerfile.agent`, production Helm chart (`charts/opencube/`), and GitHub Actions CI (`.github/workflows/ci.yml` with race tests, Helm/Docker checks, and `kind` live smoke job). |

### Non-Negotiable Architectural & Security Invariants Preserved in V4
1. **Git Remains the Sole Mutation Path for Workloads:** Even with the Track 1 Live Reverse Tunnel, the cluster agent NEVER mutates Kubernetes Deployments, StatefulSets, DaemonSets, Services, or Secrets. All remediations and rollbacks commit declarative YAML (plain K8s, Helm `values.yaml`, or Kustomize overlays) to Git and reconcile through Argo CD.
2. **Zero Inbound Connectivity to Spoke Clusters:** The Hub never dials spoke KubeAPIs directly. All live Explorer queries, logs, and guarded diagnostic probes traverse an **outbound-only** HTTP/SSE reverse tunnel initiated by `opencube-agent`.
3. **Defense-in-Depth Secret & Command Guardrails:**
   - The agent ClusterRole NEVER grants `get`/`list`/`watch` on Kubernetes `secrets`.
   - Workload container `env` / `secretKeyRef` values are redacted **inside the agent** before leaving the spoke cluster AND re-sanitized on the Hub.
   - `pod_exec` commands are validated against `explorer.EvaluatePodExecCommand` **on the Hub first** (denied commands are audited and NEVER dispatched over the tunnel) AND **re-evaluated inside `opencube-agent`** before touching the KubeAPI.
4. **Zero Bearer Tokens in URLs or Logs:** SSE streams (`/api/v1/stream/events`, `/logs/stream`) and OIDC PKCE callbacks NEVER accept or emit JWTs in URL query strings (`?token=` is explicitly rejected with `400 Bad Request`). Browser SSE uses `fetch` + `ReadableStream` with `Authorization: Bearer <jwt>`.
5. **Append-Only Immutable Audit Chain:** Both SQLite (`sqlite.go`) and PostgreSQL (`postgres.go`) enforce database-level `BEFORE UPDATE` / `BEFORE DELETE` triggers on `audit_events`.

---

## 2. V4 Repository Delta Overview

```text
Opencube/
├── cmd/
│   ├── opencube-hub/main.go                # [MOD] Wire tunnel broker, SSE hub, runbook key, soak window, DB driver (sqlite|postgres), OIDC PKCE, ChatOps, /metrics
│   ├── opencube-agent/main.go              # [MOD] Add --enable-tunnel (default true) & --tunnel-reconnect-max flags
│   └── opencube/main.go                    # [MOD] Add `runbook apply|list|get|delete` & `proposal verify|rollback` CLI commands
├── internal/
│   ├── domain/models.go                    # [MOD] Add RCAToolStep, Runbook + HMAC signing helpers, ProposalStatusRolledBack + soak/rollback fields, HubOverview V4 counters
│   ├── tunnel/
│   │   ├── broker.go                       # [NEW] Outbound HTTP/SSE reverse tunnel broker, session superseding, bounded pending calls, forgery checks
│   │   └── broker_test.go                  # [NEW] Concurrency/race, timeout cleanup, session supersede, cross-cluster forgery tests
│   ├── explorer/
│   │   ├── resources.go                    # [MOD] Export RedactPodSpecContainers/IsSensitiveEnv; add TunnelConnected & DataSource to ClusterSummary
│   │   └── pods.go                         # [MOD] Export pure EvaluatePodExecCommand(command, sidecarPort) for Hub + Agent shared enforcement
│   ├── agent/
│   │   ├── runtime.go                      # [MOD] Supervise TunnelClient alongside poll loop in Runtime.Run(ctx)
│   │   ├── tunnel_client.go                # [NEW] SSE tunnel consumer, real K8s REST proxy, K8s quantity parsers, stdlib WebSocket v5.channel.k8s.io pod_exec + defense-in-depth check
│   │   └── tunnel_client_test.go           # [NEW] Mock K8s API + Hub tunnel E2E tests (secret redaction, reconnect, agent-side exec rejection)
│   ├── llm/
│   │   ├── investigator.go                 # [MOD] Bounded 5-turn read-only OpenAI tool-calling loop, ToolExecutor interface, ToolTrace capture, single-shot & deterministic fallbacks
│   │   └── investigator_test.go            # [MOD] Multi-turn tool loop, maxToolTurns cap, unknown tool rejection, HTTP 400 fallback tests
│   ├── rules/
│   │   ├── engine.go                       # [MOD] EvaluateWithRunbooks (custom Runbooks + built-in rules) + Helm/Kustomize layout awareness
│   │   └── engine_v4_test.go               # [NEW] Custom runbook matching, priority ordering, HMAC signature verification tests
│   ├── gitbridge/
│   │   ├── bridge.go                       # [MOD] Integrate ValidateManifestDryRun pre-PR gate + RevertProposalMerge (local, github, gitlab)
│   │   ├── patchers.go                     # [NEW] DetectWorkloadLayout, PatchHelmValues, PatchKustomizeOverlay, ValidateManifestDryRun
│   │   └── patchers_test.go                # [NEW] Helm/Kustomize patching, dry-run rejection of privileged/malformed YAML, git revert (-m 1 & single-parent) tests
│   ├── store/
│   │   ├── interface.go                    # [NEW] Clean store.Store interface + shared sentinel errors
│   │   ├── sqlite.go                       # [MOD] Rename concrete struct to SQLiteStore, add runbooks table + proposals soak/rollback columns & atomic claim queries
│   │   ├── postgres.go                     # [NEW] PostgresStore via pgx/v5/stdlib, full DDL + audit immutability trigger, $1 rebinding, SQLSTATE 23505 mapping
│   │   └── postgres_test.go                # [NEW] Rebind unit tests, DDL/trigger verification, sqlmock/live-DSN behavioral parity tests
│   ├── auth/
│   │   ├── auth.go                         # [MOD] Accept Hub-issued `oidc-pkce` session tokens even when EnableDevOIDC=false
│   │   ├── pkce.go                         # [NEW] OIDC discovery cache, S256 PKCE generator, bounded single-use state+handoff store, token exchange & nonce-verified ID token check
│   │   └── pkce_test.go                    # [NEW] Mock IdP PKCE round-trip, state mismatch, replay rejection, nonce mismatch, open-redirect block tests
│   ├── notify/
│   │   ├── chatops.go                      # [NEW] SSRF/HTTPS-hardened async Slack Block Kit, Teams Adaptive Card, and HMAC-signed Generic webhook dispatcher
│   │   └── chatops_test.go                 # [NEW] Payload formatting, private-IP SSRF block, redirect block, non-blocking queue overflow tests
│   ├── telemetry/
│   │   ├── metrics.go                      # [NEW] Pure-Go Prometheus text 0.0.4 registry (counters, gauges, histograms, HTTP middleware)
│   │   └── metrics_test.go                 # [NEW] Exposition format 0.0.4 syntax, label escaping, histogram bucket monotonicity, concurrent race tests
│   └── hub/
│       ├── server.go                       # [MOD] Bump Version="v0.4.0", depend on store.Store, mount V4 routes, wire metrics/SSE/ChatOps/soak checks
│       ├── tunnel_handlers.go              # [NEW] GET /api/v1/agents/tunnel/stream, POST /api/v1/agents/tunnel/respond, GET /api/v1/clusters/{id}/tunnel/status
│       ├── explorer_handlers.go            # [MOD] Route via live tunnel (`X-OpenCube-Data-Source: live-tunnel`) with seamless `gitops-projection` fallback; pre-tunnel deny gate on pod_exec
│       ├── sse.go                          # [NEW] Tenant-scoped EventHub, GET /api/v1/stream/events & GET .../logs/stream (Bearer-only, query-token rejected)
│       ├── rca_tools.go                    # [NEW] Read-only ToolExecutor wiring live tunnel / GitOps repo / store events into Investigator
│       ├── runbook_handlers.go             # [NEW] /api/v1/runbooks CRUD + HMAC signature computation & verification
│       ├── verify_rollback.go              # [NEW] POST /api/v1/proposals/{id}/verify, POST .../rollback, and automatic soak regression rollback
│       ├── oidc_handlers.go                # [NEW] /api/v1/auth/oidc/{config,login,callback,exchange} + /api/v1/notifications/{config,test}
│       ├── server_v4_tunnel_test.go        # [NEW] Track 1 E2E tests
│       ├── server_v4_autonomy_test.go      # [NEW] Track 2 E2E tests
│       ├── server_v4_enterprise_test.go    # [NEW] Track 3 E2E tests
│       └── packaging_v4_test.go            # [NEW] Track 4 metrics, Dockerfiles, Helm chart & CI structural tests
├── ui/src/
│   ├── api.ts                              # [MOD] V4 TypeScript interfaces, `runbooks` NavSection, `streamSSE` fetch+ReadableStream helper
│   ├── App.tsx                             # [MOD] OIDC PKCE SSO login button + one-time `#oidc_handoff` exchange + live SSE refresh hook
│   └── components/
│       ├── Badge.tsx                       # [MOD] Add `rolled_back` status styling to ProposalStatusPill + DataSourcePill
│       ├── TopBar.tsx                      # [MOD] Live Tunnel vs GitOps Projection indicator pill
│       ├── Sidebar.tsx                     # [MOD] Add Custom Runbooks nav item & count badge
│       ├── ExplorerViews.tsx               # [MOD] Live Tunnel / GitOps Projection banner & live tunnel status details
│       ├── PodDrawer.tsx                   # [MOD] Live `Follow Logs` SSE toggle (Bearer header stream + AbortController)
│       ├── GitOpsViews.tsx                 # [MOD] Collapsible Multi-Step RCA Tool Trace timeline, Runbooks management view, Proposal Verify/Rollback controls
│       └── Modals.tsx                      # [MOD] Apply Custom Runbook YAML modal
├── deploy/
│   ├── crds/opencube-v1-crds.yaml          # [MOD] Add `runbooks.opencube.io` CRD + `rolled_back` state on `proposals.opencube.io`
│   └── agent/opencube-agent-rbac.yaml      # [MOD] Add read-only `pods/log`, `customresourcedefinitions`, `runbooks`, and guarded `pods/exec`
├── charts/opencube/                        # [NEW] Production Helm v2 chart (Hub, Agent, CRDs, HPA, Ingress, NetworkPolicy, Postgres secret wiring)
├── Dockerfile.hub                          # [NEW] Multi-stage Node 22 + Go 1.22 -> non-root Alpine runtime with git & healthcheck
├── Dockerfile.agent                        # [NEW] Multi-stage Go 1.22 -> distroless/minimal non-root 65532:65532 runtime
├── .dockerignore                           # [NEW] Exclude node_modules, bin, .git, local SQLite DBs from build context
└── .github/workflows/ci.yml                # [NEW] Go vet + race tests, UI typecheck/build, Docker builds, Helm lint/template, kind smoke E2E
```

---

## Track 1 — Live K8s Agent Reverse Tunnel + Streaming Explorer (SSE Logs & Events)

### 1.1 Outbound Reverse Control Tunnel Broker (`internal/tunnel/broker.go`)

Zero external dependencies (`net/http`, `sync`, `context`, `encoding/json`, `time`, `github.com/google/uuid`).

#### Types & Method Signatures
```go
package tunnel

const (
	OpListNodes        = "list_nodes"
	OpListNamespaces   = "list_namespaces"
	OpListWorkloads    = "list_workloads"
	OpListServices     = "list_services"
	OpListEvents       = "list_events"
	OpListCRDs         = "list_crds"
	OpListCRDInstances = "list_crd_instances"
	OpPodLogs          = "pod_logs"
	OpPodExec          = "pod_exec"
)

var (
	ErrTunnelDisconnected  = errors.New("agent reverse tunnel is not connected")
	ErrTunnelOverloaded    = errors.New("agent reverse tunnel max in-flight limit reached")
	ErrTunnelTimeout       = errors.New("agent reverse tunnel request timed out")
	ErrSessionSuperseded   = errors.New("agent reverse tunnel session superseded by newer connection")
	ErrCrossClusterForgery = errors.New("tunnel response cluster_id does not match pending request or agent scope")
	ErrUnknownRequestID    = errors.New("unknown or expired tunnel request_id")
)

type TunnelRequest struct {
	RequestID   string            `json:"request_id"`
	ClusterID   string            `json:"cluster_id"`
	Op          string            `json:"op"`
	Params      map[string]string `json:"params,omitempty"`
	DeadlineUTC time.Time         `json:"deadline_utc"`
}

type TunnelResponse struct {
	RequestID   string          `json:"request_id"`
	ClusterID   string          `json:"cluster_id"`
	StatusCode  int             `json:"status_code"`
	Payload     json.RawMessage `json:"payload,omitempty"`
	Error       string          `json:"error,omitempty"`
	CompletedAt time.Time       `json:"completed_at"`
}

type TunnelStatus struct {
	ClusterID       string     `json:"cluster_id"`
	Connected       bool       `json:"connected"`
	SessionID       string     `json:"session_id,omitempty"`
	AgentID         string     `json:"agent_id,omitempty"`
	ConnectedAt     *time.Time `json:"connected_at,omitempty"`
	LastHeartbeatAt *time.Time `json:"last_heartbeat_at,omitempty"`
	InFlightCount   int        `json:"in_flight_count"`
	DataSource      string     `json:"data_source"` // "live-tunnel" when Connected else "gitops-projection"
}

type BrokerOptions struct {
	MaxInFlightPerCluster int           // default 64
	SendBufferSize        int           // default 32
	DefaultCallTimeout    time.Duration // default 10 * time.Second
	HeartbeatInterval     time.Duration // default 15 * time.Second
	OnSessionChange       func(clusterID string, connected bool)
}

type Session struct {
	SessionID string
	ClusterID string
	AgentID   string
	SendCh    <-chan TunnelRequest
	Done      <-chan struct{}
}

func NewBroker(opts BrokerOptions) *Broker
func (b *Broker) RegisterSession(clusterID, agentID string) (sess *Session, unregister func())
func (b *Broker) TouchHeartbeat(clusterID, sessionID string)
func (b *Broker) IsConnected(clusterID string) bool
func (b *Broker) ConnectedClusterCount() int
func (b *Broker) Status(clusterID string) TunnelStatus
func (b *Broker) Call(ctx context.Context, clusterID, op string, params map[string]string) (*TunnelResponse, error)
func (b *Broker) DeliverResponse(authenticatedClusterID string, resp TunnelResponse) error
```

#### Broker Edge Cases & Concurrency Rules
1. **Graceful Session Superseding:** When an agent reconnects before the previous TCP connection's EOF is noticed, `RegisterSession(clusterID, agentID)` atomically replaces `b.sessions[clusterID]`, closes the old `session.done` channel (causing the old HTTP SSE handler to exit cleanly and failing any calls bound exclusively to the dead socket with `ErrSessionSuperseded`), and returns an `unregister` closure that deletes `b.sessions[clusterID]` **only if** `b.sessions[clusterID].SessionID == sess.SessionID`.
2. **Cross-Cluster Response Forgery Rejection:** Each `pendingCall` stores `{requestID, targetClusterID, sessionID, respCh}`. `DeliverResponse(authenticatedClusterID, resp)` verifies `authenticatedClusterID != ""` AND `resp.ClusterID == authenticatedClusterID` AND `pending.targetClusterID == authenticatedClusterID` BEFORE Lookup/Resolve; if mismatched, it leaves the legitimate `pendingCall` untouched and returns `ErrCrossClusterForgery` (mapped to HTTP `403 Forbidden` + security audit event).
3. **Zero Leak on Timeout:** `Call` always removes `requestID` from `b.pending` via `defer` regardless of whether `respCh`, `ctx.Done()`, or `sess.done` wins `select`. Buffered `respCh` (`make(chan TunnelResponse, 1)`) guarantees late `DeliverResponse` never blocks.

---

### 1.2 Shared Explorer Redaction & Command Policy Exports (`internal/explorer/`)

1. **`internal/explorer/resources.go`:**
   - Extend `ClusterSummary`:
     ```go
     TunnelConnected bool   `json:"tunnel_connected"`
     DataSource      string `json:"data_source,omitempty"` // "live-tunnel" | "gitops-projection"
     ```
   - Export `RedactPodSpecContainers(spec map[string]any)` and `IsSensitiveEnv(name, val string) bool` (wrapping existing `redactPodSpecContainers`, `isSensitiveEnvName`, `isSensitiveEnvValue`) so `internal/agent/tunnel_client.go` reuses identical redaction rules inside the spoke cluster.
2. **`internal/explorer/pods.go`:**
   - Extract pure policy function:
     ```go
     func EvaluatePodExecCommand(command string, sidecarPort int) (tokens []string, denyReason string, allowed bool)
     ```
   - Contains the exact read-only diagnostic rules currently inside `EvaluatePodExec`:
     - Rejects empty commands, shell chaining/redirection metacharacters (`;`, `|`, `&`, `>`, `<`, `` ` ``, `$`, `\`, newlines), and sensitive paths (`/var/run/secrets`, `/run/secrets`, `serviceaccount/token`, `/etc/shadow`, `/etc/kubernetes`, `.kube/config`, `id_rsa`, `.pem`).
     - Enforces strict binary allowlist (`ps`, `df`, `uptime`, `uname`, `id`, `whoami`, `ls`, `cat`, `netstat`, `ss`, and `wget` strictly pinned to `http://127.0.0.1:<sidecarPort>/metrics` or `/healthz`).
   - Refactor `EvaluatePodExec` to call `EvaluatePodExecCommand` first so projection behavior stays 100% identical to existing `explorer_test.go` expectations.

---

### 1.3 Agent Reverse Tunnel Client & Real K8s Proxy (`internal/agent/tunnel_client.go`, `internal/agent/runtime.go`, `cmd/opencube-agent/main.go`)

1. **Agent Config & Flags:**
   - Add `EnableTunnel bool` (default `true` when constructed via CLI; in `agent.NewRuntime(cfg)` treat `DisableTunnel bool` so existing unit tests `agent.Config{...}` can either run or skip tunnel cleanly without breaking existing tests — specifically add `DisableTunnel bool` on `agent.Config`, plus `--enable-tunnel` bool flag default `true` in `cmd/opencube-agent/main.go` which sets `DisableTunnel: !enableTunnel`, and `--tunnel-max-backoff` default `30s`!).
     - *Why `DisableTunnel bool` on `agent.Config`?* Existing tests in `internal/agent/runtime_test.go` construct `agent.Config{ClusterID: ..., HubURL: ...}` against mock Hub servers that do not expose `/api/v1/agents/tunnel/stream` unless tested; if `TunnelClient` handles `404 Not Found` by backing off quietly until `ctx.Done()`, both `EnableTunnel` default-on AND existing `runtime_test.go` tests pass cleanly with zero noise!
2. **Outbound SSE Loop (`TunnelClient.Run(ctx)`):**
   - Connects `GET {HubURL}/api/v1/agents/tunnel/stream` with `Accept: text/event-stream` and fresh `Authorization: Bearer <token>` from `r.resolveBearerToken(ctx)` (supporting SPIFFE SVID live rotation).
   - Uses a dedicated `http.Client` with `Transport` matching `hubClient.Transport` (custom TLS CA preserved) and `Timeout: 0` (streaming; idle liveness enforced by resetting a `45s` read watchdog timer on every `: heartbeat` or `event: request` line!).
   - Dispatches incoming `TunnelRequest` frames onto a bounded worker semaphore (`16` concurrent requests), executes the K8s operation under `context.WithDeadline(ctx, req.DeadlineUTC)`, and posts `TunnelResponse` (capped at `4 MiB`) to `POST {HubURL}/api/v1/agents/tunnel/respond`.
3. **Real K8s API Operations (`internal/agent/tunnel_client.go`):**
   - `list_nodes`: `GET {KubeAPIServerURL}/api/v1/nodes` -> parses K8s `NodeList`, computes CPU cores/millicores (`parseK8sCPUCores`) & memory GiB (`parseK8sMemoryGiB`), Ready condition, roles (`node-role.kubernetes.io/*`), `kubeletVersion`, `InternalIP` -> `[]explorer.NodeInfo`.
   - `list_namespaces`: `GET /api/v1/namespaces` + `GET /api/v1/pods` -> `[]explorer.NamespaceInfo` (active/terminating phase, pod counts, protected namespace flag).
   - `list_workloads`: `GET /apis/apps/v1/deployments`, `/apis/apps/v1/statefulsets`, `/apis/apps/v1/daemonsets`, `/api/v1/pods` -> builds `explorer.WorkloadsView`. **Mandatory redaction:** runs `explorer.RedactPodSpecContainers` on every workload/pod spec and scrubs container env vars with `explorer.IsSensitiveEnv` BEFORE JSON serialization. Never queries `/api/v1/secrets`.
   - `list_services`: `GET /api/v1/services` -> `[]explorer.ServiceInfo`.
   - `list_events`: `GET /api/v1/events?limit=200` -> `[]explorer.ClusterEvent` sorted descending by `lastTimestamp`/`eventTime`.
   - `list_crds`: `GET /apis/apiextensions.k8s.io/v1/customresourcedefinitions` -> `[]explorer.CRDInfo`.
   - `list_crd_instances`: looks up requested `crd_name` in `/apis/apiextensions.k8s.io/v1/customresourcedefinitions`, verifies `group != ""` (blocks core `v1` resources such as `secrets`), queries `/apis/{group}/{storageVersion}/{plural}` -> `explorer.CRDInstancesResponse` with `metadata.managedFields` stripped.
   - `pod_logs`: validates `namespace`, `pod`, and optional `container` via `domain.ValidateDNS1123Label`; clamps `tail_lines` (`1..2000`, default `200`) and optional `since_seconds`; calls `GET /api/v1/namespaces/{ns}/pods/{pod}/log?timestamps=true&tailLines=...` -> `explorer.PodLogsResponse`.
   - `pod_exec`:
     1. **Agent-side Defense-in-Depth:** Calls `explorer.EvaluatePodExecCommand(params["command"], sidecarPort)` FIRST. If `!allowed`, returns `explorer.PodExecResponse{Allowed: false, ExitCode: 126, DenyReason: reason, AuditedAction: "pod.exec_diagnostic"}` immediately without contacting KubeAPI.
     2. Validates `namespace`, `pod`, `container` via `domain.ValidateDNS1123Label`.
     3. Invokes `/api/v1/namespaces/{ns}/pods/{pod}/exec?command=...&stdout=true&stderr=true&tty=false` using stdlib HTTP/1.1 WebSocket upgrade (`Sec-WebSocket-Protocol: v5.channel.k8s.io, v4.channel.k8s.io`, reading multiplexed stream frames `1`=stdout, `2`=stderr, `3`=error status JSON up to `256 KiB` / `10s`), with fallback support for `200 OK` JSON in lightweight test servers.
4. **Least-Privilege Agent RBAC Update (`deploy/agent/opencube-agent-rbac.yaml` & `RenderLeastPrivilegeAgentManifest` in `internal/hub/server.go`):**
   - **CRITICAL Compatibility Note:** Preserve the exact **6 YAML documents** in the exact same order (`Namespace`, `ServiceAccount`, `ClusterRole`, `ClusterRoleBinding`, `Secret`, `Deployment`) in `RenderLeastPrivilegeAgentManifest` (`server_e2e_test.go` asserts `len(docs) == 6`, `docs[2]` is `ClusterRole`, `docs[4]` is `Secret`, and `guardrailpolicies` verbs are strictly `get, list, watch`!).
   - Expand `ClusterRole.rules` with:
     - `apiGroups: [""]`, `resources: ["pods/log"]`, `verbs: ["get"]`
     - `apiGroups: [""]`, `resources: ["pods/exec"]`, `verbs: ["create"]`
     - `apiGroups: ["apiextensions.k8s.io"]`, `resources: ["customresourcedefinitions"]`, `verbs: ["get", "list", "watch"]`
     - `apiGroups: ["argoproj.io", "cluster.x-k8s.io"]`, `resources: ["applications", "appprojects", "clusters", "machines"]`, `verbs: ["get", "list", "watch"]`
     - Add `"runbooks"` alongside `"guardrailpolicies"`, `"sidecarinjects"` (`verbs: ["get", "list", "watch"]`).
     - **NEVER** include `"secrets"` in any rule.

---

### 1.4 Hub Tunnel Handlers, Explorer Live Routing & Tenant SSE (`internal/hub/tunnel_handlers.go`, `explorer_handlers.go`, `sse.go`)

1. **Long-Lived SSE Write-Deadline Handling (`http.NewResponseController`):**
   - `cmd/opencube-hub/main.go` sets `http.Server.WriteTimeout = 60 * time.Second`. Every SSE endpoint (`tunnel/stream`, `stream/events`, `logs/stream`) MUST use `rc := http.NewResponseController(w)` and refresh `rc.SetWriteDeadline(time.Now().Add(30 * time.Second))` before each event/heartbeat write (with `15s` heartbeat ticker) so streams stay alive indefinitely while still timing out wedged TCP peers.
2. **Hub Endpoints & RBAC Matrix (Track 1):**
   | Method & Path | RBAC | Behavior |
   | :--- | :--- | :--- |
   | `GET /api/v1/agents/tunnel/stream` | `RoleAgent` (`VerifyClusterScope`) | Opens outbound reverse SSE stream for `p.ClusterID`; supersedes stale session; emits `event: request` and `: heartbeat`. |
   | `POST /api/v1/agents/tunnel/respond` | `RoleAgent` (`VerifyClusterScope`) | Delivers `TunnelResponse` (`<= 4 MiB`); rejects cross-cluster forgery with `403` + `tunnel.forgery_blocked` audit. |
   | `GET /api/v1/clusters/{id}/tunnel/status` | `rolesAllRead` (tenant-scoped) | Returns `tunnel.TunnelStatus` (`connected`, `session_id`, `agent_id`, `in_flight_count`, `data_source`). |
   | `GET /api/v1/clusters/{id}/explorer/*` | `rolesAllRead` (tenant-scoped) | Routes via `tunnelBroker.Call` when connected (`X-OpenCube-Data-Source: live-tunnel`); falls back cleanly to GitOps projection (`X-OpenCube-Data-Source: gitops-projection`) when disconnected or `?source=projection`. |
   | `POST /api/v1/clusters/{id}/explorer/pods/{ns}/{pod}/exec` | `rolesHumanWrite` (tenant-scoped) | Evaluates `explorer.EvaluatePodExecCommand` on Hub FIRST. If `deny`, audits `pod.exec_diagnostic` (`effect: deny`) and **NEVER** dispatches over tunnel. If allowed & tunnel connected, executes live via `OpPodExec`. |
   | `GET /api/v1/stream/events` | `rolesAllRead` (`Bearer` header ONLY) | Rejects `?token=`/`?access_token=`/`?jwt=` with `400`. Streams tenant-filtered `StreamEvent` SSE frames (`signal.ingested`, `incident.updated`, `proposal.updated`, `tunnel.connected`, `tunnel.disconnected`). |
   | `GET /api/v1/clusters/{id}/explorer/pods/{ns}/{pod}/logs/stream` | `rolesAllRead` (`Bearer` header ONLY) | Rejects URL query tokens with `400`. Streams incremental `event: log` SSE frames via live tunnel `OpPodLogs` (`since_seconds` + line ring-buffer dedup) or single projection snapshot + notice when offline. |
3. **CORS Exposure:** Add `w.Header().Set("Access-Control-Expose-Headers", "X-OpenCube-Data-Source")` in `withSecurityAndCORS` (`internal/hub/server.go`).

### 1.5 Track 1 Verification & Tests
- `internal/tunnel/broker_test.go`:
  - `TestBrokerConcurrentCallsAndTimeoutCleanup` (`-race` with 50 goroutines, verifies zero leaked pending entries on context cancel).
  - `TestBrokerSessionSuperseding` (new agent session cleanly closes superseded stream without unregistering the replacement session).
  - `TestBrokerRejectsCrossClusterResponseForgery` (`cluster-b` agent posting `request_id` belonging to `cluster-a` receives `ErrCrossClusterForgery` and `cluster-a` call stays intact).
- `internal/agent/tunnel_client_test.go`:
  - `TestTunnelClientProxiesK8sAndRedactsSecrets` (mock K8s API with `secretKeyRef` & `AWS_SECRET_ACCESS_KEY` env vars -> verifies `<redacted-k8s-secret:...>` and `<redacted-sensitive-env>`, `list_crds` blocks `v1/secrets`).
  - `TestTunnelClientDefenseInDepthBlocksDisallowedPodExec` (compromised/forged `OpPodExec` carrying `cat /var/run/secrets/kubernetes.io/serviceaccount/token` or `sh -c id` is blocked inside agent with `exit_code: 126` and zero K8s exec requests).
- `internal/hub/server_v4_tunnel_test.go`:
  - Full Hub + `agent.Runtime` live tunnel E2E: verifies `GET /tunnel/status` (`connected: true`), `X-OpenCube-Data-Source: live-tunnel` on Explorer endpoints, automatic fallback to `gitops-projection` when agent context cancels, `pod_exec` `deny` never hitting the tunnel, SSE `/api/v1/stream/events` tenant isolation (Tenant A never sees Tenant B events), and `400 Bad Request` when `?token=` is passed in SSE URL query string.

---

## Track 2 — Multi-Step Tool-Calling LLM RCA + Helm/Kustomize Patchers + Custom Runbook CRDs + Post-Merge Auto-Rollback

### 2.1 Bounded Read-Only Tool-Calling LLM RCA (`internal/domain/models.go`, `internal/llm/investigator.go`, `internal/hub/rca_tools.go`)

1. **Domain Model (`internal/domain/models.go`):**
   ```go
   type RCAToolStep struct {
       Step          int               `json:"step"`
       ToolName      string            `json:"tool_name"`
       Arguments     map[string]string `json:"arguments,omitempty"`
       OutputPreview string            `json:"output_preview"`
       Truncated     bool              `json:"truncated,omitempty"`
       DurationMs    int64             `json:"duration_ms"`
       Error         string            `json:"error,omitempty"`
   }
   ```
   Add `ToolTrace []RCAToolStep` (`json:"tool_trace,omitempty"`) to `domain.RCAReport`.
2. **`Investigator` Tool Loop (`internal/llm/investigator.go`):**
   - `const maxToolTurns = 5`, `maxToolOutputBytes = 4096`, `maxPreviewBytes = 512`, `perToolTimeout = 4 * time.Second`.
   - Define `type ToolExecutor interface { ExecuteTool(ctx context.Context, name string, args map[string]string) (string, error) }` and add `Tools ToolExecutor` on `InvestigationInput`.
   - Advertise 4 strictly read-only OpenAI function tools when `in.Tools != nil`:
     1. `get_pod_logs(pod, container, tail_lines)`
     2. `get_workload_manifest(kind, name)`
     3. `get_recent_git_commits(limit)`
     4. `get_cluster_events(namespace)`
   - **Loop & Fallback Mechanics:**
     - Turn `0..4`: sends conversation messages + `tools` schema.
     - If turn `0` returns HTTP `400`/`422`/`501` (upstream model does not implement OpenAI `tools`), transparently falls back to single-shot `response_format: {"type": "json_object"}`.
     - If `message.tool_calls` is non-empty: validates each `function.name` against the 4-tool allowlist (recording an error message on unknown tool names rather than executing anything), executes via `in.Tools.ExecuteTool` under `perToolTimeout`, scrubs credentials/tokens, appends `role: "tool"` message + `RCAToolStep` in `ToolTrace`, and continues to next turn.
     - If `maxToolTurns` is reached without final content, performs one concluding synthesis call with `tool_choice: "none"` and `response_format: {"type": "json_object"}`.
     - Attaches `ToolTrace` to the returned `*domain.RCAReport`. If upstream HTTP/JSON fails at any point, falls back to `AnalyzeDeterministic(in)` (preserving collected `ToolTrace` if non-empty).
3. **Hub Read-Only `ToolExecutor` (`internal/hub/rca_tools.go`):**
   - `hubRCAToolExecutor` binds strictly to `(ctx, tenantID, cls, incidentNamespace, incidentResource)`:
     - `get_pod_logs`: calls live tunnel `OpPodLogs` (if connected) or `explorer.QueryPodLogs` on projection data, scoped to `incidentNamespace`.
     - `get_workload_manifest`: reads workload manifest from cluster's bound local GitOps repo (or explorer projection) and runs `explorer.RedactPodSpecContainers` / line secret scrubber.
     - `get_recent_git_commits`: runs read-only `git -C <localRepoPath> log -n <limit<=10> --oneline --no-decorate` when local Git repo exists (else returns `GitBinding` revision summary).
     - `get_cluster_events`: calls live tunnel `OpListEvents` filtered by `namespace` (if connected) or formats recent store `ListSignalsForWorkload`.

---

### 2.2 Helm & Kustomize Auto-Detection, Structured Patchers & Dry-Run Validator (`internal/gitbridge/patchers.go`)

#### Types & Signatures
```go
package gitbridge

type WorkloadLayoutType string

const (
	LayoutPlainManifest WorkloadLayoutType = "plain-manifest"
	LayoutHelmValues    WorkloadLayoutType = "helm-values"
	LayoutKustomize     WorkloadLayoutType = "kustomize"
)

type WorkloadLayout struct {
	Type         WorkloadLayoutType `json:"type"`
	RelativePath string             `json:"relative_path"`
	ExistingYAML string             `json:"-"`
}

type PatchMutation struct {
	Action            string // "rightsize-memory" | "scale-replicas" | "rollback-image" | "tune-probe" | "set-env" | "annotate-pod-template"
	ResourceKind      string
	ResourceName      string
	Namespace         string
	MemoryBumpPercent int    // default 50
	MaxMemoryMi       int    // default 8192
	ReplicaDelta      int    // default 1
	MaxReplicaCap     int    // policy cap
	TargetImageTag    string // optional explicit tag
	ProbeDelaySeconds int    // default +15s / explicit target
	EnvKey            string
	EnvValue          string
	AnnotationKey     string
	AnnotationValue   string
}

func DetectWorkloadLayout(repoDir, manifestRoot, namespace, resourceName string) WorkloadLayout
func PatchHelmValues(existingYAML string, mut PatchMutation) (patchedYAML string, newReplicaDelta int, err error)
func PatchKustomizeOverlay(existingYAML string, mut PatchMutation) (patchedYAML string, newReplicaDelta int, err error)
func ValidateManifestDryRun(layout WorkloadLayoutType, filePath, yamlContent string) error
```

#### Detection, Patching & Dry-Run Rules
1. **`DetectWorkloadLayout`:** Validates `manifestRoot`, `namespace`, and `resourceName` against path traversal (`domain.ValidateRelativePath` / `ValidateDNS1123Label`), then checks inside `repoDir` (if present):
   - `<manifestRoot>/<ns>/<name>.yaml` or `<manifestRoot>/<name>.yaml` -> `LayoutPlainManifest`
   - `<manifestRoot>/<ns>/<name>/values.yaml` (with sibling `Chart.yaml`), `<manifestRoot>/charts/<name>/values.yaml`, or `<manifestRoot>/<ns>/values-<name>.yaml` -> `LayoutHelmValues`
   - `<manifestRoot>/overlays/<ns>/kustomization.yaml` (or `.yml`) or `<manifestRoot>/<ns>/<name>/kustomization.yaml` -> `LayoutKustomize`
   - Default fallback when repo has no pre-seeded file: `<manifestRoot>/<ns>/<name>.yaml` (`LayoutPlainManifest`), preserving 100% compatibility with V1–V3 behavior.
2. **`PatchHelmValues` & `PatchKustomizeOverlay`:**
   - Parse into `map[string]any` / `yaml.Node` via `gopkg.in/yaml.v3` so unrelated chart keys, comments/structure, and sibling overlays are preserved.
   - `PatchHelmValues`: updates `resources.requests.memory` & `resources.limits.memory`, `replicaCount` (or `replicas`), `image.tag` (recording/using `image.previousTag` or `mut.TargetImageTag`), `startupProbe.initialDelaySeconds` / `livenessProbe.initialDelaySeconds`, `env`, or `podAnnotations`.
   - `PatchKustomizeOverlay`: updates/appends `replicas:` (`name`, `count`), `images:` (`name`, `newTag`), or `patches:` (`target: {kind, name}`, inline strategic-merge `patch:`).
3. **`ValidateManifestDryRun` (Pre-PR Gate):**
   - Runs automatically inside `rules.Engine` AND as a mandatory gate at the top of `gitbridge.Bridge.OpenProposalPR`!
   - Verifies:
     - Valid YAML syntax across all documents (`yaml.NewDecoder` strict check, non-empty).
     - `LayoutPlainManifest`: `apiVersion`, `kind`, `metadata.name` (valid DNS-1123 subdomain), positive integer `spec.replicas` (if set), valid Kubernetes CPU/memory resource quantities (`^([0-9]+(\.[0-9]+)?(m|Ki|Mi|Gi|Ti)?)$`).
     - `LayoutHelmValues`: valid YAML mapping, positive integer `replicaCount`/`replicas` (if set), valid memory quantities under `resources`.
     - `LayoutKustomize`: valid YAML mapping containing `resources` or `patches` or `replicas` or `images`.
     - **Security Denylist across ALL layouts:** Rejects any manifest/values/patch introducing `privileged: true`, `hostNetwork: true`, `hostPID: true`, `hostIPC: true`, or `/var/run/docker.sock` hostPath!

---

### 2.3 Declarative Custom Runbooks + HMAC-SHA256 Signing (`internal/domain/models.go`, `deploy/crds/opencube-v1-crds.yaml`, `internal/rules/engine.go`, `internal/hub/runbook_handlers.go`, `cmd/opencube/main.go`)

1. **Domain Model & Cryptographic Signing (`internal/domain/models.go`):**
   ```go
   type RunbookMatch struct {
       SignalTypes   []string          `json:"signal_types,omitempty" yaml:"signal_types,omitempty"`
       Severities    []Severity        `json:"severities,omitempty" yaml:"severities,omitempty"`
       Namespaces    []string          `json:"namespaces,omitempty" yaml:"namespaces,omitempty"`
       ResourceKinds []string          `json:"resource_kinds,omitempty" yaml:"resource_kinds,omitempty"`
       ResourceNames []string          `json:"resource_names,omitempty" yaml:"resource_names,omitempty"`
       Labels        map[string]string `json:"labels,omitempty" yaml:"labels,omitempty"`
       MessageRegex  string            `json:"message_regex,omitempty" yaml:"message_regex,omitempty"`
   }

   type RunbookActionSpec struct {
       Type              string `json:"type" yaml:"type"` // rightsize-memory | scale-replicas | rollback-image | tune-probe | set-env | annotate-pod-template
       MemoryBumpPercent int    `json:"memory_bump_percent,omitempty" yaml:"memory_bump_percent,omitempty"`
       MaxMemoryMi       int    `json:"max_memory_mi,omitempty" yaml:"max_memory_mi,omitempty"`
       ReplicaDelta      int    `json:"replica_delta,omitempty" yaml:"replica_delta,omitempty"`
       TargetImageTag    string `json:"target_image_tag,omitempty" yaml:"target_image_tag,omitempty"`
       ProbeDelaySeconds int    `json:"probe_delay_seconds,omitempty" yaml:"probe_delay_seconds,omitempty"`
       EnvKey            string `json:"env_key,omitempty" yaml:"env_key,omitempty"`
       EnvValue          string `json:"env_value,omitempty" yaml:"env_value,omitempty"`
       AnnotationKey     string `json:"annotation_key,omitempty" yaml:"annotation_key,omitempty"`
       AnnotationValue   string `json:"annotation_value,omitempty" yaml:"annotation_value,omitempty"`
   }

   type Runbook struct {
       ID          string            `json:"id" yaml:"id,omitempty"`
       TenantID    string            `json:"tenant_id,omitempty" yaml:"tenant_id,omitempty"`
       Name        string            `json:"name" yaml:"name"`
       Description string            `json:"description,omitempty" yaml:"description,omitempty"`
       ClusterID   string            `json:"cluster_id,omitempty" yaml:"cluster_id,omitempty"`
       Enabled     bool              `json:"enabled" yaml:"enabled"`
       Priority    int               `json:"priority" yaml:"priority"`
       Match       RunbookMatch      `json:"match" yaml:"match"`
       Action      RunbookActionSpec `json:"action" yaml:"action"`
       Signature   string            `json:"signature,omitempty" yaml:"signature,omitempty"` // "hmac-sha256:<hex>"
       SignedBy    string            `json:"signed_by,omitempty" yaml:"signed_by,omitempty"`
       Signed      bool              `json:"signed" yaml:"-"` // Computed dynamically by Hub; never trusted from client payload
       CreatedAt   time.Time         `json:"created_at" yaml:"created_at,omitempty"`
       UpdatedAt   time.Time         `json:"updated_at" yaml:"updated_at,omitempty"`
   }

   func (rb *Runbook) Validate() error
   func SignRunbook(rb *Runbook, key []byte) string
   func VerifyRunbookSignature(rb *Runbook, key []byte) bool
   ```
   - `Validate()` checks DNS-1123 `Name`, `MessageRegex` length `<= 256` + `regexp.Compile` (Go RE2 linear-time, immune to ReDoS), valid `Action.Type`, bounds on numeric parameters, and ensures `EnvKey`/`EnvValue` do NOT pass sensitive credential names (`explorer.IsSensitiveEnv`).
   - `SignRunbook` / `VerifyRunbookSignature` compute `hmac.New(sha256.New, key)` over canonical JSON `{tenant_id, name, cluster_id, match, action}` and compare with `hmac.Equal`.
   - When a custom `Runbook` produces a `guardrails.ProposalCandidate`, `RuleID` is `"runbook:" + rb.Name` (or `rb.Name` also checked in `AllowlistedRunbooks`), and `SignedRunbook` is set strictly to `VerifyRunbookSignature(&rb, s.runbookSigningKey)`! Thus `GuardrailPolicy.Constraints.RequireSignedRunbook: true` cryptographically enforces HMAC signatures before allowing `auto-git`.
2. **CRD (`deploy/crds/opencube-v1-crds.yaml`):**
   - Add `runbooks.opencube.io` (`group: opencube.io`, `version: v1alpha1`, `kind: Runbook`, `shortNames: ["ocrb"]`, `scope: Namespaced`) with full `openAPIV3Schema` (`spec.tenant_id`, `spec.cluster_id`, `spec.enabled`, `spec.priority`, `spec.match`, `spec.action`, `spec.signature`, `spec.signed_by`).
   - Update `proposals.opencube.io` `status.state.enum` to include `"rolled_back"`.
3. **Store Schema (`runbooks` table in `internal/store/sqlite.go`):**
   ```sql
   CREATE TABLE IF NOT EXISTS runbooks (
       id TEXT PRIMARY KEY,
       tenant_id TEXT NOT NULL DEFAULT 'default',
       name TEXT NOT NULL,
       description TEXT NOT NULL DEFAULT '',
       cluster_id TEXT NOT NULL DEFAULT '',
       enabled INTEGER NOT NULL DEFAULT 1,
       priority INTEGER NOT NULL DEFAULT 100,
       match_json TEXT NOT NULL DEFAULT '{}',
       action_json TEXT NOT NULL DEFAULT '{}',
       signature TEXT NOT NULL DEFAULT '',
       signed_by TEXT NOT NULL DEFAULT '',
       created_at TEXT NOT NULL,
       updated_at TEXT NOT NULL,
       UNIQUE(tenant_id, name)
   );
   ```
   - Enforce `UpsertRunbookChecked(ctx, rb, actorTenantID, isAdmin)` mirroring `UpsertPolicyChecked` (`ErrRunbookOwnershipConflict` on cross-tenant name/ID hijack; only `RoleAdmin` can create/modify default-tenant cluster-wide runbooks or request server-side `?sign=true`).
4. **API & CLI:**
   - `GET /api/v1/runbooks` (`rolesAllRead` — returns built-in catalog metadata + tenant-visible custom runbooks with computed `signed: bool`)
   - `POST /api/v1/runbooks` (`rolesHumanWrite` — supports JSON or multi-doc K8s `kind: Runbook` YAML; `?sign=true` requires `RoleAdmin` and stamps `Signature` + `SignedBy = p.ActorID`; audits `runbook.upserted`)
   - `GET /api/v1/runbooks/{id}` (`rolesAllRead`)
   - `DELETE /api/v1/runbooks/{id}` (`rolesHumanWrite`, tenant-checked; audits `runbook.deleted`)
   - CLI (`cmd/opencube/main.go`): `opencube runbook apply -f <path> [--sign]`, `opencube runbook list`, `opencube runbook get <id-or-name>`, `opencube runbook delete <id-or-name>` (all honoring `--json`).

---

### 2.4 Post-Merge Soak Verification & Automatic Git Rollback (`internal/hub/verify_rollback.go`, `internal/gitbridge/bridge.go`)

1. **Proposal Lifecycle & Schema Extension (`internal/domain/models.go`, `internal/store/sqlite.go`):**
   - Add `ProposalStatusRolledBack ProposalStatus = "rolled_back"`.
   - Add fields to `domain.Proposal`:
     ```go
     MergedAt          *time.Time `json:"merged_at,omitempty"`
     SoakUntil         *time.Time `json:"soak_until,omitempty"`
     VerifiedAt        *time.Time `json:"verified_at,omitempty"`
     VerifiedBy        string     `json:"verified_by,omitempty"`
     RolledBackAt      *time.Time `json:"rolled_back_at,omitempty"`
     RollbackCommitSHA string     `json:"rollback_commit_sha,omitempty"`
     RollbackPRURL     string     `json:"rollback_pr_url,omitempty"`
     RollbackReason    string     `json:"rollback_reason,omitempty"`
     ```
   - Idempotent SQLite column migration (`ensureColumn` on `proposals` for `merged_at`, `soak_until`, `verified_at`, `verified_by`, `rolled_back_at`, `rollback_commit_sha`, `rollback_pr_url`, `rollback_reason`, all `TEXT NOT NULL DEFAULT ''`).
   - Hub flag `--soak-duration` (`OPENCUBE_SOAK_DURATION`, default `15m`). On every proposal merge (`auto-git` or approved merge in `server.go`), stamp `MergedAt = &now` and `SoakUntil = &soakEnd`.
2. **Real Git Revert Engine (`gitbridge.Bridge.RevertProposalMerge`):**
   ```go
   type RevertResult struct {
       RevertCommitSHA string
       RevertBranch    string
       RevertURL       string
   }

   func (b *Bridge) RevertProposalMerge(ctx context.Context, gb *domain.GitBinding, p *domain.Proposal, reason string) (*RevertResult, error)
   ```
   - Enforces `gb.ClusterID == p.ClusterID` and non-empty `p.MergeCommitSHA`.
   - **`local` Git provider:** Locks per-repo mutex, checks out `gb.BaseBranch`, inspects parent count via `git rev-list --parents -n 1 <p.MergeCommitSHA>`:
     - If 2+ parents (standard `git merge --no-ff` produced by `MergeProposalPR`), executes `git revert --no-edit -m 1 <p.MergeCommitSHA>`.
     - If 1 parent (fast-forward/single commit), executes `git revert --no-edit <p.MergeCommitSHA>`.
     - Updates ref `refs/opencube/rollbacks/<p.ID>` and returns new `HEAD` SHA as `RevertCommitSHA`.
   - **`github` provider:** Creates revert commit/branch `opencube/rollback-<p.ID>` restoring pre-merge parent tree (`parents[0].sha`) and merges to `gb.BaseBranch` via GitHub REST v3, returning `RevertCommitSHA` + commit/PR URL.
   - **`gitlab` provider:** Calls `POST /api/v4/projects/:id/repository/commits/:sha/revert` targeting `gb.BaseBranch`, returning `RevertCommitSHA` + `web_url`.
3. **Verification, Manual Rollback & Automatic Regression Rollback (`internal/hub/verify_rollback.go`):**
   - `POST /api/v1/proposals/{id}/verify` (`rolesHumanWrite`): calls `st.MarkProposalVerified(ctx, id, p.ActorID, now)`, audits `proposal.verified`, returns updated `Proposal`.
   - `POST /api/v1/proposals/{id}/rollback` (`rolesHumanWrite`): atomically claims rollback via `st.ClaimProposalRollback(ctx, id, reason, now)` (only succeeds if `status IN ('approved', 'synced')` and `rolled_back_at == ''`), runs `gitBridge.RevertProposalMerge`, triggers Argo CD sync refresh, transitions `Status = ProposalStatusRolledBack`, emits SSE + ChatOps event, and audits `proposal.rolled_back`.
   - **Automatic Post-Merge Regression Detection in `ingestNormalizedSignal`:**
     - When an incoming signal has `Severity == SeverityHigh || Severity == SeverityCritical`:
     - Calls `st.FindUnverifiedSoakingProposals(ctx, cls.ID, sig.Namespace, sig.ResourceName, now)` (matches `effect = 'auto-git'`, `status IN ('approved', 'synced')`, `verified_at = ''`, `rolled_back_at = ''`, `soak_until > now`).
     - For each claimed soaking proposal (`ClaimProposalRollback` prevents duplicate concurrent rollbacks under `-race`), executes `RevertProposalMerge`, refreshes Argo CD, marks proposal `ProposalStatusRolledBack`, updates linked incident status to `"rolled-back"`, appends immutable audit event `proposal.auto_rolled_back` (with `evidence` referencing triggering `sig.ID` and `git_ref` = `RevertCommitSHA`), and **returns without generating a cascading `auto-git` proposal** on the regressing workload.
   - CLI (`cmd/opencube/main.go`): `opencube proposal verify <id>` and `opencube proposal rollback <id> [--reason "..."]`.

### 2.5 Track 2 Verification & Tests
- `internal/llm/investigator_test.go`:
  - `TestInvestigatorMultiTurnToolCallingLoop` (mock OpenAI server requests `get_pod_logs` -> `get_workload_manifest` -> returns final JSON; verifies `len(report.ToolTrace) == 2` and redacted previews).
  - `TestInvestigatorCapsMaxToolTurnsAndRejectsUnknownTool` (verifies `maxToolTurns = 5` hard ceiling, unknown `delete_pod` tool rejected safely, and HTTP `400` on `tools` falls back to single-shot JSON).
- `internal/gitbridge/patchers_test.go`:
  - `TestHelmAndKustomizeAutoDetectionAndPatching` (verifies `values.yaml` and `kustomization.yaml` diffs preserve existing keys).
  - `TestValidateManifestDryRunBlocksMalformedAndPrivilegedYAML` (rejects invalid resource quantities, syntax errors, and `privileged: true` / `hostNetwork: true` before PR creation).
  - `TestLocalGitRevertNoFFMergeCommit` (verifies `MergeProposalPR` followed by `RevertProposalMerge` cleanly runs `git revert -m 1` and restores the exact original workload YAML in `main`).
- `internal/rules/engine_v4_test.go` & `internal/hub/server_v4_autonomy_test.go`:
  - Custom `Runbook` YAML apply, HMAC-SHA256 signing (`RequireSignedRunbook` blocks tampered runbook from `auto-git` and allows validly signed runbook), `POST /api/v1/proposals/{id}/verify`, and full E2E auto-git merge -> recurring `OOMKilled` during soak window -> automatic `git revert` on local GitOps repo -> `status == "rolled_back"` -> `proposal.auto_rolled_back` in immutable audit trail.

---

## Track 3 — Store Abstraction + PostgreSQL Backend + Real OIDC PKCE Login + Slack/Teams ChatOps + UI Upgrades

### 3.1 `store.Store` Interface & PostgreSQL Backend (`internal/store/interface.go`, `sqlite.go`, `postgres.go`)

1. **Interface Extraction (`internal/store/interface.go`):**
   - Extract `type Store interface` containing all V1–V4 store methods (`Close`, Tenant CRUD, Cluster/Git/Argo CRUD + `ImportClusterTx`, Policy CRUD + `UpsertPolicyChecked`, Runbook CRUD + `UpsertRunbookChecked`, AgentStatus CRUD, Signal/Incident CRUD, Proposal CRUD + `RecordApprovalAndMaybeClaimMerge` + `RevertProposalMergeClaim` + `FindUnverifiedSoakingProposals` + `ClaimProposalRollback` + `MarkProposalVerified`, Sidecar CRUD, `AppendAuditEvent`/`ListAuditEvents*`, `ComputeOverview*`).
   - Rename `type Store struct` in `internal/store/sqlite.go` to `type SQLiteStore struct { db *sql.DB }` (`NewSQLiteStore(dsn string) (*SQLiteStore, error)`), keeping `var _ Store = (*SQLiteStore)(nil)`.
   - Update `hub.Config.Store` and `hub.Server.store` to `store.Store` (`*SQLiteStore` satisfies `store.Store`, so all existing V1/V2/V3 test suites compile unchanged).
2. **PostgreSQL Implementation (`internal/store/postgres.go`):**
   - Add `github.com/jackc/pgx/v5` to `go.mod` (`import _ "github.com/jackc/pgx/v5/stdlib"`, driver `"pgx"`).
   - `NewPostgresStore(ctx context.Context, databaseURL string, opts ...PostgresOption) (*PostgresStore, error)` (`var _ Store = (*PostgresStore)(nil)`).
   - **Dialect & Schema Parity:**
     - Deterministic placeholder rebinder `RebindDollar(query string) string` converting `?` placeholders outside `'...'` string literals into `$1, $2, ...`.
     - Full PostgreSQL DDL matching every table and partial unique index (`idx_proposals_single_open`, `idx_clusters_rancher_id`), using `BIGSERIAL PRIMARY KEY` on `audit_events.seq` (`INSERT INTO audit_events (...) VALUES (...) RETURNING seq`) and mapping PostgreSQL `23505` (`unique_violation`) on `idx_proposals_single_open` to `ErrDuplicateOpenProposal`.
     - **PostgreSQL Audit Immutability Trigger:** Installs `opencube_prevent_audit_mutation()` PL/pgSQL trigger function + `BEFORE UPDATE OR DELETE ON audit_events FOR EACH ROW EXECUTE FUNCTION opencube_prevent_audit_mutation();`.
   - **Hub CLI Wiring (`cmd/opencube-hub/main.go`):**
     - `--db-driver` (`OPENCUBE_DB_DRIVER`, `sqlite` | `postgres`, default `sqlite`)
     - `--database-url` (`OPENCUBE_DATABASE_URL`, required when `--db-driver=postgres`; redacted from startup logs).

---

### 3.2 Real OIDC Authorization Code + PKCE Login (`internal/auth/pkce.go`, `internal/auth/auth.go`, `internal/hub/oidc_handlers.go`)

1. **PKCE Engine (`internal/auth/pkce.go`):**
   - **Discovery:** Fetches & caches `{issuer}/.well-known/openid-configuration` (15m TTL, SSRF-validated via existing `validateOIDCEndpointURL` + `refuseRedirects`), validating that discovered `issuer` matches configured `IssuerURL` and both `authorization_endpoint` and `token_endpoint` pass URL safety validation.
   - **S256 Challenge & Server-Side State Store:**
     - `GeneratePKCE() (verifier, challengeS256 string, err error)` using 32 CSPRNG bytes (`crypto/rand`) + `SHA-256` `base64.RawURLEncoding`.
     - Bounded TTL state store (`max 2048 pending flows`, `10m TTL`) mapping `state -> pkcePendingFlow{CookieSecret, CodeVerifier, Nonce, ProviderIssuer, RedirectURI, ReturnTo, ExpiresAt}`. `ConsumeState(state, cookieToken)` atomically deletes the entry on first use (preventing replay!).
   - **Callback & Nonce-Verified ID Token Validation:**
     - Exchanges `code` + `code_verifier` (plus optional `--oidc-client-secret` / `OPENCUBE_OIDC_CLIENT_SECRET`) via `POST token_endpoint` (response capped at `256 KiB`, `Cache-Control: no-store`, raw body never logged).
     - Verifies `id_token` signature against IdP JWKS (`RS256`/`ES256`), `iss`, `aud` (`ClientID`), `exp`, and exact `nonce == flow.Nonce` (`subtle.ConstantTimeCompare`).
     - Maps claims -> `(Role, TenantID)` via existing `resolveOIDCRole` & `resolveOIDCTenant`, mints a Hub session JWT via `IssueOIDCPKCESessionToken(principal, 8*time.Hour)` (`AuthMethod: "oidc-pkce"`), and stores it in a bounded single-use `60s` handoff map keyed by `handoffCode` (`crypto/rand` 32-byte base64url).
   - **`VerifyBearerToken` Update (`internal/auth/auth.go`):**
     - Hub-signed HS256 tokens carrying `auth_method == "oidc-pkce"` are accepted even when `EnableDevOIDC == false`, while `auth_method == "dev-oidc"` continues to be rejected whenever `EnableDevOIDC == false`!
2. **Hub OIDC Endpoints (`internal/hub/oidc_handlers.go`):**
   - `GET /api/v1/auth/oidc/config`: returns `{enabled, dev_oidc_enabled, providers: [{name, issuer_url, login_path}]}` (zero secrets).
   - `GET /api/v1/auth/oidc/login`: validates `return_to` via strict relative-path check (`strings.HasPrefix(p, "/") && !strings.HasPrefix(p, "//") && !strings.ContainsAny(p, "\\\r\n")`, rejecting `https://evil.com` or `//evil.com`), sets `__opencube_oidc_state` (`HttpOnly; SameSite=Lax; Path=/api/v1/auth/oidc`; `Secure` on TLS/`X-Forwarded-Proto: https`), and `302` redirects to IdP `authorization_endpoint`.
   - `GET /api/v1/auth/oidc/callback`: validates cookie + single-use `state`, clears state cookie, exchanges code + verifier, verifies ID token + nonce, audits `auth.oidc_login`, and `302` redirects to `{return_to}#oidc_handoff={handoffCode}` (URL fragment is never sent over HTTP to any server or Referer header!).
   - `POST /api/v1/auth/oidc/exchange`: consumes single-use `{"handoff_code": "..."}` within `60s` and returns `{token, expires_at, principal}` with `Cache-Control: no-store`.

---

### 3.3 SSRF-Hardened Slack / Microsoft Teams / Generic ChatOps Notifier (`internal/notify/chatops.go`)

1. **Configuration & SSRF Defense:**
   - Flags in `cmd/opencube-hub/main.go`: `--chatops-webhook-url` (`OPENCUBE_CHATOPS_WEBHOOK_URL`), `--chatops-provider` (`OPENCUBE_CHATOPS_PROVIDER`: `slack` | `teams` | `generic`).
   - Production dialer enforces `https://` scheme, blocks HTTP redirects, and uses a custom `net.DialContext` resolving DNS and rejecting loopback (`127.0.0.0/8`, `::1`), private RFC1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), link-local/cloud metadata (`169.254.0.0/16`, `fe80::/10`), and ULA (`fc00::/7`) IPs at connect time (defeating DNS rebinding!). `Config.AllowLoopbackHTTPForTest` is restricted to Go unit/E2E tests.
2. **Async Queue & Formats:**
   - Bounded channel (`128` capacity, 2 workers, `5s` per-POST timeout, non-blocking enqueue on saturation with counter increment).
   - Formats:
     - `slack`: Block Kit (`header` + `section` fields + `context` metadata + optional PR/Hub button).
     - `teams`: Adaptive Card v1.4 (`message` attachment with `FactSet` + `Action.OpenUrl`).
     - `generic`: JSON event payload with `X-OpenCube-Signature-256: sha256=<hmac>` header.
   - Emitted on: `high`/`critical` incident creation, `propose` PR opened, `auto-git` PR merged, and `proposal.auto_rolled_back` / manual rollback.
   - Endpoints: `GET /api/v1/notifications/config` (`rolesAllRead`, webhook URL masked to scheme+host) and `POST /api/v1/notifications/test` (`RoleAdmin` only; sends synchronous test payload and audits `notification.test_sent`).

---

### 3.4 React Console Upgrades (`ui/src/`)

1. **`ui/src/api.ts` & `Badge.tsx`:**
   - Add `TunnelStatus`, `RCAToolStep`, `Runbook`, `OIDCAuthConfig`, `Proposal` V4 fields (`'rolled_back'` status, `merged_at`, `soak_until`, `verified_at`, `rolled_back_at`, `rollback_commit_sha`, `rollback_reason`), `'runbooks'` in `NavSection` & `NAV_LABELS`, and `streamSSE(path, token, handlers, abortSignal)` using `fetch` + `ReadableStream` (`TextDecoder` line parser, `Authorization: Bearer <token>`, zero query-string tokens).
   - Update exhaustive `ProposalStatusPill` in `Badge.tsx` with `rolled_back: 'bg-purple-500/15 text-purple-300 border-purple-500/35'` and add `DataSourceBadge` (`Live Tunnel` emerald pulse vs `GitOps Projection` sky/slate).
2. **`PodDrawer.tsx`:**
   - Add **`Follow Logs` live SSE toggle** button in the Pod Logs header. When enabled, opens `streamSSE('/api/v1/clusters/{id}/explorer/pods/{ns}/{pod}/logs/stream', token, ...)`, appends incoming `PodLogLine` entries (capped at last `1000` lines), auto-scrolls terminal viewport, and aborts `AbortController` cleanly on pause, pod switch, tab switch, or unmount.
3. **`TopBar.tsx` & `ExplorerViews.tsx`:**
   - Render `DataSourceBadge` (`tunnel_connected` / `data_source`) in `TopBar` beside active cluster chip and in `ClusterExplorerViews` dashboard summary strip.
4. **`GitOpsViews.tsx`, `Sidebar.tsx`, `Modals.tsx`:**
   - **Incidents & LLM RCA:** Collapsible **"RCA Tool Trace (N steps)"** timeline showing each read-only tool invocation (`get_pod_logs`, `get_workload_manifest`, `get_recent_git_commits`, `get_cluster_events`), arguments, latency in `ms`, and redacted output preview.
   - **Custom Runbooks View (`nav === 'runbooks'`):** Displays built-in deterministic rules + custom `Runbook` CRDs with `HMAC Signed` / `Unsigned` badge, priority, signal/action summary, `Apply Runbook YAML` modal (`Modals.tsx`), and `Delete` button.
   - **Proposals & PRs:** Displays soak countdown / `Verified` badge / `Rolled Back` commit SHA + reason, plus **`Verify Soak`** and **`Rollback Merge`** operator buttons on merged proposals.
5. **`App.tsx`:**
   - Queries `/api/v1/auth/oidc/config` on unauthenticated load, processes `#oidc_handoff=...` via `POST /api/v1/auth/oidc/exchange` (clearing `window.location.hash` via `history.replaceState`), and renders **"Sign in with SSO (OIDC PKCE)"** provider buttons on the Login card.

### 3.5 Track 3 Verification & Tests
- `internal/store/postgres_test.go`:
  - `TestRebindDollarPreservesLiteralsAndOrder` (table-driven SQL placeholder rebinding including quotes, JSON strings, and multi-line queries).
  - `TestPostgresDDLAndDriverContract` (validates full PostgreSQL DDL statements, `opencube_prevent_audit_mutation` trigger definition, `SQLSTATE 23505` -> `ErrDuplicateOpenProposal` mapping, plus full live CRUD + immutability suite gated automatically when `OPENCUBE_TEST_POSTGRES_URL` is set and mock/driver tests always running).
- `internal/auth/pkce_test.go` & `internal/notify/chatops_test.go` & `internal/hub/server_v4_enterprise_test.go`:
  - Full OIDC Authorization Code + PKCE E2E flow against mock OIDC IdP (`/.well-known/openid-configuration`, `/authorize`, `/token`, `/jwks`) with `EnableDevOIDC: false`! Verifies CSRF state mismatch `400`, replay of `handoff_code` `401`, nonce mismatch `401`, and open-redirect `return_to=//evil.com` sanitization.
  - ChatOps Slack/Teams/Generic payload verification + private IP (`127.0.0.1`, `169.254.169.254`, `10.0.0.1`) SSRF rejection when `AllowLoopbackHTTPForTest == false`.
  - UI verification: `cd ui && npm run typecheck && npm run build`.

---

## Track 4 — Self-Observability (`/metrics`), Dockerfiles, Production Helm Chart & GitHub Actions CI

### 4.1 Pure-Go Prometheus Exposition Registry (`internal/telemetry/metrics.go`)

Zero external dependencies; thread-safe (`sync.RWMutex` + `atomic.Int64` / `math.Float64bits`), deterministic lexicographical metric & label rendering in **Prometheus Text Exposition Format `0.0.4`**.

#### Metrics Specification
| Metric Name | Type | Labels | Source Hook |
| :--- | :--- | :--- | :--- |
| `opencube_build_info` | `gauge` | `version`, `hub_mode`, `db_driver` | Set to `1` on Hub startup |
| `opencube_http_requests_total` | `counter` | `method`, `route`, `status` | HTTP middleware (normalized route pattern, zero raw UUID explosion) |
| `opencube_http_request_duration_seconds` | `histogram` | `method`, `route` | HTTP middleware (`0.005..10.0` buckets) |
| `opencube_signals_ingested_total` | `counter` | `source`, `signal_type`, `severity` | `ingestNormalizedSignal` |
| `opencube_guardrail_decisions_total` | `counter` | `effect` | `guardrails.Engine.Evaluate` result in Hub |
| `opencube_proposals_total` | `counter` | `outcome` | `opened`, `merged`, `auto_merged`, `rejected`, `denied`, `verified`, `rolled_back`, `failed` |
| `opencube_agent_tunnels_active` | `gauge` | *(none)* | Sampled dynamically via `tunnelBroker.ConnectedClusterCount()` |
| `opencube_llm_rca_invocations_total` | `counter` | `provider`, `mode`, `outcome` | `Investigator` (`tool-loop`, `single-shot`, `deterministic`) |
| `opencube_llm_rca_duration_seconds` | `histogram` | `provider` | `Investigator` latency |
| `opencube_audit_events_total` | `counter` | `action` | `appendAudit` helper in Hub |
| `opencube_chatops_notifications_total` | `counter` | `provider`, `outcome` | `notify.Dispatcher` |

- Mounted at `GET /metrics` (`Content-Type: text/plain; version=0.0.4; charset=utf-8`). Supports optional `--metrics-bearer-token` (`OPENCUBE_METRICS_TOKEN`, verified via `subtle.ConstantTimeCompare`).

---

### 4.2 Multi-Stage Non-Root Dockerfiles (`Dockerfile.hub`, `Dockerfile.agent`, `.dockerignore`)

1. **`Dockerfile.hub`:**
   - Stage 1 (`node:22-alpine` AS `ui-build`): copies `ui/package.json` + `ui/package-lock.json`, runs `npm ci`, copies `ui/`, runs `npm run build`.
   - Stage 2 (`golang:1.22-alpine` AS `go-build`): copies `go.mod`, `go.sum`, `go mod download`, copies source + `--from=ui-build /src/ui/dist ./ui/dist`, builds static `CGO_ENABLED=0` binaries `/out/opencube-hub` and `/out/opencube`.
   - Stage 3 (`alpine:3.20`): `apk add --no-cache ca-certificates git tzdata`, creates group/user `opencube` (`65532:65532`) and `/data` dir owned by `65532:65532`, sets `USER 65532:65532`, `EXPOSE 8080`, `HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 CMD ["wget", "-qO-", "http://127.0.0.1:8080/api/v1/health"]`, `ENTRYPOINT ["/usr/local/bin/opencube-hub"]`.
2. **`Dockerfile.agent`:**
   - Stage 1 (`golang:1.22-alpine` AS `go-build`): `CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/opencube-agent ./cmd/opencube-agent`.
   - Stage 2 (`gcr.io/distroless/static-debian12:nonroot`): copies `/out/opencube-agent`, runs as `65532:65532` (`USER nonroot:nonroot`), zero shell, `ENTRYPOINT ["/opencube-agent"]`.

---

### 4.3 Production Helm Chart (`charts/opencube/`)

```text
charts/opencube/
├── Chart.yaml                              # apiVersion: v2, name: opencube, version: 0.4.0, appVersion: "v0.4.0"
├── values.yaml                             # Production defaults (SQLite single-replica or external Postgres HA)
├── crds/
│   └── opencube-v1-crds.yaml               # GuardrailPolicy, ClusterRegistration, Proposal, SidecarInject, Runbook CRDs
└── templates/
    ├── _helpers.tpl                        # Standard labels, fullname, secret name helpers, Postgres HA validation fail guard
    ├── hub-serviceaccount.yaml
    ├── hub-secret.yaml                     # Created when hub.existingSecret == ""; wires signing, OIDC, LLM, ChatOps, Postgres URL
    ├── hub-pvc.yaml                        # Created when hub.persistence.enabled (SQLite or local Git workdir)
    ├── hub-deployment.yaml                 # runAsNonRoot (65532), readOnlyRootFilesystem: true, /api/v1/health probes, /metrics annotations
    ├── hub-service.yaml                    # ClusterIP 8080
    ├── hub-ingress.yaml                    # Optional Ingress with nginx/traefik SSE proxy-buffering: off annotations
    ├── hub-hpa.yaml                        # Optional autoscaling/v2 HPA (template fail() guard if replicas>1 & db.driver=="sqlite"!)
    ├── hub-networkpolicy.yaml              # Optional Ingress/Egress NetworkPolicy
    ├── agent-serviceaccount.yaml           # Conditional on agent.enabled
    ├── agent-rbac.yaml                     # Least-privilege ClusterRole + ClusterRoleBinding (ZERO secrets, ZERO workload writes)
    └── agent-deployment.yaml               # Non-root, readOnlyRootFilesystem, outbound tunnel, optional SPIFFE CSI socket mount
```

- **Important Safety Guard in `_helpers.tpl` / `hub-deployment.yaml`:** If `hub.replicas > 1` or `hub.autoscaling.enabled == true` while `hub.db.driver == "sqlite"`, Helm `fail` emits a clear error requiring `hub.db.driver=postgres` for multi-replica Hub deployments!

---

### 4.4 GitHub Actions CI (`.github/workflows/ci.yml`)

Three automated jobs triggered on `push` and `pull_request`:
1. **`build-and-test` (`ubuntu-latest`, Go `1.22`, Node `22`):**
   - `cd ui && npm ci && npm run typecheck && npm run build`
   - `go vet ./...`
   - `go test -count=1 -race ./...`
   - `make build`
2. **`packaging-verify` (`ubuntu-latest`, Helm `v3` + Docker Buildx):**
   - `helm lint charts/opencube`
   - `helm template opencube charts/opencube --set hub.db.driver=postgres --set hub.databaseUrl=postgres://u:p@db:5432/oc --set hub.autoscaling.enabled=true --set hub.ingress.enabled=true --set hub.networkPolicy.enabled=true --set agent.enabled=true`
   - Verify `helm template` fails as expected when `--set hub.replicas=2 --set hub.db.driver=sqlite`!
   - `docker build -f Dockerfile.hub -t opencube-hub:ci .`
   - `docker build -f Dockerfile.agent -t opencube-agent:ci .`
3. **`kind-smoke-e2e` (`ubuntu-latest`, `needs: [build-and-test, packaging-verify]`):**
   - Builds `opencube-hub:ci` & `opencube-agent:ci`, creates a `kind` cluster (`helm/kind-action@v1`), runs `kind load docker-image`, installs `charts/opencube` (`hub.enableDevOidc=true`, `agent.enabled=true`), port-forwards `svc/opencube-hub 8080:8080`, verifies `/api/v1/health` (`200`), `/metrics` (`opencube_build_info`), imports the local cluster with generated agent token, and confirms `GET /api/v1/clusters/{id}/tunnel/status` reaches `connected: true` and `GET /api/v1/clusters/{id}/explorer/nodes` returns `X-OpenCube-Data-Source: live-tunnel`!

### 4.5 Track 4 Verification & Tests
- `internal/telemetry/metrics_test.go`:
  - Verifies Prometheus `0.0.4` `# HELP` / `# TYPE` formatting, quote/newline label escaping, cumulative histogram `_bucket` counts (`+Inf` == `_count`), and concurrent `go test -race` updates.
- `internal/hub/packaging_v4_test.go`:
  - End-to-end `GET /metrics` scrape test after signal ingestion, proposal evaluation, and tunnel connection (verifies `opencube_signals_ingested_total`, `opencube_guardrail_decisions_total`, `opencube_agent_tunnels_active 1`, `opencube_http_requests_total`, and optional bearer token `401` enforcement).
  - Structural verification of `Dockerfile.hub`, `Dockerfile.agent`, `charts/opencube/`, `deploy/crds/opencube-v1-crds.yaml`, and `.github/workflows/ci.yml` (verifies `USER 65532:65532` / `nonroot`, zero `secrets` resource in agent ClusterRoles, valid CRD & workflow YAML).

---

## 3. Execution Sequence for Gemini Neon

1. **Track 1 Commit:** Implement `internal/tunnel`, `internal/explorer` exports, `internal/agent/tunnel_client.go`, `internal/hub/{tunnel_handlers,explorer_handlers,sse}.go`, and Track 1 unit/race/E2E tests. Run `go test -count=1 -race ./...`.
2. **Track 2 Commit:** Implement multi-step tool-calling `internal/llm/investigator.go` + `internal/hub/rca_tools.go`, `internal/gitbridge/patchers.go` + `RevertProposalMerge`, `domain.Runbook` + CRD + `runbook_handlers.go` + CLI, and `verify_rollback.go` + Track 2 tests. Run `go test -count=1 -race ./...`.
3. **Track 3 Commit:** Extract `internal/store/interface.go`, implement `internal/store/postgres.go` (`pgx/v5/stdlib`), `internal/auth/pkce.go` + `oidc_handlers.go`, `internal/notify/chatops.go`, and all `ui/` upgrades + Track 3 tests. Run `cd ui && npm run typecheck && npm run build && cd .. && go test -count=1 -race ./...`.
4. **Track 4 Commit:** Implement `internal/telemetry/metrics.go`, `Dockerfile.hub`, `Dockerfile.agent`, `.dockerignore`, `charts/opencube/`, `.github/workflows/ci.yml`, and Track 4 tests. Run full `make ui && make build && make test` + Helm/Docker validation checks.
