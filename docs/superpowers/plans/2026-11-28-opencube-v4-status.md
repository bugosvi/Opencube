# OpenCube V4 Status — Production Autonomy & Live Fleet

**Branch:** `cursor/opencube-v4-production-3789`  
**Plan:** [`2026-11-28-opencube-v4-production-autonomy-plan.md`](2026-11-28-opencube-v4-production-autonomy-plan.md)  
**Updated:** 2026-11-28 (Asia/Jerusalem)

> Gemini Carbon authored the full 4-track plan. Gemini Neon executed **Track 1 fully** and **Track 2 largely**. Tracks 3–4 and remaining Track 2 dedicated tests are **not finished yet**. This document is the authoritative remaining-work checklist.

---

## Overall Progress

| Track | Scope | Status |
|-------|-------|--------|
| **Plan (Carbon)** | Full V4 architecture & implementation plan | ✅ Done |
| **Track 1 (Neon)** | Live K8s Agent Reverse Tunnel + SSE Streaming Explorer | ✅ Done (code + race tests green) |
| **Track 2 (Neon)** | Tool-calling RCA + Helm/Kustomize + Runbooks + Auto-Rollback | 🟡 Mostly done (core code landed; dedicated Track 2 E2E/unit suites incomplete) |
| **Track 3** | Store interface + Postgres + OIDC PKCE + ChatOps + UI upgrades | ❌ Not started |
| **Track 4** | Prometheus `/metrics` + Dockerfiles + Helm Chart + GitHub Actions CI | ❌ Not started |
| **Full V4 review / fix / push of completed product** | Neon security review of entire V4 surface | ⏸ Pending after Tracks 2–4 completion |

---

## ✅ Done — Track 1 (Live Tunnel & Streaming Explorer)

Shipped and verified with `go test -count=1 -race` on `internal/tunnel`, `internal/agent`, `internal/hub`:

- `internal/tunnel/broker.go` + `broker_test.go` — outbound-only reverse tunnel broker, cross-cluster forgery rejection, session superseding, timeouts
- `internal/agent/tunnel_client.go` + `tunnel_client_test.go` — real K8s API proxy (`list_*`, `pod_logs`, guarded `pod_exec`), reconnect backoff, agent-side allowlist defense-in-depth
- `internal/hub/tunnel_handlers.go` + `sse.go` + `tunnel_e2e_test.go` — agent SSE tunnel endpoints, tenant-scoped `/api/v1/stream/events`, `/logs/stream` (Bearer-only; query-token rejected)
- Explorer live routing: `X-OpenCube-Data-Source: live-tunnel` with graceful `gitops-projection` fallback; Hub Guardrails **deny** never dispatched over tunnel
- Agent flags: `--enable-tunnel` (default true when not `--once`)

---

## 🟡 Partial — Track 2 (Agentic Autonomy)

### Implemented (present in tree, existing packages still pass race tests)

- `internal/llm/investigator.go` — bounded tool-calling RCA loop (`ToolExecutor`, `ToolTrace`, allowed tools, fallbacks)
- `internal/hub/rca_tools.go` — Hub read-only RCA tools (`get_pod_logs`, `get_workload_manifest`, `get_recent_git_commits`, `get_cluster_events`) with secret scrubbing + size caps
- `internal/gitbridge/patchers.go` — Helm/Kustomize/plain layout detection, structured patchers, `ValidateManifestDryRun` (blocks `privileged` / `hostNetwork` / etc.)
- `internal/gitbridge/bridge.go` — `RevertProposalMerge` / recent commits support wired for rollback + RCA tools
- `internal/domain/models.go` — `RCAToolStep`/`ToolTrace`, `rolled_back` proposal status + soak/rollback fields, `Runbook` model + signature helpers
- `internal/store/sqlite.go` — `runbooks` table, soak queries (`FindActiveSoakingProposals`), rollback claim helpers
- `internal/hub/runbook_handlers.go` + CLI `opencube runbook apply|list|get|delete`
- `internal/hub/verify_rollback.go` — soak window stamping, auto-rollback on recurring high/critical signals, verify/rollback handlers
- `deploy/crds/opencube-v1-crds.yaml` — Runbook CRD additions

### Still unfinished for Track 2

- Dedicated `internal/gitbridge/patchers_test.go` (Helm/Kustomize dry-run + `git revert -m 1` cases)
- Expanded `internal/llm/investigator_test.go` cases for multi-turn tool loop / maxToolTurns / unsupported-tools fallback
- Dedicated Hub E2E suite (plan name: `server_v4_autonomy_test.go` / Track 2 E2E) covering:
  - signed vs tampered custom Runbook → `SignedRunbook` / downgrade to `propose`
  - tool-calling RCA E2E against Hub `ToolExecutor`
  - closed-loop `auto-git` merge → soak regression → real `git revert` + `proposal.auto_rolled_back` audit
- Final Neon Track 2 security/code review pass after those tests land

---

## ❌ Not Started — Track 3

Per plan §Track 3, still missing:

- `internal/store/interface.go` — extract `store.Store` interface
- `internal/store/postgres.go` — `PostgresStore` (`pgx/v5/stdlib`), `$1` rebinding, immutable audit triggers
- `internal/auth/pkce.go` + OIDC PKCE Hub handlers (`/api/v1/auth/oidc/{config,login,callback,exchange}`)
- `internal/notify/chatops.go` — Slack / Teams / Generic webhook ChatOps (SSRF-hardened)
- UI upgrades:
  - Live Follow Logs SSE in `PodDrawer.tsx`
  - Live Tunnel vs GitOps Projection badges
  - RCA Tool Trace timeline
  - Runbooks management view
  - Proposal Verify/Rollback controls
  - SSO OIDC PKCE login button

---

## ❌ Not Started — Track 4

Per plan §Track 4, still missing:

- `internal/telemetry/metrics.go` — Prometheus `/metrics`
- `Dockerfile.hub` + `Dockerfile.agent` (+ `.dockerignore`)
- `charts/opencube/` Helm chart
- `.github/workflows/ci.yml` — race tests, UI build, Docker/Helm checks, `kind` smoke

---

## Suggested Next Execution Order

1. Finish Track 2 remaining tests + Neon review/fix for Tracks 1–2  
2. Implement Track 3 (store/OIDC/ChatOps/UI)  
3. Implement Track 4 (packaging/CI/metrics)  
4. Full V4 Neon review → fix → verify → push final branch / open PR to `main`

---

## Verification Snapshot (at push time)

```bash
go test -count=1 -race ./internal/tunnel/... ./internal/agent/... ./internal/gitbridge/... ./internal/llm/... ./internal/hub/...
# all ok
```

No Track 3/4 packages exist yet. Demo at `https://opencube-demo.onrender.com` still tracks the previously merged `v0.3.0` product surface until V4 is completed and redeployed.
