# OpenCube V4 Status — Production Autonomy & Live Fleet

**Branch:** `cursor/opencube-v4-production-3789`  
**Plan:** [`2026-11-28-opencube-v4-production-autonomy-plan.md`](2026-11-28-opencube-v4-production-autonomy-plan.md)  
**Updated:** 2026-11-28 ~14:30 Asia/Jerusalem

> Authoritative remaining-work checklist. Implementation paused on user request — push status + unfinished scope only.

---

## Overall Progress

| Track | Scope | Status |
|-------|-------|--------|
| **Plan (Carbon)** | Full V4 architecture & implementation plan | ✅ Done |
| **Track 1** | Live K8s Agent Reverse Tunnel + SSE Streaming Explorer | ✅ Done (code + race tests green) |
| **Track 2** | Tool-calling RCA + Helm/Kustomize + Runbooks + Auto-Rollback | ✅ Done (core + dedicated tests landed in `2515c0f`) |
| **Track 3** | Store interface + Postgres + OIDC PKCE + ChatOps + UI upgrades | 🟡 Started only (Store interface extract WIP) — **not finished** |
| **Track 4** | Prometheus `/metrics` + Dockerfiles + Helm Chart + GitHub Actions CI | ❌ Not started |
| **Full V4 review / fix / ship** | Security review of entire V4 surface + demo redeploy | ⏸ Not started |

---

## ✅ Done — Track 1 (Live Tunnel & Streaming Explorer)

- `internal/tunnel/*` — outbound reverse tunnel broker
- `internal/agent/tunnel_client*` — K8s API proxy + reconnect
- `internal/hub/tunnel_*`, `sse.go`, explorer live routing (`X-OpenCube-Data-Source: live-tunnel`)
- Guardrails **deny** never dispatched over tunnel; SSE Bearer-only (no `?token=`)

---

## ✅ Done — Track 2 (Agentic Autonomy)

- Tool-calling RCA (`internal/llm/investigator.go`, Hub `rca_tools.go`)
- Helm/Kustomize patchers + dry-run (`internal/gitbridge/patchers.go`)
- Signed Runbooks API/CLI/CRD + soak auto-rollback (`verify_rollback.go`)
- Tests: `investigator_tools_test.go`, `patchers_test.go`, `server_v4_autonomy_test.go`

---

## 🟡 Partial / Unfinished — Track 3

### Landed as WIP (this push)

- `internal/store/interface.go` — `store.Store` interface extracted
- `internal/store/sqlite.go` — renamed to `SQLiteStore` implementing the interface
- `internal/store/rebind.go` + `rebind_test.go` — `?` → `$n` helper for Postgres
- `internal/hub/server.go` — `Config.Store` typed as `store.Store`

### Still not implemented

- `internal/store/postgres.go` — full `PostgresStore` (`pgx/v5/stdlib`), DDL, audit immutability triggers, SQLSTATE 23505 mapping, Hub `--db-driver=postgres`
- `internal/auth/pkce.go` + Hub OIDC handlers (`/api/v1/auth/oidc/{config,login,callback,exchange}`)
- Accept Hub `oidc-pkce` session tokens when `EnableDevOIDC=false`
- `internal/notify/chatops.go` — Slack / Teams / Generic webhooks (SSRF-hardened)
- UI upgrades:
  - Live Follow Logs SSE in `PodDrawer.tsx`
  - Live Tunnel vs GitOps Projection badges
  - RCA Tool Trace timeline
  - Runbooks management view
  - Proposal Verify/Rollback controls
  - SSO OIDC PKCE login button
- Track 3 E2E (`server_v4_enterprise_test.go`)

---

## ❌ Not Started — Track 4

- `internal/telemetry/metrics.go` — Prometheus `/metrics` (0.0.4)
- `Dockerfile.hub` + `Dockerfile.agent` + `.dockerignore`
- `charts/opencube/` Helm chart (incl. sqlite multi-replica fail guard)
- `.github/workflows/ci.yml` — race tests, UI build, Docker/Helm, kind smoke
- `packaging_v4_test.go`

---

## Explicitly paused

Do **not** treat this branch as a finished V4 product. Demo at `https://opencube-demo.onrender.com` remains the previously merged `v0.3.0` surface until Tracks 3–4 are completed, reviewed, and redeployed.

---

## Verification Snapshot (at this push)

```bash
go test -count=1 ./internal/store/ ./internal/hub/
# ok
```
