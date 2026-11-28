# OpenCube V4 Status — Production Autonomy & Live Fleet

**Branch:** `cursor/opencube-v4-production-3789`  
**Plan:** [`2026-11-28-opencube-v4-production-autonomy-plan.md`](2026-11-28-opencube-v4-production-autonomy-plan.md)  
**Target Version:** `v0.4.0`  
**Updated:** 2026-11-28

> Tracks 1, 2, 3, and 4 are fully implemented, security-reviewed, and verified under `go vet ./...`, `go test -count=1 -race ./...`, `npm run typecheck && npm run build`, and `make build`.

---

## Overall Progress

| Track | Scope | Status |
|-------|-------|--------|
| **Plan (Carbon)** | Full V4 architecture & implementation plan | ✅ Done |
| **Track 1** | Live K8s Agent Reverse Tunnel + SSE Streaming Explorer | ✅ Done (code + race tests green) |
| **Track 2** | Tool-calling RCA + Helm/Kustomize + Runbooks + Auto-Rollback | ✅ Done (core + dedicated tests green) |
| **Track 3** | Store interface + Postgres + OIDC PKCE + ChatOps + UI upgrades | ✅ Done (code + E2E + UI build green) |
| **Track 4** | Prometheus `/metrics` + Dockerfiles + Helm Chart + GitHub Actions CI | ✅ Done (metrics + packaging tests green) |
| **Full V4 review / fix / ship** | Security review of entire V4 surface + branch ready for PR / demo deploy | ✅ Reviewed & Ready |

---

## ✅ Done — Track 1 (Live Tunnel & Streaming Explorer)

- `internal/tunnel/*` — outbound reverse tunnel broker (`MaxInFlightPerCluster`, session superseding, cross-cluster forgery checks)
- `internal/agent/tunnel_client*` — real K8s API proxy, secret redaction, defense-in-depth `pod_exec` policy enforcement, reconnect loop
- `internal/hub/tunnel_*`, `sse.go`, explorer live routing (`X-OpenCube-Data-Source: live-tunnel` with `gitops-projection` fallback)
- Guardrails **deny** never dispatched over tunnel; SSE Bearer-only (no `?token=`)

---

## ✅ Done — Track 2 (Agentic Autonomy)

- Bounded 5-turn read-only tool-calling RCA (`internal/llm/investigator.go`, Hub `rca_tools.go`)
- Helm/Kustomize layout auto-detection, structured patchers + dry-run security gate (`internal/gitbridge/patchers.go`)
- Signed Runbooks CRD/API/CLI + HMAC-SHA256 verification (`internal/hub/runbook_handlers.go`)
- Post-merge soak verification + automatic `git revert` rollback (`internal/hub/verify_rollback.go`)
- Tests: `investigator_tools_test.go`, `patchers_test.go`, `server_v4_autonomy_test.go`

---

## ✅ Done — Track 3 (Enterprise Storage, OIDC PKCE, ChatOps & UI)

- `internal/store/interface.go`, `sqlite.go` (dialect-aware `sqlCore`), `rebind.go` + `rebind_test.go`
- `internal/store/postgres.go` + `postgres_test.go` — full `PostgresStore` (`pgx/v5/stdlib`), V1–V4 DDL, `opencube_prevent_audit_mutation()` trigger, SQLSTATE `23505` -> `ErrDuplicateOpenProposal`, DSN credential redaction, Hub `--db-driver=postgres` & `--database-url`
- `internal/auth/pkce.go` + `pkce_test.go` + `internal/auth/auth.go` — OIDC Discovery cache, S256 PKCE, single-use CSRF state & cookie binding, nonce-verified ID token check, single-use 60s `#oidc_handoff` exchange, Hub `oidc-pkce` session JWT accepted when `EnableDevOIDC=false`
- `internal/hub/oidc_handlers.go` — `/api/v1/auth/oidc/{config,login,callback,exchange}` + `/api/v1/notifications/{config,test}`
- `internal/notify/chatops.go` + `chatops_test.go` — SSRF/DNS-rebinding-hardened Slack Block Kit, Teams Adaptive Card v1.4, and HMAC-SHA256 Generic webhook dispatcher with bounded async queue
- UI console upgrades (`ui/src/`):
  - Live `Follow Logs` Bearer-only SSE streaming in `PodDrawer.tsx` + live SSE event refresh in `App.tsx`
  - `Live Tunnel` vs `GitOps Projection` badges in `TopBar.tsx` and `ExplorerViews.tsx`
  - Collapsible multi-step **RCA Tool Trace** timeline in `GitOpsViews.tsx`
  - **Custom Runbooks** view + `ApplyRunbookModal` (`Modals.tsx`) with admin HMAC signing toggle
  - Proposal **Verify Soak** & **Rollback Merge** controls + soak/rollback status banners
  - **Sign in with SSO (OIDC PKCE)** login buttons & `#oidc_handoff` exchange
- Track 3 E2E: `internal/hub/server_v4_enterprise_test.go`

---

## ✅ Done — Track 4 (Self-Observability, Containers, Helm & CI)

- `internal/hub/server.go` bumped to `Version = "v0.4.0"`
- `internal/telemetry/metrics.go` + `metrics_test.go` — zero-dependency Prometheus Text `0.0.4` `/metrics` with all 11 OpenCube metrics, Go 1.22-compatible route normalization, SSE-safe `ResponseController` middleware, and optional `--metrics-bearer-token`
- `Dockerfile.hub` (multi-stage Node 22 + Go 1.22 -> Alpine 3.20 non-root `65532:65532` with `HEALTHCHECK`) + `Dockerfile.agent` (Go 1.22 -> distroless non-root `65532:65532`) + `.dockerignore`
- `charts/opencube/` — production Helm v2 chart (Hub, Agent, CRDs, HPA, Ingress with SSE proxy-buffering off, NetworkPolicy, Postgres secret wiring, and `opencube.validateStorageHA` fail guard blocking multi-replica SQLite)
- `.github/workflows/ci.yml` — `build-and-test`, `packaging-verify` (Helm lint/HA guard + Docker builds), and `kind-smoke-e2e`
- Track 4 tests: `internal/hub/packaging_v4_test.go`

---

## Verification Snapshot

```bash
cd ui && npm run typecheck && npm run build
go vet ./...
go test -count=1 -race ./...
make build
```
