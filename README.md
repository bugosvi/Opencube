# OpenCube

OpenCube is an open-source **autonomous container infrastructure platform**: a layered multi-cluster control plane with GitOps delivery and a policy-governed agentic management layer.

**Current Release:** **V1 ("Safe Propose on Existing Clusters")** — full Go control plane (`opencube-hub`), least-privilege cluster agent (`opencube-agent`), operator CLI (`opencube`), embedded multi-cluster React console (`ui/`), and Kubernetes CRD/RBAC manifests (`deploy/`).

## Documentation

- **Full Vision Architecture Spec:** [`docs/superpowers/specs/2026-11-25-opencube-architecture-design.md`](docs/superpowers/specs/2026-11-25-opencube-architecture-design.md)
- **V1 Implementation Plan:** [`docs/superpowers/plans/2026-11-28-opencube-v1-implementation-plan.md`](docs/superpowers/plans/2026-11-28-opencube-v1-implementation-plan.md)

## V1 Capabilities

- **Import-First Multi-Cluster Hub:** Onboard existing EKS, GKE, AKS, OpenShift, RKE2, or vanilla Kubernetes clusters in `single` or `multi` hub mode without replacing corporate OIDC, Prometheus/Grafana, or Argo CD.
- **Safe Agentic Execution:** Cluster agents observe Kubernetes Warning Events and Prometheus baseline signals, evaluate deterministic remediation rules (`OOMKilled` memory rightsizing, `CrashLoopBackOff` image rollback, `HighSaturation` scaling, `ProbeUnhealthy` tuning), and **never** run `kubectl apply` against live clusters.
- **Guardrails Engine (`deny` / `propose`):** Attaches a default `propose-only` profile on cluster import, protects system namespaces (`kube-system`, `argocd`, `opencube-system`), enforces `max_replica_delta` and reviewer counts, and blocks `auto-git` in V1.
- **Git Bridge & Argo CD Adapter:** Opens branches and Pull Requests / Merge Requests across GitHub, GitLab, or self-contained local GitOps repositories (`repo-per-cluster` default topology), and tracks Argo CD synchronization upon human approval.
- **First-Class API · CLI · UI:** All three surfaces operate over `/api/v1` backed by SQLite with database-enforced immutable `audit_events`.

## Quickstart

### 1. Build Binaries (including Embedded Web UI)

```bash
make build
```

This compiles:
- `bin/opencube-hub` — Self-hosted Hub API + embedded Web UI
- `bin/opencube-agent` — Scoped least-privilege cluster agent
- `bin/opencube` — Operator CLI (`--json` supported on every command)

### 2. Start OpenCube Hub

```bash
./bin/opencube-hub --listen=127.0.0.1:8080 --hub-mode=multi --enable-dev-oidc=true
```

Open `http://127.0.0.1:8080` in your browser, or use the CLI:

```bash
./bin/opencube login --email sre@acme.io --role admin
./bin/opencube cluster import eks-prod-eu --distro eks --env production --git-topology repo-per-cluster
./bin/opencube cluster list
```

### 3. Run the Scoped Cluster Agent & Review Proposals

```bash
# Fetch the scoped agent enrollment token & least-privilege K8s manifest
TOKEN=$(./bin/opencube cluster agent-manifest eks-prod-eu --json | jq -r .agent_token)
CLUSTER_ID=$(./bin/opencube cluster agent-manifest eks-prod-eu --json | jq -r .cluster_id)

# Run an observation & heartbeat cycle
./bin/opencube-agent --hub-url=http://127.0.0.1:8080 --cluster-id="$CLUSTER_ID" --agent-token="$TOKEN" --once

# Trigger a workload OOM signal, inspect the YAML diff & PR, and approve
./bin/opencube signal emit --cluster-id eks-prod-eu --type OOMKilled --namespace payments --resource checkout-api
./bin/opencube proposal list
./bin/opencube proposal approve <proposal-id>
./bin/opencube audit list
```

## Kubernetes Deployment & CRDs

- CRDs (`GuardrailPolicy`, `ClusterRegistration`, `Proposal`): [`deploy/crds/opencube-v1-crds.yaml`](deploy/crds/opencube-v1-crds.yaml)
- Self-hosted Hub manifest: [`deploy/hub/opencube-hub.yaml`](deploy/hub/opencube-hub.yaml)
- Least-privilege Agent RBAC: [`deploy/agent/opencube-agent-rbac.yaml`](deploy/agent/opencube-agent-rbac.yaml)
- Example Guardrail policies: [`examples/policies/guardrail-examples.yaml`](examples/policies/guardrail-examples.yaml)

## Testing

```bash
make test
```

## License

Apache License 2.0 — see [`LICENSE`](LICENSE).
