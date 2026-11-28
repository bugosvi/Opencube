# OpenCube V4 Hardened Air-Gap Deployment Pack

This directory contains offline-ready manifests and security controls for deploying **OpenCube Hub v0.4.0** and **OpenCube Cluster Agents** inside disconnected, air-gapped, or sovereign environments with **zero public internet egress**.

## Architectural Guarantees in Air-Gap Mode

1. **Zero Mandatory External SaaS:**
   - The deterministic RCA & GitOps remediation engine operates 100% offline with zero LLM API calls required.
   - Optional LLM enrichment connects exclusively to an internal OpenAI-compatible server (e.g., self-hosted vLLM or Ollama) using Hub-only credentials and mandatory PII/secret redaction.
2. **GitOps-Only Change Boundary Preserved:**
   - Cluster agents hold strictly read-only Kubernetes RBAC (`get`, `list`, `watch`, zero `secrets` access).
   - All workload, CAPI, and sidecar changes flow through internal Git repositories (`local` bare Git, self-hosted GitLab, or GitHub Enterprise Server) and are reconciled exclusively by Argo CD.
3. **Zero Static Agent Secrets via SPIFFE/SPIRE:**
   - Cluster agents authenticate using short-lived JWT-SVIDs matching:
     `spiffe://<trust-domain>/ns/opencube-system/sa/opencube-agent/cluster/<cluster-id>`
   - OpenCube Hub verifies JWT-SVIDs against your internal SPIRE bundle/JWKS endpoint and binds the authenticated principal to `<cluster-id>` via `VerifyClusterScope`.

## Files in This Pack

| File | Purpose |
|------|---------|
| `images-manifest.yaml` | Inventory of container images to mirror into your private OCI registry (`registry.airgap.internal/opencube`). |
| `opencube-airgap-hub.yaml` | Hardened Hub Deployment (`readOnlyRootFilesystem`, `runAsNonRoot`, `RuntimeDefault` seccomp, `--enable-dev-oidc=false`), internal CA bundle mount, Multi-IdP OIDC + SPIFFE configuration, and RFC1918-only `NetworkPolicy`. |
| `spire-spiffe-agent.yaml` | Read-only RBAC, SPIRE Workload API socket mount, and `opencube-agent` Deployment for zero-static-secret workload attestation. |

## Deployment Runbook

### 1. Mirror Container Images Offline

On a bastion with dual access (or via offline tar transfer), mirror every image in `images-manifest.yaml`:

```bash
skopeo copy --all docker://ghcr.io/bugosvi/opencube-hub:v0.4.0 \
  docker://registry.airgap.internal/opencube/opencube-hub:v0.4.0

skopeo copy --all docker://ghcr.io/bugosvi/opencube-agent:v0.4.0 \
  docker://registry.airgap.internal/opencube/opencube-agent:v0.4.0
```

### 2. Apply OpenCube CRDs & Air-Gap Hub

1. Populate `opencube-internal-ca-bundle` with your internal PKI root CA PEM and replace placeholder secrets in `opencube-airgap-secrets`.
2. Apply CRDs and the air-gapped Hub:

```bash
kubectl apply -f ../crds/opencube-v1-crds.yaml
kubectl apply -f opencube-airgap-hub.yaml
```

### 3. Register SPIRE Entry & Deploy Cluster Agent

Register the cluster-scoped SPIFFE workload entry on your SPIRE Server (each cluster receives its own `<CLUSTER_ID>` path segment so cross-cluster impersonation is impossible):

```bash
spire-server entry create \
  -spiffeID spiffe://opencube.enterprise/ns/opencube-system/sa/opencube-agent/cluster/cls-airgap-01 \
  -parentID spiffe://opencube.enterprise/spire/agent/k8s_psat/airgap-prod-01 \
  -selector k8s:ns:opencube-system \
  -selector k8s:sa:opencube-agent \
  -jwtSvidTTL 300
```

Then set `--cluster-id=cls-airgap-01` in `spire-spiffe-agent.yaml` and apply on the target cluster:

```bash
kubectl apply -f spire-spiffe-agent.yaml
```
