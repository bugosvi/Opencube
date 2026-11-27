# OpenCube

OpenCube is an open-source autonomous container infrastructure platform: a layered multi-cluster control plane with GitOps delivery and a policy-governed agentic management layer.

**Status:** Architecture specification published. Implementation follows phased delivery (V1 → V2 → V3).

## Design

See the full architecture design:

- [`docs/superpowers/specs/2026-11-25-opencube-architecture-design.md`](docs/superpowers/specs/2026-11-25-opencube-architecture-design.md)

## Highlights

- **Import-first:** adopt existing Kubernetes clusters without rip-and-replace
- **CAPI** for cluster lifecycle; **Rancher** optional; **RKE2** default ClusterClass for new clusters
- **Argo CD** as the desired-state engine (BYO supported)
- **Guardrails** for policy-driven agent autonomy (`propose-only` by default)
- **Hybrid agents:** rules for fast path; LLM for investigation (from V2)
- **UI · CLI · API** as first-class equals

## License

Apache License 2.0 — see [`LICENSE`](LICENSE).
