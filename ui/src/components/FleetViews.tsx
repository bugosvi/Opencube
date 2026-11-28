import React from 'react';
import {
  Building2,
  Compass,
  ExternalLink,
  FileCode2,
  FileKey2,
  Layers,
  Plus,
  RefreshCw,
  Server,
  Terminal,
  Trash2,
} from 'lucide-react';
import { Cluster, NavSection, ProviderCatalog, ProviderEntry, Tenant, safeHttpUrl } from '../api';
import { ResourceStatusBadge } from './Badge';

interface FleetViewsProps {
  nav: Extract<NavSection, 'fleet-clusters' | 'tenants' | 'providers'>;
  isAdmin: boolean;
  canMutate: boolean;
  clusters: Cluster[];
  tenants: Tenant[];
  providerCatalog: ProviderCatalog | null;
  onExploreCluster: (clusterId: string) => void;
  onExportKubeconfig: (clusterId: string) => void;
  onOpenClusterManifest: (clusterId: string, kind: 'agent' | 'argo' | 'capi') => void;
  busyClusterId: string;
  onDeleteCluster: (clusterId: string) => void;
  onOpenImport: () => void;
  onOpenProvisionCAPI: () => void;
  onOpenSyncRancher: () => void;
  onOpenCreateTenant: () => void;
  busyTenantId: string;
  onDeleteTenant: (tenantId: string) => void;
}

export function FleetViews({
  nav,
  isAdmin,
  canMutate,
  clusters,
  tenants,
  providerCatalog,
  onExploreCluster,
  onExportKubeconfig,
  onOpenClusterManifest,
  busyClusterId,
  onDeleteCluster,
  onOpenImport,
  onOpenProvisionCAPI,
  onOpenSyncRancher,
  onOpenCreateTenant,
  busyTenantId,
  onDeleteTenant,
}: FleetViewsProps) {
  // 1. CLUSTER MANAGEMENT (FLEET OVERVIEW)
  if (nav === 'fleet-clusters') {
    return (
      <div className="space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-semibold text-white">Fleet Cluster Management ({clusters.length})</h2>
            <p className="text-xs text-slate-400">
              Unified multi-cluster registry supporting brownfield imports, hardened CAPI RKE2 provisioning, and optional Rancher inventory sync.
            </p>
          </div>
          {canMutate && (
            <div className="flex flex-wrap items-center gap-2">
              {isAdmin && (
                <button
                  type="button"
                  onClick={onOpenSyncRancher}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-[#162032] hover:bg-[#1b273d] border border-[#1f2d42] text-emerald-300 font-medium px-3 py-2 text-xs transition"
                >
                  <RefreshCw className="w-3.5 h-3.5 text-emerald-400" />
                  Sync Rancher
                </button>
              )}
              <button
                type="button"
                onClick={onOpenProvisionCAPI}
                className="inline-flex items-center gap-1.5 rounded-lg bg-[#162032] hover:bg-[#1b273d] border border-[#1f2d42] text-sky-300 font-medium px-3 py-2 text-xs transition"
              >
                <Layers className="w-3.5 h-3.5 text-sky-400" />
                Provision CAPI (RKE2)
              </button>
              <button
                type="button"
                onClick={onOpenImport}
                className="inline-flex items-center gap-1.5 rounded-lg bg-sky-500 hover:bg-sky-400 text-slate-950 font-semibold px-3.5 py-2 text-xs transition"
              >
                <Plus className="w-4 h-4" />
                Import Cluster
              </button>
            </div>
          )}
        </div>

        {clusters.length === 0 ? (
          <div className="rounded-2xl border border-dashed border-[#1f2d42] bg-[#111927]/70 p-12 text-center space-y-4">
            <Server className="w-10 h-10 text-slate-600 mx-auto" />
            <div>
              <h3 className="text-base font-semibold text-white">No Clusters Registered</h3>
              <p className="text-xs text-slate-400 max-w-md mx-auto mt-1">
                Import an existing Kubernetes cluster or provision a CAPI RKE2 cluster to begin fleet management and GitOps reconciliation.
              </p>
            </div>
          </div>
        ) : (
          <div className="rounded-xl border border-[#1f2d42] bg-[#111927] overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-[#162032] text-slate-400 border-b border-[#1f2d42] uppercase text-[10px] tracking-wider">
                <tr>
                  <th className="px-4 py-3">State</th>
                  <th className="px-4 py-3">Cluster</th>
                  <th className="px-4 py-3">Provider / K8s</th>
                  <th className="px-4 py-3">Nodes</th>
                  <th className="px-4 py-3">GitOps &amp; Argo CD</th>
                  <th className="px-4 py-3 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1f2d42]">
                {clusters.map((c) => {
                  const state = c.agent_status?.status || c.status;
                  const isCAPI = c.onboarding_path === 'capi' || Boolean(c.capi_spec);
                  const isRancher = c.onboarding_path === 'rancher' || Boolean(c.rancher_cluster_id);
                  const argoHref = safeHttpUrl(c.argo_binding?.argo_ui_url);
                  const nodeCount =
                    c.agent_status?.node_count ||
                    (c.capi_spec ? c.capi_spec.control_plane_nodes + c.capi_spec.worker_nodes : 3);

                  return (
                    <tr key={c.id} className="hover:bg-[#162032]/70 transition">
                      <td className="px-4 py-3">
                        <ResourceStatusBadge status={state} />
                      </td>
                      <td className="px-4 py-3">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="font-semibold text-white text-sm">{c.name}</span>
                          <span className="px-1.5 py-0.5 rounded bg-[#162032] border border-[#1f2d42] text-[10px] uppercase text-slate-300">
                            {c.environment}
                          </span>
                          {c.tenant_id && (
                            <span className="px-1.5 py-0.5 rounded bg-sky-500/10 border border-sky-500/25 font-mono text-[10px] text-sky-300">
                              {c.tenant_id}
                            </span>
                          )}
                          {isRancher && (
                            <span className="px-1.5 py-0.5 rounded bg-emerald-500/15 border border-emerald-500/30 text-[10px] font-semibold text-emerald-300">
                              Rancher
                            </span>
                          )}
                        </div>
                        <div className="font-mono text-[11px] text-slate-500 mt-0.5">{c.id}</div>
                      </td>
                      <td className="px-4 py-3 font-mono">
                        <div className="text-sky-300 uppercase">{c.distribution}</div>
                        <div className="text-[11px] text-slate-400">
                          {c.agent_status?.k8s_version || c.capi_spec?.kubernetes_version || 'v1.31'}
                        </div>
                      </td>
                      <td className="px-4 py-3 font-mono text-slate-200 tabular-nums">{nodeCount}</td>
                      <td className="px-4 py-3">
                        <div className="flex items-center gap-2">
                          <span className="font-medium text-emerald-300">
                            {c.argo_binding?.sync_status || 'Pending'} / {c.argo_binding?.health_status || 'Healthy'}
                          </span>
                          {argoHref && (
                            <a href={argoHref} target="_blank" rel="noreferrer" className="text-sky-400 hover:text-sky-300">
                              <ExternalLink className="w-3 h-3" />
                            </a>
                          )}
                        </div>
                        <div className="font-mono text-[11px] text-slate-400 truncate max-w-[230px]">
                          {c.git_binding?.topology} · {c.git_binding?.repo_url || 'local'}
                        </div>
                      </td>
                      <td className="px-4 py-3">
                        <div className="flex flex-wrap items-center justify-end gap-1.5">
                          <button
                            type="button"
                            onClick={() => onExploreCluster(c.id)}
                            className="inline-flex items-center gap-1 rounded-md bg-sky-500 hover:bg-sky-400 text-slate-950 font-semibold px-2.5 py-1 text-[11px] transition"
                          >
                            <Compass className="w-3.5 h-3.5" />
                            Explore
                          </button>
                          <button
                            type="button"
                            onClick={() => onExportKubeconfig(c.id)}
                            className="inline-flex items-center gap-1 rounded-md bg-[#162032] hover:bg-[#1b273d] border border-[#1f2d42] px-2.5 py-1 text-[11px] text-sky-300 transition"
                          >
                            <FileKey2 className="w-3 h-3" />
                            Export Kubeconfig
                          </button>
                          {canMutate && (
                            <button
                              type="button"
                              onClick={() => onOpenClusterManifest(c.id, 'agent')}
                              className="inline-flex items-center gap-1 rounded-md bg-[#162032] hover:bg-[#1b273d] border border-[#1f2d42] px-2 py-1 text-[11px] text-slate-200"
                            >
                              <Terminal className="w-3 h-3 text-sky-400" />
                              Agent
                            </button>
                          )}
                          <button
                            type="button"
                            onClick={() => onOpenClusterManifest(c.id, 'argo')}
                            className="inline-flex items-center gap-1 rounded-md bg-[#162032] hover:bg-[#1b273d] border border-[#1f2d42] px-2 py-1 text-[11px] text-slate-200"
                          >
                            <FileCode2 className="w-3 h-3 text-slate-400" />
                            Argo
                          </button>
                          {isCAPI && (
                            <button
                              type="button"
                              onClick={() => onOpenClusterManifest(c.id, 'capi')}
                              className="inline-flex items-center gap-1 rounded-md bg-[#162032] hover:bg-[#1b273d] border border-[#1f2d42] px-2 py-1 text-[11px] text-sky-300"
                            >
                              <Layers className="w-3 h-3" />
                              CAPI
                            </button>
                          )}
                          {canMutate && (
                            <button
                              type="button"
                              disabled={busyClusterId === c.id}
                              onClick={() => onDeleteCluster(c.id)}
                              title="Delete cluster from Hub registry"
                              className="p-1.5 rounded-md text-slate-400 hover:text-rose-300 hover:bg-rose-500/10 disabled:opacity-45 disabled:cursor-not-allowed"
                            >
                              <Trash2 className="w-3.5 h-3.5" />
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    );
  }

  // 2. TENANTS & HUB-OF-HUBS
  if (nav === 'tenants') {
    return (
      <div className="space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-semibold text-white">Soft Multi-Tenancy &amp; Hub-of-Hubs ({tenants.length})</h2>
            <p className="text-xs text-slate-400">
              Isolates cluster, explorer, policy, incident, and proposal visibility per tenant while enforcing allowed Git org boundaries and quotas.
            </p>
          </div>
          {isAdmin && (
            <button
              type="button"
              onClick={onOpenCreateTenant}
              className="inline-flex items-center gap-1.5 rounded-lg bg-sky-500 hover:bg-sky-400 text-slate-950 font-semibold px-3.5 py-2 text-xs transition"
            >
              <Plus className="w-4 h-4" />
              Create Tenant
            </button>
          )}
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
          {tenants.map((t) => {
            const tenantClusters = clusters.filter((c) => (c.tenant_id || 'default') === t.id).length;
            return (
              <div key={t.id} className="rounded-xl bg-[#111927] border border-[#1f2d42] p-5 flex flex-col justify-between gap-4 text-xs">
                <div className="space-y-2.5">
                  <div className="flex items-start justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <Building2 className="w-4 h-4 text-sky-400" />
                      <span className="font-semibold text-white text-sm">{t.name}</span>
                    </div>
                    <span className="font-mono text-[11px] px-2 py-0.5 rounded bg-sky-500/15 text-sky-300 border border-sky-500/30">
                      {t.slug}
                    </span>
                  </div>

                  <div className="grid grid-cols-2 gap-2 pt-1">
                    <div className="rounded-lg bg-[#162032] border border-[#1f2d42] p-2.5">
                      <div className="text-[10px] uppercase text-slate-400">Cluster Quota</div>
                      <div className="font-mono text-sm font-semibold text-white tabular-nums mt-0.5">
                        {tenantClusters} / {t.max_clusters > 0 ? t.max_clusters : '∞'}
                      </div>
                    </div>
                    <div className="rounded-lg bg-[#162032] border border-[#1f2d42] p-2.5">
                      <div className="text-[10px] uppercase text-slate-400">Allowed Git Orgs</div>
                      <div className="font-mono text-xs text-slate-200 truncate mt-0.5">
                        {t.allowed_git_orgs && t.allowed_git_orgs.length > 0 ? t.allowed_git_orgs.join(', ') : '* (any)'}
                      </div>
                    </div>
                  </div>

                  {t.global_policy_repo_url && (
                    <div className="rounded-lg bg-[#0b111e] border border-[#1f2d42] px-3 py-2 font-mono text-[11px] text-sky-300 truncate">
                      policy_repo: {t.global_policy_repo_url}
                    </div>
                  )}
                </div>

                {isAdmin && t.id !== 'default' && (
                  <div className="flex justify-end pt-2 border-t border-[#1f2d42]">
                    <button
                      type="button"
                      disabled={busyTenantId === t.id}
                      onClick={() => onDeleteTenant(t.id)}
                      className="inline-flex items-center gap-1 text-[11px] text-rose-300 hover:text-rose-200 disabled:opacity-45 disabled:cursor-not-allowed"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                      {busyTenantId === t.id ? 'Deleting...' : 'Delete Tenant'}
                    </button>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      </div>
    );
  }

  // 3. PROVIDERS & ECOSYSTEM
  const groups: { title: string; items: ProviderEntry[] }[] = providerCatalog
    ? [
        { title: 'Signal & Observability Adapters', items: providerCatalog.signal_adapters },
        { title: 'Git Bridge Providers', items: providerCatalog.git_providers },
        { title: 'Cluster API & Lifecycle Providers', items: [...providerCatalog.capi_providers, ...providerCatalog.lifecycle_adapters] },
        { title: 'Identity (OIDC / SPIFFE) & Hub LLM', items: [...providerCatalog.identity_providers, ...providerCatalog.llm_providers] },
      ]
    : [];

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-sm font-semibold text-white">
          Providers &amp; Ecosystem Registry ({providerCatalog?.hub_version || 'v0.4.0'})
        </h2>
        <p className="text-xs text-slate-400">
          Pluggable BYO signal, Git, Cluster API, Rancher inventory, OIDC/SPIFFE identity, and Hub-scoped LLM adapters.
        </p>
      </div>

      {groups.map((grp) => (
        <div key={grp.title} className="space-y-2.5">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400">{grp.title}</h3>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs">
            {grp.items.map((prov) => (
              <div key={`${prov.category}-${prov.id}`} className="rounded-xl bg-[#111927] border border-[#1f2d42] p-4 space-y-2">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-semibold text-white">{prov.name}</span>
                  <span
                    className={`px-2 py-0.5 rounded-full text-[10px] uppercase font-semibold border ${
                      prov.status === 'active'
                        ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30'
                        : prov.status === 'available'
                        ? 'bg-sky-500/15 text-sky-300 border-sky-500/30'
                        : 'bg-slate-900 text-slate-500 border-slate-800'
                    }`}
                  >
                    {prov.status}
                  </span>
                </div>
                <div className="text-[11px] font-mono text-slate-400">{prov.capabilities.join(' · ')}</div>
                {prov.notes && <div className="text-[11px] text-slate-400">{prov.notes}</div>}
              </div>
            ))}
          </div>
        </div>
      ))}

      {providerCatalog?.compatibility_matrix && providerCatalog.compatibility_matrix.length > 0 && (
        <div className="space-y-2.5">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400">Platform Compatibility Matrix</h3>
          <div className="rounded-xl border border-[#1f2d42] bg-[#111927] overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-[#162032] text-slate-400 border-b border-[#1f2d42] uppercase text-[10px] tracking-wider">
                <tr>
                  <th className="px-4 py-3">Component</th>
                  <th className="px-4 py-3">Supported Versions</th>
                  <th className="px-4 py-3">Integration Role</th>
                  <th className="px-4 py-3">Safety Constraints</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1f2d42]">
                {providerCatalog.compatibility_matrix.map((row) => (
                  <tr key={row.component} className="hover:bg-[#162032]/70">
                    <td className="px-4 py-3 font-semibold text-white">{row.component}</td>
                    <td className="px-4 py-3 font-mono text-sky-300">{row.supported_versions}</td>
                    <td className="px-4 py-3 text-slate-300">{row.integration_role}</td>
                    <td className="px-4 py-3 text-slate-400">{row.constraints || '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
