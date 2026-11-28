import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  Cpu,
  Database,
  ExternalLink,
  Eye,
  FileCode2,
  FileKey2,
  FolderGit2,
  HardDrive,
  Layers,
  Lock,
  Network,
  Plus,
  ScrollText,
  Search,
  Server,
  Shield,
  Terminal,
  X,
} from 'lucide-react';
import {
  ApiError,
  CRDInfo,
  CRDInstancesResponse,
  Cluster,
  ClusterEvent,
  ClusterSummary,
  NamespaceInfo,
  NavSection,
  NodeInfo,
  ServiceInfo,
  WorkloadPod,
  WorkloadsView,
  apiFetch,
  safeHttpUrl,
} from '../api';
import { CapacityGauge, DataSourceBadge, ResourceStatusBadge, UtilizationBar } from './Badge';
import { PodDrawerTarget } from './PodDrawer';

interface ExplorerProps {
  nav: Extract<
    NavSection,
    | 'explorer-dashboard'
    | 'explorer-nodes'
    | 'explorer-namespaces'
    | 'explorer-workloads'
    | 'explorer-crds'
    | 'explorer-services'
  >;
  cluster: Cluster | null;
  clusters: Cluster[];
  token: string;
  canMutate: boolean;
  refreshTick: number;
  onSelectCluster: (clusterId: string) => void;
  onOpenImport: () => void;
  onOpenProvisionCAPI: () => void;
  onExportKubeconfig: (clusterId: string) => void;
  onOpenClusterManifest: (clusterId: string, kind: 'agent' | 'argo' | 'capi') => void;
  onOpenYamlModal: (title: string, yaml: string, filename?: string) => void;
  onOpenPodDrawer: (target: PodDrawerTarget) => void;
  onOpenSidecarYaml: (sidecarId: string) => void;
  onPromptEnableSidecar: (clusterId: string, namespace: string, workloadName: string) => void;
  onUnauthorized: () => void;
}

export function ClusterExplorerViews({
  nav,
  cluster,
  clusters,
  token,
  canMutate,
  refreshTick,
  onSelectCluster,
  onOpenImport,
  onOpenProvisionCAPI,
  onExportKubeconfig,
  onOpenClusterManifest,
  onOpenYamlModal,
  onOpenPodDrawer,
  onOpenSidecarYaml,
  onPromptEnableSidecar,
  onUnauthorized,
}: ExplorerProps) {
  const [summary, setSummary] = useState<ClusterSummary | null>(null);
  const [nodes, setNodes] = useState<NodeInfo[]>([]);
  const [namespaces, setNamespaces] = useState<NamespaceInfo[]>([]);
  const [workloads, setWorkloads] = useState<WorkloadsView | null>(null);
  const [services, setServices] = useState<ServiceInfo[]>([]);
  const [events, setEvents] = useState<ClusterEvent[]>([]);
  const [crds, setCrds] = useState<CRDInfo[]>([]);
  const [loading, setLoading] = useState<boolean>(false);
  const [error, setError] = useState<string>('');

  // Local filter & selection states
  const [nsFilter, setNsFilter] = useState<string>('');
  const [workloadSearch, setWorkloadSearch] = useState<string>('');
  const [workloadSubTab, setWorkloadSubTab] = useState<'pods' | 'deployments'>('pods');
  const [crdSearch, setCrdSearch] = useState<string>('');
  const [crdGroupFilter, setCrdGroupFilter] = useState<string>('');
  const [selectedCrdName, setSelectedCrdName] = useState<string>('');
  const [crdInstances, setCrdInstances] = useState<CRDInstancesResponse | null>(null);
  const [crdInstancesLoading, setCrdInstancesLoading] = useState<boolean>(false);
  const [crdInstancesError, setCrdInstancesError] = useState<string>('');
  const [activeCrIdx, setActiveCrIdx] = useState<number>(0);

  const clusterId = cluster?.id || '';

  // Reset cluster-scoped state immediately when switching active cluster
  useEffect(() => {
    setSummary(null);
    setNodes([]);
    setNamespaces([]);
    setWorkloads(null);
    setServices([]);
    setEvents([]);
    setCrds([]);
    setCrdInstances(null);
    setCrdInstancesError('');
    setNsFilter('');
    setSelectedCrdName('');
    setActiveCrIdx(0);
    setError('');
  }, [clusterId]);

  const loadExplorer = useCallback(
    async (cid: string, signal?: AbortSignal) => {
      setLoading(true);
      setError('');
      try {
        const init = signal ? { signal } : undefined;
        const base = `/api/v1/clusters/${encodeURIComponent(cid)}/explorer`;
        const [sum, nds, nss, wls, svcs, evs, crdList] = await Promise.all([
          apiFetch<ClusterSummary>(`${base}/summary`, token, init),
          apiFetch<NodeInfo[]>(`${base}/nodes`, token, init),
          apiFetch<NamespaceInfo[]>(`${base}/namespaces`, token, init),
          apiFetch<WorkloadsView>(`${base}/workloads`, token, init),
          apiFetch<ServiceInfo[]>(`${base}/services`, token, init),
          apiFetch<ClusterEvent[]>(`${base}/events`, token, init),
          apiFetch<CRDInfo[]>(`${base}/crds`, token, init),
        ]);
        if (signal?.aborted) return;
        setSummary(sum);
        setNodes(nds);
        setNamespaces(nss);
        setWorkloads(wls);
        setServices(svcs);
        setEvents(evs);
        setCrds(crdList);
        setSelectedCrdName((prev) => {
          if (crdList.length === 0) return '';
          return crdList.some((c) => c.name === prev) ? prev : crdList[0].name;
        });
      } catch (err: unknown) {
        if (err instanceof DOMException && err.name === 'AbortError') return;
        if (err instanceof ApiError && err.status === 401) {
          onUnauthorized();
          return;
        }
        setError(err instanceof Error ? err.message : 'Failed to load cluster explorer resources');
      } finally {
        if (!signal?.aborted) {
          setLoading(false);
        }
      }
    },
    [token, onUnauthorized]
  );

  useEffect(() => {
    if (!clusterId) return;
    const ctrl = new AbortController();
    void loadExplorer(clusterId, ctrl.signal);
    return () => ctrl.abort();
  }, [clusterId, refreshTick, loadExplorer]);

  useEffect(() => {
    if (!clusterId || nav !== 'explorer-crds') return;
    if (!selectedCrdName) {
      setCrdInstances(null);
      setCrdInstancesError('');
      setCrdInstancesLoading(false);
      return;
    }
    const ctrl = new AbortController();
    setCrdInstancesLoading(true);
    setCrdInstancesError('');
    setActiveCrIdx(0);
    apiFetch<CRDInstancesResponse>(
      `/api/v1/clusters/${encodeURIComponent(clusterId)}/explorer/crds/${encodeURIComponent(selectedCrdName)}/instances`,
      token,
      { signal: ctrl.signal }
    )
      .then((res) => {
        if (!ctrl.signal.aborted) {
          setCrdInstances(res);
          setCrdInstancesError('');
        }
      })
      .catch((err: unknown) => {
        if (err instanceof DOMException && err.name === 'AbortError') return;
        if (err instanceof ApiError && err.status === 401) {
          onUnauthorized();
          return;
        }
        setCrdInstances(null);
        setCrdInstancesError(err instanceof Error ? err.message : 'Failed to load Custom Resource instances');
      })
      .finally(() => {
        if (!ctrl.signal.aborted) {
          setCrdInstancesLoading(false);
        }
      });
    return () => ctrl.abort();
  }, [clusterId, nav, selectedCrdName, refreshTick, token, onUnauthorized]);

  const filteredPods = useMemo(() => {
    const pods = workloads?.pods || [];
    const q = workloadSearch.trim().toLowerCase();
    return pods.filter((p) => {
      if (nsFilter && p.namespace !== nsFilter) return false;
      if (!q) return true;
      return (
        p.name.toLowerCase().includes(q) ||
        p.workload_name.toLowerCase().includes(q) ||
        p.namespace.toLowerCase().includes(q) ||
        p.status.toLowerCase().includes(q) ||
        p.image.toLowerCase().includes(q)
      );
    });
  }, [workloads, nsFilter, workloadSearch]);

  const filteredDeployments = useMemo(() => {
    const deps = workloads?.deployments || [];
    const q = workloadSearch.trim().toLowerCase();
    return deps.filter((d) => {
      if (nsFilter && d.namespace !== nsFilter) return false;
      if (!q) return true;
      return (
        d.name.toLowerCase().includes(q) ||
        d.namespace.toLowerCase().includes(q) ||
        d.status.toLowerCase().includes(q) ||
        d.image.toLowerCase().includes(q)
      );
    });
  }, [workloads, nsFilter, workloadSearch]);

  const crdGroups = useMemo(() => {
    const set = new Set<string>();
    crds.forEach((c) => set.add(c.group));
    return Array.from(set).sort();
  }, [crds]);

  const filteredCrds = useMemo(() => {
    const q = crdSearch.trim().toLowerCase();
    return crds.filter((c) => {
      if (crdGroupFilter && c.group !== crdGroupFilter) return false;
      if (!q) return true;
      return (
        c.name.toLowerCase().includes(q) ||
        c.kind.toLowerCase().includes(q) ||
        c.group.toLowerCase().includes(q) ||
        c.description.toLowerCase().includes(q)
      );
    });
  }, [crds, crdGroupFilter, crdSearch]);

  // Empty state if no cluster is selected or registered
  if (!cluster) {
    if (clusters.length > 0) {
      return (
        <div className="rounded-2xl bg-[#111927] border border-[#1f2d42] p-8 space-y-5">
          <div className="flex items-center justify-between">
            <div>
              <h2 className="text-base font-semibold text-white">Select a Cluster to Launch Explorer</h2>
              <p className="text-xs text-slate-400 mt-0.5">
                Choose a registered Kubernetes cluster below or via the left sidebar Cluster Context Switcher.
              </p>
            </div>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
            {clusters.map((c) => (
              <button
                key={c.id}
                type="button"
                onClick={() => onSelectCluster(c.id)}
                className="text-left rounded-xl bg-[#162032] hover:bg-[#1b273d] border border-[#1f2d42] hover:border-sky-500/40 p-4 transition space-y-2"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-semibold text-white text-sm">{c.name}</span>
                  <ResourceStatusBadge status={c.agent_status?.status || c.status} />
                </div>
                <div className="text-xs text-slate-400 font-mono">
                  {c.distribution.toUpperCase()} · {c.environment} · {c.id}
                </div>
              </button>
            ))}
          </div>
        </div>
      );
    }

    return (
      <div className="rounded-2xl border border-dashed border-[#1f2d42] bg-[#111927]/70 p-12 text-center space-y-4">
        <div className="w-12 h-12 rounded-2xl bg-sky-500/10 border border-sky-500/30 flex items-center justify-center mx-auto">
          <Server className="w-6 h-6 text-sky-400" />
        </div>
        <div>
          <h3 className="text-base font-semibold text-white">No Kubernetes Clusters Registered</h3>
          <p className="text-xs text-slate-400 max-w-md mx-auto mt-1">
            Import an existing EKS, RKE2, GKE, AKS, or OpenShift cluster — or provision a hardened CAPI RKE2 cluster to explore nodes, namespaces, workloads, CRDs, pod logs, and guarded diagnostic shells.
          </p>
        </div>
        {canMutate && (
          <div className="flex items-center justify-center gap-3 pt-1">
            <button
              type="button"
              onClick={onOpenImport}
              className="inline-flex items-center gap-1.5 rounded-lg bg-sky-500 hover:bg-sky-400 text-slate-950 font-semibold px-4 py-2 text-xs transition"
            >
              <Plus className="w-4 h-4" />
              Import Cluster
            </button>
            <button
              type="button"
              onClick={onOpenProvisionCAPI}
              className="inline-flex items-center gap-1.5 rounded-lg bg-[#162032] hover:bg-[#1b273d] border border-[#1f2d42] text-slate-200 font-medium px-4 py-2 text-xs transition"
            >
              <Layers className="w-4 h-4 text-sky-400" />
              Provision CAPI (RKE2)
            </button>
          </div>
        )}
      </div>
    );
  }

  if (error) {
    return (
      <div className="rounded-xl bg-rose-500/10 border border-rose-500/30 p-5 text-xs text-rose-300">
        {error}
      </div>
    );
  }

  const openPodLogs = (p: WorkloadPod) =>
    onOpenPodDrawer({
      clusterId: cluster.id,
      clusterName: cluster.name,
      namespace: p.namespace,
      pod: p.name,
      containers: p.containers,
      initialTab: 'logs',
    });

  const openPodShell = (p: WorkloadPod) =>
    onOpenPodDrawer({
      clusterId: cluster.id,
      clusterName: cluster.name,
      namespace: p.namespace,
      pod: p.name,
      containers: p.containers,
      initialTab: 'exec',
    });

  // 1. CLUSTER DASHBOARD
  if (nav === 'explorer-dashboard') {
    const monHref = safeHttpUrl(cluster.monitoring_url);
    const argoHref = safeHttpUrl(cluster.argo_binding?.argo_ui_url);
    const rancherHref = safeHttpUrl(cluster.rancher_ui_url);
    const isCAPI = cluster.onboarding_path === 'capi' || Boolean(cluster.capi_spec);

    return (
      <div className="space-y-5">
        {/* Cluster Header Card */}
        <div className="rounded-2xl bg-[#111927] border border-[#1f2d42] p-5 flex flex-wrap items-center justify-between gap-4">
          <div className="space-y-1">
            <div className="flex flex-wrap items-center gap-2.5">
              <h1 className="text-lg font-semibold text-white">{cluster.name}</h1>
              <ResourceStatusBadge status={summary?.agent_health || cluster.status} />
              <DataSourceBadge connected={summary?.tunnel_connected} dataSource={summary?.data_source} />
              <span className="px-2 py-0.5 rounded text-[10px] font-mono uppercase bg-[#162032] border border-[#1f2d42] text-sky-300">
                {cluster.distribution} · {summary?.kubernetes_version || 'v1.31'}
              </span>
              <span className="px-2 py-0.5 rounded text-[10px] uppercase bg-[#162032] border border-[#1f2d42] text-slate-300">
                {cluster.environment}
              </span>
              {cluster.tenant_id && (
                <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-sky-500/10 border border-sky-500/25 text-sky-300">
                  tenant:{cluster.tenant_id}
                </span>
              )}
            </div>
            <div className="text-xs font-mono text-slate-400">
              {cluster.id} · API Server: {summary?.api_server_url || cluster.api_server_url || 'https://k8s.opencube.local:6443'}
            </div>
          </div>

          {/* Quick Cluster Actions */}
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => onExportKubeconfig(cluster.id)}
              className="inline-flex items-center gap-1.5 rounded-lg bg-sky-500 hover:bg-sky-400 text-slate-950 font-semibold px-3 py-1.5 text-xs transition"
            >
              <FileKey2 className="w-3.5 h-3.5" />
              Export Kubeconfig
            </button>
            {canMutate && (
              <button
                type="button"
                onClick={() => onOpenClusterManifest(cluster.id, 'agent')}
                className="inline-flex items-center gap-1.5 rounded-lg bg-[#162032] hover:bg-[#1b273d] border border-[#1f2d42] px-3 py-1.5 text-xs text-slate-200 transition"
              >
                <Terminal className="w-3.5 h-3.5 text-sky-400" />
                Agent YAML
              </button>
            )}
            <button
              type="button"
              onClick={() => onOpenClusterManifest(cluster.id, 'argo')}
              className="inline-flex items-center gap-1.5 rounded-lg bg-[#162032] hover:bg-[#1b273d] border border-[#1f2d42] px-3 py-1.5 text-xs text-slate-200 transition"
            >
              <FileCode2 className="w-3.5 h-3.5 text-sky-400" />
              Argo YAML
            </button>
            {isCAPI && (
              <button
                type="button"
                onClick={() => onOpenClusterManifest(cluster.id, 'capi')}
                className="inline-flex items-center gap-1.5 rounded-lg bg-[#162032] hover:bg-[#1b273d] border border-[#1f2d42] px-3 py-1.5 text-xs text-slate-200 transition"
              >
                <Layers className="w-3.5 h-3.5 text-sky-400" />
                CAPI YAML
              </button>
            )}
          </div>
        </div>

        {/* Capacity Gauges */}
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          <CapacityGauge
            label="CPU Allocation"
            percent={summary?.cpu_used_pct ?? 0}
            usedLabel={`${summary?.cpu_used_cores?.toFixed(1) ?? '0'} cores`}
            totalLabel={`${summary?.cpu_capacity_cores ?? 0} cores`}
            subtext={`Across ${summary?.ready_nodes ?? 0}/${summary?.node_count ?? 0} Ready Nodes`}
          />
          <CapacityGauge
            label="Memory Allocation"
            percent={summary?.mem_used_pct ?? 0}
            usedLabel={`${summary?.mem_used_gib?.toFixed(1) ?? '0'} GiB`}
            totalLabel={`${summary?.mem_capacity_gib ?? 0} GiB`}
            subtext={summary?.open_incidents ? `${summary.open_incidents} open workload incident(s)` : 'Memory pressure nominal'}
          />
          <CapacityGauge
            label="Pods Scheduled"
            percent={summary?.pod_used_pct ?? 0}
            usedLabel={`${summary?.pod_count ?? 0} pods`}
            totalLabel={`${summary?.pod_capacity ?? 0} max`}
            subtext={`${summary?.running_pods ?? 0} Running · ${summary?.degraded_pods ?? 0} Degraded`}
          />
        </div>

        {/* Resource Inventory Strip */}
        <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3">
          {[
            { label: 'Nodes', val: `${summary?.ready_nodes ?? 0}/${summary?.node_count ?? 0}`, icon: <HardDrive className="w-4 h-4 text-sky-400" /> },
            { label: 'Namespaces', val: `${summary?.namespace_count ?? 0}`, sub: `${summary?.protected_ns_count ?? 0} guarded`, icon: <FolderGit2 className="w-4 h-4 text-sky-400" /> },
            { label: 'Deployments', val: `${summary?.deployment_count ?? 0}`, icon: <Cpu className="w-4 h-4 text-emerald-400" /> },
            { label: 'Services', val: `${summary?.service_count ?? 0}`, icon: <Network className="w-4 h-4 text-sky-400" /> },
            { label: 'CRDs', val: `${summary?.crd_count ?? 8}`, icon: <Database className="w-4 h-4 text-indigo-400" /> },
            { label: 'Opt-In Sidecars', val: `${summary?.sidecar_count ?? 0}`, icon: <Eye className="w-4 h-4 text-emerald-400" /> },
          ].map((item) => (
            <div key={item.label} className="rounded-xl bg-[#111927] border border-[#1f2d42] p-3.5">
              <div className="flex items-center justify-between text-xs text-slate-400">
                <span>{item.label}</span>
                {item.icon}
              </div>
              <div className="text-xl font-semibold text-white tabular-nums mt-1">{item.val}</div>
              {item.sub && <div className="text-[10px] text-slate-500 mt-0.5">{item.sub}</div>}
            </div>
          ))}
        </div>

        {/* GitOps, Argo CD, and Recent Events */}
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <div className="rounded-xl bg-[#111927] border border-[#1f2d42] p-5 space-y-3">
            <div className="flex items-center justify-between">
              <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                GitOps &amp; Argo CD Reconciliation
              </h3>
              <ResourceStatusBadge status={summary?.argo_sync_status || cluster.argo_binding?.sync_status || 'Synced'} />
            </div>
            <div className="space-y-2 text-xs">
              <div className="flex items-center justify-between py-1.5 border-b border-[#1f2d42]/70">
                <span className="text-slate-400">Git Topology</span>
                <span className="font-mono text-slate-200">{cluster.git_binding?.topology || 'repo-per-cluster'}</span>
              </div>
              <div className="flex items-center justify-between py-1.5 border-b border-[#1f2d42]/70 gap-4">
                <span className="text-slate-400 shrink-0">Bound Repository</span>
                <span className="font-mono text-sky-300 truncate">{cluster.git_binding?.repo_url || 'local'}</span>
              </div>
              <div className="flex items-center justify-between py-1.5 border-b border-[#1f2d42]/70">
                <span className="text-slate-400">Argo CD Application</span>
                <span className="font-mono text-slate-200">
                  {cluster.argo_binding?.application_name || `${cluster.name}-workloads`} ({cluster.argo_binding?.mode || 'byo'})
                </span>
              </div>
              <div className="flex flex-wrap items-center gap-4 pt-1 text-xs">
                {rancherHref && (
                  <a href={rancherHref} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 text-emerald-400 hover:underline">
                    Rancher Manager <ExternalLink className="w-3 h-3" />
                  </a>
                )}
                {argoHref && (
                  <a href={argoHref} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 text-sky-400 hover:underline">
                    Argo CD UI <ExternalLink className="w-3 h-3" />
                  </a>
                )}
                {monHref && (
                  <a href={monHref} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 text-amber-300 hover:underline">
                    Observability <ExternalLink className="w-3 h-3" />
                  </a>
                )}
              </div>
            </div>
          </div>

          <div className="rounded-xl bg-[#111927] border border-[#1f2d42] p-5 space-y-3">
            <div className="flex items-center justify-between">
              <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                Recent Cluster Events
              </h3>
              <span className="text-[11px] text-slate-500 tabular-nums">{events.length} events</span>
            </div>
            <div className="space-y-2 max-h-48 overflow-auto pr-1">
              {events.slice(0, 6).map((ev) => (
                <div key={ev.id} className="rounded-lg bg-[#162032] border border-[#1f2d42] px-3 py-2 text-xs flex items-start justify-between gap-3">
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <span
                        className={`px-1.5 py-0.5 rounded text-[10px] font-semibold ${
                          ev.type === 'Warning' ? 'bg-amber-500/15 text-amber-300' : 'bg-sky-500/15 text-sky-300'
                        }`}
                      >
                        {ev.reason}
                      </span>
                      <span className="font-mono text-[11px] text-slate-400 truncate">
                        {ev.namespace}/{ev.object}
                      </span>
                    </div>
                    <p className="text-slate-200 mt-1 line-clamp-1">{ev.message}</p>
                  </div>
                  <span className="text-[10px] font-mono text-slate-500 shrink-0 tabular-nums">×{ev.count}</span>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>
    );
  }

  // 2. NODES VIEW
  if (nav === 'explorer-nodes') {
    return (
      <div className="space-y-4">
        <div className="flex items-center justify-between">
          <div>
            <h2 className="text-sm font-semibold text-white">Cluster Nodes ({nodes.length})</h2>
            <p className="text-xs text-slate-400">
              Control-plane and worker node health, runtime versions, and live CPU/Memory allocation for {cluster.name}.
            </p>
          </div>
          {loading && <span className="text-xs text-slate-400">Refreshing...</span>}
        </div>

        <div className="rounded-xl border border-[#1f2d42] bg-[#111927] overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-[#162032] text-slate-400 border-b border-[#1f2d42] uppercase text-[10px] tracking-wider">
              <tr>
                <th className="px-4 py-3">State</th>
                <th className="px-4 py-3">Node Name</th>
                <th className="px-4 py-3">Roles</th>
                <th className="px-4 py-3">Version &amp; Runtime</th>
                <th className="px-4 py-3">CPU Usage</th>
                <th className="px-4 py-3">Memory Usage</th>
                <th className="px-4 py-3">Internal IP</th>
                <th className="px-4 py-3">Age</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1f2d42]">
              {nodes.map((n) => (
                <tr key={n.name} className="hover:bg-[#162032]/70 transition">
                  <td className="px-4 py-3">
                    <ResourceStatusBadge status={n.status} />
                  </td>
                  <td className="px-4 py-3">
                    <div className="font-mono font-medium text-white">{n.name}</div>
                    <div className="text-[11px] text-slate-400">{n.os_image}</div>
                  </td>
                  <td className="px-4 py-3">
                    <div className="flex flex-wrap gap-1">
                      {n.roles.map((r) => (
                        <span key={r} className="px-2 py-0.5 rounded bg-[#162032] border border-[#1f2d42] text-[10px] font-mono text-sky-300">
                          {r}
                        </span>
                      ))}
                    </div>
                  </td>
                  <td className="px-4 py-3 font-mono">
                    <div className="text-slate-200">{n.version}</div>
                    <div className="text-[11px] text-slate-500">{n.container_runtime}</div>
                  </td>
                  <td className="px-4 py-3">
                    <UtilizationBar percent={n.cpu_used_pct} detail={`${n.cpu_capacity} cores`} />
                  </td>
                  <td className="px-4 py-3">
                    <UtilizationBar percent={n.mem_used_pct} detail={n.mem_capacity} />
                  </td>
                  <td className="px-4 py-3 font-mono text-slate-300 tabular-nums">{n.internal_ip}</td>
                  <td className="px-4 py-3 font-mono text-slate-400 tabular-nums">{n.age}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    );
  }

  // 3. NAMESPACES VIEW
  if (nav === 'explorer-namespaces') {
    return (
      <div className="space-y-4">
        <div>
          <h2 className="text-sm font-semibold text-white">Namespaces ({namespaces.length})</h2>
          <p className="text-xs text-slate-400">
            Active namespaces, workload density, opt-in observer sidecars, and Guardrail autonomous-mutation protection shields.
          </p>
        </div>

        <div className="rounded-xl border border-[#1f2d42] bg-[#111927] overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-[#162032] text-slate-400 border-b border-[#1f2d42] uppercase text-[10px] tracking-wider">
              <tr>
                <th className="px-4 py-3">State</th>
                <th className="px-4 py-3">Namespace</th>
                <th className="px-4 py-3">Guardrail Protection</th>
                <th className="px-4 py-3">Deployments</th>
                <th className="px-4 py-3">Pods</th>
                <th className="px-4 py-3">Opt-In Sidecars</th>
                <th className="px-4 py-3">Open Incidents</th>
                <th className="px-4 py-3">Age</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1f2d42]">
              {namespaces.map((ns) => (
                <tr key={ns.name} className="hover:bg-[#162032]/70 transition">
                  <td className="px-4 py-3">
                    <ResourceStatusBadge status={ns.status} />
                  </td>
                  <td className="px-4 py-3 font-mono font-semibold text-white">{ns.name}</td>
                  <td className="px-4 py-3">
                    {ns.protected ? (
                      <div className="space-y-0.5">
                        <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-sky-500/15 border border-sky-500/35 text-sky-300 text-[11px] font-medium">
                          <Shield className="w-3 h-3" />
                          Protected
                        </span>
                        {ns.protection_reason && (
                          <div className="text-[10px] text-slate-400">{ns.protection_reason}</div>
                        )}
                      </div>
                    ) : (
                      <span className="text-slate-500 text-[11px]">Standard GitOps policy</span>
                    )}
                  </td>
                  <td className="px-4 py-3 font-mono text-slate-200 tabular-nums">{ns.deployment_count}</td>
                  <td className="px-4 py-3 font-mono text-slate-200 tabular-nums">{ns.pod_count}</td>
                  <td className="px-4 py-3 font-mono tabular-nums">
                    {ns.sidecar_count > 0 ? (
                      <span className="px-2 py-0.5 rounded bg-emerald-500/15 border border-emerald-500/30 text-emerald-300">
                        {ns.sidecar_count} enabled
                      </span>
                    ) : (
                      <span className="text-slate-500">0</span>
                    )}
                  </td>
                  <td className="px-4 py-3 font-mono tabular-nums">
                    {ns.open_incidents > 0 ? (
                      <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-rose-500/15 border border-rose-500/30 text-rose-300">
                        <AlertTriangle className="w-3 h-3" />
                        {ns.open_incidents}
                      </span>
                    ) : (
                      <span className="text-slate-500">0</span>
                    )}
                  </td>
                  <td className="px-4 py-3 font-mono text-slate-400 tabular-nums">{ns.age}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    );
  }

  // 4. WORKLOADS & PODS VIEW
  if (nav === 'explorer-workloads') {
    return (
      <div className="space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <div className="flex items-center bg-[#111927] border border-[#1f2d42] rounded-lg p-0.5 text-xs">
              <button
                type="button"
                onClick={() => setWorkloadSubTab('pods')}
                className={`px-3 py-1.5 rounded-md font-medium transition ${
                  workloadSubTab === 'pods'
                    ? 'bg-sky-500/20 text-sky-300 border border-sky-500/30'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                Pods ({filteredPods.length})
              </button>
              <button
                type="button"
                onClick={() => setWorkloadSubTab('deployments')}
                className={`px-3 py-1.5 rounded-md font-medium transition ${
                  workloadSubTab === 'deployments'
                    ? 'bg-sky-500/20 text-sky-300 border border-sky-500/30'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                Deployments ({filteredDeployments.length})
              </button>
            </div>
          </div>

          {/* Namespace + Search Filters */}
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <select
              aria-label="Filter by Namespace"
              value={nsFilter}
              onChange={(e) => setNsFilter(e.target.value)}
              className="rounded-lg bg-[#111927] border border-[#1f2d42] px-3 py-1.5 text-slate-200 focus:outline-none focus:border-sky-500"
            >
              <option value="">All Namespaces</option>
              {namespaces.map((ns) => (
                <option key={ns.name} value={ns.name}>
                  {ns.name}
                </option>
              ))}
            </select>
            <div className="relative w-64">
              <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-2" />
              <input
                type="text"
                value={workloadSearch}
                onChange={(e) => setWorkloadSearch(e.target.value)}
                placeholder="Search workloads, pods, images..."
                className="w-full rounded-lg bg-[#111927] border border-[#1f2d42] pl-8 pr-3 py-1.5 text-white focus:outline-none focus:border-sky-500"
              />
            </div>
          </div>
        </div>

        {workloadSubTab === 'pods' ? (
          <div className="rounded-xl border border-[#1f2d42] bg-[#111927] overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-[#162032] text-slate-400 border-b border-[#1f2d42] uppercase text-[10px] tracking-wider">
                <tr>
                  <th className="px-4 py-3">State</th>
                  <th className="px-4 py-3">Pod / Image</th>
                  <th className="px-4 py-3">Namespace</th>
                  <th className="px-4 py-3">Ready</th>
                  <th className="px-4 py-3">Restarts</th>
                  <th className="px-4 py-3">Node &amp; IP</th>
                  <th className="px-4 py-3 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1f2d42]">
                {filteredPods.map((pod) => (
                  <tr key={`${pod.namespace}/${pod.name}`} className="hover:bg-[#162032]/70 transition">
                    <td className="px-4 py-3">
                      <ResourceStatusBadge status={pod.status} />
                    </td>
                    <td className="px-4 py-3">
                      <div className="flex items-center gap-2">
                        <span className="font-mono font-semibold text-white">{pod.name}</span>
                        {pod.has_sidecar && (
                          <span className="px-1.5 py-0.5 rounded bg-emerald-500/15 border border-emerald-500/30 text-[10px] font-mono text-emerald-300">
                            +sidecar
                          </span>
                        )}
                      </div>
                      <div className="text-[11px] font-mono text-slate-400 truncate max-w-xs">{pod.image}</div>
                    </td>
                    <td className="px-4 py-3 font-mono text-sky-300">{pod.namespace}</td>
                    <td className="px-4 py-3 font-mono text-slate-200 tabular-nums">{pod.ready_replicas}</td>
                    <td className="px-4 py-3 font-mono tabular-nums">
                      <span className={pod.restarts > 0 ? 'text-amber-300 font-semibold' : 'text-slate-400'}>
                        {pod.restarts}
                      </span>
                    </td>
                    <td className="px-4 py-3 font-mono text-[11px]">
                      <div className="text-slate-200">{pod.node}</div>
                      <div className="text-slate-500 tabular-nums">{pod.ip} · {pod.age}</div>
                    </td>
                    <td className="px-4 py-3">
                      <div className="flex items-center justify-end gap-1.5">
                        <button
                          type="button"
                          onClick={() => openPodLogs(pod)}
                          className="inline-flex items-center gap-1 rounded-md bg-[#162032] hover:bg-sky-500/20 border border-[#1f2d42] hover:border-sky-500/40 px-2 py-1 text-[11px] text-sky-300 font-medium transition"
                        >
                          <ScrollText className="w-3 h-3" />
                          Logs
                        </button>
                        <button
                          type="button"
                          disabled={!canMutate}
                          title={!canMutate ? 'Execute Shell requires operator or admin role' : 'Open Guarded Diagnostic Pod Shell'}
                          onClick={() => openPodShell(pod)}
                          className="inline-flex items-center gap-1 rounded-md bg-[#162032] hover:bg-emerald-500/20 disabled:opacity-45 disabled:cursor-not-allowed border border-[#1f2d42] hover:border-emerald-500/40 px-2 py-1 text-[11px] text-emerald-300 font-medium transition"
                        >
                          {canMutate ? <Terminal className="w-3 h-3" /> : <Lock className="w-3 h-3" />}
                          Execute Shell
                        </button>
                        <button
                          type="button"
                          onClick={() =>
                            onOpenYamlModal(`Pod ${pod.namespace}/${pod.name}`, pod.manifest_yaml, `${pod.name}.yaml`)
                          }
                          className="inline-flex items-center gap-1 rounded-md bg-[#162032] hover:bg-[#1b273d] border border-[#1f2d42] px-2 py-1 text-[11px] text-slate-200 transition"
                        >
                          <FileCode2 className="w-3 h-3 text-slate-400" />
                          YAML
                        </button>
                        {pod.has_sidecar && pod.sidecar_id ? (
                          <button
                            type="button"
                            onClick={() => onOpenSidecarYaml(pod.sidecar_id!)}
                            className="inline-flex items-center gap-1 rounded-md bg-emerald-500/15 hover:bg-emerald-500/20 border border-emerald-500/30 px-2 py-1 text-[11px] text-emerald-300 transition"
                          >
                            <Eye className="w-3 h-3" />
                            Sidecar
                          </button>
                        ) : (
                          canMutate && (
                            <button
                              type="button"
                              onClick={() => onPromptEnableSidecar(cluster.id, pod.namespace, pod.workload_name)}
                              className="inline-flex items-center gap-1 rounded-md bg-[#162032] hover:bg-[#1b273d] border border-[#1f2d42] px-2 py-1 text-[11px] text-slate-300 transition"
                            >
                              <Eye className="w-3 h-3 text-sky-400" />
                              Sidecar
                            </button>
                          )
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="rounded-xl border border-[#1f2d42] bg-[#111927] overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-[#162032] text-slate-400 border-b border-[#1f2d42] uppercase text-[10px] tracking-wider">
                <tr>
                  <th className="px-4 py-3">State</th>
                  <th className="px-4 py-3">Deployment</th>
                  <th className="px-4 py-3">Namespace</th>
                  <th className="px-4 py-3">Replicas</th>
                  <th className="px-4 py-3">Resources</th>
                  <th className="px-4 py-3">Source</th>
                  <th className="px-4 py-3 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1f2d42]">
                {filteredDeployments.map((dep) => {
                  const targetPodObj: WorkloadPod =
                    workloads?.pods.find((p) => p.namespace === dep.namespace && p.name === dep.primary_pod) || {
                      name: dep.primary_pod,
                      namespace: dep.namespace,
                      workload_name: dep.name,
                      workload_kind: dep.kind,
                      status: dep.status,
                      ready_replicas: dep.ready,
                      ready_containers: 1,
                      total_containers: dep.containers.length,
                      image: dep.image,
                      containers: dep.containers,
                      restarts: dep.restarts,
                      node: 'worker-1',
                      ip: '10.244.1.10',
                      age: dep.age,
                      has_sidecar: dep.has_sidecar,
                      sidecar_id: dep.sidecar_id,
                      manifest_yaml: dep.manifest_yaml,
                    };

                  return (
                    <tr key={`${dep.namespace}/${dep.name}`} className="hover:bg-[#162032]/70 transition">
                      <td className="px-4 py-3">
                        <ResourceStatusBadge status={dep.status} />
                      </td>
                      <td className="px-4 py-3">
                        <div className="flex items-center gap-2">
                          <span className="font-mono font-semibold text-white">{dep.name}</span>
                          {dep.has_sidecar && (
                            <span className="px-1.5 py-0.5 rounded bg-emerald-500/15 border border-emerald-500/30 text-[10px] font-mono text-emerald-300">
                              +sidecar
                            </span>
                          )}
                        </div>
                        <div className="text-[11px] font-mono text-slate-400 truncate max-w-xs">{dep.image}</div>
                      </td>
                      <td className="px-4 py-3 font-mono text-sky-300">{dep.namespace}</td>
                      <td className="px-4 py-3 font-mono text-slate-200 tabular-nums">{dep.ready}</td>
                      <td className="px-4 py-3 font-mono text-[11px] text-slate-300 tabular-nums">
                        req {dep.cpu_request} · lim {dep.memory_limit}
                      </td>
                      <td className="px-4 py-3 font-mono text-[11px] text-slate-400">{dep.source}</td>
                      <td className="px-4 py-3">
                        <div className="flex items-center justify-end gap-1.5">
                          <button
                            type="button"
                            onClick={() => openPodLogs(targetPodObj)}
                            className="inline-flex items-center gap-1 rounded-md bg-[#162032] hover:bg-sky-500/20 border border-[#1f2d42] px-2 py-1 text-[11px] text-sky-300"
                          >
                            <ScrollText className="w-3 h-3" />
                            Logs
                          </button>
                          <button
                            type="button"
                            disabled={!canMutate}
                            title={!canMutate ? 'Execute Shell requires operator or admin role' : 'Open Guarded Diagnostic Pod Shell'}
                            onClick={() => openPodShell(targetPodObj)}
                            className="inline-flex items-center gap-1 rounded-md bg-[#162032] hover:bg-emerald-500/20 disabled:opacity-45 disabled:cursor-not-allowed border border-[#1f2d42] px-2 py-1 text-[11px] text-emerald-300"
                          >
                            {canMutate ? <Terminal className="w-3 h-3" /> : <Lock className="w-3 h-3" />}
                            Execute Shell
                          </button>
                          <button
                            type="button"
                            onClick={() =>
                              onOpenYamlModal(
                                `Deployment ${dep.namespace}/${dep.name}`,
                                dep.manifest_yaml,
                                `${dep.name}-deployment.yaml`
                              )
                            }
                            className="inline-flex items-center gap-1 rounded-md bg-[#162032] hover:bg-[#1b273d] border border-[#1f2d42] px-2 py-1 text-[11px] text-slate-200"
                          >
                            <FileCode2 className="w-3 h-3 text-slate-400" />
                            YAML
                          </button>
                          {dep.has_sidecar && dep.sidecar_id ? (
                            <button
                              type="button"
                              onClick={() => onOpenSidecarYaml(dep.sidecar_id!)}
                              className="inline-flex items-center gap-1 rounded-md bg-emerald-500/15 hover:bg-emerald-500/20 border border-emerald-500/30 px-2 py-1 text-[11px] text-emerald-300"
                            >
                              <Eye className="w-3 h-3" />
                              Sidecar
                            </button>
                          ) : (
                            canMutate && (
                              <button
                                type="button"
                                onClick={() => onPromptEnableSidecar(cluster.id, dep.namespace, dep.name)}
                                className="inline-flex items-center gap-1 rounded-md bg-[#162032] hover:bg-[#1b273d] border border-[#1f2d42] px-2 py-1 text-[11px] text-slate-300"
                              >
                                <Eye className="w-3 h-3 text-sky-400" />
                                Sidecar
                              </button>
                            )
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

  // 5. CRDS & LIVE CUSTOM RESOURCE INSTANCES VIEWER
  if (nav === 'explorer-crds') {
    const activeInstance = crdInstances?.instances?.[activeCrIdx] || crdInstances?.instances?.[0] || null;

    return (
      <div className="space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-semibold text-white">CustomResourceDefinitions ({crds.length})</h2>
            <p className="text-xs text-slate-400">
              Registered OpenCube, Argo CD, and Cluster API schemas — select any CRD to inspect live Custom Resource instances and YAML.
            </p>
          </div>
          <div className="flex items-center gap-2 text-xs">
            <select
              aria-label="Filter by API Group"
              value={crdGroupFilter}
              onChange={(e) => setCrdGroupFilter(e.target.value)}
              className="rounded-lg bg-[#111927] border border-[#1f2d42] px-3 py-1.5 text-slate-200"
            >
              <option value="">All API Groups</option>
              {crdGroups.map((g) => (
                <option key={g} value={g}>
                  {g}
                </option>
              ))}
            </select>
            <div className="relative w-60">
              <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-2" />
              <input
                type="text"
                value={crdSearch}
                onChange={(e) => setCrdSearch(e.target.value)}
                placeholder="Search CRDs by kind or group..."
                className="w-full rounded-lg bg-[#111927] border border-[#1f2d42] pl-8 pr-3 py-1.5 text-white focus:outline-none focus:border-sky-500"
              />
            </div>
          </div>
        </div>

        <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
          {/* Left CRD Table */}
          <div className="xl:col-span-6 rounded-xl border border-[#1f2d42] bg-[#111927] overflow-hidden">
            <table className="w-full text-left text-xs">
              <thead className="bg-[#162032] text-slate-400 border-b border-[#1f2d42] uppercase text-[10px] tracking-wider">
                <tr>
                  <th className="px-4 py-3">Kind / CRD</th>
                  <th className="px-4 py-3">API Group &amp; Version</th>
                  <th className="px-4 py-3">Scope</th>
                  <th className="px-4 py-3 text-right">Instances</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1f2d42]">
                {filteredCrds.map((crd) => {
                  const selected = crd.name === selectedCrdName;
                  return (
                    <tr
                      key={crd.name}
                      onClick={() => setSelectedCrdName(crd.name)}
                      className={`cursor-pointer transition ${
                        selected ? 'bg-sky-500/15' : 'hover:bg-[#162032]/70'
                      }`}
                    >
                      <td className="px-4 py-3">
                        <div className="font-semibold text-white">{crd.kind}</div>
                        <div className="font-mono text-[11px] text-slate-400">{crd.name}</div>
                      </td>
                      <td className="px-4 py-3 font-mono text-sky-300">
                        {crd.group}/{crd.version}
                      </td>
                      <td className="px-4 py-3 text-slate-300">{crd.scope}</td>
                      <td className="px-4 py-3 text-right">
                        <span className="px-2 py-0.5 rounded bg-[#162032] border border-[#1f2d42] font-mono text-white tabular-nums">
                          {crd.instance_count}
                        </span>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>

          {/* Right Split Instance & YAML Inspector */}
          <div className="xl:col-span-6 rounded-xl border border-[#1f2d42] bg-[#111927] p-4 flex flex-col gap-3">
            {crdInstancesLoading ? (
              <div className="p-10 text-center text-xs text-slate-400">Loading Custom Resource instances...</div>
            ) : crdInstancesError ? (
              <div className="rounded-lg bg-rose-500/10 border border-rose-500/30 p-4 text-xs text-rose-300">
                {crdInstancesError}
              </div>
            ) : crdInstances ? (
              <>
                <div className="flex items-start justify-between gap-2 pb-2 border-b border-[#1f2d42]">
                  <div>
                    <div className="flex items-center gap-2">
                      <span className="text-sm font-semibold text-white">
                        {crdInstances.crd?.kind || crdInstances.kind || selectedCrdName}
                      </span>
                      <span className="px-2 py-0.5 rounded bg-sky-500/15 border border-sky-500/30 font-mono text-[10px] text-sky-300">
                        {crdInstances.crd?.group || crdInstances.group}/{crdInstances.crd?.version || crdInstances.version}
                      </span>
                    </div>
                    {crdInstances.crd?.description && (
                      <p className="text-xs text-slate-400 mt-0.5">{crdInstances.crd.description}</p>
                    )}
                  </div>
                  {selectedCrdName && (
                    <button
                      type="button"
                      onClick={() => setSelectedCrdName('')}
                      className="p-1 rounded text-slate-400 hover:text-white xl:hidden"
                    >
                      <X className="w-4 h-4" />
                    </button>
                  )}
                </div>

                {crdInstances.instances.length === 0 ? (
                  <div className="rounded-lg bg-[#0b111e] border border-[#1f2d42] p-8 text-center text-xs text-slate-500">
                    0 live Custom Resource instances currently exist in {cluster.name} for{' '}
                    {crdInstances.crd?.kind || crdInstances.kind || selectedCrdName}.
                  </div>
                ) : (
                  <>
                    <div className="flex flex-wrap gap-1.5">
                      {crdInstances.instances.map((inst, idx) => (
                        <button
                          key={`${inst.namespace || 'cluster'}-${inst.name}-${idx}`}
                          type="button"
                          onClick={() => setActiveCrIdx(idx)}
                          className={`px-2.5 py-1 rounded-lg text-xs font-mono border transition ${
                            idx === activeCrIdx
                              ? 'bg-sky-500/20 border-sky-500/40 text-sky-200'
                              : 'bg-[#162032] border-[#1f2d42] text-slate-300 hover:border-slate-600'
                          }`}
                        >
                          {inst.namespace ? `${inst.namespace}/${inst.name}` : inst.name}
                        </button>
                      ))}
                    </div>

                    {activeInstance && (
                      <div className="space-y-2">
                        <div className="rounded-lg bg-[#162032] border border-[#1f2d42] px-3 py-2 flex items-center justify-between gap-2 text-xs">
                          <span className="text-slate-200 truncate">{activeInstance.summary}</span>
                          <div className="flex items-center gap-2 shrink-0">
                            {activeInstance.status && <ResourceStatusBadge status={activeInstance.status} />}
                            <span className="font-mono text-[11px] text-slate-400 tabular-nums">{activeInstance.age}</span>
                          </div>
                        </div>
                        <pre className="bg-[#0b111e] border border-[#1f2d42] rounded-xl p-3.5 text-xs font-mono text-slate-200 max-h-[420px] overflow-auto leading-relaxed">
                          {activeInstance.manifest_yaml}
                        </pre>
                      </div>
                    )}
                  </>
                )}
              </>
            ) : (
              <div className="p-10 text-center text-xs text-slate-500">
                Select a CustomResourceDefinition on the left to inspect live CR objects and YAML.
              </div>
            )}
          </div>
        </div>
      </div>
    );
  }

  // 6. SERVICES & EVENTS VIEW
  return (
    <div className="space-y-6">
      {/* Services Table */}
      <div className="space-y-3">
        <div>
          <h2 className="text-sm font-semibold text-white">Kubernetes Services ({services.length})</h2>
          <p className="text-xs text-slate-400">ClusterIP and LoadBalancer service endpoints mapped to active workloads.</p>
        </div>

        <div className="rounded-xl border border-[#1f2d42] bg-[#111927] overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-[#162032] text-slate-400 border-b border-[#1f2d42] uppercase text-[10px] tracking-wider">
              <tr>
                <th className="px-4 py-3">Service Name</th>
                <th className="px-4 py-3">Namespace</th>
                <th className="px-4 py-3">Type</th>
                <th className="px-4 py-3">Cluster IP</th>
                <th className="px-4 py-3">Ports</th>
                <th className="px-4 py-3">Selector</th>
                <th className="px-4 py-3 text-right">YAML</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1f2d42]">
              {services.map((svc) => (
                <tr key={`${svc.namespace}/${svc.name}`} className="hover:bg-[#162032]/70 transition">
                  <td className="px-4 py-3 font-mono font-semibold text-white">{svc.name}</td>
                  <td className="px-4 py-3 font-mono text-sky-300">{svc.namespace}</td>
                  <td className="px-4 py-3">
                    <span className="px-2 py-0.5 rounded bg-[#162032] border border-[#1f2d42] font-mono text-[11px] text-slate-200">
                      {svc.type}
                    </span>
                  </td>
                  <td className="px-4 py-3 font-mono text-slate-300 tabular-nums">{svc.cluster_ip}</td>
                  <td className="px-4 py-3 font-mono text-slate-200 tabular-nums">{svc.ports.join(', ')}</td>
                  <td className="px-4 py-3 font-mono text-[11px] text-slate-400">
                    {Object.entries(svc.selector)
                      .map(([k, v]) => `${k}=${v}`)
                      .join(', ') || '—'}
                  </td>
                  <td className="px-4 py-3 text-right">
                    <button
                      type="button"
                      onClick={() =>
                        onOpenYamlModal(`Service ${svc.namespace}/${svc.name}`, svc.manifest_yaml, `${svc.name}-svc.yaml`)
                      }
                      className="inline-flex items-center gap-1 rounded-md bg-[#162032] hover:bg-[#1b273d] border border-[#1f2d42] px-2.5 py-1 text-[11px] text-slate-200"
                    >
                      <FileCode2 className="w-3 h-3 text-sky-400" />
                      YAML
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Live Event Stream */}
      <div className="space-y-3">
        <div className="flex items-center justify-between">
          <div>
            <h2 className="text-sm font-semibold text-white flex items-center gap-2">
              <Activity className="w-4 h-4 text-sky-400" />
              Live Kubernetes &amp; Signal Event Stream ({events.length})
            </h2>
            <p className="text-xs text-slate-400">
              Correlated workload signals, Argo CD sync transitions, and cluster operational events.
            </p>
          </div>
        </div>

        <div className="rounded-xl border border-[#1f2d42] bg-[#111927] divide-y divide-[#1f2d42]">
          {events.map((ev) => (
            <div key={ev.id} className="px-4 py-3 flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-xs hover:bg-[#162032]/50">
              <div className="space-y-1 min-w-0">
                <div className="flex flex-wrap items-center gap-2">
                  <span
                    className={`px-2 py-0.5 rounded text-[10px] font-semibold uppercase border ${
                      ev.type === 'Warning'
                        ? 'bg-amber-500/15 text-amber-300 border-amber-500/30'
                        : 'bg-sky-500/15 text-sky-300 border-sky-500/30'
                    }`}
                  >
                    {ev.type}
                  </span>
                  <span className="font-semibold text-white">{ev.reason}</span>
                  <span className="font-mono text-sky-300">
                    {ev.namespace}/{ev.object}
                  </span>
                  <span className="text-[11px] font-mono text-slate-500">source={ev.source}</span>
                </div>
                <p className="text-slate-200">{ev.message}</p>
              </div>
              <div className="text-[11px] font-mono text-slate-400 shrink-0 tabular-nums">
                ×{ev.count} · {new Date(ev.last_seen).toLocaleTimeString()}
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
