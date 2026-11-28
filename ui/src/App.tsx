import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  Boxes,
  CheckCircle2,
  Cpu,
  Eye,
  ExternalLink,
  FileCode2,
  GitBranch,
  GitPullRequest,
  Layers,
  Lock,
  LogOut,
  Plus,
  RefreshCw,
  ScrollText,
  Server,
  Shield,
  ShieldAlert,
  Sparkles,
  Terminal,
  Trash2,
  XCircle,
  Zap,
} from 'lucide-react';
import {
  ApiError,
  AuditEvent,
  Cluster,
  GuardrailPolicy,
  HubOverview,
  Incident,
  Proposal,
  ProviderCatalog,
  SidecarBinding,
  Tenant,
  apiFetch,
} from './api';

type TabKey = 'clusters' | 'incidents' | 'proposals' | 'policies' | 'sidecars' | 'ecosystem' | 'audit';

const TOKEN_KEY = 'opencube_v1_token';

const KNOWN_RUNBOOKS = [
  'rightsize-memory',
  'scale-replicas',
  'rollback-image',
  'tune-probe',
] as const;

function safeHttpUrl(u?: string): string | undefined {
  if (!u) return undefined;
  try {
    const parsed = new URL(u);
    if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
      return parsed.toString();
    }
  } catch {
    return undefined;
  }
  return undefined;
}

export default function App() {
  const [token, setToken] = useState<string>(() => localStorage.getItem(TOKEN_KEY) || '');
  const [principal, setPrincipal] = useState<{ actor_id: string; name?: string; role: string; tenant_id?: string } | null>(null);
  const [authError, setAuthError] = useState<string>('');
  const [loginBusy, setLoginBusy] = useState(false);
  const [loginEmail, setLoginEmail] = useState('sre@opencube.io');
  const [loginName, setLoginName] = useState('Platform SRE');
  const [byoToken, setByoToken] = useState('');

  const [tab, setTab] = useState<TabKey>('clusters');
  const [selectedClusterId, setSelectedClusterId] = useState<string>('');
  const [overview, setOverview] = useState<HubOverview | null>(null);
  const [clusters, setClusters] = useState<Cluster[]>([]);
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [proposals, setProposals] = useState<Proposal[]>([]);
  const [policies, setPolicies] = useState<GuardrailPolicy[]>([]);
  const [sidecars, setSidecars] = useState<SidecarBinding[]>([]);
  const [audits, setAudits] = useState<AuditEvent[]>([]);
  const [tenants, setTenants] = useState<Tenant[]>([]);
  const [providerCatalog, setProviderCatalog] = useState<ProviderCatalog | null>(null);
  const [activeProposalId, setActiveProposalId] = useState<string>('');
  const [banner, setBanner] = useState<{ kind: 'ok' | 'err'; text: string } | null>(null);
  const [refreshing, setRefreshing] = useState(false);
  const [busyProposalId, setBusyProposalId] = useState<string>('');
  const [busyIncidentId, setBusyIncidentId] = useState<string>('');
  const [busySidecarId, setBusySidecarId] = useState<string>('');

  const [showImport, setShowImport] = useState(false);
  const [showProvisionCAPI, setShowProvisionCAPI] = useState(false);
  const [showSignalModal, setShowSignalModal] = useState(false);
  const [showPolicyModal, setShowPolicyModal] = useState(false);
  const [showSidecarModal, setShowSidecarModal] = useState(false);
  const [manifestModal, setManifestModal] = useState<{ title: string; yaml: string } | null>(null);

  const canMutate = principal?.role === 'admin' || principal?.role === 'operator';

  const loadAll = useCallback(
    async (signal?: AbortSignal) => {
      if (!token) return;
      setRefreshing(true);
      try {
        const qs = selectedClusterId ? `?cluster_id=${encodeURIComponent(selectedClusterId)}` : '';
        const init = signal ? { signal } : undefined;
        const [me, ov, cls, incs, props, pols, scs, auds, tens, provs] = await Promise.all([
          apiFetch<{ actor_id: string; name?: string; role: string; tenant_id?: string }>('/api/v1/auth/me', token, init),
          apiFetch<HubOverview>('/api/v1/overview', token, init),
          apiFetch<Cluster[]>('/api/v1/clusters', token, init),
          apiFetch<Incident[]>(`/api/v1/incidents${qs}`, token, init),
          apiFetch<Proposal[]>(`/api/v1/proposals${qs}`, token, init),
          apiFetch<GuardrailPolicy[]>(`/api/v1/policies${qs}`, token, init),
          apiFetch<SidecarBinding[]>(`/api/v1/sidecars${qs}`, token, init),
          apiFetch<AuditEvent[]>(`/api/v1/audit-events${qs}`, token, init),
          apiFetch<Tenant[]>('/api/v1/tenants', token, init),
          apiFetch<ProviderCatalog>('/api/v1/providers', token, init),
        ]);
        if (signal?.aborted) return;
        setPrincipal(me);
        setOverview(ov);
        setClusters(cls);
        setIncidents(incs);
        setProposals(props);
        setPolicies(pols);
        setSidecars(scs);
        setAudits(auds);
        setTenants(tens);
        setProviderCatalog(provs);
        setActiveProposalId((prev) => {
          if (props.length === 0) return '';
          return props.some((p) => p.id === prev) ? prev : props[0].id;
        });
      } catch (err: unknown) {
        if (err instanceof DOMException && err.name === 'AbortError') {
          return;
        }
        if (err instanceof ApiError && err.status === 401) {
          localStorage.removeItem(TOKEN_KEY);
          setToken('');
          setPrincipal(null);
        } else {
          const msg = err instanceof Error ? err.message : 'Failed to connect to Hub';
          setBanner({ kind: 'err', text: msg });
        }
      } finally {
        if (!signal?.aborted) {
          setRefreshing(false);
        }
      }
    },
    [token, selectedClusterId]
  );

  useEffect(() => {
    const controller = new AbortController();
    void loadAll(controller.signal);
    return () => controller.abort();
  }, [loadAll]);

  const handleDevLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    if (loginBusy) return;
    setAuthError('');
    setLoginBusy(true);
    try {
      if (byoToken.trim()) {
        await apiFetch('/api/v1/auth/me', byoToken.trim());
        localStorage.setItem(TOKEN_KEY, byoToken.trim());
        setToken(byoToken.trim());
        return;
      }
      const res = await apiFetch<{ token: string }>('/api/v1/auth/login', '', {
        method: 'POST',
        body: JSON.stringify({ email: loginEmail, name: loginName, role: 'admin' }),
      });
      localStorage.setItem(TOKEN_KEY, res.token);
      setToken(res.token);
    } catch (err: unknown) {
      setAuthError(err instanceof Error ? err.message : 'Login failed');
    } finally {
      setLoginBusy(false);
    }
  };

  const handleLogout = () => {
    localStorage.removeItem(TOKEN_KEY);
    setToken('');
    setPrincipal(null);
  };

  const clusterNameMap = useMemo(() => {
    const m: Record<string, string> = {};
    clusters.forEach((c) => {
      m[c.id] = c.name;
    });
    return m;
  }, [clusters]);

  const visibleClusters = useMemo(
    () => (selectedClusterId ? clusters.filter((c) => c.id === selectedClusterId) : clusters),
    [clusters, selectedClusterId]
  );

  const selectedProposal = useMemo(
    () => proposals.find((p) => p.id === activeProposalId) || proposals[0] || null,
    [proposals, activeProposalId]
  );

  const kpiMetrics = useMemo(() => {
    if (!selectedClusterId && overview) {
      return {
        clusters: overview.total_clusters,
        healthyAgents: overview.healthy_agents,
        openIncidents: overview.open_incidents,
        pendingProposals: overview.pending_proposals,
        enabledSidecars: overview.enabled_sidecars ?? sidecars.filter((s) => s.enabled).length,
        auditEvents: overview.total_audit_events,
      };
    }
    return {
      clusters: visibleClusters.length,
      healthyAgents: visibleClusters.filter((c) => c.agent_status?.status === 'healthy').length,
      openIncidents: incidents.filter((i) => i.status !== 'resolved').length,
      pendingProposals: proposals.filter((p) => p.status === 'proposed' || p.status === 'merging').length,
      enabledSidecars: sidecars.filter((s) => s.enabled).length,
      auditEvents: audits.length,
    };
  }, [selectedClusterId, overview, visibleClusters, incidents, proposals, sidecars, audits]);

  const handleProposalDecision = async (proposalId: string, action: 'approve' | 'reject') => {
    if (busyProposalId) return;
    setBusyProposalId(proposalId);
    try {
      const updated = await apiFetch<Proposal>(`/api/v1/proposals/${proposalId}/${action}`, token, {
        method: 'POST',
        body: JSON.stringify({}),
      });
      const required = Math.max(updated.required_reviewers || 1, 1);
      const count = updated.approvals?.length ?? 0;
      let text: string;
      if (action === 'reject') {
        text = `Rejected ${updated.id}: PR closed without cluster mutation`;
      } else if (updated.status === 'proposed') {
        text = `Recorded approval for ${updated.id} (${count}/${required} approvals — awaiting additional reviewer)`;
      } else if (updated.status === 'synced') {
        text = `Approved ${updated.id} (${count}/${required} approvals): PR merged via Git Bridge & verified Synced via Argo CD`;
      } else {
        text = `Approved ${updated.id} (${count}/${required} approvals): PR merged via Git Bridge (${updated.status})`;
      }
      setBanner({ kind: 'ok', text });
      await loadAll();
    } catch (err: unknown) {
      setBanner({ kind: 'err', text: err instanceof Error ? err.message : 'Action failed' });
    } finally {
      setBusyProposalId('');
    }
  };

  const handleRunIncidentRCA = async (incidentId: string) => {
    if (busyIncidentId) return;
    setBusyIncidentId(incidentId);
    try {
      const updated = await apiFetch<Incident>(`/api/v1/incidents/${encodeURIComponent(incidentId)}/investigate`, token, {
        method: 'POST',
        body: JSON.stringify({}),
      });
      const confPct = updated.rca ? Math.round(updated.rca.confidence * 100) : 0;
      setBanner({
        kind: 'ok',
        text: `RCA completed for ${updated.id} (${updated.rca?.provider || 'hybrid'} · ${confPct}% confidence): ${updated.rca?.recommended_action || 'investigated'}`,
      });
      await loadAll();
    } catch (err: unknown) {
      setBanner({ kind: 'err', text: err instanceof Error ? err.message : 'RCA investigation failed' });
    } finally {
      setBusyIncidentId('');
    }
  };

  const handleDisableSidecar = async (sidecarId: string) => {
    if (busySidecarId) return;
    setBusySidecarId(sidecarId);
    try {
      await apiFetch(`/api/v1/sidecars/${encodeURIComponent(sidecarId)}`, token, { method: 'DELETE' });
      setBanner({ kind: 'ok', text: `Disabled opt-in workload sidecar ${sidecarId}` });
      await loadAll();
    } catch (err: unknown) {
      setBanner({ kind: 'err', text: err instanceof Error ? err.message : 'Failed to disable sidecar' });
    } finally {
      setBusySidecarId('');
    }
  };

  const openSidecarManifest = async (sidecarId: string) => {
    try {
      const res = await apiFetch<{ sidecar: SidecarBinding; manifest: string }>(
        `/api/v1/sidecars/${encodeURIComponent(sidecarId)}/manifest`,
        token
      );
      setManifestModal({
        title: `SidecarInject CRD (${res.sidecar.namespace}/${res.sidecar.workload_name})`,
        yaml: res.manifest,
      });
    } catch (err: unknown) {
      setBanner({ kind: 'err', text: err instanceof Error ? err.message : 'Failed to render SidecarInject YAML' });
    }
  };

  const openManifestModal = async (clusterId: string, kind: 'agent' | 'argo' | 'capi') => {
    try {
      const endpoint =
        kind === 'agent'
          ? `/api/v1/clusters/${encodeURIComponent(clusterId)}/agent-manifest`
          : kind === 'argo'
          ? `/api/v1/clusters/${encodeURIComponent(clusterId)}/argo-manifest`
          : `/api/v1/clusters/${encodeURIComponent(clusterId)}/capi-manifest`;
      const res = await apiFetch<{ manifest: string }>(endpoint, token);
      setManifestModal({
        title:
          kind === 'agent'
            ? `Least-Privilege Cluster Agent Manifest (${clusterNameMap[clusterId] || clusterId})`
            : kind === 'argo'
            ? `Argo CD AppProject & Application Manifest (${clusterNameMap[clusterId] || clusterId})`
            : `CAPI Hardened RKE2 ClusterClass & MachineDeployment (${clusterNameMap[clusterId] || clusterId})`,
        yaml: res.manifest,
      });
    } catch (err: unknown) {
      setBanner({ kind: 'err', text: err instanceof Error ? err.message : 'Failed to render manifest' });
    }
  };

  if (!token) {
    return (
      <div className="min-h-screen bg-slate-950 flex items-center justify-center p-6">
        <div className="w-full max-w-md bg-slate-900/90 border border-slate-800 rounded-2xl p-8 shadow-2xl">
          <div className="flex items-center gap-3 mb-6">
            <div className="w-11 h-11 rounded-xl bg-cyan-500/15 border border-cyan-500/40 flex items-center justify-center">
              <Boxes className="w-6 h-6 text-cyan-400" />
            </div>
            <div>
              <h1 className="text-xl font-semibold tracking-tight text-white">OpenCube Control Plane</h1>
              <p className="text-xs text-slate-400">Platform Hardening & Ecosystem (V3)</p>
            </div>
          </div>

          {authError && (
            <div className="mb-4 rounded-lg bg-rose-500/10 border border-rose-500/30 px-3 py-2 text-xs text-rose-300">
              {authError}
            </div>
          )}

          <form onSubmit={handleDevLogin} className="space-y-4">
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">Operator Email (OIDC Subject)</label>
              <input
                type="email"
                value={loginEmail}
                onChange={(e) => setLoginEmail(e.target.value)}
                className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 text-sm text-white focus:outline-none focus:border-cyan-500"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">Display Name</label>
              <input
                type="text"
                value={loginName}
                onChange={(e) => setLoginName(e.target.value)}
                className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 text-sm text-white focus:outline-none focus:border-cyan-500"
              />
            </div>
            <div className="pt-2 border-t border-slate-800">
              <label className="block text-xs font-medium text-slate-400 mb-1">
                Or paste Corporate BYO OIDC Bearer JWT (optional)
              </label>
              <input
                type="password"
                placeholder="eyJhbGciOiJSUzI1NiIs..."
                value={byoToken}
                onChange={(e) => setByoToken(e.target.value)}
                className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 text-xs font-mono text-slate-200 focus:outline-none focus:border-cyan-500"
              />
            </div>
            <button
              type="submit"
              disabled={loginBusy}
              className="w-full rounded-lg bg-cyan-500 hover:bg-cyan-400 disabled:opacity-50 disabled:cursor-not-allowed text-slate-950 font-semibold py-2.5 text-sm transition"
            >
              {loginBusy ? 'Signing in...' : 'Sign in to OpenCube Hub'}
            </button>
          </form>
        </div>
      </div>
    );
  }

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 flex flex-col">
      {/* Top Control Bar */}
      <header className="border-b border-slate-800/90 bg-slate-900/70 backdrop-blur sticky top-0 z-30">
        <div className="max-w-7xl mx-auto px-6 h-16 flex items-center justify-between gap-4">
          <div className="flex items-center gap-4">
            <div className="flex items-center gap-2.5">
              <div className="w-9 h-9 rounded-lg bg-cyan-500/15 border border-cyan-500/40 flex items-center justify-center">
                <Boxes className="w-5 h-5 text-cyan-400" />
              </div>
              <div>
                <div className="flex items-center gap-2">
                  <span className="font-semibold tracking-tight text-white">OpenCube</span>
                  <span className="text-[11px] font-mono px-2 py-0.5 rounded-full bg-cyan-500/15 text-cyan-300 border border-cyan-500/30">
                    {overview?.hub_mode || 'multi'}-hub · {overview?.version || 'v0.3.0'}
                  </span>
                </div>
                <p className="text-[11px] text-slate-400">Import, Rancher & CAPI RKE2 · Guarded Agentic GitOps</p>
              </div>
            </div>

            <div className="h-6 w-px bg-slate-800 mx-1" />

            {/* Unified Cluster Switcher */}
            <div className="flex items-center gap-2">
              <Server className="w-4 h-4 text-slate-400" />
              <select
                aria-label="Cluster Switcher"
                value={selectedClusterId}
                onChange={(e) => setSelectedClusterId(e.target.value)}
                className="bg-slate-950 border border-slate-800 rounded-lg px-3 py-1.5 text-xs text-slate-200 focus:outline-none focus:border-cyan-500"
              >
                <option value="">All Clusters ({clusters.length})</option>
                {clusters.map((c) => (
                  <option key={c.id} value={c.id}>
                    {c.name} ({c.distribution.toUpperCase()} · {c.environment})
                  </option>
                ))}
              </select>
            </div>
          </div>

          <div className="flex items-center gap-2">
            {canMutate && clusters.length > 0 && (
              <button
                onClick={() => setShowSignalModal(true)}
                className="inline-flex items-center gap-1.5 rounded-lg bg-amber-500/15 hover:bg-amber-500/25 border border-amber-500/30 text-amber-300 px-3 py-1.5 text-xs font-medium transition"
              >
                <Zap className="w-3.5 h-3.5" />
                Simulate Signal
              </button>
            )}
            {canMutate && (
              <>
                <button
                  onClick={() => setShowProvisionCAPI(true)}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-500/15 hover:bg-indigo-500/25 border border-indigo-500/40 text-indigo-300 px-3 py-1.5 text-xs font-semibold transition"
                >
                  <Layers className="w-3.5 h-3.5" />
                  Provision CAPI (RKE2)
                </button>
                <button
                  onClick={() => setShowImport(true)}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 px-3.5 py-1.5 text-xs font-semibold transition"
                >
                  <Plus className="w-3.5 h-3.5" />
                  Import Cluster
                </button>
              </>
            )}
            <button
              onClick={() => void loadAll()}
              disabled={refreshing}
              title="Refresh state"
              className="p-2 rounded-lg bg-slate-900 border border-slate-800 hover:border-slate-700 disabled:opacity-50 text-slate-300"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${refreshing ? 'animate-spin' : ''}`} />
            </button>
            <div className="flex items-center gap-2 pl-2 border-l border-slate-800 text-xs text-slate-300">
              <span className="font-mono text-slate-400">{principal?.actor_id}</span>
              {principal?.tenant_id && (
                <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-cyan-500/10 text-cyan-300 border border-cyan-500/20">
                  tenant:{principal.tenant_id}
                </span>
              )}
              {principal?.role && (
                <span className="text-[10px] uppercase px-1.5 py-0.5 rounded bg-slate-800 text-slate-300">
                  {principal.role}
                </span>
              )}
              <button
                onClick={handleLogout}
                title="Sign out"
                className="p-1.5 rounded hover:bg-slate-800 text-slate-400 hover:text-white"
              >
                <LogOut className="w-3.5 h-3.5" />
              </button>
            </div>
          </div>
        </div>
      </header>

      <main className="max-w-7xl w-full mx-auto px-6 py-6 flex-1 space-y-6">
        {banner && (
          <div
            className={`rounded-xl border px-4 py-3 text-xs flex items-center justify-between ${
              banner.kind === 'ok'
                ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-200'
                : 'bg-rose-500/10 border-rose-500/30 text-rose-200'
            }`}
          >
            <span>{banner.text}</span>
            <button onClick={() => setBanner(null)} className="text-slate-400 hover:text-white ml-4">
              ✕
            </button>
          </div>
        )}

        {/* KPI Summary Strip */}
        <section className="grid grid-cols-2 md:grid-cols-6 gap-3">
          <StatCard label={selectedClusterId ? 'Selected Cluster' : 'Managed Clusters'} value={kpiMetrics.clusters} icon={<Server className="w-4 h-4 text-cyan-400" />} />
          <StatCard label="Healthy Agents" value={kpiMetrics.healthyAgents} icon={<Activity className="w-4 h-4 text-emerald-400" />} />
          <StatCard label="Open Incidents" value={kpiMetrics.openIncidents} icon={<AlertTriangle className="w-4 h-4 text-orange-400" />} />
          <StatCard label="Pending PRs" value={kpiMetrics.pendingProposals} icon={<GitPullRequest className="w-4 h-4 text-amber-400" />} />
          <StatCard label="Opt-In Sidecars" value={kpiMetrics.enabledSidecars} icon={<Cpu className="w-4 h-4 text-indigo-400" />} />
          <StatCard label="Audit Events" value={kpiMetrics.auditEvents} icon={<ScrollText className="w-4 h-4 text-slate-300" />} />
        </section>

        {/* Navigation Tabs */}
        <nav className="flex flex-wrap items-center gap-1 border-b border-slate-800">
          <TabBtn active={tab === 'clusters'} onClick={() => setTab('clusters')} icon={<Server className="w-4 h-4" />} label={`Clusters (${visibleClusters.length})`} />
          <TabBtn active={tab === 'incidents'} onClick={() => setTab('incidents')} icon={<Sparkles className="w-4 h-4" />} label={`Incidents & RCA (${incidents.length})`} />
          <TabBtn active={tab === 'proposals'} onClick={() => setTab('proposals')} icon={<GitPullRequest className="w-4 h-4" />} label={`Proposals (${proposals.length})`} />
          <TabBtn active={tab === 'policies'} onClick={() => setTab('policies')} icon={<Shield className="w-4 h-4" />} label={`Guardrail Policies (${policies.length})`} />
          <TabBtn active={tab === 'sidecars'} onClick={() => setTab('sidecars')} icon={<Eye className="w-4 h-4" />} label={`Opt-In Sidecars (${sidecars.length})`} />
          <TabBtn active={tab === 'ecosystem'} onClick={() => setTab('ecosystem')} icon={<Boxes className="w-4 h-4" />} label={`Tenants & Ecosystem (${tenants.length})`} />
          <TabBtn active={tab === 'audit'} onClick={() => setTab('audit')} icon={<ScrollText className="w-4 h-4" />} label={`Audit Trail (${audits.length})`} />
        </nav>

        {/* TAB 1: CLUSTERS */}
        {tab === 'clusters' && (
          <section className="space-y-4">
            {visibleClusters.length === 0 ? (
              <div className="rounded-2xl border border-dashed border-slate-800 bg-slate-900/40 p-12 text-center">
                <Server className="w-10 h-10 text-slate-600 mx-auto mb-3" />
                <h3 className="text-base font-medium text-slate-200">No Kubernetes clusters registered yet</h3>
                <p className="text-xs text-slate-400 max-w-md mx-auto mt-1 mb-5">
                  Import existing EKS, GKE, AKS, OpenShift, or RKE2 clusters — or provision a greenfield cluster using the hardened RKE2 Cluster API ClusterClass.
                </p>
                {canMutate && (
                  <div className="flex items-center justify-center gap-3">
                    <button
                      onClick={() => setShowImport(true)}
                      className="inline-flex items-center gap-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold px-4 py-2 text-xs"
                    >
                      <Plus className="w-4 h-4" />
                      Import Existing Cluster
                    </button>
                    <button
                      onClick={() => setShowProvisionCAPI(true)}
                      className="inline-flex items-center gap-2 rounded-lg bg-indigo-500/20 hover:bg-indigo-500/30 border border-indigo-500/40 text-indigo-200 font-semibold px-4 py-2 text-xs"
                    >
                      <Layers className="w-4 h-4" />
                      Provision CAPI (RKE2)
                    </button>
                  </div>
                )}
              </div>
            ) : (
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                {visibleClusters.map((c) => {
                  const agentState = c.agent_status?.status || c.status;
                  const monHref = safeHttpUrl(c.monitoring_url);
                  const argoHref = safeHttpUrl(c.argo_binding?.argo_ui_url);
                  const rancherHref = safeHttpUrl(c.rancher_ui_url);
                  const isCAPI = c.onboarding_path === 'capi';
                  const isRancher = c.onboarding_path === 'rancher' || Boolean(c.rancher_cluster_id);
                  return (
                    <div key={c.id} className="rounded-xl bg-slate-900/80 border border-slate-800 p-5 flex flex-col justify-between gap-4">
                      <div>
                        <div className="flex items-start justify-between gap-3">
                          <div>
                            <div className="flex flex-wrap items-center gap-2">
                              <h3 className="text-base font-semibold text-white">{c.name}</h3>
                              <span className="text-[10px] uppercase font-semibold tracking-wider px-2 py-0.5 rounded bg-slate-800 text-cyan-300 border border-slate-700">
                                {c.distribution}
                              </span>
                              <span className="text-[10px] uppercase px-2 py-0.5 rounded bg-slate-800/70 text-slate-300">
                                {c.environment}
                              </span>
                              {c.tenant_id && (
                                <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-slate-800/90 text-slate-300 border border-slate-700">
                                  tenant:{c.tenant_id}
                                </span>
                              )}
                              {isCAPI && (
                                <span className="text-[10px] uppercase font-semibold px-2 py-0.5 rounded bg-indigo-500/15 text-indigo-300 border border-indigo-500/30">
                                  CAPI · {c.capi_spec?.infra_provider || 'rke2'}
                                </span>
                              )}
                              {isRancher && (
                                <span className="text-[10px] uppercase font-semibold px-2 py-0.5 rounded bg-emerald-500/15 text-emerald-300 border border-emerald-500/30">
                                  Rancher · {c.rancher_cluster_id || 'linked'}
                                </span>
                              )}
                            </div>
                            <p className="text-xs font-mono text-slate-500 mt-0.5">{c.id}</p>
                          </div>
                          <StatusBadge status={agentState} />
                        </div>

                        <div className="grid grid-cols-2 gap-3 mt-4 text-xs">
                          <div className="rounded-lg bg-slate-950/70 border border-slate-800/80 p-3">
                            <div className="text-slate-400 text-[11px] mb-1">GitOps Topology & Source</div>
                            <div className="font-medium text-slate-200">{c.git_binding?.topology || 'repo-per-cluster'}</div>
                            <div className="text-[11px] text-slate-400 truncate font-mono mt-0.5">
                              {c.git_binding?.repo_url} ({c.git_binding?.base_branch})
                            </div>
                          </div>
                          <div className="rounded-lg bg-slate-950/70 border border-slate-800/80 p-3">
                            <div className="text-slate-400 text-[11px] mb-1">Argo CD Reconciler ({c.argo_binding?.mode})</div>
                            <div className="font-medium text-emerald-300">
                              {c.argo_binding?.sync_status || 'Pending'} · {c.argo_binding?.health_status || 'Unknown'}
                            </div>
                            <div className="text-[11px] text-slate-400 truncate font-mono mt-0.5">
                              app: {c.argo_binding?.application_name}
                            </div>
                          </div>
                        </div>

                        {isCAPI && c.capi_spec && (
                          <div className="mt-3 text-[11px] text-indigo-200 bg-indigo-950/30 rounded-lg px-3 py-2 border border-indigo-500/20 flex items-center justify-between">
                            <span>
                              ClusterClass <code className="font-mono text-indigo-300">{c.capi_spec.cluster_class_name}</code> ·{' '}
                              {c.capi_spec.kubernetes_version}
                            </span>
                            <span>
                              {c.capi_spec.control_plane_nodes} CP / {c.capi_spec.worker_nodes} Workers
                            </span>
                          </div>
                        )}

                        {c.agent_status && (
                          <div className="mt-3 text-[11px] text-slate-400 flex items-center justify-between bg-slate-950/40 rounded-lg px-3 py-2 border border-slate-800/60">
                            <span>
                              Agent <code className="text-slate-200">{c.agent_status.agent_id}</code> · K8s{' '}
                              {c.agent_status.k8s_version || 'unknown'} · {c.agent_status.node_count} nodes
                            </span>
                            {c.agent_status.spiffe_id ? (
                              <span className="text-emerald-300 font-mono truncate max-w-[180px]" title={c.agent_status.spiffe_id}>
                                SPIFFE JWT-SVID
                              </span>
                            ) : (
                              <span>SA: least-privilege</span>
                            )}
                          </div>
                        )}
                      </div>

                      <div className="flex flex-wrap items-center justify-between gap-2 pt-3 border-t border-slate-800/80 text-xs">
                        <div className="flex flex-wrap items-center gap-2">
                          {canMutate && (
                            <button
                              onClick={() => openManifestModal(c.id, 'agent')}
                              className="inline-flex items-center gap-1 rounded-md bg-slate-800 hover:bg-slate-700 px-2.5 py-1 text-slate-200"
                            >
                              <Terminal className="w-3.5 h-3.5 text-cyan-400" />
                              Agent YAML
                            </button>
                          )}
                          <button
                            onClick={() => openManifestModal(c.id, 'argo')}
                            className="inline-flex items-center gap-1 rounded-md bg-slate-800 hover:bg-slate-700 px-2.5 py-1 text-slate-200"
                          >
                            <FileCode2 className="w-3.5 h-3.5 text-indigo-400" />
                            Argo App YAML
                          </button>
                          {isCAPI && (
                            <button
                              onClick={() => openManifestModal(c.id, 'capi')}
                              className="inline-flex items-center gap-1 rounded-md bg-indigo-500/15 hover:bg-indigo-500/25 border border-indigo-500/30 px-2.5 py-1 text-indigo-200"
                            >
                              <Layers className="w-3.5 h-3.5 text-indigo-400" />
                              CAPI YAML
                            </button>
                          )}
                        </div>
                        <div className="flex items-center gap-3">
                          {rancherHref && (
                            <a
                              href={rancherHref}
                              target="_blank"
                              rel="noreferrer"
                              className="inline-flex items-center gap-1 text-emerald-400 hover:text-emerald-300"
                            >
                              Rancher Explorer <ExternalLink className="w-3 h-3" />
                            </a>
                          )}
                          {monHref && (
                            <a
                              href={monHref}
                              target="_blank"
                              rel="noreferrer"
                              className="inline-flex items-center gap-1 text-cyan-400 hover:text-cyan-300"
                            >
                              Observability <ExternalLink className="w-3 h-3" />
                            </a>
                          )}
                          {argoHref && (
                            <a
                              href={argoHref}
                              target="_blank"
                              rel="noreferrer"
                              className="inline-flex items-center gap-1 text-indigo-400 hover:text-indigo-300"
                            >
                              Argo CD <ExternalLink className="w-3 h-3" />
                            </a>
                          )}
                        </div>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </section>
        )}

        {/* TAB 2: INCIDENTS & HYBRID RCA TIMELINE */}
        {tab === 'incidents' && (
          <section className="space-y-4">
            <div className="flex items-center justify-between">
              <div>
                <h2 className="text-sm font-semibold text-white">Incidents & Hybrid Root-Cause Analysis (RCA)</h2>
                <p className="text-xs text-slate-400">
                  Deterministic fast-path rules correlate Kubernetes, Prometheus, Alertmanager, OTel, and opt-in sidecar signals; BYO LLM enriches complex incidents strictly at Hub scope.
                </p>
              </div>
            </div>

            {incidents.length === 0 ? (
              <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-10 text-center text-xs text-slate-400">
                No correlated incidents yet. Simulate or ingest a signal to populate the incident & RCA timeline.
              </div>
            ) : (
              <div className="space-y-3">
                {incidents.map((inc) => {
                  const monHref = safeHttpUrl(inc.monitoring_url);
                  const isBusy = busyIncidentId === inc.id;
                  return (
                    <div key={inc.id} className="rounded-xl bg-slate-900/80 border border-slate-800 p-5 space-y-3">
                      <div className="flex flex-wrap items-start justify-between gap-3">
                        <div>
                          <div className="flex flex-wrap items-center gap-2 mb-1">
                            <SeverityPill severity={inc.severity} />
                            <span
                              className={`px-2 py-0.5 rounded-full text-[10px] uppercase font-semibold border ${
                                inc.status === 'resolved'
                                  ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30'
                                  : 'bg-amber-500/15 text-amber-300 border-amber-500/30'
                              }`}
                            >
                              {inc.status}
                            </span>
                            <span className="font-mono text-xs text-slate-400">
                              {inc.id} · {clusterNameMap[inc.cluster_id] || inc.cluster_id}
                            </span>
                            <span className="text-xs text-slate-500">· {inc.signal_count} signal(s)</span>
                            {inc.proposal_id && (
                              <span className="font-mono text-[11px] px-2 py-0.5 rounded bg-cyan-500/10 text-cyan-300 border border-cyan-500/20">
                                proposal={inc.proposal_id}
                              </span>
                            )}
                          </div>
                          <h3 className="text-sm font-semibold text-white">{inc.summary || `${inc.signal_type} on ${inc.namespace}/${inc.resource_name}`}</h3>
                          <div className="text-xs text-slate-400 font-mono mt-0.5">
                            {inc.resource_kind} {inc.namespace}/{inc.resource_name} · signal={inc.signal_type}
                          </div>
                        </div>

                        <div className="flex items-center gap-2">
                          {monHref && (
                            <a
                              href={monHref}
                              target="_blank"
                              rel="noreferrer"
                              className="inline-flex items-center gap-1 rounded-lg bg-slate-800 hover:bg-slate-700 px-3 py-1.5 text-xs text-cyan-300"
                            >
                              Metrics <ExternalLink className="w-3 h-3" />
                            </a>
                          )}
                          {canMutate && (
                            <button
                              onClick={() => void handleRunIncidentRCA(inc.id)}
                              disabled={isBusy}
                              className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-500/20 hover:bg-indigo-500/30 disabled:opacity-50 border border-indigo-500/40 text-indigo-200 font-semibold px-3 py-1.5 text-xs transition"
                            >
                              <Sparkles className="w-3.5 h-3.5 text-indigo-300" />
                              {isBusy ? 'Analyzing...' : 'Run LLM RCA'}
                            </button>
                          )}
                        </div>
                      </div>

                      {inc.rca ? (
                        <div className="rounded-lg bg-slate-950/80 border border-indigo-500/25 p-3.5 text-xs space-y-1.5">
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <span className="font-semibold text-indigo-300 flex items-center gap-1.5">
                              <Sparkles className="w-3.5 h-3.5" />
                              RCA ({inc.rca.provider} / {inc.rca.model})
                            </span>
                            <span className="font-mono text-[11px] px-2 py-0.5 rounded bg-indigo-500/15 text-indigo-200 border border-indigo-500/30">
                              Confidence: {(inc.rca.confidence * 100).toFixed(0)}% · Action: {inc.rca.recommended_action}
                            </span>
                          </div>
                          <p className="text-slate-200">
                            <strong className="text-slate-300">Root Cause:</strong> {inc.rca.root_cause}
                          </p>
                          <p className="text-slate-400">{inc.rca.summary}</p>
                        </div>
                      ) : (
                        <div className="text-[11px] text-slate-500 italic">
                          No LLM RCA report attached yet — click &ldquo;Run LLM RCA&rdquo; to analyze correlated signals at Hub scope.
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            )}
          </section>
        )}

        {/* TAB 3: PROPOSALS */}
        {tab === 'proposals' && (
          <section className="grid grid-cols-1 lg:grid-cols-12 gap-5">
            <div className="lg:col-span-5 space-y-2.5">
              {proposals.length === 0 ? (
                <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-8 text-center text-xs text-slate-400">
                  No remediation proposals yet. Emit or ingest a Kubernetes/Prometheus/Alertmanager/OTel signal to trigger the hybrid rules, LLM & Guardrails pipeline.
                </div>
              ) : (
                proposals.map((p) => {
                  const reqRev = Math.max(p.required_reviewers || 1, 1);
                  const appCount = p.approvals?.length ?? 0;
                  return (
                    <button
                      key={p.id}
                      onClick={() => setActiveProposalId(p.id)}
                      className={`w-full text-left rounded-xl border p-4 transition ${
                        selectedProposal?.id === p.id
                          ? 'bg-slate-900 border-cyan-500/60 shadow-lg shadow-cyan-950/30'
                          : 'bg-slate-900/50 border-slate-800 hover:border-slate-700'
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2 mb-1.5">
                        <span className="font-mono text-[11px] text-slate-400">
                          {p.id} · {clusterNameMap[p.cluster_id] || p.cluster_id}
                        </span>
                        <ProposalStatusPill status={p.status} />
                      </div>
                      <div className="text-sm font-medium text-white line-clamp-1">{p.title}</div>
                      <div className="flex flex-wrap items-center gap-2 mt-2 text-[11px] text-slate-400">
                        <SeverityPill severity={p.severity} />
                        <span>
                          {p.namespace}/{p.resource_name}
                        </span>
                        <span>·</span>
                        {p.effect === 'auto-git' ? (
                          <span className="font-mono text-emerald-300">auto-git</span>
                        ) : (
                          <span className="font-mono">
                            {appCount}/{reqRev} approvals
                          </span>
                        )}
                      </div>
                    </button>
                  );
                })
              )}
            </div>

            <div className="lg:col-span-7">
              {selectedProposal ? (
                (() => {
                  const reqRev = Math.max(selectedProposal.required_reviewers || 1, 1);
                  const approvals = selectedProposal.approvals ?? [];
                  const alreadyApproved = principal ? approvals.includes(principal.actor_id) : false;
                  const isBusy = busyProposalId === selectedProposal.id;
                  const prHref = safeHttpUrl(selectedProposal.pr_url);
                  const argoUiHref = safeHttpUrl(selectedProposal.argo_ui_url);
                  const monUiHref = safeHttpUrl(selectedProposal.monitoring_url);

                  return (
                    <div className="rounded-xl bg-slate-900/80 border border-slate-800 p-6 space-y-5">
                      <div className="flex flex-wrap items-start justify-between gap-4">
                        <div>
                          <div className="flex flex-wrap items-center gap-2 mb-1">
                            <ProposalStatusPill status={selectedProposal.status} />
                            <SeverityPill severity={selectedProposal.severity} />
                            {selectedProposal.is_canary && (
                              <span className="px-2 py-0.5 rounded text-[10px] uppercase font-semibold bg-amber-500/15 text-amber-300 border border-amber-500/30">
                                canary
                              </span>
                            )}
                            {selectedProposal.coordination_id && (
                              <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-cyan-500/15 text-cyan-300 border border-cyan-500/30">
                                {selectedProposal.coordination_id}
                              </span>
                            )}
                            {typeof selectedProposal.confidence === 'number' && selectedProposal.confidence > 0 && (
                              <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-indigo-500/15 text-indigo-300 border border-indigo-500/30">
                                confidence {(selectedProposal.confidence * 100).toFixed(0)}%
                              </span>
                            )}
                            <span className="text-xs font-mono text-slate-400">{selectedProposal.id}</span>
                          </div>
                          <h3 className="text-lg font-semibold text-white">{selectedProposal.title}</h3>
                          <p className="text-xs text-slate-300 mt-1">{selectedProposal.rationale}</p>
                          {selectedProposal.rca_summary && (
                            <p className="text-xs text-indigo-300 mt-1.5">RCA: {selectedProposal.rca_summary}</p>
                          )}
                        </div>

                        {canMutate && selectedProposal.status === 'proposed' && (
                          <div className="flex items-center gap-2">
                            <button
                              onClick={() => handleProposalDecision(selectedProposal.id, 'approve')}
                              disabled={isBusy || alreadyApproved}
                              title={alreadyApproved ? 'You have already approved this proposal' : undefined}
                              className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-500 hover:bg-emerald-400 disabled:opacity-50 disabled:cursor-not-allowed text-slate-950 font-semibold px-3.5 py-2 text-xs transition"
                            >
                              <CheckCircle2 className="w-4 h-4" />
                              {isBusy
                                ? 'Submitting...'
                                : alreadyApproved
                                ? `Approved (${approvals.length}/${reqRev})`
                                : approvals.length + 1 >= reqRev
                                ? 'Approve & Merge PR'
                                : `Approve (${approvals.length}/${reqRev})`}
                            </button>
                            <button
                              onClick={() => handleProposalDecision(selectedProposal.id, 'reject')}
                              disabled={isBusy}
                              className="inline-flex items-center gap-1.5 rounded-lg bg-rose-500/15 hover:bg-rose-500/25 disabled:opacity-50 disabled:cursor-not-allowed border border-rose-500/40 text-rose-300 font-medium px-3 py-2 text-xs transition"
                            >
                              <XCircle className="w-4 h-4" />
                              Reject
                            </button>
                          </div>
                        )}
                      </div>

                      {/* Guardrail Evaluation Trace */}
                      <div className="rounded-lg bg-slate-950/80 border border-slate-800 p-4 space-y-2 text-xs">
                        <div className="flex items-center justify-between">
                          <span className="font-semibold text-slate-200 flex items-center gap-1.5">
                            <Shield className="w-4 h-4 text-cyan-400" />
                            Guardrails Evaluation: <code className="text-cyan-300">{selectedProposal.policy_name}</code> (
                            <code className="text-emerald-300">{selectedProposal.effect}</code>)
                          </span>
                          <span className="text-slate-400">
                            {selectedProposal.effect === 'auto-git' ? (
                              <strong className="text-emerald-300">Autonomous Git Merge</strong>
                            ) : (
                              <>
                                Approvals:{' '}
                                <strong className="text-white">
                                  {approvals.length}/{reqRev}
                                </strong>
                              </>
                            )}
                          </span>
                        </div>
                        <p className="text-slate-300">{selectedProposal.decision_reason}</p>
                        {approvals.length > 0 && (
                          <div className="text-[11px] text-emerald-300">
                            Approved by: <span className="font-mono">{approvals.join(', ')}</span>
                          </div>
                        )}
                        {selectedProposal.argo_sync_result && (
                          <div className="text-[11px] text-indigo-300 pt-1 border-t border-slate-800/80">
                            GitOps / Argo Status: {selectedProposal.argo_sync_result}
                          </div>
                        )}
                        <div className="flex flex-wrap items-center gap-4 pt-1 text-[11px]">
                          {prHref && (
                            <a href={prHref} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 text-cyan-400 hover:underline">
                              Pull Request #{selectedProposal.pr_number} ({selectedProposal.git_branch}) <ExternalLink className="w-3 h-3" />
                            </a>
                          )}
                          {argoUiHref && (
                            <a href={argoUiHref} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 text-indigo-400 hover:underline">
                              Argo CD Application <ExternalLink className="w-3 h-3" />
                            </a>
                          )}
                          {monUiHref && (
                            <a href={monUiHref} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 text-amber-400 hover:underline">
                              Workload Metrics Deep-Link <ExternalLink className="w-3 h-3" />
                            </a>
                          )}
                        </div>
                      </div>

                      {/* Unified YAML Diff */}
                      <div>
                        <div className="flex items-center justify-between text-xs text-slate-400 mb-1.5">
                          <span className="font-mono">{selectedProposal.file_path}</span>
                          <span>No direct kubectl apply — reconciled strictly via Git + Argo CD</span>
                        </div>
                        <DiffViewer diff={selectedProposal.unified_diff} />
                      </div>
                    </div>
                  );
                })()
              ) : (
                <div className="rounded-xl border border-slate-800 bg-slate-900/40 p-12 text-center text-xs text-slate-500">
                  Select a proposal on the left to inspect its Guardrails trace and GitOps YAML diff.
                </div>
              )}
            </div>
          </section>
        )}

        {/* TAB 4: GUARDRAIL POLICIES */}
        {tab === 'policies' && (
          <section className="space-y-4">
            <div className="flex items-center justify-between">
              <div>
                <h2 className="text-sm font-semibold text-white">Active Guardrail Policies</h2>
                <p className="text-xs text-slate-400">
                  V3 supports <code className="text-cyan-300">propose</code>, <code className="text-rose-300">deny</code>, single-cluster{' '}
                  <code className="text-emerald-300">auto-git</code>, and guarded cross-cluster rollouts with blast-radius caps &amp; canary staging.
                </p>
              </div>
              {canMutate && (
                <button
                  onClick={() => setShowPolicyModal(true)}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold px-3.5 py-2 text-xs"
                >
                  <Plus className="w-4 h-4" />
                  Add Guardrail Policy
                </button>
              )}
            </div>

            <div className="overflow-hidden rounded-xl border border-slate-800 bg-slate-900/70">
              <table className="w-full text-left text-xs">
                <thead className="bg-slate-900/90 text-slate-400 border-b border-slate-800">
                  <tr>
                    <th className="px-4 py-3">Policy Name</th>
                    <th className="px-4 py-3">Scope</th>
                    <th className="px-4 py-3">Target</th>
                    <th className="px-4 py-3">Effect</th>
                    <th className="px-4 py-3">Priority</th>
                    <th className="px-4 py-3">Constraints & Allowlisted Runbooks</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {policies.map((pol) => (
                    <tr key={pol.id} className="hover:bg-slate-900/90">
                      <td className="px-4 py-3">
                        <div className="font-medium text-white">{pol.name}</div>
                        <div className="text-[11px] text-slate-400">{pol.description}</div>
                      </td>
                      <td className="px-4 py-3 font-mono text-slate-300">{pol.scope}</td>
                      <td className="px-4 py-3 font-mono text-slate-300">
                        {pol.cluster_id ? clusterNameMap[pol.cluster_id] || pol.cluster_id : '*'}
                        {pol.namespace ? ` / ${pol.namespace}` : ''}
                      </td>
                      <td className="px-4 py-3">
                        <span
                          className={`px-2 py-0.5 rounded text-[11px] font-semibold border ${
                            pol.effect === 'deny'
                              ? 'bg-rose-500/15 text-rose-300 border-rose-500/30'
                              : pol.effect === 'auto-git'
                              ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30'
                              : 'bg-cyan-500/15 text-cyan-300 border-cyan-500/30'
                          }`}
                        >
                          {pol.effect}
                        </span>
                      </td>
                      <td className="px-4 py-3 font-mono">{pol.priority}</td>
                      <td className="px-4 py-3 text-slate-300 space-y-0.5">
                        <div>
                          maxReplicaDelta={pol.constraints.max_replica_delta || 'default'} · reviewers≥
                          {pol.effect === 'auto-git' ? 0 : pol.constraints.required_reviewers || 1}
                        </div>
                        {pol.constraints.allowlisted_runbooks && pol.constraints.allowlisted_runbooks.length > 0 && (
                          <div className="text-[11px] font-mono text-emerald-300">
                            runbooks=[{pol.constraints.allowlisted_runbooks.join(', ')}] · minConf≥
                            {(pol.constraints.min_confidence || 0.8).toFixed(2)}
                          </div>
                        )}
                        {pol.constraints.cross_cluster?.enabled && (
                          <div className="text-[11px] font-mono text-amber-300">
                            crossCluster: maxClusters={pol.constraints.cross_cluster.max_clusters || 0} · canaryFirst=
                            {String(Boolean(pol.constraints.cross_cluster.canary_first))}
                          </div>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        )}

        {/* TAB 5: OPT-IN WORKLOAD SIDECARS */}
        {tab === 'sidecars' && (
          <section className="space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h2 className="text-sm font-semibold text-white">Opt-In Workload Observer Sidecars</h2>
                <p className="text-xs text-slate-400">
                  Strictly opt-in (<code className="text-cyan-300">opencube.io/sidecar-inject: &quot;true&quot;</code> or explicit binding). Read-only rootfs, drops{' '}
                  <code>ALL</code> capabilities, zero Git credentials, zero LLM keys.
                </p>
              </div>
              {canMutate && clusters.length > 0 && (
                <button
                  onClick={() => setShowSidecarModal(true)}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold px-3.5 py-2 text-xs"
                >
                  <Plus className="w-4 h-4" />
                  Enable Workload Sidecar
                </button>
              )}
            </div>

            {sidecars.length === 0 ? (
              <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-10 text-center text-xs text-slate-400">
                No workload sidecars enabled. Workloads remain 100% unmutated unless explicitly opted in.
              </div>
            ) : (
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                {sidecars.map((sb) => (
                  <div key={sb.id} className="rounded-xl bg-slate-900/80 border border-slate-800 p-4 flex flex-col justify-between gap-3 text-xs">
                    <div className="flex items-start justify-between gap-2">
                      <div>
                        <div className="flex items-center gap-2">
                          <span className="font-semibold text-white text-sm">
                            {sb.namespace}/{sb.workload_name}
                          </span>
                          <span className="px-2 py-0.5 rounded bg-slate-800 text-[10px] font-mono text-slate-300">
                            {sb.workload_kind}
                          </span>
                        </div>
                        <div className="font-mono text-[11px] text-slate-400 mt-0.5">
                          {sb.id} · cluster={clusterNameMap[sb.cluster_id] || sb.cluster_id}
                        </div>
                      </div>
                      <span
                        className={`px-2 py-0.5 rounded-full text-[10px] uppercase font-semibold border ${
                          sb.enabled
                            ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30'
                            : 'bg-slate-800 text-slate-400 border-slate-700'
                        }`}
                      >
                        {sb.enabled ? 'enabled' : 'disabled'}
                      </span>
                    </div>

                    <div className="rounded-lg bg-slate-950/70 border border-slate-800/80 p-2.5 font-mono text-[11px] text-slate-300 flex items-center justify-between">
                      <span>metrics_port={sb.metrics_port}</span>
                      <span>log_tail_lines={sb.log_tail_lines}</span>
                      <span className="text-emerald-300">git=none · llm=none</span>
                    </div>

                    <div className="flex items-center justify-between pt-2 border-t border-slate-800/80">
                      <button
                        onClick={() => void openSidecarManifest(sb.id)}
                        className="inline-flex items-center gap-1 rounded-md bg-slate-800 hover:bg-slate-700 px-2.5 py-1 text-slate-200"
                      >
                        <FileCode2 className="w-3.5 h-3.5 text-cyan-400" />
                        SidecarInject YAML
                      </button>
                      {canMutate && sb.enabled && (
                        <button
                          onClick={() => void handleDisableSidecar(sb.id)}
                          disabled={busySidecarId === sb.id}
                          className="inline-flex items-center gap-1 rounded-md bg-rose-500/15 hover:bg-rose-500/25 border border-rose-500/30 px-2.5 py-1 text-rose-300"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                          {busySidecarId === sb.id ? 'Disabling...' : 'Disable'}
                        </button>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </section>
        )}

        {/* TAB: TENANTS & ECOSYSTEM REGISTRY */}
        {tab === 'ecosystem' && (
          <section className="space-y-6">
            <div className="space-y-3">
              <div>
                <h2 className="text-sm font-semibold text-white">Soft Multi-Tenant & Hub-of-Hubs Boundaries</h2>
                <p className="text-xs text-slate-400">
                  Tenants isolate cluster, policy, incident, and proposal visibility while enforcing Git organization boundaries and global policy inheritance.
                </p>
              </div>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                {tenants.map((t) => (
                  <div key={t.id} className="rounded-xl bg-slate-900/80 border border-slate-800 p-4 space-y-2 text-xs">
                    <div className="flex items-center justify-between">
                      <span className="font-semibold text-white text-sm">{t.name}</span>
                      <span className="font-mono text-[11px] px-2 py-0.5 rounded bg-cyan-500/15 text-cyan-300 border border-cyan-500/30">
                        {t.slug}
                      </span>
                    </div>
                    <div className="text-slate-400 font-mono text-[11px]">
                      max_clusters={t.max_clusters > 0 ? t.max_clusters : 'unlimited'} · allowed_git_orgs=
                      {t.allowed_git_orgs && t.allowed_git_orgs.length > 0 ? t.allowed_git_orgs.join(', ') : '*'}
                    </div>
                    {t.global_policy_repo_url && (
                      <div className="text-[11px] font-mono text-indigo-300 truncate">
                        global_policy_repo: {t.global_policy_repo_url}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            </div>

            {providerCatalog && (
              <div className="space-y-3">
                <div>
                  <h2 className="text-sm font-semibold text-white">Provider Ecosystem & Compatibility Matrix ({providerCatalog.hub_version})</h2>
                  <p className="text-xs text-slate-400">
                    Active and available BYO signal, Git, CAPI, LLM, Rancher inventory, and SPIFFE/Multi-IdP identity integrations.
                  </p>
                </div>
                <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs">
                  {[
                    ...providerCatalog.signal_adapters,
                    ...providerCatalog.lifecycle_adapters,
                    ...providerCatalog.identity_providers,
                    ...providerCatalog.llm_providers,
                  ].map((prov) => (
                    <div key={`${prov.category}-${prov.id}`} className="rounded-xl bg-slate-900/70 border border-slate-800 p-3.5 space-y-1.5">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-semibold text-slate-100">{prov.name}</span>
                        <span
                          className={`px-2 py-0.5 rounded-full text-[10px] uppercase font-semibold border ${
                            prov.status === 'active'
                              ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30'
                              : prov.status === 'available'
                              ? 'bg-slate-800 text-cyan-300 border-slate-700'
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
            )}
          </section>
        )}

        {/* TAB 6: IMMUTABLE AUDIT TRAIL */}
        {tab === 'audit' && (
          <section className="space-y-3">
            <div className="flex items-center justify-between">
              <div>
                <h2 className="text-sm font-semibold text-white">Immutable Audit Chain</h2>
                <p className="text-xs text-slate-400">
                  Append-only SQLite ledger protected by database triggers: <code>actor → evidence → policy_id → effect → git_ref/pr → argo_sync_result</code>.
                </p>
              </div>
            </div>

            <div className="space-y-2">
              {audits.map((ev) => (
                <div key={ev.id} className="rounded-xl bg-slate-900/70 border border-slate-800 px-4 py-3 text-xs flex flex-col md:flex-row md:items-center justify-between gap-2">
                  <div className="space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono text-[11px] px-2 py-0.5 rounded bg-slate-800 text-cyan-300">
                        {ev.event_type}
                      </span>
                      <span className="text-slate-300 font-medium">{ev.actor_id}</span>
                      <span className="text-slate-500">({ev.actor_type})</span>
                      {ev.cluster_id && (
                        <span className="text-slate-400 font-mono">
                          · cluster={clusterNameMap[ev.cluster_id] || ev.cluster_id}
                        </span>
                      )}
                      {ev.policy_id && <span className="text-slate-400 font-mono">· policy={ev.policy_id}</span>}
                    </div>
                    <p className="text-slate-200">{ev.evidence}</p>
                    {(ev.git_ref || ev.argo_sync_result) && (
                      <div className="text-[11px] text-slate-400 flex flex-wrap gap-4 font-mono">
                        {ev.git_ref && <span>git: {ev.git_ref}</span>}
                        {ev.argo_sync_result && <span className="text-indigo-300">argo: {ev.argo_sync_result}</span>}
                      </div>
                    )}
                  </div>
                  <div className="text-[11px] font-mono text-slate-500 shrink-0">
                    {new Date(ev.timestamp).toLocaleString()}
                  </div>
                </div>
              ))}
            </div>
          </section>
        )}
      </main>

      {/* MODALS */}
      {showImport && canMutate && (
        <ImportClusterModal
          token={token}
          onClose={() => setShowImport(false)}
          onImported={async (msg, agentManifest) => {
            setShowImport(false);
            setBanner({ kind: 'ok', text: msg });
            await loadAll();
            setManifestModal({ title: 'Cluster Imported — Least-Privilege Agent Manifest', yaml: agentManifest });
          }}
        />
      )}

      {showProvisionCAPI && canMutate && (
        <ProvisionCAPIModal
          token={token}
          onClose={() => setShowProvisionCAPI(false)}
          onProvisioned={async (msg, capiManifest) => {
            setShowProvisionCAPI(false);
            setBanner({ kind: 'ok', text: msg });
            await loadAll();
            setManifestModal({
              title: 'CAPI Provisioned — Hardened RKE2 ClusterClass & MachineDeployment',
              yaml: capiManifest,
            });
          }}
        />
      )}

      {showSignalModal && canMutate && clusters.length > 0 && (
        <EmitSignalModal
          token={token}
          clusters={clusters}
          defaultClusterId={selectedClusterId || clusters[0].id}
          onClose={() => setShowSignalModal(false)}
          onEmitted={async (proposal) => {
            setShowSignalModal(false);
            await loadAll();
            if (proposal) {
              setActiveProposalId(proposal.id);
              setTab('proposals');
              setBanner({
                kind: proposal.status === 'denied' ? 'err' : 'ok',
                text:
                  proposal.status === 'denied'
                    ? `Guardrails DENIED ${proposal.action} on ${proposal.namespace}/${proposal.resource_name}: ${proposal.decision_reason}`
                    : proposal.effect === 'auto-git'
                    ? `Autonomous GitOps (${proposal.policy_name}): merged PR #${proposal.pr_number} (${proposal.status})`
                    : `Created Proposal ${proposal.id} & opened PR #${proposal.pr_number}`,
              });
            }
          }}
        />
      )}

      {showPolicyModal && canMutate && (
        <CreatePolicyModal
          token={token}
          clusters={clusters}
          onClose={() => setShowPolicyModal(false)}
          onCreated={async (name) => {
            setShowPolicyModal(false);
            setBanner({ kind: 'ok', text: `Applied GuardrailPolicy "${name}"` });
            await loadAll();
          }}
        />
      )}

      {showSidecarModal && canMutate && clusters.length > 0 && (
        <EnableSidecarModal
          token={token}
          clusters={clusters}
          defaultClusterId={selectedClusterId || clusters[0].id}
          onClose={() => setShowSidecarModal(false)}
          onEnabled={async (sb) => {
            setShowSidecarModal(false);
            setTab('sidecars');
            setBanner({
              kind: 'ok',
              text: `Enabled opt-in observer sidecar ${sb.id} for ${sb.namespace}/${sb.workload_name}`,
            });
            await loadAll();
          }}
        />
      )}

      {manifestModal && (
        <div className="fixed inset-0 bg-black/75 z-50 flex items-center justify-center p-6">
          <div className="bg-slate-900 border border-slate-700 rounded-2xl max-w-3xl w-full p-6 space-y-4">
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-semibold text-white">{manifestModal.title}</h3>
              <button onClick={() => setManifestModal(null)} className="text-slate-400 hover:text-white">
                ✕
              </button>
            </div>
            <pre className="bg-slate-950 border border-slate-800 rounded-xl p-4 text-xs font-mono text-slate-200 max-h-[65vh] overflow-auto">
              {manifestModal.yaml}
            </pre>
            <div className="flex justify-end">
              <button
                onClick={() => setManifestModal(null)}
                className="rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold px-4 py-1.5 text-xs"
              >
                Done
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

function StatCard({ label, value, icon }: { label: string; value: number; icon: React.ReactNode }) {
  return (
    <div className="rounded-xl bg-slate-900/70 border border-slate-800 px-4 py-3">
      <div className="flex items-center justify-between text-xs text-slate-400 mb-1">
        <span>{label}</span>
        {icon}
      </div>
      <div className="text-2xl font-semibold text-white">{value}</div>
    </div>
  );
}

function TabBtn({
  active,
  onClick,
  icon,
  label,
}: {
  active: boolean;
  onClick: () => void;
  icon: React.ReactNode;
  label: string;
}) {
  return (
    <button
      onClick={onClick}
      className={`inline-flex items-center gap-2 px-4 py-2.5 text-xs font-medium border-b-2 transition ${
        active ? 'border-cyan-400 text-cyan-300' : 'border-transparent text-slate-400 hover:text-slate-200'
      }`}
    >
      {icon}
      {label}
    </button>
  );
}

function StatusBadge({ status }: { status: string }) {
  const ok = status === 'healthy';
  return (
    <span
      className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-[11px] font-medium border ${
        ok
          ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30'
          : 'bg-amber-500/15 text-amber-300 border-amber-500/30'
      }`}
    >
      <span className={`w-1.5 h-1.5 rounded-full ${ok ? 'bg-emerald-400' : 'bg-amber-400'}`} />
      {status}
    </span>
  );
}

function ProposalStatusPill({ status }: { status: Proposal['status'] }) {
  const styles: Record<Proposal['status'], string> = {
    proposed: 'bg-amber-500/15 text-amber-300 border-amber-500/30',
    merging: 'bg-indigo-500/15 text-indigo-300 border-indigo-500/30',
    approved: 'bg-cyan-500/15 text-cyan-300 border-cyan-500/30',
    synced: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30',
    denied: 'bg-rose-500/15 text-rose-300 border-rose-500/30',
    rejected: 'bg-slate-700/40 text-slate-300 border-slate-600',
    failed: 'bg-rose-500/20 text-rose-200 border-rose-500/40',
  };
  return <span className={`px-2 py-0.5 rounded-full text-[10px] uppercase font-semibold border ${styles[status]}`}>{status}</span>;
}

function SeverityPill({ severity }: { severity: Proposal['severity'] }) {
  const map: Record<Proposal['severity'], string> = {
    critical: 'text-rose-300 bg-rose-500/15',
    high: 'text-orange-300 bg-orange-500/15',
    medium: 'text-amber-300 bg-amber-500/15',
    low: 'text-sky-300 bg-sky-500/15',
    info: 'text-slate-300 bg-slate-700/30',
  };
  return <span className={`px-1.5 py-0.5 rounded text-[10px] uppercase font-semibold ${map[severity]}`}>{severity}</span>;
}

function DiffViewer({ diff }: { diff: string }) {
  const lines = diff.split('\n');
  return (
    <div className="rounded-xl bg-slate-950 border border-slate-800 overflow-auto max-h-80 font-mono text-xs p-3">
      {lines.map((line, idx) => {
        let cls = 'text-slate-300';
        if (line.startsWith('+') && !line.startsWith('+++')) {
          cls = 'bg-emerald-500/15 text-emerald-300';
        } else if (line.startsWith('-') && !line.startsWith('---')) {
          cls = 'bg-rose-500/15 text-rose-300';
        } else if (line.startsWith('@@') || line.startsWith('---') || line.startsWith('+++')) {
          cls = 'text-cyan-400';
        }
        return (
          <div key={idx} className={`px-2 py-0.5 whitespace-pre ${cls}`}>
            {line || ' '}
          </div>
        );
      })}
    </div>
  );
}

function ImportClusterModal({
  token,
  onClose,
  onImported,
}: {
  token: string;
  onClose: () => void;
  onImported: (msg: string, manifest: string) => void;
}) {
  const [name, setName] = useState('eks-prod-eu');
  const [distribution, setDistribution] = useState('eks');
  const [environment, setEnvironment] = useState('production');
  const [gitProvider, setGitProvider] = useState<'local' | 'github' | 'gitlab'>('local');
  const [gitTopology, setGitTopology] = useState<'repo-per-cluster' | 'mono-repo' | 'hub-of-hubs'>('repo-per-cluster');
  const [repoURL, setRepoURL] = useState('https://github.com/acme/eks-prod-eu-gitops');
  const [argoMode, setArgoMode] = useState<'byo' | 'hub-managed'>('byo');
  const [argoUIURL, setArgoUIURL] = useState('https://argocd.acme.internal/applications/eks-prod-eu-workloads');
  const [monitoringURL, setMonitoringURL] = useState('https://grafana.acme.internal/d/k8s-workloads');
  const [err, setErr] = useState('');
  const [submitting, setSubmitting] = useState(false);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (submitting) return;
    setErr('');
    setSubmitting(true);
    try {
      const res = await apiFetch<{ cluster: Cluster; agent_manifest_yaml: string }>('/api/v1/clusters', token, {
        method: 'POST',
        body: JSON.stringify({
          name,
          distribution,
          environment,
          git_provider: gitProvider,
          git_topology: gitTopology,
          repo_url: repoURL,
          argo_mode: argoMode,
          argo_ui_url: argoUIURL,
          monitoring_url: monitoringURL,
        }),
      });
      onImported(
        `Imported cluster "${res.cluster.name}" (${res.cluster.id}) with default propose-only Guardrails`,
        res.agent_manifest_yaml
      );
    } catch (ex: unknown) {
      setErr(ex instanceof Error ? ex.message : 'Import failed');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="fixed inset-0 bg-black/75 z-50 flex items-center justify-center p-6">
      <form onSubmit={submit} className="bg-slate-900 border border-slate-700 rounded-2xl max-w-lg w-full p-6 space-y-4">
        <div className="flex items-center justify-between">
          <h3 className="text-base font-semibold text-white">Import Existing Kubernetes Cluster</h3>
          <button type="button" onClick={onClose} className="text-slate-400 hover:text-white">
            ✕
          </button>
        </div>
        {err && <div className="rounded-lg bg-rose-500/10 border border-rose-500/30 p-2.5 text-xs text-rose-300">{err}</div>}

        <div className="grid grid-cols-2 gap-3 text-xs">
          <div>
            <label className="block text-slate-300 mb-1">Cluster Name</label>
            <input value={name} onChange={(e) => setName(e.target.value)} required className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 text-white" />
          </div>
          <div>
            <label className="block text-slate-300 mb-1">Distribution</label>
            <select value={distribution} onChange={(e) => setDistribution(e.target.value)} className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 text-white">
              <option value="eks">Amazon EKS</option>
              <option value="rke2">RKE2 (Hardened Reference)</option>
              <option value="gke">Google GKE</option>
              <option value="aks">Azure AKS</option>
              <option value="openshift">Red Hat OpenShift</option>
              <option value="vanilla">Upstream Kubernetes</option>
            </select>
          </div>
          <div>
            <label className="block text-slate-300 mb-1">Environment</label>
            <select value={environment} onChange={(e) => setEnvironment(e.target.value)} className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 text-white">
              <option value="production">production</option>
              <option value="staging">staging</option>
              <option value="development">development</option>
            </select>
          </div>
          <div>
            <label className="block text-slate-300 mb-1">Git Topology (Default: B)</label>
            <select value={gitTopology} onChange={(e) => setGitTopology(e.target.value as typeof gitTopology)} className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 text-white">
              <option value="repo-per-cluster">repo-per-cluster (Recommended)</option>
              <option value="mono-repo">mono-repo</option>
              <option value="hub-of-hubs">hub-of-hubs</option>
            </select>
          </div>
          <div>
            <label className="block text-slate-300 mb-1">Git Bridge Provider</label>
            <select value={gitProvider} onChange={(e) => setGitProvider(e.target.value as typeof gitProvider)} className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 text-white">
              <option value="local">Local Git Engine (Self-Contained)</option>
              <option value="github">GitHub App</option>
              <option value="gitlab">GitLab Integration</option>
            </select>
          </div>
          <div>
            <label className="block text-slate-300 mb-1">Argo CD Mode</label>
            <select value={argoMode} onChange={(e) => setArgoMode(e.target.value as typeof argoMode)} className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 text-white">
              <option value="byo">BYO Existing Argo CD</option>
              <option value="hub-managed">Hub-Managed Argo CD</option>
            </select>
          </div>
        </div>

        <div className="space-y-2 text-xs">
          <div>
            <label className="block text-slate-300 mb-1">Bound GitOps Repository URL</label>
            <input value={repoURL} onChange={(e) => setRepoURL(e.target.value)} className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 text-white font-mono" />
          </div>
          <div>
            <label className="block text-slate-300 mb-1">Existing Observability Deep-Link (Grafana / Datadog)</label>
            <input value={monitoringURL} onChange={(e) => setMonitoringURL(e.target.value)} className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 text-white font-mono" />
          </div>
          <div>
            <label className="block text-slate-300 mb-1">Argo CD Application Deep-Link</label>
            <input value={argoUIURL} onChange={(e) => setArgoUIURL(e.target.value)} className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 text-white font-mono" />
          </div>
        </div>

        <div className="flex justify-end gap-2 pt-2">
          <button type="button" onClick={onClose} className="rounded-lg px-4 py-2 text-xs text-slate-300 hover:bg-slate-800">
            Cancel
          </button>
          <button
            type="submit"
            disabled={submitting}
            className="rounded-lg bg-cyan-500 hover:bg-cyan-400 disabled:opacity-50 disabled:cursor-not-allowed text-slate-950 font-semibold px-4 py-2 text-xs"
          >
            {submitting ? 'Importing...' : 'Import & Attach Propose-Only Guardrail'}
          </button>
        </div>
      </form>
    </div>
  );
}

function ProvisionCAPIModal({
  token,
  onClose,
  onProvisioned,
}: {
  token: string;
  onClose: () => void;
  onProvisioned: (msg: string, capiManifest: string) => void;
}) {
  const [name, setName] = useState('rke2-prod-us');
  const [infraProvider, setInfraProvider] = useState<'docker' | 'aws' | 'azure' | 'gcp' | 'vsphere'>('docker');
  const [k8sVersion, setK8sVersion] = useState('v1.31.4+rke2r1');
  const [cpNodes, setCpNodes] = useState(3);
  const [workers, setWorkers] = useState(3);
  const [environment, setEnvironment] = useState('production');
  const [region, setRegion] = useState('');
  const [gitProvider, setGitProvider] = useState<'local' | 'github' | 'gitlab'>('local');
  const [gitTopology, setGitTopology] = useState<'repo-per-cluster' | 'mono-repo' | 'hub-of-hubs'>('repo-per-cluster');
  const [argoMode, setArgoMode] = useState<'byo' | 'hub-managed'>('hub-managed');
  const [repoURL, setRepoURL] = useState('https://github.com/acme/rke2-prod-us-gitops');
  const [err, setErr] = useState('');
  const [submitting, setSubmitting] = useState(false);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (submitting) return;
    setErr('');
    setSubmitting(true);
    try {
      const res = await apiFetch<{ cluster: Cluster; capi_manifest_yaml: string }>('/api/v1/clusters/provision', token, {
        method: 'POST',
        body: JSON.stringify({
          name,
          environment,
          infra_provider: infraProvider,
          kubernetes_version: k8sVersion,
          control_plane_nodes: Number(cpNodes),
          worker_nodes: Number(workers),
          region: region.trim() || undefined,
          git_provider: gitProvider,
          git_topology: gitTopology,
          repo_url: repoURL,
          argo_mode: argoMode,
        }),
      });
      onProvisioned(
        `Provisioned CAPI RKE2 cluster "${res.cluster.name}" (${res.cluster.id}) using rke2-hardened-default ClusterClass`,
        res.capi_manifest_yaml
      );
    } catch (ex: unknown) {
      setErr(ex instanceof Error ? ex.message : 'CAPI provisioning failed');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="fixed inset-0 bg-black/75 z-50 flex items-center justify-center p-6">
      <form onSubmit={submit} className="bg-slate-900 border border-slate-700 rounded-2xl max-w-lg w-full p-6 space-y-4 text-xs">
        <div className="flex items-center justify-between">
          <h3 className="text-base font-semibold text-white flex items-center gap-2">
            <Layers className="w-4 h-4 text-indigo-400" />
            Provision CAPI Cluster (Hardened RKE2 ClusterClass)
          </h3>
          <button type="button" onClick={onClose} className="text-slate-400 hover:text-white">
            ✕
          </button>
        </div>
        {err && <div className="rounded-lg bg-rose-500/10 border border-rose-500/30 p-2.5 text-rose-300">{err}</div>}

        <div className="grid grid-cols-2 gap-3">
          <div>
            <label className="block text-slate-300 mb-1">Cluster Name (DNS-1123)</label>
            <input value={name} onChange={(e) => setName(e.target.value)} required className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 text-white font-mono" />
          </div>
          <div>
            <label className="block text-slate-300 mb-1">Infrastructure Provider</label>
            <select value={infraProvider} onChange={(e) => setInfraProvider(e.target.value as typeof infraProvider)} className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 text-white">
              <option value="docker">docker (CAPD)</option>
              <option value="aws">aws (CAPA)</option>
              <option value="azure">azure (CAPZ)</option>
              <option value="gcp">gcp (CAPG)</option>
              <option value="vsphere">vsphere (CAPV)</option>
            </select>
          </div>
          <div>
            <label className="block text-slate-300 mb-1">RKE2 / Kubernetes Version</label>
            <input value={k8sVersion} onChange={(e) => setK8sVersion(e.target.value)} required className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 text-white font-mono" />
          </div>
          <div>
            <label className="block text-slate-300 mb-1">Environment</label>
            <select value={environment} onChange={(e) => setEnvironment(e.target.value)} className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 text-white">
              <option value="production">production</option>
              <option value="staging">staging</option>
              <option value="development">development</option>
            </select>
          </div>
          <div>
            <label className="block text-slate-300 mb-1">Control-Plane Nodes (odd)</label>
            <select value={cpNodes} onChange={(e) => setCpNodes(Number(e.target.value))} className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 text-white">
              <option value={1}>1 node</option>
              <option value={3}>3 nodes (HA)</option>
              <option value={5}>5 nodes</option>
            </select>
          </div>
          <div>
            <label className="block text-slate-300 mb-1">Worker Nodes</label>
            <input type="number" min={1} max={500} value={workers} onChange={(e) => setWorkers(Number(e.target.value))} className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 text-white" />
          </div>
          <div>
            <label className="block text-slate-300 mb-1">Region (Optional)</label>
            <input value={region} onChange={(e) => setRegion(e.target.value)} placeholder="us-east-1" className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 text-white font-mono" />
          </div>
          <div>
            <label className="block text-slate-300 mb-1">Git Bridge Provider</label>
            <select value={gitProvider} onChange={(e) => setGitProvider(e.target.value as typeof gitProvider)} className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 text-white">
              <option value="local">Local Git Engine (Self-Contained)</option>
              <option value="github">GitHub App</option>
              <option value="gitlab">GitLab Integration</option>
            </select>
          </div>
          <div>
            <label className="block text-slate-300 mb-1">Git Topology</label>
            <select value={gitTopology} onChange={(e) => setGitTopology(e.target.value as typeof gitTopology)} className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 text-white">
              <option value="repo-per-cluster">repo-per-cluster (Recommended)</option>
              <option value="mono-repo">mono-repo</option>
              <option value="hub-of-hubs">hub-of-hubs</option>
            </select>
          </div>
          <div>
            <label className="block text-slate-300 mb-1">Argo CD Mode</label>
            <select value={argoMode} onChange={(e) => setArgoMode(e.target.value as typeof argoMode)} className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 text-white">
              <option value="hub-managed">Hub-Managed Argo CD</option>
              <option value="byo">BYO Existing Argo CD</option>
            </select>
          </div>
        </div>

        <div>
          <label className="block text-slate-300 mb-1">Bound GitOps Repository URL</label>
          <input value={repoURL} onChange={(e) => setRepoURL(e.target.value)} className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 text-white font-mono" />
        </div>

        <div className="flex justify-end gap-2 pt-2">
          <button type="button" onClick={onClose} className="rounded-lg px-4 py-2 text-slate-300 hover:bg-slate-800">
            Cancel
          </button>
          <button
            type="submit"
            disabled={submitting}
            className="rounded-lg bg-indigo-500 hover:bg-indigo-400 disabled:opacity-50 text-slate-950 font-semibold px-4 py-2"
          >
            {submitting ? 'Provisioning...' : 'Provision RKE2 Cluster'}
          </button>
        </div>
      </form>
    </div>
  );
}

function EmitSignalModal({
  token,
  clusters,
  defaultClusterId,
  onClose,
  onEmitted,
}: {
  token: string;
  clusters: Cluster[];
  defaultClusterId: string;
  onClose: () => void;
  onEmitted: (proposal: Proposal | null) => void;
}) {
  const [clusterId, setClusterId] = useState(defaultClusterId);
  const [sigType, setSigType] = useState('OOMKilled');
  const [severity, setSeverity] = useState<'medium' | 'high' | 'critical'>('high');
  const [namespace, setNamespace] = useState('payments');
  const [resourceName, setResourceName] = useState('checkout-api');
  const [message, setMessage] = useState('Container checkout-api terminated with exit code 137 (OOMKilled)');
  const [err, setErr] = useState('');
  const [submitting, setSubmitting] = useState(false);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (submitting) return;
    setErr('');
    setSubmitting(true);
    try {
      const res = await apiFetch<{ proposal: Proposal | null }>('/api/v1/signals', token, {
        method: 'POST',
        body: JSON.stringify({
          cluster_id: clusterId,
          type: sigType,
          severity,
          namespace,
          kind: 'Deployment',
          resource_name: resourceName,
          message,
        }),
      });
      onEmitted(res.proposal);
    } catch (ex: unknown) {
      setErr(ex instanceof Error ? ex.message : 'Failed to emit signal');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="fixed inset-0 bg-black/75 z-50 flex items-center justify-center p-6">
      <form onSubmit={submit} className="bg-slate-900 border border-slate-700 rounded-2xl max-w-md w-full p-6 space-y-4 text-xs">
        <div className="flex items-center justify-between">
          <h3 className="text-base font-semibold text-white flex items-center gap-2">
            <AlertTriangle className="w-4 h-4 text-amber-400" />
            Inject Workload Signal
          </h3>
          <button type="button" onClick={onClose} className="text-slate-400 hover:text-white">
            ✕
          </button>
        </div>
        {err && <div className="rounded-lg bg-rose-500/10 border border-rose-500/30 p-2.5 text-rose-300">{err}</div>}
        <div>
          <label className="block text-slate-300 mb-1">Cluster</label>
          <select value={clusterId} onChange={(e) => setClusterId(e.target.value)} className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 text-white">
            {clusters.map((c) => (
              <option key={c.id} value={c.id}>
                {c.name} ({c.id})
              </option>
            ))}
          </select>
        </div>
        <div className="grid grid-cols-2 gap-3">
          <div>
            <label className="block text-slate-300 mb-1">Signal Type</label>
            <select value={sigType} onChange={(e) => setSigType(e.target.value)} className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 text-white">
              <option value="OOMKilled">OOMKilled (Memory Rightsize)</option>
              <option value="CrashLoopBackOff">CrashLoopBackOff (Image Rollback)</option>
              <option value="HighSaturation">HighSaturation (Scale Replicas)</option>
              <option value="ProbeUnhealthy">ProbeUnhealthy (Tune Liveness Probe)</option>
            </select>
          </div>
          <div>
            <label className="block text-slate-300 mb-1">Severity</label>
            <select value={severity} onChange={(e) => setSeverity(e.target.value as typeof severity)} className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 text-white">
              <option value="medium">medium</option>
              <option value="high">high</option>
              <option value="critical">critical</option>
            </select>
          </div>
          <div>
            <label className="block text-slate-300 mb-1">Namespace (try kube-system to test Deny)</label>
            <input value={namespace} onChange={(e) => setNamespace(e.target.value)} className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 text-white font-mono" />
          </div>
          <div>
            <label className="block text-slate-300 mb-1">Deployment Name</label>
            <input value={resourceName} onChange={(e) => setResourceName(e.target.value)} className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 text-white font-mono" />
          </div>
        </div>
        <div>
          <label className="block text-slate-300 mb-1">Signal Evidence Message</label>
          <input value={message} onChange={(e) => setMessage(e.target.value)} className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 text-white" />
        </div>
        <div className="flex justify-end gap-2 pt-2">
          <button type="button" onClick={onClose} className="rounded-lg px-4 py-2 text-slate-300 hover:bg-slate-800">
            Cancel
          </button>
          <button
            type="submit"
            disabled={submitting}
            className="rounded-lg bg-amber-500 hover:bg-amber-400 disabled:opacity-50 disabled:cursor-not-allowed text-slate-950 font-semibold px-4 py-2"
          >
            {submitting ? 'Evaluating...' : 'Evaluate Rules & Guardrails'}
          </button>
        </div>
      </form>
    </div>
  );
}

function CreatePolicyModal({
  token,
  clusters,
  onClose,
  onCreated,
}: {
  token: string;
  clusters: Cluster[];
  onClose: () => void;
  onCreated: (name: string) => void;
}) {
  const hasClusters = clusters.length > 0;
  const [name, setName] = useState(hasClusters ? 'payments-auto-git-memory' : 'global-propose-guardrail');
  const [scope, setScope] = useState<'global' | 'cluster' | 'namespace'>(hasClusters ? 'namespace' : 'global');
  const [clusterId, setClusterId] = useState(clusters[0]?.id || '');
  const [namespace, setNamespace] = useState('payments');
  const [effect, setEffect] = useState<'deny' | 'propose' | 'auto-git'>(hasClusters ? 'auto-git' : 'propose');
  const [priority, setPriority] = useState(300);
  const [maxReplicaDelta, setMaxReplicaDelta] = useState(2);
  const [requiredReviewers, setRequiredReviewers] = useState(2);
  const [selectedRunbooks, setSelectedRunbooks] = useState<string[]>(['rightsize-memory', 'scale-replicas']);
  const [minConfidence, setMinConfidence] = useState(0.85);
  const [requireSignedRunbook, setRequireSignedRunbook] = useState(true);
  const [err, setErr] = useState('');
  const [submitting, setSubmitting] = useState(false);

  const handleEffectChange = (nextEffect: 'deny' | 'propose' | 'auto-git') => {
    setEffect(nextEffect);
    if (nextEffect === 'auto-git') {
      if (scope === 'global') {
        setScope('namespace');
      }
      if (!clusterId && clusters[0]?.id) {
        setClusterId(clusters[0].id);
      }
    }
  };

  const handleScopeChange = (nextScope: 'global' | 'cluster' | 'namespace') => {
    setScope(nextScope);
    if (nextScope !== 'global' && !clusterId && clusters[0]?.id) {
      setClusterId(clusters[0].id);
    }
  };

  const toggleRunbook = (rb: string) => {
    setSelectedRunbooks((prev) => (prev.includes(rb) ? prev.filter((x) => x !== rb) : [...prev, rb]));
  };

  const missingClusterForPolicy =
    (effect === 'auto-git' && !clusterId) || (scope === 'cluster' && !clusterId);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (submitting) return;
    if (effect === 'auto-git' && !clusterId) {
      setErr('auto-git policies require a target cluster (import or provision a cluster first).');
      return;
    }
    if (scope === 'cluster' && !clusterId) {
      setErr('cluster-scoped policies require a target cluster.');
      return;
    }
    if (effect === 'auto-git' && selectedRunbooks.length === 0) {
      setErr('auto-git policies require at least one allowlisted runbook.');
      return;
    }
    setErr('');
    setSubmitting(true);
    try {
      await apiFetch('/api/v1/policies', token, {
        method: 'POST',
        body: JSON.stringify({
          name,
          description: `Operator-defined ${effect} policy (${scope} scope)`,
          scope,
          cluster_id: scope === 'global' ? '' : clusterId,
          namespace: scope === 'namespace' ? namespace : '',
          priority: Number(priority),
          effect,
          constraints: {
            max_replica_delta: Number(maxReplicaDelta),
            required_reviewers: effect === 'auto-git' ? 0 : Number(requiredReviewers),
            allowlisted_runbooks: effect === 'auto-git' ? selectedRunbooks : undefined,
            min_confidence: effect === 'auto-git' ? Number(minConfidence) : undefined,
            require_signed_runbook: effect === 'auto-git' ? requireSignedRunbook : undefined,
          },
        }),
      });
      onCreated(name);
    } catch (ex: unknown) {
      setErr(ex instanceof Error ? ex.message : 'Failed to create policy');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="fixed inset-0 bg-black/75 z-50 flex items-center justify-center p-6">
      <form onSubmit={submit} className="bg-slate-900 border border-slate-700 rounded-2xl max-w-md w-full p-6 space-y-4 text-xs">
        <div className="flex items-center justify-between">
          <h3 className="text-base font-semibold text-white">Create GuardrailPolicy</h3>
          <button type="button" onClick={onClose} className="text-slate-400 hover:text-white">
            ✕
          </button>
        </div>
        {err && <div className="rounded-lg bg-rose-500/10 border border-rose-500/30 p-2.5 text-rose-300">{err}</div>}
        <div>
          <label className="block text-slate-300 mb-1">Policy Name</label>
          <input value={name} onChange={(e) => setName(e.target.value)} required className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 text-white font-mono" />
        </div>
        <div className="grid grid-cols-2 gap-3">
          <div>
            <label className="block text-slate-300 mb-1">Effect (V2 Autonomy)</label>
            <select value={effect} onChange={(e) => handleEffectChange(e.target.value as typeof effect)} className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 text-white">
              <option value="propose">propose (Open Git PR)</option>
              <option value="auto-git" disabled={!hasClusters}>
                auto-git (Allowlisted Autonomous Merge)
              </option>
              <option value="deny">deny (Block Action)</option>
            </select>
          </div>
          <div>
            <label className="block text-slate-300 mb-1">Scope</label>
            <select value={scope} onChange={(e) => handleScopeChange(e.target.value as typeof scope)} className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 text-white">
              {effect !== 'auto-git' && <option value="global">global</option>}
              <option value="cluster" disabled={!hasClusters}>cluster</option>
              <option value="namespace">namespace</option>
            </select>
          </div>
        </div>

        <div className="rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 text-[11px] text-slate-300 flex items-start gap-2">
          <Lock className="w-3.5 h-3.5 text-amber-400 shrink-0 mt-0.5" />
          <span>
            <strong>V2 Safety Boundary (§14.2):</strong> <code>auto-git</code> is restricted to single-cluster or single-namespace scope with explicit allowlisted runbooks and a bound cluster. Cross-cluster <code>auto-git</code> is deferred to V3.
          </span>
        </div>

        {scope !== 'global' && (
          <div>
            <label className="block text-slate-300 mb-1">
              Cluster {effect === 'auto-git' || scope === 'cluster' ? '(Required)' : '(Optional)'}
            </label>
            {hasClusters ? (
              <select
                value={clusterId}
                onChange={(e) => setClusterId(e.target.value)}
                required={effect === 'auto-git' || scope === 'cluster'}
                className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 text-white"
              >
                {scope === 'namespace' && effect !== 'auto-git' && <option value="">All clusters</option>}
                {clusters.map((c) => (
                  <option key={c.id} value={c.id}>
                    {c.name}
                  </option>
                ))}
              </select>
            ) : (
              <div className="rounded-lg bg-amber-500/10 border border-amber-500/30 px-3 py-2 text-[11px] text-amber-300">
                No clusters registered yet. Import or provision a cluster to target a specific cluster or enable <code>auto-git</code>.
              </div>
            )}
          </div>
        )}
        {scope === 'namespace' && (
          <div>
            <label className="block text-slate-300 mb-1">Target Namespace</label>
            <input value={namespace} onChange={(e) => setNamespace(e.target.value)} required className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 text-white font-mono" />
          </div>
        )}

        {effect === 'auto-git' && (
          <div className="rounded-lg bg-emerald-950/20 border border-emerald-500/30 p-3 space-y-2.5">
            <div className="font-medium text-emerald-300">Allowlisted Runbooks (Required)</div>
            <div className="grid grid-cols-2 gap-1.5">
              {KNOWN_RUNBOOKS.map((rb) => (
                <label key={rb} className="flex items-center gap-1.5 text-[11px] font-mono text-slate-200 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={selectedRunbooks.includes(rb)}
                    onChange={() => toggleRunbook(rb)}
                    className="rounded border-slate-700"
                  />
                  {rb}
                </label>
              ))}
            </div>
            <div className="grid grid-cols-2 gap-3 pt-1">
              <div>
                <label className="block text-slate-300 mb-1">Min Confidence (0–1)</label>
                <input
                  type="number"
                  step="0.05"
                  min={0.5}
                  max={1}
                  value={minConfidence}
                  onChange={(e) => setMinConfidence(Number(e.target.value))}
                  className="w-full rounded-lg bg-slate-950 border border-slate-800 px-2.5 py-1.5 text-white font-mono"
                />
              </div>
              <label className="flex items-center gap-2 text-slate-200 pt-5 cursor-pointer">
                <input
                  type="checkbox"
                  checked={requireSignedRunbook}
                  onChange={(e) => setRequireSignedRunbook(e.target.checked)}
                />
                Require signed runbook
              </label>
            </div>
          </div>
        )}

        <div className="grid grid-cols-3 gap-2">
          <div>
            <label className="block text-slate-300 mb-1">Priority</label>
            <input type="number" value={priority} onChange={(e) => setPriority(Number(e.target.value))} className="w-full rounded-lg bg-slate-950 border border-slate-800 px-2.5 py-1.5 text-white" />
          </div>
          <div>
            <label className="block text-slate-300 mb-1">Max Δ Replicas</label>
            <input type="number" value={maxReplicaDelta} onChange={(e) => setMaxReplicaDelta(Number(e.target.value))} className="w-full rounded-lg bg-slate-950 border border-slate-800 px-2.5 py-1.5 text-white" />
          </div>
          <div>
            <label className="block text-slate-300 mb-1">Min Reviewers</label>
            <input
              type="number"
              disabled={effect === 'auto-git'}
              value={effect === 'auto-git' ? 0 : requiredReviewers}
              onChange={(e) => setRequiredReviewers(Number(e.target.value))}
              className="w-full rounded-lg bg-slate-950 border border-slate-800 px-2.5 py-1.5 text-white disabled:opacity-50"
            />
          </div>
        </div>
        <div className="flex justify-end gap-2 pt-2">
          <button type="button" onClick={onClose} className="rounded-lg px-4 py-2 text-slate-300 hover:bg-slate-800">
            Cancel
          </button>
          <button
            type="submit"
            disabled={submitting || missingClusterForPolicy}
            className="rounded-lg bg-cyan-500 hover:bg-cyan-400 disabled:opacity-50 disabled:cursor-not-allowed text-slate-950 font-semibold px-4 py-2"
          >
            {submitting ? 'Applying...' : 'Apply Policy'}
          </button>
        </div>
      </form>
    </div>
  );
}

function EnableSidecarModal({
  token,
  clusters,
  defaultClusterId,
  onClose,
  onEnabled,
}: {
  token: string;
  clusters: Cluster[];
  defaultClusterId: string;
  onClose: () => void;
  onEnabled: (sb: SidecarBinding) => void;
}) {
  const [clusterId, setClusterId] = useState(defaultClusterId);
  const [namespace, setNamespace] = useState('payments');
  const [workloadKind, setWorkloadKind] = useState<'Deployment' | 'StatefulSet' | 'DaemonSet'>('Deployment');
  const [workloadName, setWorkloadName] = useState('checkout-api');
  const [metricsPort, setMetricsPort] = useState(9090);
  const [logTailLines, setLogTailLines] = useState(200);
  const [err, setErr] = useState('');
  const [submitting, setSubmitting] = useState(false);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (submitting) return;
    setErr('');
    setSubmitting(true);
    try {
      const sb = await apiFetch<SidecarBinding>('/api/v1/sidecars', token, {
        method: 'POST',
        body: JSON.stringify({
          cluster_id: clusterId,
          namespace,
          workload_kind: workloadKind,
          workload_name: workloadName,
          metrics_port: Number(metricsPort),
          log_tail_lines: Number(logTailLines),
        }),
      });
      onEnabled(sb);
    } catch (ex: unknown) {
      setErr(ex instanceof Error ? ex.message : 'Failed to enable sidecar');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="fixed inset-0 bg-black/75 z-50 flex items-center justify-center p-6">
      <form onSubmit={submit} className="bg-slate-900 border border-slate-700 rounded-2xl max-w-md w-full p-6 space-y-4 text-xs">
        <div className="flex items-center justify-between">
          <h3 className="text-base font-semibold text-white flex items-center gap-2">
            <Eye className="w-4 h-4 text-cyan-400" />
            Enable Opt-In Workload Sidecar
          </h3>
          <button type="button" onClick={onClose} className="text-slate-400 hover:text-white">
            ✕
          </button>
        </div>
        {err && <div className="rounded-lg bg-rose-500/10 border border-rose-500/30 p-2.5 text-rose-300">{err}</div>}
        <div>
          <label className="block text-slate-300 mb-1">Cluster</label>
          <select value={clusterId} onChange={(e) => setClusterId(e.target.value)} className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 text-white">
            {clusters.map((c) => (
              <option key={c.id} value={c.id}>
                {c.name} ({c.id})
              </option>
            ))}
          </select>
        </div>
        <div className="grid grid-cols-2 gap-3">
          <div>
            <label className="block text-slate-300 mb-1">Namespace</label>
            <input value={namespace} onChange={(e) => setNamespace(e.target.value)} required className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 text-white font-mono" />
          </div>
          <div>
            <label className="block text-slate-300 mb-1">Workload Kind</label>
            <select value={workloadKind} onChange={(e) => setWorkloadKind(e.target.value as typeof workloadKind)} className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 text-white">
              <option value="Deployment">Deployment</option>
              <option value="StatefulSet">StatefulSet</option>
              <option value="DaemonSet">DaemonSet</option>
            </select>
          </div>
          <div>
            <label className="block text-slate-300 mb-1">Workload Name</label>
            <input value={workloadName} onChange={(e) => setWorkloadName(e.target.value)} required className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 text-white font-mono" />
          </div>
          <div>
            <label className="block text-slate-300 mb-1">Metrics Port</label>
            <input type="number" min={1} max={65535} value={metricsPort} onChange={(e) => setMetricsPort(Number(e.target.value))} className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 text-white font-mono" />
          </div>
        </div>
        <div>
          <label className="block text-slate-300 mb-1">Log Tail Buffer Lines</label>
          <input type="number" min={1} max={5000} value={logTailLines} onChange={(e) => setLogTailLines(Number(e.target.value))} className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 text-white font-mono" />
        </div>
        <div className="rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 text-[11px] text-slate-400">
          Injected container runs non-root with <code>readOnlyRootFilesystem: true</code>, drops <code>ALL</code> Linux capabilities, and receives zero Git or LLM credentials.
        </div>
        <div className="flex justify-end gap-2 pt-2">
          <button type="button" onClick={onClose} className="rounded-lg px-4 py-2 text-slate-300 hover:bg-slate-800">
            Cancel
          </button>
          <button
            type="submit"
            disabled={submitting}
            className="rounded-lg bg-cyan-500 hover:bg-cyan-400 disabled:opacity-50 text-slate-950 font-semibold px-4 py-2"
          >
            {submitting ? 'Enabling...' : 'Enable Sidecar'}
          </button>
        </div>
      </form>
    </div>
  );
}
