import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Boxes, KeyRound, ShieldCheck, X } from 'lucide-react';
import {
  ApiError,
  AuditEvent,
  Cluster,
  GuardrailPolicy,
  HubOverview,
  Incident,
  NavSection,
  OIDCAuthConfig,
  Principal,
  Proposal,
  ProviderCatalog,
  Runbook,
  SidecarBinding,
  Tenant,
  TunnelStatus,
  apiFetch,
  streamSSE,
} from './api';
import { YamlModal } from './components/Badge';
import { ClusterExplorerViews } from './components/ExplorerViews';
import { FleetViews } from './components/FleetViews';
import { GitOpsViews } from './components/GitOpsViews';
import { KubeconfigModal } from './components/KubeconfigModal';
import {
  ApplyRunbookModal,
  CreatePolicyModal,
  CreateTenantModal,
  CrossClusterCanaryModal,
  EmitSignalModal,
  EnableSidecarModal,
  ImportClusterModal,
  ProvisionCAPIModal,
  SyncRancherModal,
} from './components/Modals';
import { PodDrawer, PodDrawerTarget } from './components/PodDrawer';
import { Sidebar } from './components/Sidebar';
import { TopBar } from './components/TopBar';

const TOKEN_KEY = 'opencube_v1_token';

// Deduplicate single-use #oidc_handoff exchanges across React <StrictMode> double-mounts.
let activeHandoffPromise: Promise<{ token: string; principal?: Principal }> | null = null;
function consumeOIDCHandoffFromHash(): Promise<{ token: string; principal?: Principal }> | null {
  if (activeHandoffPromise) return activeHandoffPromise;
  if (typeof window === 'undefined' || !window.location.hash.includes('oidc_handoff=')) {
    return null;
  }
  const hashParams = new URLSearchParams(window.location.hash.replace(/^#/, ''));
  const code = hashParams.get('oidc_handoff');
  window.history.replaceState(null, '', window.location.pathname + window.location.search);
  if (!code) return null;
  const p = apiFetch<{ token: string; principal?: Principal }>('/api/v1/auth/oidc/exchange', '', {
    method: 'POST',
    body: JSON.stringify({ handoff_code: code }),
  });
  activeHandoffPromise = p;
  return p;
}

const EXPLORER_SECTIONS: ReadonlySet<NavSection> = new Set<NavSection>([
  'explorer-dashboard',
  'explorer-nodes',
  'explorer-namespaces',
  'explorer-workloads',
  'explorer-crds',
  'explorer-services',
]);

export default function App() {
  const [token, setToken] = useState<string>(() => localStorage.getItem(TOKEN_KEY) || '');
  const [principal, setPrincipal] = useState<Principal | null>(null);
  const [oidcConfig, setOidcConfig] = useState<OIDCAuthConfig | null>(null);
  const [authError, setAuthError] = useState<string>('');
  const [loginBusy, setLoginBusy] = useState(false);
  const [loginEmail, setLoginEmail] = useState('sre@opencube.io');
  const [loginName, setLoginName] = useState('Platform SRE');
  const [loginRole, setLoginRole] = useState<'admin' | 'operator' | 'viewer'>('admin');
  const [loginTenantId, setLoginTenantId] = useState('default');
  const [byoToken, setByoToken] = useState('');

  const [sidebarCollapsed, setSidebarCollapsed] = useState<boolean>(
    () => typeof window !== 'undefined' && window.innerWidth < 768
  );
  const [nav, setNav] = useState<NavSection>('fleet-clusters');
  const [selectedClusterId, setSelectedClusterId] = useState<string>('');

  const [overview, setOverview] = useState<HubOverview | null>(null);
  const [clusters, setClusters] = useState<Cluster[]>([]);
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [proposals, setProposals] = useState<Proposal[]>([]);
  const [policies, setPolicies] = useState<GuardrailPolicy[]>([]);
  const [runbooks, setRunbooks] = useState<Runbook[]>([]);
  const [sidecars, setSidecars] = useState<SidecarBinding[]>([]);
  const [audits, setAudits] = useState<AuditEvent[]>([]);
  const [tenants, setTenants] = useState<Tenant[]>([]);
  const [providerCatalog, setProviderCatalog] = useState<ProviderCatalog | null>(null);
  const [activeTunnelStatus, setActiveTunnelStatus] = useState<TunnelStatus | null>(null);

  const [activeProposalId, setActiveProposalId] = useState<string>('');
  const [banner, setBanner] = useState<{ kind: 'ok' | 'err'; text: string } | null>(null);
  const [refreshing, setRefreshing] = useState(false);
  const [refreshTick, setRefreshTick] = useState(0);
  const [busyProposalId, setBusyProposalId] = useState<string>('');
  const [busyIncidentId, setBusyIncidentId] = useState<string>('');
  const [busyPolicyId, setBusyPolicyId] = useState<string>('');
  const [busyRunbookId, setBusyRunbookId] = useState<string>('');
  const [busySidecarId, setBusySidecarId] = useState<string>('');
  const [busyClusterId, setBusyClusterId] = useState<string>('');
  const [busyTenantId, setBusyTenantId] = useState<string>('');

  const loadCtrlRef = useRef<AbortController | null>(null);
  const manifestReqSeqRef = useRef<number>(0);
  const podDrawerNonceRef = useRef<number>(0);

  // Modals & Docked Drawer State
  const [showImport, setShowImport] = useState(false);
  const [showProvisionCAPI, setShowProvisionCAPI] = useState(false);
  const [showSyncRancher, setShowSyncRancher] = useState(false);
  const [showSignalModal, setShowSignalModal] = useState(false);
  const [showPolicyModal, setShowPolicyModal] = useState(false);
  const [showRunbookModal, setShowRunbookModal] = useState(false);
  const [showCrossClusterModal, setShowCrossClusterModal] = useState(false);
  const [showCreateTenantModal, setShowCreateTenantModal] = useState(false);
  const [sidecarModalPreset, setSidecarModalPreset] = useState<{
    clusterId: string;
    namespace: string;
    workloadName: string;
  } | null>(null);
  const [kubeconfigClusterId, setKubeconfigClusterId] = useState<string>('');
  const [yamlModal, setYamlModal] = useState<{ title: string; yaml: string; filename?: string } | null>(null);
  const [podDrawerTarget, setPodDrawerTarget] = useState<PodDrawerTarget | null>(null);
  const [podDrawerLayout, setPodDrawerLayout] = useState<{ minimized: boolean; maximized: boolean }>({
    minimized: false,
    maximized: false,
  });

  const isAdmin = principal?.role === 'admin';
  const canMutate = principal?.role === 'admin' || principal?.role === 'operator';

  // Fetch OIDC PKCE provider discovery & process one-time #oidc_handoff fragment on unauthenticated load
  useEffect(() => {
    if (token) return;
    let cancelled = false;
    void apiFetch<OIDCAuthConfig>('/api/v1/auth/oidc/config', '')
      .then((cfg) => {
        if (!cancelled) setOidcConfig(cfg);
      })
      .catch(() => {
        // non-fatal
      });

    const handoffPromise = consumeOIDCHandoffFromHash();
    if (handoffPromise) {
      setLoginBusy(true);
      setAuthError('');
      void handoffPromise
        .then((res) => {
          if (cancelled) return;
          activeHandoffPromise = null;
          localStorage.setItem(TOKEN_KEY, res.token);
          setToken(res.token);
          if (res.principal) setPrincipal(res.principal);
        })
        .catch((err: unknown) => {
          if (!cancelled) {
            activeHandoffPromise = null;
            setAuthError(err instanceof Error ? err.message : 'OIDC SSO handoff exchange failed');
          }
        })
        .finally(() => {
          if (!cancelled) setLoginBusy(false);
        });
    }
    return () => {
      cancelled = true;
    };
  }, [token]);

  useEffect(() => {
    if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return;
    const mq = window.matchMedia('(max-width: 767px)');
    const onChange = (e: MediaQueryListEvent) => {
      if (e.matches) setSidebarCollapsed(true);
    };
    mq.addEventListener('change', onChange);
    return () => mq.removeEventListener('change', onChange);
  }, []);

  const handleLogout = useCallback(() => {
    loadCtrlRef.current?.abort();
    manifestReqSeqRef.current += 1;
    localStorage.removeItem(TOKEN_KEY);
    setToken('');
    setPrincipal(null);
    setActiveTunnelStatus(null);
    setPodDrawerTarget(null);
    setKubeconfigClusterId('');
    setYamlModal(null);
  }, []);

  const loadAll = useCallback(async () => {
    if (!token) return;
    loadCtrlRef.current?.abort();
    const ctrl = new AbortController();
    loadCtrlRef.current = ctrl;

    setRefreshing(true);
    try {
      const qs = selectedClusterId ? `?cluster_id=${encodeURIComponent(selectedClusterId)}` : '';
      const init = { signal: ctrl.signal };
      const [me, ov, cls, incs, props, pols, rbs, scs, auds, tens, provs] = await Promise.all([
        apiFetch<Principal>('/api/v1/auth/me', token, init),
        apiFetch<HubOverview>('/api/v1/overview', token, init),
        apiFetch<Cluster[]>('/api/v1/clusters', token, init),
        apiFetch<Incident[]>(`/api/v1/incidents${qs}`, token, init),
        apiFetch<Proposal[]>(`/api/v1/proposals${qs}`, token, init),
        apiFetch<GuardrailPolicy[]>(`/api/v1/policies${qs}`, token, init),
        apiFetch<Runbook[]>(`/api/v1/runbooks${qs}`, token, init).catch(() => [] as Runbook[]),
        apiFetch<SidecarBinding[]>(`/api/v1/sidecars${qs}`, token, init),
        apiFetch<AuditEvent[]>(`/api/v1/audit-events${qs}`, token, init),
        apiFetch<Tenant[]>('/api/v1/tenants', token, init),
        apiFetch<ProviderCatalog>('/api/v1/providers', token, init),
      ]);
      if (ctrl.signal.aborted || loadCtrlRef.current !== ctrl) return;
      setPrincipal(me);
      setOverview(ov);
      setClusters(cls);
      setIncidents(incs);
      setProposals(props);
      setPolicies(pols);
      setRunbooks(rbs);
      setSidecars(scs);
      setAudits(auds);
      setTenants(tens);
      setProviderCatalog(provs);
      setRefreshTick((t) => t + 1);
      setActiveProposalId((prev) => {
        if (props.length === 0) return '';
        return props.some((p) => p.id === prev) ? prev : props[0].id;
      });
    } catch (err: unknown) {
      if (err instanceof DOMException && err.name === 'AbortError') return;
      if (ctrl.signal.aborted || loadCtrlRef.current !== ctrl) return;
      if (err instanceof ApiError && err.status === 401) {
        handleLogout();
      } else {
        setBanner({ kind: 'err', text: err instanceof Error ? err.message : 'Failed to connect to OpenCube Hub' });
      }
    } finally {
      if (!ctrl.signal.aborted && loadCtrlRef.current === ctrl) {
        setRefreshing(false);
      }
    }
  }, [token, selectedClusterId, handleLogout]);

  useEffect(() => {
    void loadAll();
    return () => {
      loadCtrlRef.current?.abort();
    };
  }, [loadAll]);

  // Fetch active cluster live tunnel status for TopBar indicator
  useEffect(() => {
    if (!token || !selectedClusterId) {
      setActiveTunnelStatus(null);
      return;
    }
    const ctrl = new AbortController();
    void apiFetch<TunnelStatus>(
      `/api/v1/clusters/${encodeURIComponent(selectedClusterId)}/tunnel/status`,
      token,
      { signal: ctrl.signal }
    )
      .then((st) => {
        if (!ctrl.signal.aborted) setActiveTunnelStatus(st);
      })
      .catch(() => {
        if (!ctrl.signal.aborted) setActiveTunnelStatus(null);
      });
    return () => ctrl.abort();
  }, [token, selectedClusterId, refreshTick]);

  // Subscribe to tenant-scoped control-plane SSE events (Bearer header only) for live UI updates
  useEffect(() => {
    if (!token) return;
    const ctrl = new AbortController();
    let timer: ReturnType<typeof setTimeout> | null = null;
    const scheduleRefresh = () => {
      if (timer) return;
      timer = setTimeout(() => {
        timer = null;
        void loadAll();
      }, 600);
    };
    const qs = selectedClusterId ? `?cluster_id=${encodeURIComponent(selectedClusterId)}` : '';
    void streamSSE(
      `/api/v1/stream/events${qs}`,
      token,
      {
        onEvent: (eventType) => {
          if (
            eventType === 'proposal.updated' ||
            eventType === 'incident.updated' ||
            eventType === 'tunnel.connected' ||
            eventType === 'tunnel.disconnected'
          ) {
            scheduleRefresh();
          }
        },
      },
      ctrl.signal
    ).catch(() => {
      // ignore transient disconnects; manual refresh remains available
    });
    return () => {
      ctrl.abort();
      if (timer) clearTimeout(timer);
    };
  }, [token, selectedClusterId, loadAll]);

  const handleSelectNav = (next: NavSection) => {
    if (EXPLORER_SECTIONS.has(next) && !selectedClusterId && clusters.length > 0) {
      setSelectedClusterId(clusters[0].id);
    }
    setNav(next);
  };

  const handleExploreCluster = (clusterId: string) => {
    setSelectedClusterId(clusterId);
    setNav('explorer-dashboard');
  };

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
        body: JSON.stringify({
          email: loginEmail,
          name: loginName,
          role: loginRole,
          tenant_id: loginTenantId.trim() || 'default',
        }),
      });
      localStorage.setItem(TOKEN_KEY, res.token);
      setToken(res.token);
    } catch (err: unknown) {
      setAuthError(err instanceof Error ? err.message : 'Login failed');
    } finally {
      setLoginBusy(false);
    }
  };

  const clusterNameMap = useMemo(() => {
    const m: Record<string, string> = {};
    clusters.forEach((c) => {
      m[c.id] = c.name;
    });
    return m;
  }, [clusters]);

  const activeCluster = useMemo(
    () => clusters.find((c) => c.id === selectedClusterId) || null,
    [clusters, selectedClusterId]
  );

  const handleProposalDecision = async (proposalId: string, action: 'approve' | 'reject') => {
    if (busyProposalId) return;
    setBusyProposalId(proposalId);
    try {
      const updated = await apiFetch<Proposal>(`/api/v1/proposals/${encodeURIComponent(proposalId)}/${action}`, token, {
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
        text = `Approved ${updated.id} (${count}/${required} approvals): PR merged via Git Bridge & Synced via Argo CD`;
      } else {
        text = `Approved ${updated.id} (${count}/${required} approvals): PR merged (${updated.status})`;
      }
      setBanner({ kind: 'ok', text });
      await loadAll();
    } catch (err: unknown) {
      if (err instanceof ApiError && err.status === 401) {
        handleLogout();
        return;
      }
      setBanner({ kind: 'err', text: err instanceof Error ? err.message : 'Proposal action failed' });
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
        text: `RCA completed for ${updated.id} (${updated.rca?.provider || 'hybrid'} · ${confPct}% confidence): ${updated.rca?.recommended_action || 'analyzed'}`,
      });
      await loadAll();
    } catch (err: unknown) {
      if (err instanceof ApiError && err.status === 401) {
        handleLogout();
        return;
      }
      setBanner({ kind: 'err', text: err instanceof Error ? err.message : 'RCA investigation failed' });
    } finally {
      setBusyIncidentId('');
    }
  };

  const handleDeletePolicy = async (policyId: string) => {
    if (busyPolicyId) return;
    const targetName = policies.find((p) => p.id === policyId)?.name || policyId;
    if (!window.confirm(`Delete GuardrailPolicy "${targetName}"?`)) return;
    setBusyPolicyId(policyId);
    try {
      await apiFetch(`/api/v1/policies/${encodeURIComponent(policyId)}`, token, { method: 'DELETE' });
      setBanner({ kind: 'ok', text: `Deleted GuardrailPolicy ${targetName}` });
      await loadAll();
    } catch (err: unknown) {
      if (err instanceof ApiError && err.status === 401) {
        handleLogout();
        return;
      }
      setBanner({ kind: 'err', text: err instanceof Error ? err.message : 'Failed to delete policy' });
    } finally {
      setBusyPolicyId('');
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
      if (err instanceof ApiError && err.status === 401) {
        handleLogout();
        return;
      }
      setBanner({ kind: 'err', text: err instanceof Error ? err.message : 'Failed to disable sidecar' });
    } finally {
      setBusySidecarId('');
    }
  };

  const openSidecarManifest = async (sidecarId: string) => {
    const seq = ++manifestReqSeqRef.current;
    try {
      const res = await apiFetch<{ sidecar: SidecarBinding; manifest: string }>(
        `/api/v1/sidecars/${encodeURIComponent(sidecarId)}/manifest`,
        token
      );
      if (manifestReqSeqRef.current !== seq) return;
      setYamlModal({
        title: `SidecarInject CRD (${res.sidecar.namespace}/${res.sidecar.workload_name})`,
        yaml: res.manifest,
        filename: `${res.sidecar.workload_name}-sidecarinject.yaml`,
      });
    } catch (err: unknown) {
      if (manifestReqSeqRef.current !== seq) return;
      if (err instanceof ApiError && err.status === 401) {
        handleLogout();
        return;
      }
      setBanner({ kind: 'err', text: err instanceof Error ? err.message : 'Failed to render SidecarInject YAML' });
    }
  };

  const openClusterManifest = async (clusterId: string, kind: 'agent' | 'argo' | 'capi') => {
    const seq = ++manifestReqSeqRef.current;
    try {
      const endpoint =
        kind === 'agent'
          ? `/api/v1/clusters/${encodeURIComponent(clusterId)}/agent-manifest`
          : kind === 'argo'
          ? `/api/v1/clusters/${encodeURIComponent(clusterId)}/argo-manifest`
          : `/api/v1/clusters/${encodeURIComponent(clusterId)}/capi-manifest`;
      const res = await apiFetch<{ manifest: string }>(endpoint, token);
      if (manifestReqSeqRef.current !== seq) return;
      const clsName = clusterNameMap[clusterId] || clusterId;
      setYamlModal({
        title:
          kind === 'agent'
            ? `Least-Privilege Cluster Agent Manifest (${clsName})`
            : kind === 'argo'
            ? `Argo CD AppProject & Application Manifest (${clsName})`
            : `CAPI Hardened RKE2 ClusterClass & MachineDeployment (${clsName})`,
        yaml: res.manifest,
        filename: `${clsName}-${kind}.yaml`,
      });
    } catch (err: unknown) {
      if (manifestReqSeqRef.current !== seq) return;
      if (err instanceof ApiError && err.status === 401) {
        handleLogout();
        return;
      }
      setBanner({ kind: 'err', text: err instanceof Error ? err.message : 'Failed to render manifest' });
    }
  };

  const handleDeleteCluster = async (clusterId: string) => {
    if (busyClusterId) return;
    const clsLabel = clusterNameMap[clusterId] || clusterId;
    if (!window.confirm(`Remove cluster "${clsLabel}" from OpenCube Hub registry?`)) return;
    setBusyClusterId(clusterId);
    try {
      await apiFetch(`/api/v1/clusters/${encodeURIComponent(clusterId)}`, token, { method: 'DELETE' });
      if (selectedClusterId === clusterId) {
        setSelectedClusterId('');
      }
      setBanner({ kind: 'ok', text: `Removed cluster ${clsLabel} from Hub registry` });
      await loadAll();
    } catch (err: unknown) {
      if (err instanceof ApiError && err.status === 401) {
        handleLogout();
        return;
      }
      setBanner({ kind: 'err', text: err instanceof Error ? err.message : 'Failed to delete cluster' });
    } finally {
      setBusyClusterId('');
    }
  };

  const handleDeleteTenant = async (tenantId: string) => {
    if (busyTenantId) return;
    if (!window.confirm(`Delete tenant "${tenantId}"?`)) return;
    setBusyTenantId(tenantId);
    try {
      await apiFetch(`/api/v1/tenants/${encodeURIComponent(tenantId)}`, token, { method: 'DELETE' });
      setBanner({ kind: 'ok', text: `Deleted tenant "${tenantId}"` });
      await loadAll();
    } catch (err: unknown) {
      if (err instanceof ApiError && err.status === 401) {
        handleLogout();
        return;
      }
      setBanner({ kind: 'err', text: err instanceof Error ? err.message : 'Failed to delete tenant' });
    } finally {
      setBusyTenantId('');
    }
  };

  const handleVerifyProposal = async (proposalId: string) => {
    if (busyProposalId) return;
    setBusyProposalId(proposalId);
    try {
      const updated = await apiFetch<Proposal>(`/api/v1/proposals/${encodeURIComponent(proposalId)}/verify`, token, {
        method: 'POST',
        body: JSON.stringify({}),
      });
      setBanner({ kind: 'ok', text: `Verified soak health for proposal ${updated.id}` });
      await loadAll();
    } catch (err: unknown) {
      if (err instanceof ApiError && err.status === 401) {
        handleLogout();
        return;
      }
      setBanner({ kind: 'err', text: err instanceof Error ? err.message : 'Failed to verify proposal soak' });
    } finally {
      setBusyProposalId('');
    }
  };

  const handleRollbackProposal = async (proposalId: string) => {
    if (busyProposalId) return;
    if (!window.confirm(`Execute Git revert rollback for merged proposal ${proposalId}?`)) return;
    setBusyProposalId(proposalId);
    try {
      const updated = await apiFetch<Proposal>(`/api/v1/proposals/${encodeURIComponent(proposalId)}/rollback`, token, {
        method: 'POST',
        body: JSON.stringify({ reason: 'Operator-initiated Git revert rollback from Console' }),
      });
      setBanner({
        kind: 'ok',
        text: `Rolled back proposal ${updated.id} via revert commit ${(updated.rollback_commit_sha || '').slice(0, 10) || 'pending'}`,
      });
      await loadAll();
    } catch (err: unknown) {
      if (err instanceof ApiError && err.status === 401) {
        handleLogout();
        return;
      }
      setBanner({ kind: 'err', text: err instanceof Error ? err.message : 'Failed to roll back proposal' });
    } finally {
      setBusyProposalId('');
    }
  };

  const handleDeleteRunbook = async (runbookId: string) => {
    if (busyRunbookId) return;
    if (!window.confirm(`Delete custom Runbook "${runbookId}"?`)) return;
    setBusyRunbookId(runbookId);
    try {
      await apiFetch(`/api/v1/runbooks/${encodeURIComponent(runbookId)}`, token, { method: 'DELETE' });
      setBanner({ kind: 'ok', text: `Deleted custom Runbook "${runbookId}"` });
      await loadAll();
    } catch (err: unknown) {
      if (err instanceof ApiError && err.status === 401) {
        handleLogout();
        return;
      }
      setBanner({ kind: 'err', text: err instanceof Error ? err.message : 'Failed to delete Runbook' });
    } finally {
      setBusyRunbookId('');
    }
  };

  const handleOpenPodDrawer = useCallback((target: PodDrawerTarget) => {
    podDrawerNonceRef.current += 1;
    setPodDrawerTarget({ ...target, openNonce: podDrawerNonceRef.current });
  }, []);

  const handlePodDrawerLayoutChange = useCallback((state: { minimized: boolean; maximized: boolean }) => {
    setPodDrawerLayout((prev) =>
      prev.minimized === state.minimized && prev.maximized === state.maximized ? prev : state
    );
  }, []);

  // --- LOGIN SCREEN ---
  if (!token) {
    return (
      <div className="min-h-screen bg-[#0b111e] flex items-center justify-center p-6">
        <div className="w-full max-w-md bg-[#111927] border border-[#1f2d42] rounded-2xl p-8 shadow-2xl space-y-6">
          <div className="flex items-center gap-3.5">
            <div className="w-11 h-11 rounded-xl bg-sky-500/15 border border-sky-500/40 flex items-center justify-center">
              <Boxes className="w-6 h-6 text-sky-400" />
            </div>
            <div>
              <h1 className="text-xl font-semibold tracking-tight text-white">OpenCube Control Plane</h1>
              <p className="text-xs text-slate-400">Rancher Cluster Explorer &amp; Guarded Agentic GitOps</p>
            </div>
          </div>

          {authError && (
            <div className="rounded-lg bg-rose-500/10 border border-rose-500/30 px-3 py-2 text-xs text-rose-300">
              {authError}
            </div>
          )}

          {oidcConfig?.enabled && oidcConfig.providers.length > 0 && (
            <div className="space-y-2 pb-4 border-b border-[#1f2d42]">
              <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                Enterprise SSO (OIDC Authorization Code + PKCE)
              </div>
              {oidcConfig.providers.map((prov) => (
                <a
                  key={prov.name}
                  href={prov.login_path}
                  className="w-full inline-flex items-center justify-center gap-2 rounded-lg bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-500/35 text-emerald-200 font-semibold py-2.5 px-4 text-xs transition"
                >
                  <KeyRound className="w-4 h-4 text-emerald-400" />
                  Sign in with SSO ({prov.name})
                </a>
              ))}
            </div>
          )}

          <form onSubmit={handleDevLogin} className="space-y-4 text-xs">
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="block text-slate-300 font-medium mb-1">Operator Email</label>
                <input
                  type="email"
                  value={loginEmail}
                  onChange={(e) => setLoginEmail(e.target.value)}
                  className="w-full rounded-lg bg-[#0b111e] border border-[#1f2d42] px-3 py-2 text-white focus:outline-none focus:border-sky-500"
                />
              </div>
              <div>
                <label className="block text-slate-300 font-medium mb-1">Display Name</label>
                <input
                  type="text"
                  value={loginName}
                  onChange={(e) => setLoginName(e.target.value)}
                  className="w-full rounded-lg bg-[#0b111e] border border-[#1f2d42] px-3 py-2 text-white focus:outline-none focus:border-sky-500"
                />
              </div>
              <div>
                <label className="block text-slate-300 font-medium mb-1">RBAC Role</label>
                <select
                  value={loginRole}
                  onChange={(e) => setLoginRole(e.target.value as typeof loginRole)}
                  className="w-full rounded-lg bg-[#0b111e] border border-[#1f2d42] px-3 py-2 text-white focus:outline-none focus:border-sky-500"
                >
                  <option value="admin">admin (Platform SRE)</option>
                  <option value="operator">operator (Tenant Write)</option>
                  <option value="viewer">viewer (Read-Only)</option>
                </select>
              </div>
              <div>
                <label className="block text-slate-300 font-medium mb-1">Tenant Scope</label>
                <input
                  type="text"
                  value={loginTenantId}
                  onChange={(e) => setLoginTenantId(e.target.value)}
                  className="w-full rounded-lg bg-[#0b111e] border border-[#1f2d42] px-3 py-2 font-mono text-white focus:outline-none focus:border-sky-500"
                />
              </div>
            </div>

            <div className="pt-3 border-t border-[#1f2d42]">
              <label className="block text-slate-400 font-medium mb-1">
                Or paste Corporate BYO OIDC Bearer JWT (Okta / Entra / Keycloak)
              </label>
              <input
                type="password"
                placeholder="eyJhbGciOiJSUzI1NiIs..."
                value={byoToken}
                onChange={(e) => setByoToken(e.target.value)}
                className="w-full rounded-lg bg-[#0b111e] border border-[#1f2d42] px-3 py-2 font-mono text-slate-200 focus:outline-none focus:border-sky-500"
              />
            </div>

            <button
              type="submit"
              disabled={loginBusy}
              className="w-full rounded-lg bg-sky-500 hover:bg-sky-400 disabled:opacity-50 text-slate-950 font-semibold py-2.5 text-sm transition"
            >
              {loginBusy ? 'Signing in...' : 'Sign in to OpenCube Hub'}
            </button>
          </form>

          <div className="flex items-center justify-center gap-2 text-[11px] text-slate-500">
            <ShieldCheck className="w-3.5 h-3.5 text-emerald-400" />
            <span>OIDC PKCE + SPIFFE workload identity · Immutable SQLite/Postgres audit chain</span>
          </div>
        </div>
      </div>
    );
  }

  // --- TWO-COLUMN RANCHER APP SHELL ---
  return (
    <div className="min-h-screen bg-[#0b111e] text-slate-100 flex">
      <Sidebar
        collapsed={sidebarCollapsed}
        onToggleCollapse={() => setSidebarCollapsed((c) => !c)}
        nav={nav}
        onSelectNav={handleSelectNav}
        clusters={clusters}
        selectedClusterId={selectedClusterId}
        onSelectClusterId={(cid) => setSelectedClusterId(cid)}
        overview={overview}
        counts={{
          proposals: proposals.length,
          incidents: incidents.length,
          policies: policies.length,
          runbooks: runbooks.length,
          sidecars: sidecars.length,
          audits: audits.length,
          clusters: clusters.length,
          tenants: tenants.length,
        }}
      />

      <div className="flex-1 flex flex-col min-w-0">
        <TopBar
          nav={nav}
          activeCluster={activeCluster}
          tunnelStatus={activeTunnelStatus}
          principal={principal}
          canMutate={canMutate}
          hasClusters={clusters.length > 0}
          refreshing={refreshing}
          onRefresh={() => void loadAll()}
          onExportKubeconfig={(cid) => setKubeconfigClusterId(cid)}
          onOpenSignalModal={() => setShowSignalModal(true)}
          onLogout={handleLogout}
        />

        <main
          className={`flex-1 p-6 space-y-5 max-w-[1600px] w-full mx-auto ${
            podDrawerTarget
              ? podDrawerLayout.minimized
                ? 'pb-20'
                : podDrawerLayout.maximized
                ? 'pb-[82vh]'
                : 'pb-[420px]'
              : ''
          }`}
        >
          {banner && (
            <div
              className={`rounded-xl border px-4 py-3 text-xs flex items-center justify-between gap-3 ${
                banner.kind === 'ok'
                  ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-200'
                  : 'bg-rose-500/10 border-rose-500/30 text-rose-200'
              }`}
            >
              <span>{banner.text}</span>
              <button type="button" onClick={() => setBanner(null)} className="text-slate-400 hover:text-white">
                <X className="w-4 h-4" />
              </button>
            </div>
          )}

          {/* SECTION 1: CLUSTER EXPLORER */}
          {(nav === 'explorer-dashboard' ||
            nav === 'explorer-nodes' ||
            nav === 'explorer-namespaces' ||
            nav === 'explorer-workloads' ||
            nav === 'explorer-crds' ||
            nav === 'explorer-services') && (
            <ClusterExplorerViews
              nav={nav}
              cluster={activeCluster}
              clusters={clusters}
              token={token}
              canMutate={canMutate}
              refreshTick={refreshTick}
              onSelectCluster={(cid) => setSelectedClusterId(cid)}
              onOpenImport={() => setShowImport(true)}
              onOpenProvisionCAPI={() => setShowProvisionCAPI(true)}
              onExportKubeconfig={(cid) => setKubeconfigClusterId(cid)}
              onOpenClusterManifest={(cid, kind) => void openClusterManifest(cid, kind)}
              onOpenYamlModal={(title, yaml, filename) => setYamlModal({ title, yaml, filename })}
              onOpenPodDrawer={handleOpenPodDrawer}
              onOpenSidecarYaml={(scId) => void openSidecarManifest(scId)}
              onPromptEnableSidecar={(clusterId, namespace, workloadName) =>
                setSidecarModalPreset({ clusterId, namespace, workloadName })
              }
              onUnauthorized={handleLogout}
            />
          )}

          {/* SECTION 2: AGENTIC GITOPS & GUARDRAILS */}
          {(nav === 'proposals' ||
            nav === 'incidents' ||
            nav === 'policies' ||
            nav === 'runbooks' ||
            nav === 'sidecars' ||
            nav === 'audit') && (
            <GitOpsViews
              nav={nav}
              principal={principal}
              isAdmin={isAdmin}
              canMutate={canMutate}
              hasClusters={clusters.length > 0}
              clusterNameMap={clusterNameMap}
              proposals={proposals}
              activeProposalId={activeProposalId}
              onSelectProposalId={setActiveProposalId}
              busyProposalId={busyProposalId}
              onProposalDecision={(id, act) => void handleProposalDecision(id, act)}
              onVerifyProposal={(id) => void handleVerifyProposal(id)}
              onRollbackProposal={(id) => void handleRollbackProposal(id)}
              onOpenCrossClusterModal={() => setShowCrossClusterModal(true)}
              incidents={incidents}
              busyIncidentId={busyIncidentId}
              onRunIncidentRCA={(incId) => void handleRunIncidentRCA(incId)}
              policies={policies}
              busyPolicyId={busyPolicyId}
              onOpenPolicyModal={() => setShowPolicyModal(true)}
              onDeletePolicy={(polId) => void handleDeletePolicy(polId)}
              runbooks={runbooks}
              busyRunbookId={busyRunbookId}
              onOpenRunbookModal={() => setShowRunbookModal(true)}
              onDeleteRunbook={(rbId) => void handleDeleteRunbook(rbId)}
              sidecars={sidecars}
              busySidecarId={busySidecarId}
              onOpenSidecarModal={() =>
                setSidecarModalPreset({
                  clusterId: selectedClusterId || clusters[0]?.id || '',
                  namespace: 'payments',
                  workloadName: 'checkout-api',
                })
              }
              onOpenSidecarYaml={(scId) => void openSidecarManifest(scId)}
              onDisableSidecar={(scId) => void handleDisableSidecar(scId)}
              audits={audits}
            />
          )}

          {/* SECTION 3: FLEET & PLATFORM (V3) */}
          {(nav === 'fleet-clusters' || nav === 'tenants' || nav === 'providers') && (
            <FleetViews
              nav={nav}
              isAdmin={isAdmin}
              canMutate={canMutate}
              clusters={clusters}
              tenants={tenants}
              providerCatalog={providerCatalog}
              onExploreCluster={handleExploreCluster}
              onExportKubeconfig={(cid) => setKubeconfigClusterId(cid)}
              onOpenClusterManifest={(cid, kind) => void openClusterManifest(cid, kind)}
              busyClusterId={busyClusterId}
              onDeleteCluster={(cid) => void handleDeleteCluster(cid)}
              onOpenImport={() => setShowImport(true)}
              onOpenProvisionCAPI={() => setShowProvisionCAPI(true)}
              onOpenSyncRancher={() => setShowSyncRancher(true)}
              onOpenCreateTenant={() => setShowCreateTenantModal(true)}
              busyTenantId={busyTenantId}
              onDeleteTenant={(tid) => void handleDeleteTenant(tid)}
            />
          )}
        </main>
      </div>

      {/* DOCKED RANCHER POD LOGS & DIAGNOSTIC SHELL DRAWER */}
      {podDrawerTarget && (
        <PodDrawer
          target={podDrawerTarget}
          token={token}
          canMutate={canMutate}
          sidebarCollapsed={sidebarCollapsed}
          onClose={() => {
            setPodDrawerTarget(null);
            setPodDrawerLayout({ minimized: false, maximized: false });
          }}
          onUnauthorized={handleLogout}
          onExecAudited={() => void loadAll()}
          onLayoutChange={handlePodDrawerLayoutChange}
        />
      )}

      {/* KUBECONFIG EXPORT MODAL */}
      {kubeconfigClusterId && (
        <KubeconfigModal
          clusterId={kubeconfigClusterId}
          token={token}
          onClose={() => setKubeconfigClusterId('')}
          onUnauthorized={handleLogout}
        />
      )}

      {/* DECLARATIVE YAML MODAL */}
      {yamlModal && (
        <YamlModal
          title={yamlModal.title}
          filename={yamlModal.filename}
          yaml={yamlModal.yaml}
          onClose={() => {
            manifestReqSeqRef.current += 1;
            setYamlModal(null);
          }}
        />
      )}

      {/* ACTION MODALS */}
      {showImport && canMutate && (
        <ImportClusterModal
          token={token}
          tenants={tenants}
          onClose={() => setShowImport(false)}
          onUnauthorized={handleLogout}
          onImported={async (created, msg, agentManifest) => {
            setShowImport(false);
            setSelectedClusterId(created.id);
            setBanner({ kind: 'ok', text: msg });
            await loadAll();
            setYamlModal({
              title: `Cluster Imported (${created.name}) — Least-Privilege Agent Manifest`,
              yaml: agentManifest,
              filename: `${created.name}-agent.yaml`,
            });
          }}
        />
      )}

      {showProvisionCAPI && canMutate && (
        <ProvisionCAPIModal
          token={token}
          tenants={tenants}
          onClose={() => setShowProvisionCAPI(false)}
          onUnauthorized={handleLogout}
          onProvisioned={async (created, msg, capiManifest) => {
            setShowProvisionCAPI(false);
            setSelectedClusterId(created.id);
            setBanner({ kind: 'ok', text: msg });
            await loadAll();
            setYamlModal({
              title: `CAPI Provisioned (${created.name}) — Hardened RKE2 ClusterClass & MachineDeployment`,
              yaml: capiManifest,
              filename: `${created.name}-capi.yaml`,
            });
          }}
        />
      )}

      {showSyncRancher && isAdmin && (
        <SyncRancherModal
          token={token}
          tenants={tenants}
          onClose={() => setShowSyncRancher(false)}
          onUnauthorized={handleLogout}
          onSynced={async (msg) => {
            setShowSyncRancher(false);
            setBanner({ kind: 'ok', text: msg });
            await loadAll();
          }}
        />
      )}

      {showSignalModal && canMutate && clusters.length > 0 && (
        <EmitSignalModal
          token={token}
          clusters={clusters}
          defaultClusterId={selectedClusterId || clusters[0].id}
          onClose={() => setShowSignalModal(false)}
          onUnauthorized={handleLogout}
          onEmitted={async (proposal) => {
            setShowSignalModal(false);
            await loadAll();
            if (proposal) {
              setActiveProposalId(proposal.id);
              setNav('proposals');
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
          onUnauthorized={handleLogout}
          onCreated={async (name) => {
            setShowPolicyModal(false);
            setBanner({ kind: 'ok', text: `Applied GuardrailPolicy "${name}"` });
            await loadAll();
          }}
        />
      )}

      {showCrossClusterModal && canMutate && clusters.length > 0 && (
        <CrossClusterCanaryModal
          token={token}
          clusters={clusters}
          onClose={() => setShowCrossClusterModal(false)}
          onUnauthorized={handleLogout}
          onTriggered={async (res) => {
            setShowCrossClusterModal(false);
            await loadAll();
            if (res.proposals?.[0]) {
              setActiveProposalId(res.proposals[0].id);
            }
            setNav('proposals');
            setBanner({
              kind: 'ok',
              text: `Staged coordinated rollout ${res.coordination_id} across ${res.affected_clusters} cluster(s) (Canary: ${
                clusterNameMap[res.canary_cluster_id] || res.canary_cluster_id
              })`,
            });
          }}
        />
      )}

      {sidecarModalPreset && canMutate && clusters.length > 0 && (
        <EnableSidecarModal
          token={token}
          clusters={clusters}
          defaultClusterId={sidecarModalPreset.clusterId || clusters[0].id}
          defaultNamespace={sidecarModalPreset.namespace}
          defaultWorkloadName={sidecarModalPreset.workloadName}
          onClose={() => setSidecarModalPreset(null)}
          onUnauthorized={handleLogout}
          onEnabled={async (sb) => {
            setSidecarModalPreset(null);
            setBanner({
              kind: 'ok',
              text: `Enabled opt-in observer sidecar ${sb.id} for ${sb.namespace}/${sb.workload_name}`,
            });
            await loadAll();
          }}
        />
      )}

      {showCreateTenantModal && isAdmin && (
        <CreateTenantModal
          token={token}
          onClose={() => setShowCreateTenantModal(false)}
          onUnauthorized={handleLogout}
          onCreated={async (ten) => {
            setShowCreateTenantModal(false);
            setBanner({ kind: 'ok', text: `Created tenant "${ten.name}" (${ten.slug})` });
            await loadAll();
          }}
        />
      )}

      {showRunbookModal && canMutate && (
        <ApplyRunbookModal
          token={token}
          isAdmin={isAdmin}
          onClose={() => setShowRunbookModal(false)}
          onUnauthorized={handleLogout}
          onApplied={async (rb) => {
            setShowRunbookModal(false);
            setNav('runbooks');
            setBanner({
              kind: 'ok',
              text: `Applied Runbook "${rb.name}" (${rb.signature_verified ? 'HMAC Signed' : 'Unsigned'})`,
            });
            await loadAll();
          }}
        />
      )}
    </div>
  );
}
