import React from 'react';
import {
  Activity,
  BookOpen,
  Boxes,
  Building2,
  ChevronLeft,
  ChevronRight,
  Cpu,
  Database,
  Eye,
  FolderGit2,
  GitPullRequest,
  Globe,
  HardDrive,
  LayoutDashboard,
  Network,
  Puzzle,
  ScrollText,
  Server,
  Shield,
  Sparkles,
} from 'lucide-react';
import { Cluster, HubOverview, NavSection } from '../api';

interface SidebarProps {
  collapsed: boolean;
  onToggleCollapse: () => void;
  nav: NavSection;
  onSelectNav: (next: NavSection) => void;
  clusters: Cluster[];
  selectedClusterId: string;
  onSelectClusterId: (clusterId: string) => void;
  overview: HubOverview | null;
  counts: {
    proposals: number;
    incidents: number;
    policies: number;
    runbooks: number;
    sidecars: number;
    audits: number;
    clusters: number;
    tenants: number;
  };
}

export function Sidebar({
  collapsed,
  onToggleCollapse,
  nav,
  onSelectNav,
  clusters,
  selectedClusterId,
  onSelectClusterId,
  overview,
  counts,
}: SidebarProps) {
  const activeCluster = clusters.find((c) => c.id === selectedClusterId) || null;
  const clusterHealthy = activeCluster
    ? (activeCluster.agent_status?.status || activeCluster.status) === 'healthy'
    : true;

  const explorerItems: { key: NavSection; label: string; icon: React.ReactNode }[] = [
    { key: 'explorer-dashboard', label: 'Cluster Dashboard', icon: <LayoutDashboard className="w-4 h-4" /> },
    { key: 'explorer-nodes', label: 'Nodes', icon: <HardDrive className="w-4 h-4" /> },
    { key: 'explorer-namespaces', label: 'Namespaces', icon: <FolderGit2 className="w-4 h-4" /> },
    { key: 'explorer-workloads', label: 'Workloads & Pods', icon: <Cpu className="w-4 h-4" /> },
    { key: 'explorer-crds', label: 'CRDs', icon: <Database className="w-4 h-4" /> },
    { key: 'explorer-services', label: 'Services & Events', icon: <Network className="w-4 h-4" /> },
  ];

  const gitopsItems: { key: NavSection; label: string; icon: React.ReactNode; badge?: number }[] = [
    { key: 'proposals', label: 'Proposals & PRs', icon: <GitPullRequest className="w-4 h-4" />, badge: counts.proposals },
    { key: 'incidents', label: 'Incidents & LLM RCA', icon: <Sparkles className="w-4 h-4" />, badge: counts.incidents },
    { key: 'policies', label: 'Guardrail Policies', icon: <Shield className="w-4 h-4" />, badge: counts.policies },
    { key: 'runbooks', label: 'Custom Runbooks', icon: <BookOpen className="w-4 h-4" />, badge: counts.runbooks },
    { key: 'sidecars', label: 'Opt-In Sidecars', icon: <Eye className="w-4 h-4" />, badge: counts.sidecars },
    { key: 'audit', label: 'Audit Trail', icon: <ScrollText className="w-4 h-4" />, badge: counts.audits },
  ];

  const fleetItems: { key: NavSection; label: string; icon: React.ReactNode; badge?: number }[] = [
    { key: 'fleet-clusters', label: 'Cluster Management', icon: <Server className="w-4 h-4" />, badge: counts.clusters },
    { key: 'tenants', label: 'Tenants & Hub-of-Hubs', icon: <Building2 className="w-4 h-4" />, badge: counts.tenants },
    { key: 'providers', label: 'Providers & Ecosystem', icon: <Puzzle className="w-4 h-4" /> },
  ];

  const renderItem = (item: { key: NavSection; label: string; icon: React.ReactNode; badge?: number }) => {
    const isActive = nav === item.key;
    return (
      <button
        key={item.key}
        type="button"
        title={collapsed ? item.label : undefined}
        onClick={() => onSelectNav(item.key)}
        className={`w-full flex items-center justify-between gap-2.5 px-2.5 py-2 rounded-lg text-xs font-medium transition ${
          isActive
            ? 'bg-sky-500/15 text-sky-300 border border-sky-500/30 shadow-sm'
            : 'text-slate-400 hover:text-slate-100 hover:bg-[#162032] border border-transparent'
        }`}
      >
        <span className="flex items-center gap-2.5 min-w-0">
          <span className={isActive ? 'text-sky-400 shrink-0' : 'text-slate-400 shrink-0'}>{item.icon}</span>
          {!collapsed && <span className="truncate">{item.label}</span>}
        </span>
        {!collapsed && typeof item.badge === 'number' && (
          <span
            className={`px-1.5 py-0.5 rounded text-[10px] tabular-nums font-mono ${
              isActive ? 'bg-sky-500/20 text-sky-200' : 'bg-[#0b111e] text-slate-400 border border-[#1f2d42]'
            }`}
          >
            {item.badge}
          </span>
        )}
      </button>
    );
  };

  return (
    <>
      {!collapsed && (
        <div
          aria-hidden="true"
          onClick={onToggleCollapse}
          className="fixed inset-0 bg-black/60 z-20 md:hidden"
        />
      )}
      <aside
        className={`${
          collapsed
            ? 'w-[60px] md:w-[68px]'
            : 'fixed inset-y-0 left-0 z-30 w-[260px] shadow-2xl md:static md:shadow-none md:z-auto'
        } shrink-0 bg-[#111927] border-r border-[#1f2d42] flex flex-col transition-all duration-200 select-none`}
      >
      {/* Brand Header */}
      <div className="h-14 px-3.5 border-b border-[#1f2d42] flex items-center justify-between gap-2">
        <div className="flex items-center gap-2.5 min-w-0">
          <div className="w-8 h-8 rounded-lg bg-sky-500/15 border border-sky-500/40 flex items-center justify-center shrink-0">
            <Boxes className="w-4 h-4 text-sky-400" />
          </div>
          {!collapsed && (
            <div className="min-w-0">
              <div className="flex items-center gap-1.5">
                <span className="text-sm font-semibold tracking-tight text-white">OpenCube</span>
                <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-sky-500/15 text-sky-300 border border-sky-500/30">
                  {overview?.version || 'v0.4.0'}
                </span>
              </div>
              <div className="text-[10px] text-slate-400 uppercase tracking-wider truncate">
                {overview?.hub_mode || 'multi'}-hub · Rancher Explorer
              </div>
            </div>
          )}
        </div>
        <button
          type="button"
          onClick={onToggleCollapse}
          title={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
          className="p-1 rounded-md text-slate-400 hover:text-white hover:bg-[#162032]"
        >
          {collapsed ? <ChevronRight className="w-4 h-4" /> : <ChevronLeft className="w-4 h-4" />}
        </button>
      </div>

      {/* Cluster Context Switcher */}
      <div className="p-3 border-b border-[#1f2d42]">
        {collapsed ? (
          <button
            type="button"
            onClick={onToggleCollapse}
            title={activeCluster ? `Active Cluster: ${activeCluster.name}` : 'All Fleet Clusters'}
            className="w-full h-9 rounded-lg bg-[#162032] border border-[#1f2d42] flex items-center justify-center text-sky-400"
          >
            {activeCluster ? <Activity className="w-4 h-4" /> : <Globe className="w-4 h-4" />}
          </button>
        ) : (
          <div className="rounded-xl bg-[#162032] border border-[#1f2d42] p-2.5 space-y-2">
            <div className="flex items-center justify-between text-[10px] uppercase tracking-wider font-semibold text-slate-400">
              <span className="flex items-center gap-1.5">
                <span
                  className={`w-2 h-2 rounded-full ${
                    activeCluster ? (clusterHealthy ? 'bg-emerald-400' : 'bg-amber-400') : 'bg-sky-400'
                  }`}
                />
                Cluster Context
              </span>
              {activeCluster && (
                <span className="px-1.5 py-0.5 rounded bg-[#0b111e] border border-[#1f2d42] text-sky-300 font-mono">
                  {activeCluster.distribution}
                </span>
              )}
            </div>
            <select
              aria-label="Cluster Context Switcher"
              value={selectedClusterId}
              onChange={(e) => onSelectClusterId(e.target.value)}
              className="w-full rounded-lg bg-[#0b111e] border border-[#1f2d42] hover:border-[#2b3e5b] px-2.5 py-1.5 text-xs font-medium text-white focus:outline-none focus:border-sky-500"
            >
              <option value="">All Fleet Clusters ({clusters.length})</option>
              {clusters.map((c) => (
                <option key={c.id} value={c.id}>
                  {c.name} ({c.distribution.toUpperCase()})
                </option>
              ))}
            </select>
          </div>
        )}
      </div>

      {/* Grouped Navigation */}
      <nav className="flex-1 overflow-y-auto px-2.5 py-3 space-y-5">
        <div className="space-y-1">
          {!collapsed && (
            <div className="px-2 pb-1 text-[10px] font-semibold uppercase tracking-widest text-slate-500">
              Cluster Explorer
            </div>
          )}
          {explorerItems.map(renderItem)}
        </div>

        <div className="space-y-1">
          {!collapsed && (
            <div className="px-2 pb-1 text-[10px] font-semibold uppercase tracking-widest text-slate-500">
              Agentic GitOps &amp; Guardrails
            </div>
          )}
          {gitopsItems.map(renderItem)}
        </div>

        <div className="space-y-1">
          {!collapsed && (
            <div className="px-2 pb-1 text-[10px] font-semibold uppercase tracking-widest text-slate-500">
              Fleet &amp; Platform (V3)
            </div>
          )}
          {fleetItems.map(renderItem)}
        </div>
      </nav>

      {/* Bottom Guardrail Posture Footer */}
      {!collapsed && (
        <div className="p-3 border-t border-[#1f2d42] text-[11px] text-slate-400 bg-[#0e1522]">
          <div className="flex items-center justify-between">
            <span className="text-slate-300 font-medium">GitOps-Only Mutations</span>
            <span className="text-emerald-400 font-mono text-[10px]">ENFORCED</span>
          </div>
          <div className="text-[10px] text-slate-500 mt-0.5">Argo CD reconciled · Zero cluster LLM/Git keys</div>
        </div>
      )}
      </aside>
    </>
  );
}
