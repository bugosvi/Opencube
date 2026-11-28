import React from 'react';
import { ChevronRight, FileKey2, LogOut, RefreshCw, ShieldCheck, Zap } from 'lucide-react';
import { Cluster, NAV_LABELS, NavSection, Principal, TunnelStatus } from '../api';
import { DataSourceBadge } from './Badge';

interface TopBarProps {
  nav: NavSection;
  activeCluster: Cluster | null;
  tunnelStatus?: TunnelStatus | null;
  principal: Principal | null;
  canMutate: boolean;
  hasClusters: boolean;
  refreshing: boolean;
  onRefresh: () => void;
  onExportKubeconfig: (clusterId: string) => void;
  onOpenSignalModal: () => void;
  onLogout: () => void;
}

export function TopBar({
  nav,
  activeCluster,
  tunnelStatus,
  principal,
  canMutate,
  hasClusters,
  refreshing,
  onRefresh,
  onExportKubeconfig,
  onOpenSignalModal,
  onLogout,
}: TopBarProps) {
  const meta = NAV_LABELS[nav];

  return (
    <header className="h-14 shrink-0 bg-[#111927]/95 backdrop-blur border-b border-[#1f2d42] px-6 flex items-center justify-between gap-4 sticky top-0 z-20">
      {/* Contextual Breadcrumb */}
      <div className="flex items-center gap-2 text-xs min-w-0">
        <span className="font-medium text-slate-400 truncate">
          {activeCluster ? activeCluster.name : 'All Fleet'}
        </span>
        {activeCluster && (
          <span className="hidden sm:inline-block px-1.5 py-0.5 rounded text-[10px] font-mono uppercase bg-[#162032] border border-[#1f2d42] text-sky-300">
            {activeCluster.distribution} · {activeCluster.environment}
          </span>
        )}
        {activeCluster && (
          <span className="hidden lg:inline-flex">
            <DataSourceBadge
              compact
              connected={tunnelStatus?.connected}
              dataSource={tunnelStatus?.data_source}
            />
          </span>
        )}
        <ChevronRight className="w-3.5 h-3.5 text-slate-600 shrink-0" />
        <span className="text-slate-500 hidden md:inline">{meta.group}</span>
        <ChevronRight className="w-3.5 h-3.5 text-slate-600 hidden md:inline shrink-0" />
        <span className="font-semibold text-white truncate">{meta.title}</span>
      </div>

      {/* Quick Actions & Identity */}
      <div className="flex items-center gap-2.5 shrink-0">
        {activeCluster && (
          <button
            type="button"
            onClick={() => onExportKubeconfig(activeCluster.id)}
            className="inline-flex items-center gap-1.5 rounded-lg bg-[#162032] hover:bg-[#1b273d] border border-[#1f2d42] hover:border-sky-500/40 text-sky-300 px-3 py-1.5 text-xs font-medium transition"
          >
            <FileKey2 className="w-3.5 h-3.5 text-sky-400" />
            <span>Export Kubeconfig</span>
          </button>
        )}

        {canMutate && hasClusters && (
          <button
            type="button"
            onClick={onOpenSignalModal}
            className="inline-flex items-center gap-1.5 rounded-lg bg-amber-500/15 hover:bg-amber-500/20 border border-amber-500/30 text-amber-300 px-3 py-1.5 text-xs font-medium transition"
          >
            <Zap className="w-3.5 h-3.5 text-amber-400" />
            <span className="hidden sm:inline">Simulate Signal</span>
          </button>
        )}

        <button
          type="button"
          onClick={onRefresh}
          disabled={refreshing}
          title="Refresh cluster & control-plane state"
          className="p-1.5 rounded-lg bg-[#162032] border border-[#1f2d42] hover:border-[#2b3e5b] disabled:opacity-50 text-slate-300 transition"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${refreshing ? 'animate-spin text-sky-400' : ''}`} />
        </button>

        <div className="h-5 w-px bg-[#1f2d42] mx-0.5" />

        <div className="flex items-center gap-2 text-xs">
          {principal?.tenant_id && (
            <span className="hidden lg:inline-flex items-center gap-1 px-2 py-0.5 rounded bg-sky-500/10 border border-sky-500/25 text-sky-300 font-mono text-[11px]">
              <ShieldCheck className="w-3 h-3" />
              {principal.tenant_id}
            </span>
          )}
          <span className="font-mono text-slate-300 max-w-[160px] truncate">{principal?.actor_id}</span>
          {principal?.role && (
            <span
              className={`text-[10px] uppercase tracking-wider font-semibold px-1.5 py-0.5 rounded border ${
                principal.role === 'admin'
                  ? 'bg-sky-500/15 text-sky-300 border-sky-500/30'
                  : principal.role === 'operator'
                  ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30'
                  : 'bg-slate-800 text-slate-300 border-slate-700'
              }`}
            >
              {principal.role}
            </span>
          )}
          <button
            type="button"
            onClick={onLogout}
            title="Sign out"
            className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-[#162032] transition"
          >
            <LogOut className="w-3.5 h-3.5" />
          </button>
        </div>
      </div>
    </header>
  );
}
