import React, { useEffect, useState } from 'react';
import { Check, Copy, Download, X } from 'lucide-react';
import { Proposal, downloadTextFile } from '../api';

export function ResourceStatusBadge({ status }: { status?: string }) {
  const raw = status || 'Unknown';
  const norm = raw.toLowerCase();
  const isGood =
    norm === 'running' ||
    norm === 'ready' ||
    norm === 'healthy' ||
    norm === 'active' ||
    norm === 'synced' ||
    norm === 'provisioned' ||
    norm === 'enabled';
  const isCrit =
    norm === 'oomkilled' ||
    norm === 'crashloopbackoff' ||
    norm === 'degraded' ||
    norm === 'failed' ||
    norm === 'error' ||
    norm === 'notready' ||
    norm === 'denied';

  const cls = isGood
    ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30'
    : isCrit
    ? 'bg-rose-500/15 text-rose-300 border-rose-500/35'
    : 'bg-amber-500/15 text-amber-300 border-amber-500/30';

  const dotCls = isGood ? 'bg-emerald-400' : isCrit ? 'bg-rose-400' : 'bg-amber-400';

  return (
    <span className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-[11px] font-medium border ${cls}`}>
      <span className={`w-1.5 h-1.5 rounded-full ${dotCls}`} />
      {raw}
    </span>
  );
}

export function ProposalStatusPill({ status }: { status: Proposal['status'] }) {
  const styles: Record<Proposal['status'], string> = {
    proposed: 'bg-amber-500/15 text-amber-300 border-amber-500/30',
    merging: 'bg-sky-500/15 text-sky-300 border-sky-500/30',
    approved: 'bg-sky-500/15 text-sky-200 border-sky-400/30',
    synced: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30',
    denied: 'bg-rose-500/15 text-rose-300 border-rose-500/30',
    rejected: 'bg-slate-700/40 text-slate-300 border-slate-600/60',
    failed: 'bg-rose-500/20 text-rose-200 border-rose-500/40',
    rolled_back: 'bg-purple-500/15 text-purple-300 border-purple-500/35',
  };
  return (
    <span className={`px-2 py-0.5 rounded text-[10px] uppercase tracking-wider font-semibold border ${styles[status] || styles.proposed}`}>
      {status === 'rolled_back' ? 'rolled back' : status}
    </span>
  );
}

export function DataSourceBadge({
  connected,
  dataSource,
  compact = false,
}: {
  connected?: boolean;
  dataSource?: string;
  compact?: boolean;
}) {
  const isLive = connected || dataSource === 'live-tunnel';
  return (
    <span
      title={
        isLive
          ? 'Live outbound reverse tunnel active — querying real spoke Kubernetes API'
          : 'Agent reverse tunnel offline — serving declarative GitOps projection'
      }
      className={`inline-flex items-center gap-1.5 rounded-full font-medium border ${
        compact ? 'px-2 py-0.5 text-[10px]' : 'px-2.5 py-0.5 text-[11px]'
      } ${
        isLive
          ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/35'
          : 'bg-sky-500/10 text-sky-300 border-sky-500/25'
      }`}
    >
      <span
        className={`w-1.5 h-1.5 rounded-full ${
          isLive ? 'bg-emerald-400 animate-pulse' : 'bg-sky-400'
        }`}
      />
      {isLive ? 'Live Tunnel' : 'GitOps Projection'}
    </span>
  );
}

export function SeverityPill({ severity }: { severity: Proposal['severity'] }) {
  const map: Record<Proposal['severity'], string> = {
    critical: 'text-rose-300 bg-rose-500/15 border-rose-500/30',
    high: 'text-orange-300 bg-orange-500/15 border-orange-500/30',
    medium: 'text-amber-300 bg-amber-500/15 border-amber-500/30',
    low: 'text-sky-300 bg-sky-500/15 border-sky-500/30',
    info: 'text-slate-300 bg-slate-700/30 border-slate-600/40',
  };
  return (
    <span className={`px-1.5 py-0.5 rounded text-[10px] uppercase tracking-wider font-semibold border ${map[severity] || map.info}`}>
      {severity}
    </span>
  );
}

export function EffectPill({ effect }: { effect?: string }) {
  const eff = effect || 'propose';
  const cls =
    eff === 'deny'
      ? 'bg-rose-500/15 text-rose-300 border-rose-500/30'
      : eff === 'auto-git' || eff === 'runtime-allowlist'
      ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30'
      : 'bg-sky-500/15 text-sky-300 border-sky-500/30';
  return <span className={`px-2 py-0.5 rounded text-[10px] font-mono font-semibold border ${cls}`}>{eff}</span>;
}

export function CapacityGauge({
  label,
  percent,
  usedLabel,
  totalLabel,
  subtext,
}: {
  label: string;
  percent: number;
  usedLabel: string;
  totalLabel: string;
  subtext?: string;
}) {
  const clamped = Math.max(0, Math.min(100, percent));
  const radius = 36;
  const circumference = 2 * Math.PI * radius;
  const offset = circumference - (clamped / 100) * circumference;

  const strokeColor =
    clamped >= 85 ? '#f43f5e' : clamped >= 70 ? '#f59e0b' : '#0ea5e9';

  return (
    <div className="rounded-xl bg-[#162032] border border-[#1f2d42] p-4 flex items-center gap-4">
      <div className="relative w-20 h-20 shrink-0 flex items-center justify-center">
        <svg className="w-20 h-20 -rotate-90" viewBox="0 0 88 88">
          <circle cx="44" cy="44" r={radius} stroke="#1f2d42" strokeWidth="7" fill="none" />
          <circle
            cx="44"
            cy="44"
            r={radius}
            stroke={strokeColor}
            strokeWidth="7"
            strokeLinecap="round"
            fill="none"
            strokeDasharray={circumference}
            strokeDashoffset={offset}
          />
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-center">
          <span className="text-sm font-semibold text-white tabular-nums">{clamped.toFixed(0)}%</span>
        </div>
      </div>

      <div className="min-w-0 flex-1">
        <div className="text-xs font-medium text-slate-400 uppercase tracking-wider">{label}</div>
        <div className="text-base font-semibold text-white tabular-nums mt-0.5">
          {usedLabel} <span className="text-xs font-normal text-slate-400">/ {totalLabel}</span>
        </div>
        {subtext && <div className="text-[11px] text-slate-400 mt-1 truncate">{subtext}</div>}
      </div>
    </div>
  );
}

export function UtilizationBar({ percent, detail }: { percent: number; detail?: string }) {
  const clamped = Math.max(0, Math.min(100, percent));
  const barColor =
    clamped >= 85 ? 'bg-rose-500' : clamped >= 70 ? 'bg-amber-500' : 'bg-sky-500';
  return (
    <div className="w-36 space-y-1">
      <div className="flex items-center justify-between text-[11px] tabular-nums">
        <span className="font-medium text-slate-200">{clamped.toFixed(1)}%</span>
        {detail && <span className="text-slate-400">{detail}</span>}
      </div>
      <div className="h-1.5 w-full rounded-full bg-[#0b111e] border border-[#1f2d42] overflow-hidden">
        <div className={`h-full rounded-full transition-all ${barColor}`} style={{ width: `${clamped}%` }} />
      </div>
    </div>
  );
}

export function DiffViewer({ diff }: { diff: string }) {
  const lines = (diff || '').split('\n');
  return (
    <div className="rounded-xl bg-[#0b111e] border border-[#1f2d42] overflow-auto max-h-80 font-mono text-xs p-3">
      {lines.map((line, idx) => {
        let cls = 'text-slate-300';
        if (line.startsWith('+') && !line.startsWith('+++')) {
          cls = 'bg-emerald-500/15 text-emerald-300';
        } else if (line.startsWith('-') && !line.startsWith('---')) {
          cls = 'bg-rose-500/15 text-rose-300';
        } else if (line.startsWith('@@') || line.startsWith('---') || line.startsWith('+++')) {
          cls = 'text-sky-400';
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

export function YamlModal({
  title,
  filename,
  yaml,
  onClose,
}: {
  title: string;
  filename?: string;
  yaml: string;
  onClose: () => void;
}) {
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [onClose]);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(yaml);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      setCopied(false);
    }
  };

  return (
    <div className="fixed inset-0 bg-black/75 backdrop-blur-sm z-50 flex items-center justify-center p-6">
      <div className="bg-[#111927] border border-[#1f2d42] rounded-2xl max-w-4xl w-full p-6 space-y-4 shadow-2xl">
        <div className="flex items-center justify-between gap-4">
          <div>
            <h3 className="text-sm font-semibold text-white">{title}</h3>
            <p className="text-[11px] text-slate-400">Declarative Kubernetes YAML specification</p>
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => void handleCopy()}
              className="inline-flex items-center gap-1.5 rounded-lg bg-[#162032] hover:bg-[#1b273d] border border-[#1f2d42] px-3 py-1.5 text-xs text-slate-200 transition"
            >
              {copied ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5 text-sky-400" />}
              {copied ? 'Copied' : 'Copy YAML'}
            </button>
            <button
              type="button"
              onClick={() => downloadTextFile(filename || 'manifest.yaml', yaml, 'application/yaml')}
              className="inline-flex items-center gap-1.5 rounded-lg bg-sky-500 hover:bg-sky-400 text-slate-950 font-semibold px-3 py-1.5 text-xs transition"
            >
              <Download className="w-3.5 h-3.5" />
              Download .yaml
            </button>
            <button type="button" onClick={onClose} className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-[#162032]">
              <X className="w-4 h-4" />
            </button>
          </div>
        </div>
        <pre className="bg-[#0b111e] border border-[#1f2d42] rounded-xl p-4 text-xs font-mono text-slate-200 max-h-[65vh] overflow-auto leading-relaxed">
          {yaml}
        </pre>
      </div>
    </div>
  );
}
