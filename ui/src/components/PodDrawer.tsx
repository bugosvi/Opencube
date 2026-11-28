import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  AlertOctagon,
  ChevronDown,
  ChevronUp,
  Download,
  Lock,
  Maximize2,
  Minimize2,
  Pause,
  Radio,
  RefreshCw,
  ScrollText,
  Search,
  ShieldCheck,
  Terminal,
  X,
} from 'lucide-react';
import { ApiError, PodExecResponse, PodLogLine, PodLogsResponse, apiFetch, downloadTextFile, streamSSE } from '../api';

export interface PodDrawerTarget {
  clusterId: string;
  clusterName: string;
  namespace: string;
  pod: string;
  containers: string[];
  initialTab: 'logs' | 'exec';
  openNonce?: number;
}

interface PodDrawerProps {
  target: PodDrawerTarget;
  token: string;
  canMutate: boolean;
  sidebarCollapsed: boolean;
  onClose: () => void;
  onUnauthorized: () => void;
  onExecAudited?: () => void;
  onLayoutChange?: (state: { minimized: boolean; maximized: boolean }) => void;
}

interface ShellEntry {
  id: string;
  command: string;
  container: string;
  response?: PodExecResponse;
  error?: string;
}

const QUICK_COMMANDS = [
  { label: 'ps', cmd: 'ps aux', danger: false },
  { label: 'free -m', cmd: 'free -m', danger: false },
  { label: 'df -h', cmd: 'df -h', danger: false },
  { label: 'env', cmd: 'env', danger: false },
  { label: 'curl localhost:8080/healthz', cmd: 'curl localhost:8080/healthz', danger: false },
  { label: 'rm -rf /tmp (Test Guardrail)', cmd: 'rm -rf /tmp', danger: true },
] as const;

export function PodDrawer({
  target,
  token,
  canMutate,
  sidebarCollapsed,
  onClose,
  onUnauthorized,
  onExecAudited,
  onLayoutChange,
}: PodDrawerProps) {
  const [activeTab, setActiveTab] = useState<'logs' | 'exec'>(
    target.initialTab === 'exec' && canMutate ? 'exec' : 'logs'
  );
  const [minimized, setMinimized] = useState(false);
  const [maximized, setMaximized] = useState(false);
  const [containers, setContainers] = useState<string[]>(
    target.containers.length > 0 ? target.containers : ['app']
  );
  const [selectedContainer, setSelectedContainer] = useState<string>(target.containers[0] || '');

  // Logs state
  const [tail, setTail] = useState<number>(100);
  const [search, setSearch] = useState<string>('');
  const [timestamps, setTimestamps] = useState<boolean>(true);
  const [followLogs, setFollowLogs] = useState<boolean>(false);
  const [streamNotice, setStreamNotice] = useState<string>('');
  const [logsData, setLogsData] = useState<PodLogsResponse | null>(null);
  const [logsLoading, setLogsLoading] = useState<boolean>(false);
  const [logsError, setLogsError] = useState<string>('');

  // Shell state
  const [cmdInput, setCmdInput] = useState<string>('');
  const [execBusy, setExecBusy] = useState<boolean>(false);
  const [shellEntries, setShellEntries] = useState<ShellEntry[]>([]);
  const [cmdHistory, setCmdHistory] = useState<string[]>([]);
  const [historyIdx, setHistoryIdx] = useState<number>(-1);
  const shellScrollRef = useRef<HTMLDivElement | null>(null);
  const logsScrollRef = useRef<HTMLDivElement | null>(null);
  const logsCtrlRef = useRef<AbortController | null>(null);
  const execCtrlRef = useRef<AbortController | null>(null);
  const targetKey = `${target.clusterId}\0${target.namespace}\0${target.pod}`;
  const activeTargetKeyRef = useRef<string>(targetKey);
  const latestContainersRef = useRef<string[]>(target.containers);
  latestContainersRef.current = target.containers;
  const containersStateRef = useRef<string[]>(containers);
  containersStateRef.current = containers;

  // Reset pod-scoped state strictly when the target pod identity changes
  useEffect(() => {
    const prevKey = activeTargetKeyRef.current;
    activeTargetKeyRef.current = targetKey;
    if (prevKey === targetKey) return;

    logsCtrlRef.current?.abort();
    execCtrlRef.current?.abort();
    const nextCtrs = latestContainersRef.current;
    setContainers(nextCtrs.length > 0 ? nextCtrs : ['app']);
    setSelectedContainer(nextCtrs[0] || '');
    setFollowLogs(false);
    setStreamNotice('');
    setLogsData(null);
    setLogsError('');
    setShellEntries([]);
    setCmdHistory([]);
    setHistoryIdx(-1);
    setCmdInput('');
    setExecBusy(false);
  }, [targetKey]);

  // Switch tab & un-minimize cleanly when user re-clicks Logs or Execute Shell on the same or new pod
  useEffect(() => {
    setActiveTab(target.initialTab === 'exec' && canMutate ? 'exec' : 'logs');
    setMinimized(false);
  }, [targetKey, target.initialTab, target.openNonce, canMutate]);

  useEffect(() => {
    onLayoutChange?.({ minimized, maximized });
  }, [minimized, maximized, onLayoutChange]);

  useEffect(() => {
    return () => {
      logsCtrlRef.current?.abort();
      execCtrlRef.current?.abort();
    };
  }, []);

  const fetchLogs = useCallback(async () => {
    logsCtrlRef.current?.abort();
    const ctrl = new AbortController();
    logsCtrlRef.current = ctrl;
    const reqKey = targetKey;

    setLogsLoading(true);
    setLogsError('');
    setStreamNotice('');
    try {
      const params = new URLSearchParams();
      if (selectedContainer) params.set('container', selectedContainer);
      params.set('tail', String(tail));
      params.set('timestamps', timestamps ? 'true' : 'false');
      if (search.trim()) params.set('search', search.trim());

      const res = await apiFetch<PodLogsResponse>(
        `/api/v1/clusters/${encodeURIComponent(target.clusterId)}/explorer/pods/${encodeURIComponent(
          target.namespace
        )}/${encodeURIComponent(target.pod)}/logs?${params.toString()}`,
        token,
        { signal: ctrl.signal }
      );
      if (ctrl.signal.aborted || activeTargetKeyRef.current !== reqKey || logsCtrlRef.current !== ctrl) return;
      setLogsData(res);
      if (res.containers && res.containers.length > 0) {
        setContainers((prev) =>
          prev.length === res.containers.length && prev.every((c, i) => c === res.containers[i])
            ? prev
            : res.containers
        );
        if (!selectedContainer) {
          setSelectedContainer(res.container || res.containers[0]);
        }
      }
    } catch (err: unknown) {
      if (err instanceof DOMException && err.name === 'AbortError') return;
      if (ctrl.signal.aborted || activeTargetKeyRef.current !== reqKey) return;
      if (err instanceof ApiError && err.status === 401) {
        onUnauthorized();
        return;
      }
      setLogsError(err instanceof Error ? err.message : 'Failed to load pod logs');
    } finally {
      if (!ctrl.signal.aborted && logsCtrlRef.current === ctrl) {
        setLogsLoading(false);
      }
    }
  }, [targetKey, target.clusterId, target.namespace, target.pod, selectedContainer, tail, timestamps, search, token, onUnauthorized]);

  useEffect(() => {
    if (activeTab !== 'logs' || minimized) {
      logsCtrlRef.current?.abort();
      return;
    }
    if (!followLogs) {
      void fetchLogs();
      return () => {
        logsCtrlRef.current?.abort();
      };
    }

    // Live Follow Logs via Bearer-authenticated SSE stream (zero query-string tokens)
    logsCtrlRef.current?.abort();
    const ctrl = new AbortController();
    logsCtrlRef.current = ctrl;
    const reqKey = targetKey;
    setLogsError('');
    setStreamNotice('Connecting live log stream...');
    setLogsLoading(true);
    const knownContainers = containersStateRef.current;
    setLogsData((prev) => ({
      cluster_id: target.clusterId,
      namespace: target.namespace,
      pod: target.pod,
      container: selectedContainer || prev?.container || knownContainers[0] || 'app',
      containers: prev?.containers || knownContainers,
      has_sidecar: prev?.has_sidecar || false,
      lines: [],
    }));

    const params = new URLSearchParams();
    if (selectedContainer) params.set('container', selectedContainer);
    params.set('tail', String(tail));
    params.set('timestamps', timestamps ? 'true' : 'false');
    if (search.trim()) params.set('search', search.trim());

    const streamUrl = `/api/v1/clusters/${encodeURIComponent(target.clusterId)}/explorer/pods/${encodeURIComponent(
      target.namespace
    )}/${encodeURIComponent(target.pod)}/logs/stream?${params.toString()}`;

    void streamSSE(
      streamUrl,
      token,
      {
        onOpen: (resp) => {
          if (ctrl.signal.aborted || activeTargetKeyRef.current !== reqKey) return;
          setLogsLoading(false);
          const src = resp.headers.get('X-OpenCube-Data-Source') || 'gitops-projection';
          setStreamNotice(
            src === 'live-tunnel' ? 'Streaming live logs via outbound agent tunnel' : 'Streaming GitOps projection snapshot'
          );
        },
        onEvent: (eventType, data) => {
          if (ctrl.signal.aborted || activeTargetKeyRef.current !== reqKey) return;
          if (eventType === 'log') {
            try {
              const parsed = JSON.parse(data) as PodLogLine;
              setLogsData((prev) => {
                const nextLines = [...(prev?.lines || []), parsed];
                const capped = nextLines.length > 1000 ? nextLines.slice(nextLines.length - 1000) : nextLines;
                return {
                  cluster_id: target.clusterId,
                  namespace: target.namespace,
                  pod: target.pod,
                  container: prev?.container || selectedContainer || 'app',
                  containers: prev?.containers || containersStateRef.current,
                  has_sidecar: prev?.has_sidecar || false,
                  lines: capped,
                };
              });
            } catch {
              // ignore malformed line frame
            }
          } else if (eventType === 'notice') {
            try {
              const info = JSON.parse(data) as { message?: string };
              if (info.message) setStreamNotice(info.message);
            } catch {
              setStreamNotice(data);
            }
          }
        },
      },
      ctrl.signal
    ).catch((err: unknown) => {
      if (ctrl.signal.aborted || activeTargetKeyRef.current !== reqKey) return;
      setLogsLoading(false);
      if (err instanceof ApiError && err.status === 401) {
        onUnauthorized();
        return;
      }
      setLogsError(err instanceof Error ? err.message : 'Live log stream interrupted');
      setFollowLogs(false);
    });

    return () => {
      ctrl.abort();
    };
  }, [activeTab, minimized, followLogs, fetchLogs, targetKey, target.clusterId, target.namespace, target.pod, selectedContainer, tail, timestamps, search, token, onUnauthorized]);

  useEffect(() => {
    if (followLogs && logsScrollRef.current) {
      logsScrollRef.current.scrollTop = logsScrollRef.current.scrollHeight;
    }
  }, [followLogs, logsData?.lines.length]);

  useEffect(() => {
    if (shellScrollRef.current) {
      shellScrollRef.current.scrollTop = shellScrollRef.current.scrollHeight;
    }
  }, [shellEntries]);

  const runExecCommand = async (rawCommand: string) => {
    const trimmed = rawCommand.trim();
    if (!trimmed || execBusy || !canMutate) return;
    const reqKey = targetKey;
    const reqContainer = selectedContainer;
    execCtrlRef.current?.abort();
    const ctrl = new AbortController();
    execCtrlRef.current = ctrl;

    setExecBusy(true);
    setCmdHistory((prev) => [...prev, trimmed]);
    setHistoryIdx(-1);
    setCmdInput('');

    const entryId = `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
    try {
      const res = await apiFetch<PodExecResponse>(
        `/api/v1/clusters/${encodeURIComponent(target.clusterId)}/explorer/pods/${encodeURIComponent(
          target.namespace
        )}/${encodeURIComponent(target.pod)}/exec`,
        token,
        {
          method: 'POST',
          signal: ctrl.signal,
          body: JSON.stringify({
            container: reqContainer || undefined,
            command: trimmed,
          }),
        }
      );
      if (ctrl.signal.aborted || activeTargetKeyRef.current !== reqKey) return;
      setShellEntries((prev) => [
        ...prev,
        { id: entryId, command: trimmed, container: res.container || reqContainer, response: res },
      ]);
      onExecAudited?.();
    } catch (err: unknown) {
      if (err instanceof DOMException && err.name === 'AbortError') return;
      if (ctrl.signal.aborted || activeTargetKeyRef.current !== reqKey) return;
      if (err instanceof ApiError && err.status === 401) {
        onUnauthorized();
        return;
      }
      setShellEntries((prev) => [
        ...prev,
        {
          id: entryId,
          command: trimmed,
          container: reqContainer,
          error: err instanceof Error ? err.message : 'Pod exec failed',
        },
      ]);
    } finally {
      if (activeTargetKeyRef.current === reqKey && execCtrlRef.current === ctrl) {
        setExecBusy(false);
      }
    }
  };

  const handleShellKeyDown = (e: React.KeyboardEvent<HTMLInputElement>) => {
    if (e.key === 'ArrowUp') {
      e.preventDefault();
      if (cmdHistory.length === 0) return;
      const nextIdx = historyIdx === -1 ? cmdHistory.length - 1 : Math.max(0, historyIdx - 1);
      setHistoryIdx(nextIdx);
      setCmdInput(cmdHistory[nextIdx]);
    } else if (e.key === 'ArrowDown') {
      e.preventDefault();
      if (historyIdx === -1) return;
      if (historyIdx + 1 >= cmdHistory.length) {
        setHistoryIdx(-1);
        setCmdInput('');
      } else {
        const nextIdx = historyIdx + 1;
        setHistoryIdx(nextIdx);
        setCmdInput(cmdHistory[nextIdx]);
      }
    }
  };

  const handleDownloadLogs = () => {
    const lines = logsData?.lines || [];
    const formatted = lines
      .map((l) => `${l.timestamp ? `${l.timestamp} ` : ''}[${l.level}] (${l.stream}) ${l.message}`)
      .join('\n');
    downloadTextFile(
      `${target.namespace}-${target.pod}-${selectedContainer || 'container'}.log`,
      formatted || '# No log lines matched current filter\n'
    );
  };

  const heightClass = minimized
    ? 'h-12'
    : maximized
    ? 'h-[78vh]'
    : 'h-[370px]';

  return (
    <div
      className={`fixed bottom-0 left-0 ${
        sidebarCollapsed ? 'md:left-[68px]' : 'md:left-[260px]'
      } right-0 z-40 bg-[#111927] border-t-2 border-sky-500/50 shadow-2xl flex flex-col transition-all duration-200 ${heightClass}`}
    >
      {/* Drawer Header */}
      <div className="h-12 px-4 bg-[#162032] border-b border-[#1f2d42] flex items-center justify-between gap-3 shrink-0">
        <div className="flex items-center gap-3 min-w-0">
          {/* Tabs */}
          <div className="flex items-center bg-[#0b111e] border border-[#1f2d42] rounded-lg p-0.5">
            <button
              type="button"
              onClick={() => {
                setActiveTab('logs');
                setMinimized(false);
              }}
              className={`inline-flex items-center gap-1.5 px-3 py-1 rounded-md text-xs font-medium transition ${
                activeTab === 'logs'
                  ? 'bg-sky-500/20 text-sky-300 border border-sky-500/30'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <ScrollText className="w-3.5 h-3.5" />
              Pod Logs
            </button>
            <button
              type="button"
              disabled={!canMutate}
              title={!canMutate ? 'Viewer role is read-only — Execute Shell requires operator or admin role' : undefined}
              onClick={() => {
                if (!canMutate) return;
                setActiveTab('exec');
                setMinimized(false);
              }}
              className={`inline-flex items-center gap-1.5 px-3 py-1 rounded-md text-xs font-medium transition disabled:opacity-45 disabled:cursor-not-allowed ${
                activeTab === 'exec'
                  ? 'bg-sky-500/20 text-sky-300 border border-sky-500/30'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              {canMutate ? <Terminal className="w-3.5 h-3.5" /> : <Lock className="w-3 h-3" />}
              Execute Shell
            </button>
          </div>

          {/* Target Pod Identity */}
          <div className="hidden md:flex items-center gap-1.5 text-xs font-mono text-slate-300 truncate">
            <span className="text-slate-500">{target.clusterName}</span>
            <span className="text-slate-600">/</span>
            <span className="text-sky-300">{target.namespace}</span>
            <span className="text-slate-600">/</span>
            <span className="text-white font-semibold truncate">{target.pod}</span>
          </div>

          {/* Container Selector */}
          <div className="flex items-center gap-1.5 text-xs">
            <span className="text-slate-400 hidden sm:inline">Container:</span>
            <select
              aria-label="Pod Container"
              value={selectedContainer}
              onChange={(e) => setSelectedContainer(e.target.value)}
              className="rounded-md bg-[#0b111e] border border-[#1f2d42] px-2.5 py-1 text-xs font-mono text-slate-200 focus:outline-none focus:border-sky-500"
            >
              {containers.map((c) => (
                <option key={c} value={c}>
                  {c}
                </option>
              ))}
            </select>
          </div>
        </div>

        {/* Window Controls */}
        <div className="flex items-center gap-1.5 shrink-0">
          {activeTab === 'exec' && (
            <span className="hidden lg:inline-flex items-center gap-1 px-2 py-0.5 rounded bg-emerald-500/10 border border-emerald-500/30 text-[10px] font-mono text-emerald-300 mr-1">
              <ShieldCheck className="w-3 h-3" />
              Audited · Runtime-Allowlist (§6.1)
            </span>
          )}
          <button
            type="button"
            onClick={() => setMinimized((m) => !m)}
            title={minimized ? 'Restore drawer' : 'Minimize drawer'}
            className="p-1.5 rounded-md text-slate-400 hover:text-white hover:bg-[#0b111e]"
          >
            {minimized ? <ChevronUp className="w-4 h-4" /> : <ChevronDown className="w-4 h-4" />}
          </button>
          <button
            type="button"
            onClick={() => {
              setMinimized(false);
              setMaximized((x) => !x);
            }}
            title={maximized ? 'Default height' : 'Maximize drawer'}
            className="p-1.5 rounded-md text-slate-400 hover:text-white hover:bg-[#0b111e]"
          >
            {maximized ? <Minimize2 className="w-3.5 h-3.5" /> : <Maximize2 className="w-3.5 h-3.5" />}
          </button>
          <button
            type="button"
            onClick={onClose}
            title="Close drawer"
            className="p-1.5 rounded-md text-slate-400 hover:text-rose-300 hover:bg-[#0b111e]"
          >
            <X className="w-4 h-4" />
          </button>
        </div>
      </div>

      {/* Body */}
      {!minimized && activeTab === 'logs' && (
        <div className="flex-1 flex flex-col min-h-0">
          {/* Logs Toolbar */}
          <div className="px-4 py-2 bg-[#111927] border-b border-[#1f2d42] flex flex-wrap items-center justify-between gap-2 text-xs">
            <div className="flex items-center gap-2 flex-1 min-w-[220px]">
              <div className="relative flex-1 max-w-xs">
                <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-2" />
                <input
                  type="text"
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  placeholder="Filter logs (e.g. OOMKilled, error, sidecar)..."
                  className="w-full rounded-lg bg-[#0b111e] border border-[#1f2d42] pl-8 pr-3 py-1 text-xs text-white focus:outline-none focus:border-sky-500"
                />
              </div>
              <select
                aria-label="Log Tail Lines"
                value={tail}
                onChange={(e) => setTail(Number(e.target.value))}
                className="rounded-lg bg-[#0b111e] border border-[#1f2d42] px-2.5 py-1 text-xs text-slate-200 tabular-nums"
              >
                <option value={50}>Tail: 50 lines</option>
                <option value={100}>Tail: 100 lines</option>
                <option value={250}>Tail: 250 lines</option>
                <option value={500}>Tail: 500 lines</option>
                <option value={1000}>Tail: 1000 lines</option>
              </select>
              <label className="inline-flex items-center gap-1.5 text-slate-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={timestamps}
                  onChange={(e) => setTimestamps(e.target.checked)}
                  className="rounded border-slate-700"
                />
                Timestamps
              </label>
            </div>

            <div className="flex items-center gap-2">
              {streamNotice && (
                <span className="hidden lg:inline-flex items-center gap-1.5 px-2 py-0.5 rounded bg-emerald-500/10 border border-emerald-500/25 text-[10px] text-emerald-300">
                  {streamNotice}
                </span>
              )}
              <button
                type="button"
                onClick={() => setFollowLogs((f) => !f)}
                className={`inline-flex items-center gap-1 rounded-lg border px-2.5 py-1 font-medium transition ${
                  followLogs
                    ? 'bg-emerald-500/20 hover:bg-emerald-500/30 border-emerald-500/40 text-emerald-300'
                    : 'bg-[#162032] hover:bg-[#1b273d] border-[#1f2d42] text-slate-200'
                }`}
              >
                {followLogs ? (
                  <>
                    <Pause className="w-3.5 h-3.5 text-emerald-400" />
                    Pause Follow
                  </>
                ) : (
                  <>
                    <Radio className="w-3.5 h-3.5 text-emerald-400" />
                    Follow Logs
                  </>
                )}
              </button>
              <button
                type="button"
                onClick={() => {
                  setFollowLogs(false);
                  void fetchLogs();
                }}
                disabled={logsLoading}
                className="inline-flex items-center gap-1 rounded-lg bg-[#162032] hover:bg-[#1b273d] border border-[#1f2d42] px-2.5 py-1 text-slate-200"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${logsLoading ? 'animate-spin text-sky-400' : ''}`} />
                Refresh
              </button>
              <button
                type="button"
                onClick={handleDownloadLogs}
                className="inline-flex items-center gap-1 rounded-lg bg-sky-500/15 hover:bg-sky-500/25 border border-sky-500/35 px-2.5 py-1 text-sky-300 font-medium"
              >
                <Download className="w-3.5 h-3.5" />
                Download .log
              </button>
            </div>
          </div>

          {/* Monospace Log Stream */}
          <div ref={logsScrollRef} className="flex-1 overflow-auto bg-[#070b14] px-4 py-3 font-mono text-xs space-y-1">
            {logsError && <div className="text-rose-300">{logsError}</div>}
            {!logsError && logsData && logsData.lines.length === 0 && (
              <div className="text-slate-500 py-4">No log lines match the current filter criteria.</div>
            )}
            {logsData?.lines.map((line, i) => {
              const lvlCls =
                line.level === 'ERROR'
                  ? 'text-rose-400 bg-rose-500/15 border-rose-500/30'
                  : line.level === 'WARN'
                  ? 'text-amber-300 bg-amber-500/15 border-amber-500/30'
                  : 'text-sky-300 bg-sky-500/10 border-sky-500/20';
              return (
                <div key={i} className="flex items-start gap-2 leading-relaxed hover:bg-white/[0.02] px-1 rounded">
                  {line.timestamp && (
                    <span className="text-slate-500 shrink-0 tabular-nums">{line.timestamp}</span>
                  )}
                  <span className={`px-1.5 rounded text-[10px] font-semibold border shrink-0 ${lvlCls}`}>
                    {line.level}
                  </span>
                  <span
                    className={
                      line.level === 'ERROR'
                        ? 'text-rose-200 break-all'
                        : line.level === 'WARN'
                        ? 'text-amber-100 break-all'
                        : 'text-slate-200 break-all'
                    }
                  >
                    {line.message}
                  </span>
                </div>
              );
            })}
          </div>
        </div>
      )}

      {!minimized && activeTab === 'exec' && (
        <div className="flex-1 flex flex-col min-h-0">
          {/* Quick-Command Chips */}
          <div className="px-4 py-2 bg-[#111927] border-b border-[#1f2d42] flex flex-wrap items-center justify-between gap-2 text-xs">
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="text-slate-400 text-[11px] mr-1">Quick Diagnostics:</span>
              {QUICK_COMMANDS.map((q) => (
                <button
                  key={q.cmd}
                  type="button"
                  disabled={execBusy}
                  onClick={() => void runExecCommand(q.cmd)}
                  className={`px-2 py-0.5 rounded font-mono text-[11px] border transition disabled:opacity-50 ${
                    q.danger
                      ? 'bg-rose-500/10 hover:bg-rose-500/20 border-rose-500/35 text-rose-300'
                      : 'bg-[#162032] hover:bg-[#1b273d] border-[#1f2d42] text-sky-300'
                  }`}
                >
                  {q.label}
                </button>
              ))}
            </div>
            <button
              type="button"
              onClick={() => setShellEntries([])}
              className="text-[11px] text-slate-400 hover:text-white"
            >
              Clear Terminal
            </button>
          </div>

          {/* Interactive Terminal Output */}
          <div ref={shellScrollRef} className="flex-1 overflow-auto bg-[#070b14] px-4 py-3 font-mono text-xs space-y-3">
            {shellEntries.length === 0 && (
              <div className="text-slate-400 space-y-1">
                <div className="text-sky-400">
                  Connected to OpenCube Guarded Pod Diagnostic Shell — {target.namespace}/{target.pod} ({selectedContainer || 'default'})
                </div>
                <div className="text-[11px] text-slate-500">
                  Read-only diagnostics permitted via Runtime-Allowlist (§6.1). Mutating commands are blocked &amp; recorded in immutable Audit Trail. Type <code className="text-slate-300">help</code> or click a chip above.
                </div>
              </div>
            )}

            {shellEntries.map((entry) => (
              <div key={entry.id} className="space-y-1.5">
                <div className="flex items-center gap-2">
                  <span className="text-emerald-400">opencube-shell:~$</span>
                  <span className="text-white font-semibold">{entry.command}</span>
                  {entry.response && (
                    <span
                      className={`ml-auto text-[10px] px-1.5 py-0.5 rounded border tabular-nums ${
                        entry.response.allowed
                          ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-300'
                          : 'bg-rose-500/15 border-rose-500/35 text-rose-300'
                      }`}
                    >
                      {entry.response.guardrail_effect} · exit {entry.response.exit_code}
                    </span>
                  )}
                </div>

                {entry.error && (
                  <div className="rounded-lg bg-rose-500/10 border border-rose-500/30 px-3 py-2 text-rose-300">
                    {entry.error}
                  </div>
                )}

                {entry.response && entry.response.allowed && (
                  <pre className="text-slate-200 whitespace-pre-wrap pl-2 border-l-2 border-emerald-500/40 leading-relaxed">
                    {entry.response.stdout}
                  </pre>
                )}

                {entry.response && !entry.response.allowed && (
                  <div className="rounded-lg bg-rose-950/40 border border-rose-500/40 px-3 py-2.5 text-rose-200 space-y-1">
                    <div className="flex items-center gap-1.5 font-semibold text-rose-300">
                      <AlertOctagon className="w-3.5 h-3.5 shrink-0" />
                      Guardrail Policy DENIED Command (exitCode 126)
                    </div>
                    <div className="text-[11px] text-rose-200/90">
                      {entry.response.reason || entry.response.stderr}
                    </div>
                  </div>
                )}
              </div>
            ))}

            {/* Prompt Input */}
            <form
              onSubmit={(e) => {
                e.preventDefault();
                void runExecCommand(cmdInput);
              }}
              className="flex items-center gap-2 pt-1"
            >
              <span className="text-sky-400 shrink-0">opencube-shell:~$</span>
              <input
                type="text"
                value={cmdInput}
                disabled={execBusy}
                onChange={(e) => setCmdInput(e.target.value)}
                onKeyDown={handleShellKeyDown}
                placeholder="Type diagnostic command (e.g. help, ps aux, free -m, cat /etc/os-release)..."
                className="flex-1 bg-transparent text-white focus:outline-none placeholder:text-slate-600"
              />
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
