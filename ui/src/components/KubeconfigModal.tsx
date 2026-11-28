import React, { useEffect, useState } from 'react';
import { Check, Copy, Download, FileKey2, ShieldCheck, X } from 'lucide-react';
import { ApiError, KubeconfigExport, apiFetch, downloadTextFile } from '../api';

interface KubeconfigModalProps {
  clusterId: string;
  token: string;
  onClose: () => void;
  onUnauthorized: () => void;
}

export function KubeconfigModal({ clusterId, token, onClose, onUnauthorized }: KubeconfigModalProps) {
  const [data, setData] = useState<KubeconfigExport | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    const ctrl = new AbortController();
    setLoading(true);
    setError('');
    apiFetch<KubeconfigExport>(`/api/v1/clusters/${encodeURIComponent(clusterId)}/kubeconfig`, token, {
      signal: ctrl.signal,
    })
      .then((res) => {
        if (!ctrl.signal.aborted) {
          setData(res);
        }
      })
      .catch((err: unknown) => {
        if (err instanceof DOMException && err.name === 'AbortError') return;
        if (err instanceof ApiError && err.status === 401) {
          onUnauthorized();
          return;
        }
        setError(err instanceof Error ? err.message : 'Failed to export kubeconfig');
      })
      .finally(() => {
        if (!ctrl.signal.aborted) {
          setLoading(false);
        }
      });
    return () => ctrl.abort();
  }, [clusterId, token, onUnauthorized]);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [onClose]);

  const handleCopy = async () => {
    if (!data) return;
    try {
      await navigator.clipboard.writeText(data.kubeconfig_yaml);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      setCopied(false);
    }
  };

  const handleDownload = () => {
    if (!data) return;
    downloadTextFile(data.filename || `${data.cluster_name}-kubeconfig.yaml`, data.kubeconfig_yaml, 'application/yaml');
  };

  return (
    <div className="fixed inset-0 bg-black/75 backdrop-blur-sm z-50 flex items-center justify-center p-6">
      <div className="bg-[#111927] border border-[#1f2d42] rounded-2xl max-w-3xl w-full p-6 space-y-4 shadow-2xl">
        <div className="flex items-start justify-between gap-4">
          <div className="flex items-center gap-3">
            <div className="w-9 h-9 rounded-xl bg-sky-500/15 border border-sky-500/35 flex items-center justify-center">
              <FileKey2 className="w-4 h-4 text-sky-400" />
            </div>
            <div>
              <h3 className="text-base font-semibold text-white">
                Export Cluster Kubeconfig {data ? `— ${data.cluster_name}` : ''}
              </h3>
              <p className="text-xs text-slate-400">
                OIDC exec-authenticated <code className="text-sky-300">clientcmd/v1</code> config · Recorded in immutable audit trail
              </p>
            </div>
          </div>
          <button type="button" onClick={onClose} className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-[#162032]">
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="rounded-xl bg-[#162032] border border-[#1f2d42] px-3.5 py-2.5 flex items-center justify-between gap-3 text-xs">
          <div className="flex items-center gap-2 text-slate-300">
            <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0" />
            <span>
              Zero static bearer tokens or signing keys embedded — delegates authentication to <code className="text-sky-300">kubectl oidc-login</code>.
            </span>
          </div>
          {data?.filename && <span className="font-mono text-[11px] text-slate-400 shrink-0">{data.filename}</span>}
        </div>

        {loading && (
          <div className="rounded-xl bg-[#0b111e] border border-[#1f2d42] p-10 text-center text-xs text-slate-400">
            Generating sanitized kubeconfig YAML...
          </div>
        )}

        {error && (
          <div className="rounded-xl bg-rose-500/10 border border-rose-500/30 p-4 text-xs text-rose-300">{error}</div>
        )}

        {data && !loading && (
          <>
            <pre className="bg-[#0b111e] border border-[#1f2d42] rounded-xl p-4 text-xs font-mono text-slate-200 max-h-[55vh] overflow-auto leading-relaxed">
              {data.kubeconfig_yaml}
            </pre>

            <div className="flex items-center justify-between gap-3 pt-1">
              <code className="text-[11px] font-mono text-slate-400 truncate">
                kubectl --kubeconfig ./{data.filename} get pods -A
              </code>
              <div className="flex items-center gap-2 shrink-0">
                <button
                  type="button"
                  onClick={() => void handleCopy()}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-[#162032] hover:bg-[#1b273d] border border-[#1f2d42] px-3.5 py-2 text-xs font-medium text-slate-200 transition"
                >
                  {copied ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5 text-sky-400" />}
                  {copied ? 'Copied to Clipboard' : 'Copy to Clipboard'}
                </button>
                <button
                  type="button"
                  onClick={handleDownload}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-sky-500 hover:bg-sky-400 text-slate-950 font-semibold px-4 py-2 text-xs transition"
                >
                  <Download className="w-3.5 h-3.5" />
                  Download .yaml
                </button>
              </div>
            </div>
          </>
        )}
      </div>
    </div>
  );
}
