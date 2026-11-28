import React, { useEffect, useState } from 'react';
import { AlertTriangle, BookOpen, Building2, Eye, Layers, Lock, RefreshCw, Shield, X } from 'lucide-react';
import {
  ApiError,
  Cluster,
  CrossClusterProposalResponse,
  Proposal,
  Runbook,
  SidecarBinding,
  Tenant,
  apiFetch,
} from '../api';

const KNOWN_RUNBOOKS = ['rightsize-memory', 'scale-replicas', 'rollback-image', 'tune-probe'] as const;

const inputCls =
  'w-full rounded-lg bg-[#0b111e] border border-[#1f2d42] focus:border-sky-500 focus:outline-none px-3 py-2 text-xs text-white';

function useEscapeKey(onClose: () => void) {
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [onClose]);
}

export function ImportClusterModal({
  token,
  tenants,
  onClose,
  onUnauthorized,
  onImported,
}: {
  token: string;
  tenants: Tenant[];
  onClose: () => void;
  onUnauthorized: () => void;
  onImported: (cluster: Cluster, msg: string, manifest: string) => void;
}) {
  useEscapeKey(onClose);
  const [name, setName] = useState('eks-prod-eu');
  const [tenantId, setTenantId] = useState(tenants[0]?.id || 'default');
  const [distribution, setDistribution] = useState('eks');
  const [environment, setEnvironment] = useState('production');
  const [apiServerURL, setApiServerURL] = useState('https://eks-prod-eu.k8s.acme.internal:6443');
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
          tenant_id: tenantId,
          name,
          distribution,
          environment,
          api_server_url: apiServerURL.trim() || undefined,
          git_provider: gitProvider,
          git_topology: gitTopology,
          repo_url: repoURL,
          argo_mode: argoMode,
          argo_ui_url: argoUIURL,
          monitoring_url: monitoringURL,
        }),
      });
      onImported(
        res.cluster,
        `Imported cluster "${res.cluster.name}" (${res.cluster.id}) with default propose-only Guardrails`,
        res.agent_manifest_yaml
      );
    } catch (ex: unknown) {
      if (ex instanceof ApiError && ex.status === 401) {
        onUnauthorized();
        return;
      }
      setErr(ex instanceof Error ? ex.message : 'Import failed');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="fixed inset-0 bg-black/75 backdrop-blur-sm z-50 flex items-center justify-center p-6">
      <form onSubmit={submit} className="bg-[#111927] border border-[#1f2d42] rounded-2xl max-w-lg w-full p-6 space-y-4 text-xs shadow-2xl">
        <div className="flex items-center justify-between">
          <h3 className="text-base font-semibold text-white">Import Existing Kubernetes Cluster</h3>
          <button type="button" onClick={onClose} className="p-1 text-slate-400 hover:text-white">
            <X className="w-4 h-4" />
          </button>
        </div>
        {err && <div className="rounded-lg bg-rose-500/10 border border-rose-500/30 p-2.5 text-rose-300">{err}</div>}

        <div className="grid grid-cols-2 gap-3">
          <div>
            <label className="block text-slate-300 mb-1">Cluster Name</label>
            <input value={name} onChange={(e) => setName(e.target.value)} required className={`${inputCls} font-mono`} />
          </div>
          <div>
            <label className="block text-slate-300 mb-1">Tenant</label>
            <select value={tenantId} onChange={(e) => setTenantId(e.target.value)} className={inputCls}>
              {tenants.length > 0 ? (
                tenants.map((t) => (
                  <option key={t.id} value={t.id}>
                    {t.name} ({t.id})
                  </option>
                ))
              ) : (
                <option value="default">default</option>
              )}
            </select>
          </div>
          <div>
            <label className="block text-slate-300 mb-1">Distribution</label>
            <select value={distribution} onChange={(e) => setDistribution(e.target.value)} className={inputCls}>
              <option value="eks">Amazon EKS</option>
              <option value="rke2">RKE2 (Hardened)</option>
              <option value="gke">Google GKE</option>
              <option value="aks">Azure AKS</option>
              <option value="openshift">Red Hat OpenShift</option>
              <option value="vanilla">Upstream Kubernetes</option>
            </select>
          </div>
          <div>
            <label className="block text-slate-300 mb-1">Environment</label>
            <select value={environment} onChange={(e) => setEnvironment(e.target.value)} className={inputCls}>
              <option value="production">production</option>
              <option value="staging">staging</option>
              <option value="development">development</option>
            </select>
          </div>
          <div>
            <label className="block text-slate-300 mb-1">Git Bridge Provider</label>
            <select value={gitProvider} onChange={(e) => setGitProvider(e.target.value as typeof gitProvider)} className={inputCls}>
              <option value="local">Local Git Engine (Self-Contained)</option>
              <option value="github">GitHub App</option>
              <option value="gitlab">GitLab Integration</option>
            </select>
          </div>
          <div>
            <label className="block text-slate-300 mb-1">Git Topology</label>
            <select value={gitTopology} onChange={(e) => setGitTopology(e.target.value as typeof gitTopology)} className={inputCls}>
              <option value="repo-per-cluster">repo-per-cluster (Recommended)</option>
              <option value="mono-repo">mono-repo</option>
              <option value="hub-of-hubs">hub-of-hubs</option>
            </select>
          </div>
        </div>

        <div className="space-y-2">
          <div>
            <label className="block text-slate-300 mb-1">Kubernetes API Server URL</label>
            <input value={apiServerURL} onChange={(e) => setApiServerURL(e.target.value)} className={`${inputCls} font-mono`} />
          </div>
          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className="block text-slate-300 mb-1">Argo CD Mode</label>
              <select value={argoMode} onChange={(e) => setArgoMode(e.target.value as typeof argoMode)} className={inputCls}>
                <option value="byo">BYO Existing Argo CD</option>
                <option value="hub-managed">Hub-Managed Argo CD</option>
              </select>
            </div>
            <div>
              <label className="block text-slate-300 mb-1">Bound GitOps Repo URL</label>
              <input value={repoURL} onChange={(e) => setRepoURL(e.target.value)} className={`${inputCls} font-mono`} />
            </div>
          </div>
          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className="block text-slate-300 mb-1">Argo CD Deep-Link</label>
              <input value={argoUIURL} onChange={(e) => setArgoUIURL(e.target.value)} className={`${inputCls} font-mono`} />
            </div>
            <div>
              <label className="block text-slate-300 mb-1">Observability Deep-Link</label>
              <input value={monitoringURL} onChange={(e) => setMonitoringURL(e.target.value)} className={`${inputCls} font-mono`} />
            </div>
          </div>
        </div>

        <div className="flex justify-end gap-2 pt-2">
          <button type="button" onClick={onClose} className="rounded-lg px-4 py-2 text-slate-300 hover:bg-[#162032]">
            Cancel
          </button>
          <button
            type="submit"
            disabled={submitting}
            className="rounded-lg bg-sky-500 hover:bg-sky-400 disabled:opacity-50 text-slate-950 font-semibold px-4 py-2"
          >
            {submitting ? 'Importing...' : 'Import & Attach Guardrail'}
          </button>
        </div>
      </form>
    </div>
  );
}

export function ProvisionCAPIModal({
  token,
  tenants,
  onClose,
  onUnauthorized,
  onProvisioned,
}: {
  token: string;
  tenants: Tenant[];
  onClose: () => void;
  onUnauthorized: () => void;
  onProvisioned: (cluster: Cluster, msg: string, capiManifest: string) => void;
}) {
  useEscapeKey(onClose);
  const [name, setName] = useState('rke2-prod-us');
  const [tenantId, setTenantId] = useState(tenants[0]?.id || 'default');
  const [infraProvider, setInfraProvider] = useState<'docker' | 'aws' | 'azure' | 'gcp' | 'vsphere'>('docker');
  const [k8sVersion, setK8sVersion] = useState('v1.31.4+rke2r1');
  const [cpNodes, setCpNodes] = useState(3);
  const [workers, setWorkers] = useState(3);
  const [environment, setEnvironment] = useState('production');
  const [region, setRegion] = useState('us-east-1');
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
          tenant_id: tenantId,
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
        res.cluster,
        `Provisioned CAPI RKE2 cluster "${res.cluster.name}" (${res.cluster.id})`,
        res.capi_manifest_yaml
      );
    } catch (ex: unknown) {
      if (ex instanceof ApiError && ex.status === 401) {
        onUnauthorized();
        return;
      }
      setErr(ex instanceof Error ? ex.message : 'CAPI provisioning failed');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="fixed inset-0 bg-black/75 backdrop-blur-sm z-50 flex items-center justify-center p-6">
      <form onSubmit={submit} className="bg-[#111927] border border-[#1f2d42] rounded-2xl max-w-lg w-full p-6 space-y-4 text-xs shadow-2xl">
        <div className="flex items-center justify-between">
          <h3 className="text-base font-semibold text-white flex items-center gap-2">
            <Layers className="w-4 h-4 text-sky-400" />
            Provision CAPI Cluster (Hardened RKE2)
          </h3>
          <button type="button" onClick={onClose} className="p-1 text-slate-400 hover:text-white">
            <X className="w-4 h-4" />
          </button>
        </div>
        {err && <div className="rounded-lg bg-rose-500/10 border border-rose-500/30 p-2.5 text-rose-300">{err}</div>}

        <div className="grid grid-cols-2 gap-3">
          <div>
            <label className="block text-slate-300 mb-1">Cluster Name (DNS-1123)</label>
            <input value={name} onChange={(e) => setName(e.target.value)} required className={`${inputCls} font-mono`} />
          </div>
          <div>
            <label className="block text-slate-300 mb-1">Tenant</label>
            <select value={tenantId} onChange={(e) => setTenantId(e.target.value)} className={inputCls}>
              {tenants.length > 0 ? (
                tenants.map((t) => (
                  <option key={t.id} value={t.id}>
                    {t.name} ({t.id})
                  </option>
                ))
              ) : (
                <option value="default">default</option>
              )}
            </select>
          </div>
          <div>
            <label className="block text-slate-300 mb-1">Infrastructure Provider</label>
            <select value={infraProvider} onChange={(e) => setInfraProvider(e.target.value as typeof infraProvider)} className={inputCls}>
              <option value="docker">docker (CAPD)</option>
              <option value="aws">aws (CAPA)</option>
              <option value="azure">azure (CAPZ)</option>
              <option value="gcp">gcp (CAPG)</option>
              <option value="vsphere">vsphere (CAPV)</option>
            </select>
          </div>
          <div>
            <label className="block text-slate-300 mb-1">RKE2 Version</label>
            <input value={k8sVersion} onChange={(e) => setK8sVersion(e.target.value)} required className={`${inputCls} font-mono`} />
          </div>
          <div>
            <label className="block text-slate-300 mb-1">Control-Plane Nodes</label>
            <select value={cpNodes} onChange={(e) => setCpNodes(Number(e.target.value))} className={inputCls}>
              <option value={1}>1 node</option>
              <option value={3}>3 nodes (HA)</option>
              <option value={5}>5 nodes</option>
            </select>
          </div>
          <div>
            <label className="block text-slate-300 mb-1">Worker Nodes</label>
            <input type="number" min={1} max={500} value={workers} onChange={(e) => setWorkers(Number(e.target.value))} className={inputCls} />
          </div>
          <div>
            <label className="block text-slate-300 mb-1">Environment</label>
            <select value={environment} onChange={(e) => setEnvironment(e.target.value)} className={inputCls}>
              <option value="production">production</option>
              <option value="staging">staging</option>
              <option value="development">development</option>
            </select>
          </div>
          <div>
            <label className="block text-slate-300 mb-1">Region</label>
            <input value={region} onChange={(e) => setRegion(e.target.value)} className={`${inputCls} font-mono`} />
          </div>
          <div>
            <label className="block text-slate-300 mb-1">Git Provider</label>
            <select value={gitProvider} onChange={(e) => setGitProvider(e.target.value as typeof gitProvider)} className={inputCls}>
              <option value="local">Local Git Engine</option>
              <option value="github">GitHub App</option>
              <option value="gitlab">GitLab</option>
            </select>
          </div>
          <div>
            <label className="block text-slate-300 mb-1">Git Topology &amp; Argo</label>
            <div className="grid grid-cols-2 gap-1.5">
              <select value={gitTopology} onChange={(e) => setGitTopology(e.target.value as typeof gitTopology)} className={inputCls}>
                <option value="repo-per-cluster">repo-per-cluster</option>
                <option value="mono-repo">mono-repo</option>
                <option value="hub-of-hubs">hub-of-hubs</option>
              </select>
              <select value={argoMode} onChange={(e) => setArgoMode(e.target.value as typeof argoMode)} className={inputCls}>
                <option value="hub-managed">hub-managed</option>
                <option value="byo">byo</option>
              </select>
            </div>
          </div>
        </div>

        <div>
          <label className="block text-slate-300 mb-1">Bound GitOps Repository URL</label>
          <input value={repoURL} onChange={(e) => setRepoURL(e.target.value)} className={`${inputCls} font-mono`} />
        </div>

        <div className="flex justify-end gap-2 pt-2">
          <button type="button" onClick={onClose} className="rounded-lg px-4 py-2 text-slate-300 hover:bg-[#162032]">
            Cancel
          </button>
          <button
            type="submit"
            disabled={submitting}
            className="rounded-lg bg-sky-500 hover:bg-sky-400 disabled:opacity-50 text-slate-950 font-semibold px-4 py-2"
          >
            {submitting ? 'Provisioning...' : 'Provision RKE2 Cluster'}
          </button>
        </div>
      </form>
    </div>
  );
}

export function SyncRancherModal({
  token,
  tenants,
  onClose,
  onUnauthorized,
  onSynced,
}: {
  token: string;
  tenants: Tenant[];
  onClose: () => void;
  onUnauthorized: () => void;
  onSynced: (msg: string) => void;
}) {
  useEscapeKey(onClose);
  const [tenantId, setTenantId] = useState(tenants[0]?.id || 'default');
  const [environment, setEnvironment] = useState('production');
  const [gitProvider, setGitProvider] = useState<'local' | 'github' | 'gitlab'>('local');
  const [argoMode, setArgoMode] = useState<'byo' | 'hub-managed'>('byo');
  const [repoTemplate, setRepoTemplate] = useState('https://github.com/acme/%s-gitops');
  const [err, setErr] = useState('');
  const [submitting, setSubmitting] = useState(false);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (submitting) return;
    setErr('');
    setSubmitting(true);
    try {
      const res = await apiFetch<{ synced: unknown[]; skipped: string[] }>('/api/v1/rancher/sync', token, {
        method: 'POST',
        body: JSON.stringify({
          tenant_id: tenantId,
          environment,
          git_provider: gitProvider,
          argo_mode: argoMode,
          delivery_engine: 'argocd',
          repo_url_template: repoTemplate,
        }),
      });
      onSynced(`Rancher sync completed: ${res.synced?.length || 0} newly imported, ${res.skipped?.length || 0} already linked`);
    } catch (ex: unknown) {
      if (ex instanceof ApiError && ex.status === 401) {
        onUnauthorized();
        return;
      }
      setErr(ex instanceof Error ? ex.message : 'Rancher sync failed');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="fixed inset-0 bg-black/75 backdrop-blur-sm z-50 flex items-center justify-center p-6">
      <form onSubmit={submit} className="bg-[#111927] border border-[#1f2d42] rounded-2xl max-w-md w-full p-6 space-y-4 text-xs shadow-2xl">
        <div className="flex items-center justify-between">
          <h3 className="text-base font-semibold text-white flex items-center gap-2">
            <RefreshCw className="w-4 h-4 text-emerald-400" />
            Sync Rancher Inventory (/v3/clusters)
          </h3>
          <button type="button" onClick={onClose} className="p-1 text-slate-400 hover:text-white">
            <X className="w-4 h-4" />
          </button>
        </div>
        {err && <div className="rounded-lg bg-rose-500/10 border border-rose-500/30 p-2.5 text-rose-300">{err}</div>}
        <p className="text-slate-400">
          Imports discovered Rancher clusters into OpenCube with Argo CD delivery and default propose-only Guardrails (Rancher Fleet remains disabled).
        </p>

        <div className="grid grid-cols-2 gap-3">
          <div>
            <label className="block text-slate-300 mb-1">Target Tenant</label>
            <select value={tenantId} onChange={(e) => setTenantId(e.target.value)} className={inputCls}>
              {tenants.length > 0 ? (
                tenants.map((t) => (
                  <option key={t.id} value={t.id}>
                    {t.name} ({t.id})
                  </option>
                ))
              ) : (
                <option value="default">default</option>
              )}
            </select>
          </div>
          <div>
            <label className="block text-slate-300 mb-1">Default Environment</label>
            <select value={environment} onChange={(e) => setEnvironment(e.target.value)} className={inputCls}>
              <option value="production">production</option>
              <option value="staging">staging</option>
            </select>
          </div>
          <div>
            <label className="block text-slate-300 mb-1">Git Provider</label>
            <select value={gitProvider} onChange={(e) => setGitProvider(e.target.value as typeof gitProvider)} className={inputCls}>
              <option value="local">local</option>
              <option value="github">github</option>
              <option value="gitlab">gitlab</option>
            </select>
          </div>
          <div>
            <label className="block text-slate-300 mb-1">Argo CD Mode</label>
            <select value={argoMode} onChange={(e) => setArgoMode(e.target.value as typeof argoMode)} className={inputCls}>
              <option value="byo">byo</option>
              <option value="hub-managed">hub-managed</option>
            </select>
          </div>
        </div>
        <div>
          <label className="block text-slate-300 mb-1">Git Repo URL Template (%s = cluster)</label>
          <input value={repoTemplate} onChange={(e) => setRepoTemplate(e.target.value)} className={`${inputCls} font-mono`} />
        </div>

        <div className="flex justify-end gap-2 pt-2">
          <button type="button" onClick={onClose} className="rounded-lg px-4 py-2 text-slate-300 hover:bg-[#162032]">
            Cancel
          </button>
          <button
            type="submit"
            disabled={submitting}
            className="rounded-lg bg-emerald-500 hover:bg-emerald-400 disabled:opacity-50 text-slate-950 font-semibold px-4 py-2"
          >
            {submitting ? 'Syncing...' : 'Sync Rancher Clusters'}
          </button>
        </div>
      </form>
    </div>
  );
}

export function EmitSignalModal({
  token,
  clusters,
  defaultClusterId,
  onClose,
  onUnauthorized,
  onEmitted,
}: {
  token: string;
  clusters: Cluster[];
  defaultClusterId: string;
  onClose: () => void;
  onUnauthorized: () => void;
  onEmitted: (proposal: Proposal | null) => void;
}) {
  useEscapeKey(onClose);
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
      if (ex instanceof ApiError && ex.status === 401) {
        onUnauthorized();
        return;
      }
      setErr(ex instanceof Error ? ex.message : 'Failed to emit signal');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="fixed inset-0 bg-black/75 backdrop-blur-sm z-50 flex items-center justify-center p-6">
      <form onSubmit={submit} className="bg-[#111927] border border-[#1f2d42] rounded-2xl max-w-md w-full p-6 space-y-4 text-xs shadow-2xl">
        <div className="flex items-center justify-between">
          <h3 className="text-base font-semibold text-white flex items-center gap-2">
            <AlertTriangle className="w-4 h-4 text-amber-400" />
            Simulate Workload Signal
          </h3>
          <button type="button" onClick={onClose} className="p-1 text-slate-400 hover:text-white">
            <X className="w-4 h-4" />
          </button>
        </div>
        {err && <div className="rounded-lg bg-rose-500/10 border border-rose-500/30 p-2.5 text-rose-300">{err}</div>}

        <div>
          <label className="block text-slate-300 mb-1">Cluster</label>
          <select value={clusterId} onChange={(e) => setClusterId(e.target.value)} className={inputCls}>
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
            <select value={sigType} onChange={(e) => setSigType(e.target.value)} className={inputCls}>
              <option value="OOMKilled">OOMKilled (Rightsize Memory)</option>
              <option value="CrashLoopBackOff">CrashLoopBackOff (Rollback)</option>
              <option value="HighSaturation">HighSaturation (Scale Replicas)</option>
              <option value="ProbeUnhealthy">ProbeUnhealthy (Tune Probe)</option>
            </select>
          </div>
          <div>
            <label className="block text-slate-300 mb-1">Severity</label>
            <select value={severity} onChange={(e) => setSeverity(e.target.value as typeof severity)} className={inputCls}>
              <option value="medium">medium</option>
              <option value="high">high</option>
              <option value="critical">critical</option>
            </select>
          </div>
          <div>
            <label className="block text-slate-300 mb-1">Namespace (kube-system = Deny)</label>
            <input value={namespace} onChange={(e) => setNamespace(e.target.value)} className={`${inputCls} font-mono`} />
          </div>
          <div>
            <label className="block text-slate-300 mb-1">Deployment Name</label>
            <input value={resourceName} onChange={(e) => setResourceName(e.target.value)} className={`${inputCls} font-mono`} />
          </div>
        </div>
        <div>
          <label className="block text-slate-300 mb-1">Signal Evidence</label>
          <input value={message} onChange={(e) => setMessage(e.target.value)} className={inputCls} />
        </div>
        <div className="flex justify-end gap-2 pt-2">
          <button type="button" onClick={onClose} className="rounded-lg px-4 py-2 text-slate-300 hover:bg-[#162032]">
            Cancel
          </button>
          <button
            type="submit"
            disabled={submitting}
            className="rounded-lg bg-amber-500 hover:bg-amber-400 disabled:opacity-50 text-slate-950 font-semibold px-4 py-2"
          >
            {submitting ? 'Evaluating...' : 'Evaluate Rules & Guardrails'}
          </button>
        </div>
      </form>
    </div>
  );
}

export function CreatePolicyModal({
  token,
  clusters,
  onClose,
  onUnauthorized,
  onCreated,
}: {
  token: string;
  clusters: Cluster[];
  onClose: () => void;
  onUnauthorized: () => void;
  onCreated: (name: string) => void;
}) {
  useEscapeKey(onClose);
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
  const [minConfidence, setMinConfidence] = useState(0.92);
  const [requireSignedRunbook, setRequireSignedRunbook] = useState(true);

  // V3 Guarded Cross-Cluster fields
  const [crossClusterEnabled, setCrossClusterEnabled] = useState(false);
  const [maxClusters, setMaxClusters] = useState(3);
  const [canaryFirst, setCanaryFirst] = useState(true);
  const [allowCrossClusterAutoGit, setAllowCrossClusterAutoGit] = useState(false);

  const [err, setErr] = useState('');
  const [submitting, setSubmitting] = useState(false);

  // Keep clusterId synced when switching from propose ("All clusters") to auto-git or cluster scope
  useEffect(() => {
    if ((effect === 'auto-git' || scope === 'cluster') && !crossClusterEnabled && !clusterId && clusters.length > 0) {
      setClusterId(clusters[0].id);
    }
  }, [effect, scope, crossClusterEnabled, clusterId, clusters]);

  const toggleRunbook = (rb: string) => {
    setSelectedRunbooks((prev) => (prev.includes(rb) ? prev.filter((x) => x !== rb) : [...prev, rb]));
  };

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (submitting) return;
    if (scope === 'cluster' && !clusterId) {
      setErr('Cluster-scoped policies require a target cluster.');
      return;
    }
    if (effect === 'auto-git' && !crossClusterEnabled && !clusterId) {
      setErr('Single-cluster auto-git requires a bound cluster (or enable V3 Guarded Cross-Cluster Policy).');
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
          cluster_id: scope === 'global' || crossClusterEnabled ? '' : clusterId,
          namespace: scope === 'namespace' ? namespace : '',
          priority: Number(priority),
          effect,
          constraints: {
            max_replica_delta: Number(maxReplicaDelta),
            required_reviewers: effect === 'auto-git' ? 0 : Number(requiredReviewers),
            allowlisted_runbooks: effect === 'auto-git' ? selectedRunbooks : undefined,
            min_confidence: effect === 'auto-git' ? Number(minConfidence) : undefined,
            require_signed_runbook: effect === 'auto-git' ? requireSignedRunbook : undefined,
            cross_cluster: crossClusterEnabled
              ? {
                  enabled: true,
                  max_clusters: Number(maxClusters),
                  canary_first: canaryFirst,
                  allow_cross_cluster_auto_git: effect === 'auto-git' ? allowCrossClusterAutoGit : false,
                  required_quorum_reviewers: Number(requiredReviewers),
                }
              : undefined,
          },
        }),
      });
      onCreated(name);
    } catch (ex: unknown) {
      if (ex instanceof ApiError && ex.status === 401) {
        onUnauthorized();
        return;
      }
      setErr(ex instanceof Error ? ex.message : 'Failed to apply GuardrailPolicy');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="fixed inset-0 bg-black/75 backdrop-blur-sm z-50 flex items-center justify-center p-6">
      <form onSubmit={submit} className="bg-[#111927] border border-[#1f2d42] rounded-2xl max-w-lg w-full p-6 space-y-4 text-xs shadow-2xl max-h-[90vh] overflow-y-auto">
        <div className="flex items-center justify-between">
          <h3 className="text-base font-semibold text-white flex items-center gap-2">
            <Shield className="w-4 h-4 text-sky-400" />
            Create GuardrailPolicy
          </h3>
          <button type="button" onClick={onClose} className="p-1 text-slate-400 hover:text-white">
            <X className="w-4 h-4" />
          </button>
        </div>
        {err && <div className="rounded-lg bg-rose-500/10 border border-rose-500/30 p-2.5 text-rose-300">{err}</div>}

        <div>
          <label className="block text-slate-300 mb-1">Policy Name</label>
          <input value={name} onChange={(e) => setName(e.target.value)} required className={`${inputCls} font-mono`} />
        </div>

        <div className="grid grid-cols-2 gap-3">
          <div>
            <label className="block text-slate-300 mb-1">Effect</label>
            <select
              value={effect}
              onChange={(e) => setEffect(e.target.value as typeof effect)}
              className={inputCls}
            >
              <option value="propose">propose (Open Git PR)</option>
              <option value="auto-git">auto-git (Allowlisted Autonomous Merge)</option>
              <option value="deny">deny (Block Mutation)</option>
            </select>
          </div>
          <div>
            <label className="block text-slate-300 mb-1">Scope</label>
            <select
              value={scope}
              onChange={(e) => setScope(e.target.value as typeof scope)}
              className={inputCls}
            >
              <option value="global">global</option>
              <option value="cluster" disabled={!hasClusters}>
                cluster
              </option>
              <option value="namespace">namespace</option>
            </select>
          </div>
        </div>

        {scope !== 'global' && !crossClusterEnabled && (
          <div>
            <label className="block text-slate-300 mb-1">Target Cluster</label>
            <select value={clusterId} onChange={(e) => setClusterId(e.target.value)} className={inputCls}>
              {scope === 'namespace' && effect !== 'auto-git' && <option value="">All clusters</option>}
              {clusters.map((c) => (
                <option key={c.id} value={c.id}>
                  {c.name} ({c.id})
                </option>
              ))}
            </select>
          </div>
        )}

        {scope === 'namespace' && (
          <div>
            <label className="block text-slate-300 mb-1">Target Namespace</label>
            <input value={namespace} onChange={(e) => setNamespace(e.target.value)} required className={`${inputCls} font-mono`} />
          </div>
        )}

        {effect === 'auto-git' && (
          <div className="rounded-xl bg-emerald-950/20 border border-emerald-500/30 p-3.5 space-y-2.5">
            <div className="font-semibold text-emerald-300">Allowlisted Runbooks (Required for auto-git)</div>
            <div className="grid grid-cols-2 gap-1.5">
              {KNOWN_RUNBOOKS.map((rb) => (
                <label key={rb} className="flex items-center gap-1.5 font-mono text-[11px] text-slate-200 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={selectedRunbooks.includes(rb)}
                    onChange={() => toggleRunbook(rb)}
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
                  step="0.01"
                  min={0.5}
                  max={1}
                  value={minConfidence}
                  onChange={(e) => setMinConfidence(Number(e.target.value))}
                  className={`${inputCls} font-mono`}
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

        {/* V3 Cross-Cluster Guardrail Section */}
        <div className="rounded-xl bg-[#162032] border border-[#1f2d42] p-3.5 space-y-2.5">
          <label className="flex items-center justify-between cursor-pointer">
            <span className="font-semibold text-sky-300 flex items-center gap-1.5">
              <Lock className="w-3.5 h-3.5 text-amber-400" />
              V3 Guarded Cross-Cluster Blast-Radius Controls
            </span>
            <input
              type="checkbox"
              checked={crossClusterEnabled}
              onChange={(e) => {
                setCrossClusterEnabled(e.target.checked);
                if (e.target.checked) setScope('global');
              }}
            />
          </label>
          {crossClusterEnabled && (
            <div className="grid grid-cols-2 gap-3 pt-1">
              <div>
                <label className="block text-slate-300 mb-1">Max Clusters Blast Radius</label>
                <input
                  type="number"
                  min={1}
                  max={50}
                  value={maxClusters}
                  onChange={(e) => setMaxClusters(Number(e.target.value))}
                  className={inputCls}
                />
              </div>
              <div className="space-y-1.5 pt-2">
                <label className="flex items-center gap-1.5 text-slate-200 cursor-pointer">
                  <input type="checkbox" checked={canaryFirst} onChange={(e) => setCanaryFirst(e.target.checked)} />
                  Stage Canary Cluster First
                </label>
                {effect === 'auto-git' && (
                  <label className="flex items-center gap-1.5 text-amber-300 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={allowCrossClusterAutoGit}
                      onChange={(e) => setAllowCrossClusterAutoGit(e.target.checked)}
                    />
                    Allow Cross-Cluster auto-git (≥0.90 conf)
                  </label>
                )}
              </div>
            </div>
          )}
        </div>

        <div className="grid grid-cols-3 gap-2">
          <div>
            <label className="block text-slate-300 mb-1">Priority</label>
            <input type="number" value={priority} onChange={(e) => setPriority(Number(e.target.value))} className={inputCls} />
          </div>
          <div>
            <label className="block text-slate-300 mb-1">Max Δ Replicas</label>
            <input type="number" value={maxReplicaDelta} onChange={(e) => setMaxReplicaDelta(Number(e.target.value))} className={inputCls} />
          </div>
          <div>
            <label className="block text-slate-300 mb-1">Min Reviewers</label>
            <input
              type="number"
              disabled={effect === 'auto-git'}
              value={effect === 'auto-git' ? 0 : requiredReviewers}
              onChange={(e) => setRequiredReviewers(Number(e.target.value))}
              className={`${inputCls} disabled:opacity-50`}
            />
          </div>
        </div>

        <div className="flex justify-end gap-2 pt-2">
          <button type="button" onClick={onClose} className="rounded-lg px-4 py-2 text-slate-300 hover:bg-[#162032]">
            Cancel
          </button>
          <button
            type="submit"
            disabled={submitting}
            className="rounded-lg bg-sky-500 hover:bg-sky-400 disabled:opacity-50 text-slate-950 font-semibold px-4 py-2"
          >
            {submitting ? 'Applying...' : 'Apply Policy'}
          </button>
        </div>
      </form>
    </div>
  );
}

export function CrossClusterCanaryModal({
  token,
  clusters,
  onClose,
  onUnauthorized,
  onTriggered,
}: {
  token: string;
  clusters: Cluster[];
  onClose: () => void;
  onUnauthorized: () => void;
  onTriggered: (res: CrossClusterProposalResponse) => void;
}) {
  useEscapeKey(onClose);
  const [selectedIds, setSelectedIds] = useState<string[]>(clusters.map((c) => c.id));
  const [signalType, setSignalType] = useState('HighSaturation');
  const [severity, setSeverity] = useState<'medium' | 'high' | 'critical'>('high');
  const [namespace, setNamespace] = useState('payments');
  const [resourceName, setResourceName] = useState('checkout-api');
  const [message, setMessage] = useState('Coordinated fleet-wide saturation remediation with canary staging');
  const [err, setErr] = useState('');
  const [submitting, setSubmitting] = useState(false);

  const toggleCluster = (cid: string) => {
    setSelectedIds((prev) => (prev.includes(cid) ? prev.filter((x) => x !== cid) : [...prev, cid]));
  };

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (submitting) return;
    if (selectedIds.length === 0) {
      setErr('Select at least one target cluster.');
      return;
    }
    setErr('');
    setSubmitting(true);
    try {
      const res = await apiFetch<CrossClusterProposalResponse>('/api/v1/proposals/cross-cluster', token, {
        method: 'POST',
        body: JSON.stringify({
          cluster_ids: selectedIds,
          signal_type: signalType,
          severity,
          namespace,
          kind: 'Deployment',
          resource_name: resourceName,
          message,
        }),
      });
      onTriggered(res);
    } catch (ex: unknown) {
      if (ex instanceof ApiError && ex.status === 401) {
        onUnauthorized();
        return;
      }
      setErr(ex instanceof Error ? ex.message : 'Cross-cluster proposal failed');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="fixed inset-0 bg-black/75 backdrop-blur-sm z-50 flex items-center justify-center p-6">
      <form onSubmit={submit} className="bg-[#111927] border border-[#1f2d42] rounded-2xl max-w-md w-full p-6 space-y-4 text-xs shadow-2xl">
        <div className="flex items-center justify-between">
          <h3 className="text-base font-semibold text-white flex items-center gap-2">
            <Layers className="w-4 h-4 text-sky-400" />
            Coordinated Cross-Cluster Canary Rollout
          </h3>
          <button type="button" onClick={onClose} className="p-1 text-slate-400 hover:text-white">
            <X className="w-4 h-4" />
          </button>
        </div>
        {err && <div className="rounded-lg bg-rose-500/10 border border-rose-500/30 p-2.5 text-rose-300">{err}</div>}

        <div>
          <label className="block text-slate-300 mb-1.5">Target Fleet Clusters (1st selected = Canary)</label>
          <div className="rounded-xl bg-[#0b111e] border border-[#1f2d42] p-2.5 max-h-36 overflow-y-auto space-y-1.5">
            {clusters.map((c) => (
              <label key={c.id} className="flex items-center justify-between gap-2 cursor-pointer text-slate-200">
                <span className="flex items-center gap-2 font-mono">
                  <input
                    type="checkbox"
                    checked={selectedIds.includes(c.id)}
                    onChange={() => toggleCluster(c.id)}
                  />
                  {c.name}
                </span>
                <span className="text-[10px] text-slate-500 uppercase">{c.environment}</span>
              </label>
            ))}
          </div>
        </div>

        <div className="grid grid-cols-2 gap-3">
          <div>
            <label className="block text-slate-300 mb-1">Signal Type</label>
            <select value={signalType} onChange={(e) => setSignalType(e.target.value)} className={inputCls}>
              <option value="HighSaturation">HighSaturation</option>
              <option value="OOMKilled">OOMKilled</option>
              <option value="CrashLoopBackOff">CrashLoopBackOff</option>
              <option value="ProbeUnhealthy">ProbeUnhealthy</option>
            </select>
          </div>
          <div>
            <label className="block text-slate-300 mb-1">Severity</label>
            <select value={severity} onChange={(e) => setSeverity(e.target.value as typeof severity)} className={inputCls}>
              <option value="medium">medium</option>
              <option value="high">high</option>
              <option value="critical">critical</option>
            </select>
          </div>
          <div>
            <label className="block text-slate-300 mb-1">Namespace</label>
            <input value={namespace} onChange={(e) => setNamespace(e.target.value)} className={`${inputCls} font-mono`} />
          </div>
          <div>
            <label className="block text-slate-300 mb-1">Deployment</label>
            <input value={resourceName} onChange={(e) => setResourceName(e.target.value)} className={`${inputCls} font-mono`} />
          </div>
        </div>
        <div>
          <label className="block text-slate-300 mb-1">Rollout Rationale</label>
          <input value={message} onChange={(e) => setMessage(e.target.value)} className={inputCls} />
        </div>

        <div className="flex justify-end gap-2 pt-2">
          <button type="button" onClick={onClose} className="rounded-lg px-4 py-2 text-slate-300 hover:bg-[#162032]">
            Cancel
          </button>
          <button
            type="submit"
            disabled={submitting}
            className="rounded-lg bg-sky-500 hover:bg-sky-400 disabled:opacity-50 text-slate-950 font-semibold px-4 py-2"
          >
            {submitting ? 'Staging Canary...' : 'Trigger Canary Proposals'}
          </button>
        </div>
      </form>
    </div>
  );
}

export function EnableSidecarModal({
  token,
  clusters,
  defaultClusterId,
  defaultNamespace = 'payments',
  defaultWorkloadName = 'checkout-api',
  onClose,
  onUnauthorized,
  onEnabled,
}: {
  token: string;
  clusters: Cluster[];
  defaultClusterId: string;
  defaultNamespace?: string;
  defaultWorkloadName?: string;
  onClose: () => void;
  onUnauthorized: () => void;
  onEnabled: (sb: SidecarBinding) => void;
}) {
  useEscapeKey(onClose);
  const [clusterId, setClusterId] = useState(defaultClusterId);
  const [namespace, setNamespace] = useState(defaultNamespace);
  const [workloadKind, setWorkloadKind] = useState<'Deployment' | 'StatefulSet' | 'DaemonSet'>('Deployment');
  const [workloadName, setWorkloadName] = useState(defaultWorkloadName);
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
      if (ex instanceof ApiError && ex.status === 401) {
        onUnauthorized();
        return;
      }
      setErr(ex instanceof Error ? ex.message : 'Failed to enable sidecar');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="fixed inset-0 bg-black/75 backdrop-blur-sm z-50 flex items-center justify-center p-6">
      <form onSubmit={submit} className="bg-[#111927] border border-[#1f2d42] rounded-2xl max-w-md w-full p-6 space-y-4 text-xs shadow-2xl">
        <div className="flex items-center justify-between">
          <h3 className="text-base font-semibold text-white flex items-center gap-2">
            <Eye className="w-4 h-4 text-sky-400" />
            Enable Opt-In Workload Sidecar
          </h3>
          <button type="button" onClick={onClose} className="p-1 text-slate-400 hover:text-white">
            <X className="w-4 h-4" />
          </button>
        </div>
        {err && <div className="rounded-lg bg-rose-500/10 border border-rose-500/30 p-2.5 text-rose-300">{err}</div>}
        <div>
          <label className="block text-slate-300 mb-1">Cluster</label>
          <select value={clusterId} onChange={(e) => setClusterId(e.target.value)} className={inputCls}>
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
            <input value={namespace} onChange={(e) => setNamespace(e.target.value)} required className={`${inputCls} font-mono`} />
          </div>
          <div>
            <label className="block text-slate-300 mb-1">Workload Kind</label>
            <select value={workloadKind} onChange={(e) => setWorkloadKind(e.target.value as typeof workloadKind)} className={inputCls}>
              <option value="Deployment">Deployment</option>
              <option value="StatefulSet">StatefulSet</option>
              <option value="DaemonSet">DaemonSet</option>
            </select>
          </div>
          <div>
            <label className="block text-slate-300 mb-1">Workload Name</label>
            <input value={workloadName} onChange={(e) => setWorkloadName(e.target.value)} required className={`${inputCls} font-mono`} />
          </div>
          <div>
            <label className="block text-slate-300 mb-1">Metrics Port</label>
            <input type="number" min={1} max={65535} value={metricsPort} onChange={(e) => setMetricsPort(Number(e.target.value))} className={`${inputCls} font-mono`} />
          </div>
        </div>
        <div>
          <label className="block text-slate-300 mb-1">Log Tail Buffer Lines</label>
          <input type="number" min={1} max={5000} value={logTailLines} onChange={(e) => setLogTailLines(Number(e.target.value))} className={`${inputCls} font-mono`} />
        </div>
        <div className="rounded-lg bg-[#0b111e] border border-[#1f2d42] px-3 py-2 text-[11px] text-slate-400">
          Injected container runs non-root with <code>readOnlyRootFilesystem: true</code>, drops <code>ALL</code> capabilities, and receives zero Git or LLM credentials.
        </div>
        <div className="flex justify-end gap-2 pt-2">
          <button type="button" onClick={onClose} className="rounded-lg px-4 py-2 text-slate-300 hover:bg-[#162032]">
            Cancel
          </button>
          <button
            type="submit"
            disabled={submitting}
            className="rounded-lg bg-sky-500 hover:bg-sky-400 disabled:opacity-50 text-slate-950 font-semibold px-4 py-2"
          >
            {submitting ? 'Enabling...' : 'Enable Sidecar'}
          </button>
        </div>
      </form>
    </div>
  );
}

export function CreateTenantModal({
  token,
  onClose,
  onUnauthorized,
  onCreated,
}: {
  token: string;
  onClose: () => void;
  onUnauthorized: () => void;
  onCreated: (tenant: Tenant) => void;
}) {
  useEscapeKey(onClose);
  const [slug, setSlug] = useState('payments-team');
  const [name, setName] = useState('Payments Platform Team');
  const [maxClusters, setMaxClusters] = useState(10);
  const [allowedOrgs, setAllowedOrgs] = useState('acme, acme-payments');
  const [policyRepoURL, setPolicyRepoURL] = useState('https://github.com/acme/global-guardrails');
  const [err, setErr] = useState('');
  const [submitting, setSubmitting] = useState(false);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (submitting) return;
    setErr('');
    setSubmitting(true);
    try {
      const orgList = allowedOrgs
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      const created = await apiFetch<Tenant>('/api/v1/tenants', token, {
        method: 'POST',
        body: JSON.stringify({
          id: slug,
          slug,
          name,
          max_clusters: Number(maxClusters),
          allowed_git_orgs: orgList,
          global_policy_repo_url: policyRepoURL.trim() || undefined,
        }),
      });
      onCreated(created);
    } catch (ex: unknown) {
      if (ex instanceof ApiError && ex.status === 401) {
        onUnauthorized();
        return;
      }
      setErr(ex instanceof Error ? ex.message : 'Failed to create tenant');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="fixed inset-0 bg-black/75 backdrop-blur-sm z-50 flex items-center justify-center p-6">
      <form onSubmit={submit} className="bg-[#111927] border border-[#1f2d42] rounded-2xl max-w-md w-full p-6 space-y-4 text-xs shadow-2xl">
        <div className="flex items-center justify-between">
          <h3 className="text-base font-semibold text-white flex items-center gap-2">
            <Building2 className="w-4 h-4 text-sky-400" />
            Create Soft Multi-Tenant Boundary
          </h3>
          <button type="button" onClick={onClose} className="p-1 text-slate-400 hover:text-white">
            <X className="w-4 h-4" />
          </button>
        </div>
        {err && <div className="rounded-lg bg-rose-500/10 border border-rose-500/30 p-2.5 text-rose-300">{err}</div>}

        <div className="grid grid-cols-2 gap-3">
          <div>
            <label className="block text-slate-300 mb-1">Tenant ID / Slug (DNS-1123)</label>
            <input value={slug} onChange={(e) => setSlug(e.target.value)} required className={`${inputCls} font-mono`} />
          </div>
          <div>
            <label className="block text-slate-300 mb-1">Max Clusters Quota</label>
            <input type="number" min={0} max={1000} value={maxClusters} onChange={(e) => setMaxClusters(Number(e.target.value))} className={inputCls} />
          </div>
        </div>
        <div>
          <label className="block text-slate-300 mb-1">Display Name</label>
          <input value={name} onChange={(e) => setName(e.target.value)} required className={inputCls} />
        </div>
        <div>
          <label className="block text-slate-300 mb-1">Allowed Git Organizations (comma-separated)</label>
          <input value={allowedOrgs} onChange={(e) => setAllowedOrgs(e.target.value)} className={`${inputCls} font-mono`} />
        </div>
        <div>
          <label className="block text-slate-300 mb-1">Global Hub-of-Hubs Policy Repo URL (Optional)</label>
          <input value={policyRepoURL} onChange={(e) => setPolicyRepoURL(e.target.value)} className={`${inputCls} font-mono`} />
        </div>

        <div className="flex justify-end gap-2 pt-2">
          <button type="button" onClick={onClose} className="rounded-lg px-4 py-2 text-slate-300 hover:bg-[#162032]">
            Cancel
          </button>
          <button
            type="submit"
            disabled={submitting}
            className="rounded-lg bg-sky-500 hover:bg-sky-400 disabled:opacity-50 text-slate-950 font-semibold px-4 py-2"
          >
            {submitting ? 'Creating...' : 'Create Tenant'}
          </button>
        </div>
      </form>
    </div>
  );
}

const DEFAULT_RUNBOOK_YAML = `apiVersion: opencube.io/v1alpha1
kind: Runbook
metadata:
  name: payments-oom-rightsize
spec:
  description: Rightsize memory (+50% up to 4Gi) on OOMKilled workloads in payments namespace
  signal_types:
    - OOMKilled
  namespace_pattern: payments
  action: rightsize-memory
  patch_strategy: auto
  patch_params:
    memory_bump_percent: "50"
    max_memory_mi: "4096"
  confidence: 0.94
  priority: 120
  enabled: true
`;

export function ApplyRunbookModal({
  token,
  isAdmin,
  onClose,
  onUnauthorized,
  onApplied,
}: {
  token: string;
  isAdmin: boolean;
  onClose: () => void;
  onUnauthorized: () => void;
  onApplied: (rb: Runbook) => void;
}) {
  useEscapeKey(onClose);
  const [yamlText, setYamlText] = useState(DEFAULT_RUNBOOK_YAML);
  const [signRunbook, setSignRunbook] = useState(isAdmin);
  const [err, setErr] = useState('');
  const [submitting, setSubmitting] = useState(false);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (submitting) return;
    setErr('');
    setSubmitting(true);
    try {
      const qs = isAdmin && signRunbook ? '?sign=true' : '';
      const applied = await apiFetch<Runbook>(`/api/v1/runbooks${qs}`, token, {
        method: 'POST',
        headers: { 'Content-Type': 'application/yaml' },
        body: yamlText,
      });
      onApplied(applied);
    } catch (ex: unknown) {
      if (ex instanceof ApiError && ex.status === 401) {
        onUnauthorized();
        return;
      }
      setErr(ex instanceof Error ? ex.message : 'Failed to apply Runbook');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="fixed inset-0 bg-black/75 backdrop-blur-sm z-50 flex items-center justify-center p-6">
      <form
        onSubmit={submit}
        className="bg-[#111927] border border-[#1f2d42] rounded-2xl max-w-2xl w-full p-6 space-y-4 text-xs shadow-2xl"
      >
        <div className="flex items-center justify-between">
          <h3 className="text-base font-semibold text-white flex items-center gap-2">
            <BookOpen className="w-4 h-4 text-sky-400" />
            Apply Custom Runbook CRD (YAML)
          </h3>
          <button type="button" onClick={onClose} className="p-1 text-slate-400 hover:text-white">
            <X className="w-4 h-4" />
          </button>
        </div>
        {err && <div className="rounded-lg bg-rose-500/10 border border-rose-500/30 p-2.5 text-rose-300">{err}</div>}

        <div>
          <label className="block text-slate-300 mb-1.5">
            Declarative <code className="text-sky-300">runbooks.opencube.io/v1alpha1</code> YAML
          </label>
          <textarea
            value={yamlText}
            onChange={(e) => setYamlText(e.target.value)}
            rows={15}
            required
            spellCheck={false}
            className="w-full rounded-xl bg-[#0b111e] border border-[#1f2d42] focus:border-sky-500 focus:outline-none p-3 font-mono text-xs text-slate-100 leading-relaxed"
          />
        </div>

        {isAdmin && (
          <label className="flex items-center gap-2 text-emerald-300 cursor-pointer">
            <input
              type="checkbox"
              checked={signRunbook}
              onChange={(e) => setSignRunbook(e.target.checked)}
              className="rounded border-slate-700"
            />
            <span>
              Cryptographically sign with Hub HMAC-SHA256 (<code className="font-mono">?sign=true</code>) for{' '}
              <code className="font-mono">require_signed_runbook</code> auto-git policies
            </span>
          </label>
        )}

        <div className="flex justify-end gap-2 pt-2">
          <button type="button" onClick={onClose} className="rounded-lg px-4 py-2 text-slate-300 hover:bg-[#162032]">
            Cancel
          </button>
          <button
            type="submit"
            disabled={submitting}
            className="rounded-lg bg-sky-500 hover:bg-sky-400 disabled:opacity-50 text-slate-950 font-semibold px-4 py-2"
          >
            {submitting ? 'Applying...' : 'Apply Runbook'}
          </button>
        </div>
      </form>
    </div>
  );
}

