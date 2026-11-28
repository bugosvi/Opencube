import React, { useMemo, useState } from 'react';
import {
  BookOpen,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  ExternalLink,
  Eye,
  FileCode2,
  GitBranch,
  Layers,
  Plus,
  RotateCcw,
  Search,
  Shield,
  ShieldCheck,
  Sparkles,
  Trash2,
  Wrench,
  XCircle,
} from 'lucide-react';
import {
  AuditEvent,
  GuardrailPolicy,
  Incident,
  NavSection,
  Principal,
  Proposal,
  Runbook,
  SidecarBinding,
  safeHttpUrl,
} from '../api';
import { DiffViewer, EffectPill, ProposalStatusPill, SeverityPill } from './Badge';

interface GitOpsViewsProps {
  nav: Extract<NavSection, 'proposals' | 'incidents' | 'policies' | 'runbooks' | 'sidecars' | 'audit'>;
  principal: Principal | null;
  isAdmin: boolean;
  canMutate: boolean;
  hasClusters: boolean;
  clusterNameMap: Record<string, string>;
  proposals: Proposal[];
  activeProposalId: string;
  onSelectProposalId: (id: string) => void;
  busyProposalId: string;
  onProposalDecision: (proposalId: string, action: 'approve' | 'reject') => void;
  onVerifyProposal: (proposalId: string) => void;
  onRollbackProposal: (proposalId: string) => void;
  onOpenCrossClusterModal: () => void;
  incidents: Incident[];
  busyIncidentId: string;
  onRunIncidentRCA: (incidentId: string) => void;
  policies: GuardrailPolicy[];
  busyPolicyId: string;
  onOpenPolicyModal: () => void;
  onDeletePolicy: (policyId: string) => void;
  runbooks: Runbook[];
  busyRunbookId: string;
  onOpenRunbookModal: () => void;
  onDeleteRunbook: (runbookId: string) => void;
  sidecars: SidecarBinding[];
  busySidecarId: string;
  onOpenSidecarModal: () => void;
  onOpenSidecarYaml: (sidecarId: string) => void;
  onDisableSidecar: (sidecarId: string) => void;
  audits: AuditEvent[];
}

export function GitOpsViews({
  nav,
  principal,
  isAdmin,
  canMutate,
  hasClusters,
  clusterNameMap,
  proposals,
  activeProposalId,
  onSelectProposalId,
  busyProposalId,
  onProposalDecision,
  onVerifyProposal,
  onRollbackProposal,
  onOpenCrossClusterModal,
  incidents,
  busyIncidentId,
  onRunIncidentRCA,
  policies,
  busyPolicyId,
  onOpenPolicyModal,
  onDeletePolicy,
  runbooks,
  busyRunbookId,
  onOpenRunbookModal,
  onDeleteRunbook,
  sidecars,
  busySidecarId,
  onOpenSidecarModal,
  onOpenSidecarYaml,
  onDisableSidecar,
  audits,
}: GitOpsViewsProps) {
  const [auditSearch, setAuditSearch] = useState('');
  const [auditCategory, setAuditCategory] = useState<'all' | 'cluster' | 'policy' | 'proposal' | 'exec'>('all');
  const [expandedTraces, setExpandedTraces] = useState<Record<string, boolean>>({});

  const toggleTrace = (incidentId: string) =>
    setExpandedTraces((prev) => ({ ...prev, [incidentId]: !prev[incidentId] }));

  const selectedProposal = useMemo(
    () => proposals.find((p) => p.id === activeProposalId) || proposals[0] || null,
    [proposals, activeProposalId]
  );

  const filteredAudits = useMemo(() => {
    const q = auditSearch.trim().toLowerCase();
    return audits.filter((ev) => {
      if (auditCategory === 'cluster' && !ev.event_type.startsWith('cluster.') && !ev.event_type.startsWith('tenant.')) {
        return false;
      }
      if (auditCategory === 'policy' && !ev.event_type.startsWith('policy.')) {
        return false;
      }
      if (
        auditCategory === 'proposal' &&
        !ev.event_type.startsWith('proposal.') &&
        !ev.event_type.startsWith('signal.') &&
        !ev.event_type.startsWith('argo.')
      ) {
        return false;
      }
      if (auditCategory === 'exec' && ev.event_type !== 'pod.exec_diagnostic' && ev.event_type !== 'cluster.kubeconfig_exported') {
        return false;
      }
      if (!q) return true;
      return (
        ev.event_type.toLowerCase().includes(q) ||
        ev.actor_id.toLowerCase().includes(q) ||
        ev.evidence.toLowerCase().includes(q) ||
        (ev.cluster_id || '').toLowerCase().includes(q) ||
        (ev.effect || '').toLowerCase().includes(q)
      );
    });
  }, [audits, auditSearch, auditCategory]);

  // 1. PROPOSALS & PRS
  if (nav === 'proposals') {
    return (
      <div className="space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-semibold text-white">GitOps Remediation Proposals &amp; Pull Requests ({proposals.length})</h2>
            <p className="text-xs text-slate-400">
              Desired-state YAML diffs evaluated against Guardrail policies and reconciled exclusively via Git PR + Argo CD.
            </p>
          </div>
          {canMutate && hasClusters && (
            <button
              type="button"
              onClick={onOpenCrossClusterModal}
              className="inline-flex items-center gap-1.5 rounded-lg bg-sky-500/15 hover:bg-sky-500/25 border border-sky-500/35 text-sky-300 font-medium px-3.5 py-2 text-xs transition"
            >
              <Layers className="w-3.5 h-3.5 text-sky-400" />
              Cross-Cluster Canary Proposal
            </button>
          )}
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
          {/* Master List */}
          <div className="lg:col-span-5 space-y-2.5">
            {proposals.length === 0 ? (
              <div className="rounded-xl border border-[#1f2d42] bg-[#111927] p-10 text-center text-xs text-slate-400">
                {canMutate ? (
                  <>
                    No remediation proposals yet. Click <strong className="text-slate-200">Simulate Signal</strong> in the top bar to evaluate rules &amp; Guardrails.
                  </>
                ) : (
                  'No remediation proposals yet. Proposals created by operators or cluster signals will appear here.'
                )}
              </div>
            ) : (
              proposals.map((p) => {
                const reqRev = Math.max(p.required_reviewers || 1, 1);
                const appCount = p.approvals?.length ?? 0;
                const isSelected = selectedProposal?.id === p.id;
                return (
                  <button
                    key={p.id}
                    type="button"
                    onClick={() => onSelectProposalId(p.id)}
                    className={`w-full text-left rounded-xl border p-4 transition ${
                      isSelected
                        ? 'bg-[#162032] border-sky-500/60 shadow-lg shadow-sky-950/30'
                        : 'bg-[#111927] border-[#1f2d42] hover:border-[#2b3e5b]'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2 mb-1.5">
                      <span className="font-mono text-[11px] text-slate-400 truncate">
                        {p.id} · {clusterNameMap[p.cluster_id] || p.cluster_id}
                      </span>
                      <ProposalStatusPill status={p.status} />
                    </div>
                    <div className="text-sm font-medium text-white line-clamp-1">{p.title}</div>
                    <div className="flex flex-wrap items-center gap-2 mt-2 text-[11px] text-slate-400">
                      <SeverityPill severity={p.severity} />
                      <span className="font-mono text-slate-300">
                        {p.namespace}/{p.resource_name}
                      </span>
                      {p.is_canary && (
                        <span className="px-1.5 py-0.5 rounded bg-amber-500/15 border border-amber-500/30 text-[10px] font-semibold uppercase text-amber-300">
                          canary
                        </span>
                      )}
                      <span className="ml-auto font-mono tabular-nums">
                        {p.effect === 'auto-git' ? (
                          <span className="text-emerald-300">auto-git</span>
                        ) : (
                          `${appCount}/${reqRev} approvals`
                        )}
                      </span>
                    </div>
                  </button>
                );
              })
            )}
          </div>

          {/* Detail Panel */}
          <div className="lg:col-span-7">
            {selectedProposal ? (
              (() => {
                const reqRev = Math.max(selectedProposal.required_reviewers || 1, 1);
                const approvals = selectedProposal.approvals ?? [];
                const progressPct =
                  selectedProposal.effect === 'auto-git'
                    ? 100
                    : Math.min(100, Math.round((approvals.length / reqRev) * 100));
                const alreadyApproved = principal ? approvals.includes(principal.actor_id) : false;
                const isBusy = busyProposalId === selectedProposal.id;
                const prHref = safeHttpUrl(selectedProposal.pr_url);
                const argoUiHref = safeHttpUrl(selectedProposal.argo_ui_url);
                const monUiHref = safeHttpUrl(selectedProposal.monitoring_url);

                return (
                  <div className="rounded-xl bg-[#111927] border border-[#1f2d42] p-6 space-y-5">
                    <div className="flex flex-wrap items-start justify-between gap-4">
                      <div className="space-y-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <ProposalStatusPill status={selectedProposal.status} />
                          <SeverityPill severity={selectedProposal.severity} />
                          <EffectPill effect={selectedProposal.effect} />
                          {selectedProposal.is_canary && (
                            <span className="px-2 py-0.5 rounded text-[10px] uppercase font-semibold bg-amber-500/15 text-amber-300 border border-amber-500/30">
                              canary stage
                            </span>
                          )}
                          {selectedProposal.coordination_id && (
                            <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-sky-500/15 text-sky-300 border border-sky-500/30">
                              {selectedProposal.coordination_id}
                            </span>
                          )}
                          {typeof selectedProposal.confidence === 'number' && selectedProposal.confidence > 0 && (
                            <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-indigo-500/15 text-indigo-200 border border-indigo-500/30 tabular-nums">
                              conf {(selectedProposal.confidence * 100).toFixed(0)}%
                            </span>
                          )}
                        </div>
                        <h3 className="text-base font-semibold text-white pt-1">{selectedProposal.title}</h3>
                        <p className="text-xs text-slate-300">{selectedProposal.rationale}</p>
                        {selectedProposal.rca_summary && (
                          <p className="text-xs text-sky-300">RCA: {selectedProposal.rca_summary}</p>
                        )}
                      </div>

                      {canMutate && selectedProposal.status === 'proposed' && (
                        <div className="flex items-center gap-2">
                          <button
                            type="button"
                            onClick={() => onProposalDecision(selectedProposal.id, 'approve')}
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
                            type="button"
                            onClick={() => onProposalDecision(selectedProposal.id, 'reject')}
                            disabled={isBusy}
                            className="inline-flex items-center gap-1.5 rounded-lg bg-rose-500/15 hover:bg-rose-500/25 disabled:opacity-50 border border-rose-500/40 text-rose-300 font-medium px-3 py-2 text-xs transition"
                          >
                            <XCircle className="w-4 h-4" />
                            Reject
                          </button>
                        </div>
                      )}

                      {canMutate && (selectedProposal.status === 'approved' || selectedProposal.status === 'synced') && (
                        <div className="flex flex-wrap items-center gap-2">
                          {!selectedProposal.verified_at && (
                            <button
                              type="button"
                              onClick={() => onVerifyProposal(selectedProposal.id)}
                              disabled={isBusy}
                              className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-500/15 hover:bg-emerald-500/25 disabled:opacity-50 border border-emerald-500/40 text-emerald-300 font-semibold px-3 py-1.5 text-xs transition"
                            >
                              <ShieldCheck className="w-3.5 h-3.5" />
                              {isBusy ? 'Working...' : 'Verify Soak'}
                            </button>
                          )}
                          <button
                            type="button"
                            onClick={() => onRollbackProposal(selectedProposal.id)}
                            disabled={isBusy}
                            className="inline-flex items-center gap-1.5 rounded-lg bg-purple-500/15 hover:bg-purple-500/25 disabled:opacity-50 border border-purple-500/40 text-purple-300 font-semibold px-3 py-1.5 text-xs transition"
                          >
                            <RotateCcw className="w-3.5 h-3.5" />
                            {isBusy ? 'Rolling Back...' : 'Rollback Merge'}
                          </button>
                        </div>
                      )}
                    </div>

                    {/* Post-Merge Soak Verification / Rollback Status */}
                    {(selectedProposal.soak_until || selectedProposal.verified_at || selectedProposal.rolled_back_at) && (
                      <div
                        className={`rounded-xl border p-3.5 text-xs space-y-1.5 ${
                          selectedProposal.status === 'rolled_back'
                            ? 'bg-purple-500/10 border-purple-500/35 text-purple-200'
                            : selectedProposal.verified_at
                            ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-200'
                            : 'bg-amber-500/10 border-amber-500/30 text-amber-200'
                        }`}
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2 font-semibold">
                          <span>
                            {selectedProposal.status === 'rolled_back'
                              ? 'Git Revert Rollback Executed'
                              : selectedProposal.verified_at
                              ? `Soak Verified by ${selectedProposal.verified_by || 'operator'}`
                              : 'Post-Merge Soak Monitoring Active'}
                          </span>
                          {selectedProposal.rollback_commit_sha && (
                            <span className="font-mono text-[11px] px-2 py-0.5 rounded bg-black/25">
                              revert={selectedProposal.rollback_commit_sha.slice(0, 10)}
                            </span>
                          )}
                          {!selectedProposal.verified_at && selectedProposal.soak_until && selectedProposal.status !== 'rolled_back' && (
                            <span className="font-mono text-[11px]">
                              soak until {new Date(selectedProposal.soak_until).toLocaleTimeString()}
                            </span>
                          )}
                        </div>
                        {selectedProposal.rollback_reason && (
                          <div className="text-[11px] opacity-90">{selectedProposal.rollback_reason}</div>
                        )}
                      </div>
                    )}

                    {/* Multi-Approver Progress & Guardrail Trace */}
                    <div className="rounded-xl bg-[#162032] border border-[#1f2d42] p-4 space-y-3 text-xs">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-semibold text-slate-200 flex items-center gap-1.5">
                          <Shield className="w-4 h-4 text-sky-400" />
                          Policy <code className="text-sky-300 font-mono">{selectedProposal.policy_name}</code>
                        </span>
                        <span className="font-mono text-slate-300 tabular-nums">
                          {selectedProposal.effect === 'auto-git'
                            ? 'Autonomous Git Merge (0 reviewers)'
                            : `Reviewer Quorum: ${approvals.length}/${reqRev}`}
                        </span>
                      </div>

                      {/* Multi-Approver Progress Bar */}
                      <div className="h-2 w-full rounded-full bg-[#0b111e] border border-[#1f2d42] overflow-hidden">
                        <div
                          className={`h-full transition-all ${
                            selectedProposal.status === 'denied' || selectedProposal.status === 'rejected'
                              ? 'bg-rose-500'
                              : selectedProposal.status === 'rolled_back'
                              ? 'bg-purple-500'
                              : progressPct >= 100
                              ? 'bg-emerald-500'
                              : 'bg-sky-500'
                          }`}
                          style={{ width: `${progressPct}%` }}
                        />
                      </div>

                      <p className="text-slate-300">{selectedProposal.decision_reason}</p>

                      {approvals.length > 0 && (
                        <div className="text-[11px] text-emerald-300">
                          Approved by: <span className="font-mono">{approvals.join(', ')}</span>
                        </div>
                      )}

                      {selectedProposal.argo_sync_result && (
                        <div className="text-[11px] text-sky-300 pt-1.5 border-t border-[#1f2d42]">
                          GitOps / Argo CD Status: {selectedProposal.argo_sync_result}
                        </div>
                      )}

                      <div className="flex flex-wrap items-center gap-4 pt-1 text-[11px]">
                        {selectedProposal.git_branch && (
                          <span className="inline-flex items-center gap-1 font-mono text-slate-400">
                            <GitBranch className="w-3 h-3 text-sky-400" />
                            {selectedProposal.git_branch}
                          </span>
                        )}
                        {prHref && (
                          <a href={prHref} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 text-sky-400 hover:underline">
                            PR #{selectedProposal.pr_number} <ExternalLink className="w-3 h-3" />
                          </a>
                        )}
                        {argoUiHref && (
                          <a href={argoUiHref} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 text-indigo-400 hover:underline">
                            Argo CD App <ExternalLink className="w-3 h-3" />
                          </a>
                        )}
                        {monUiHref && (
                          <a href={monUiHref} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 text-amber-300 hover:underline">
                            Metrics Deep-Link <ExternalLink className="w-3 h-3" />
                          </a>
                        )}
                      </div>
                    </div>

                    {/* Unified YAML Diff */}
                    <div>
                      <div className="flex items-center justify-between text-xs text-slate-400 mb-1.5">
                        <span className="font-mono text-slate-300">{selectedProposal.file_path}</span>
                        <span>Reconciled via Git PR + Argo CD</span>
                      </div>
                      <DiffViewer diff={selectedProposal.unified_diff} />
                    </div>
                  </div>
                );
              })()
            ) : (
              <div className="rounded-xl border border-[#1f2d42] bg-[#111927] p-12 text-center text-xs text-slate-500">
                Select a proposal on the left to inspect its Guardrail evaluation trace and Unified YAML Diff.
              </div>
            )}
          </div>
        </div>
      </div>
    );
  }

  // 2. INCIDENTS & LLM RCA
  if (nav === 'incidents') {
    return (
      <div className="space-y-4">
        <div>
          <h2 className="text-sm font-semibold text-white">Incidents &amp; Hybrid LLM Root-Cause Analysis ({incidents.length})</h2>
          <p className="text-xs text-slate-400">
            Deterministic fast-path rules correlate Kubernetes, Prometheus, Alertmanager, OTel, and opt-in sidecar signals; BYO LLM enriches complex incidents with bounded read-only tool calls strictly at Hub scope.
          </p>
        </div>

        {incidents.length === 0 ? (
          <div className="rounded-xl border border-[#1f2d42] bg-[#111927] p-10 text-center text-xs text-slate-400">
            No correlated incidents recorded yet.
          </div>
        ) : (
          <div className="space-y-3">
            {incidents.map((inc) => {
              const monHref = safeHttpUrl(inc.monitoring_url);
              const isBusy = busyIncidentId === inc.id;
              const trace = inc.rca?.tool_trace || [];
              const traceOpen = Boolean(expandedTraces[inc.id]);
              return (
                <div key={inc.id} className="rounded-xl bg-[#111927] border border-[#1f2d42] p-5 space-y-3">
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div>
                      <div className="flex flex-wrap items-center gap-2 mb-1">
                        <SeverityPill severity={inc.severity} />
                        <span
                          className={`px-2 py-0.5 rounded text-[10px] uppercase font-semibold border ${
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
                        <span className="text-xs text-slate-500 tabular-nums">· {inc.signal_count} signal(s)</span>
                        {inc.proposal_id && (
                          <span className="font-mono text-[11px] px-2 py-0.5 rounded bg-sky-500/10 text-sky-300 border border-sky-500/25">
                            proposal={inc.proposal_id}
                          </span>
                        )}
                      </div>
                      <h3 className="text-sm font-semibold text-white">
                        {inc.summary || `${inc.signal_type} on ${inc.namespace}/${inc.resource_name}`}
                      </h3>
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
                          className="inline-flex items-center gap-1 rounded-lg bg-[#162032] border border-[#1f2d42] hover:border-sky-500/40 px-3 py-1.5 text-xs text-sky-300"
                        >
                          Metrics <ExternalLink className="w-3 h-3" />
                        </a>
                      )}
                      {canMutate && (
                        <button
                          type="button"
                          onClick={() => onRunIncidentRCA(inc.id)}
                          disabled={isBusy}
                          className="inline-flex items-center gap-1.5 rounded-lg bg-sky-500/15 hover:bg-sky-500/25 disabled:opacity-50 border border-sky-500/35 text-sky-200 font-semibold px-3 py-1.5 text-xs transition"
                        >
                          <Sparkles className="w-3.5 h-3.5 text-sky-400" />
                          {isBusy ? 'Analyzing...' : 'Run LLM RCA'}
                        </button>
                      )}
                    </div>
                  </div>

                  {inc.rca ? (
                    <div className="rounded-xl bg-[#162032] border border-sky-500/25 p-4 text-xs space-y-2">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-semibold text-sky-300 flex items-center gap-1.5">
                          <Sparkles className="w-3.5 h-3.5" />
                          Hub RCA Report ({inc.rca.provider} / {inc.rca.model})
                        </span>
                        <span className="font-mono text-[11px] px-2 py-0.5 rounded bg-sky-500/15 text-sky-200 border border-sky-500/30 tabular-nums">
                          Confidence: {(inc.rca.confidence * 100).toFixed(0)}% · Recommended: {inc.rca.recommended_action}
                        </span>
                      </div>
                      <p className="text-slate-200">
                        <strong className="text-white">Root Cause:</strong> {inc.rca.root_cause}
                      </p>
                      <p className="text-slate-400">{inc.rca.summary}</p>

                      {trace.length > 0 && (
                        <div className="pt-2 border-t border-[#1f2d42]">
                          <button
                            type="button"
                            onClick={() => toggleTrace(inc.id)}
                            className="inline-flex items-center gap-1.5 text-[11px] font-semibold text-sky-300 hover:text-sky-200"
                          >
                            {traceOpen ? <ChevronDown className="w-3.5 h-3.5" /> : <ChevronRight className="w-3.5 h-3.5" />}
                            <Wrench className="w-3 h-3" />
                            RCA Tool Trace ({trace.length} read-only step{trace.length === 1 ? '' : 's'})
                          </button>
                          {traceOpen && (
                            <div className="mt-2.5 space-y-2 border-l-2 border-sky-500/30 pl-3">
                              {trace.map((step, idx) => (
                                <div
                                  key={`${inc.id}-step-${idx}`}
                                  className="rounded-lg bg-[#0b111e] border border-[#1f2d42] p-2.5 space-y-1 font-mono text-[11px]"
                                >
                                  <div className="flex flex-wrap items-center justify-between gap-2">
                                    <span className="text-sky-300 font-semibold">
                                      Turn {step.turn}: {step.tool}({step.args_summary || ''})
                                    </span>
                                    <span className="text-slate-500 tabular-nums">
                                      {step.duration_ms}ms · {step.output_bytes}B{step.truncated ? ' (truncated)' : ''}
                                    </span>
                                  </div>
                                  {step.error ? (
                                    <div className="text-rose-300">Error: {step.error}</div>
                                  ) : (
                                    step.output_preview && (
                                      <pre className="text-slate-300 whitespace-pre-wrap break-all text-[10px] leading-relaxed">
                                        {step.output_preview}
                                      </pre>
                                    )
                                  )}
                                </div>
                              ))}
                            </div>
                          )}
                        </div>
                      )}
                    </div>
                  ) : (
                    <div className="text-[11px] text-slate-500 italic">
                      {canMutate
                        ? 'No LLM RCA report attached yet — click "Run LLM RCA" to analyze correlated signals at Hub scope.'
                        : 'No LLM RCA report attached yet.'}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </div>
    );
  }

  // 2B. CUSTOM RUNBOOKS (V4)
  if (nav === 'runbooks') {
    const builtInRules = [
      { id: 'rule-oom-memory-rightsize', signal: 'OOMKilled', action: 'rightsize-memory', desc: 'Bumps memory requests/limits (+50%) across Plain YAML, Helm values.yaml, or Kustomize' },
      { id: 'rule-cpu-scale-replicas', signal: 'HighCPU / HighLatency', action: 'scale-replicas', desc: 'Adds +1 replica within policy max_replica_delta blast-radius cap' },
      { id: 'rule-crashloop-image-rollback', signal: 'CrashLoopBackOff / ImagePullBackOff', action: 'rollback-image', desc: 'Reverts workload image tag to previous known-good revision via Git PR' },
      { id: 'rule-probe-tune', signal: 'ProbeFailure / Unhealthy', action: 'tune-probe', desc: 'Relaxes startup/liveness initialDelaySeconds (+15s) to prevent restart storms' },
    ];
    return (
      <div className="space-y-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-semibold text-white">Custom Runbooks &amp; Deterministic Catalog ({runbooks.length} custom)</h2>
            <p className="text-xs text-slate-400">
              Declarative <code className="text-sky-300">runbooks.opencube.io/v1alpha1</code> remediation rules with Hub HMAC-SHA256 signing for <code className="text-emerald-300">require_signed_runbook</code> auto-git enforcement.
            </p>
          </div>
          {canMutate && (
            <button
              type="button"
              onClick={onOpenRunbookModal}
              className="inline-flex items-center gap-1.5 rounded-lg bg-sky-500 hover:bg-sky-400 text-slate-950 font-semibold px-3.5 py-2 text-xs transition"
            >
              <Plus className="w-3.5 h-3.5" />
              Apply Runbook YAML
            </button>
          )}
        </div>

        {/* Custom Runbooks */}
        <div className="space-y-3">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400">Tenant Custom Runbooks</h3>
          {runbooks.length === 0 ? (
            <div className="rounded-xl border border-[#1f2d42] bg-[#111927] p-8 text-center text-xs text-slate-400">
              No custom Runbooks applied yet. Click <strong className="text-slate-200">Apply Runbook YAML</strong> to register declarative custom remediation rules.
            </div>
          ) : (
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3.5">
              {runbooks.map((rb) => (
                <div key={rb.id} className="rounded-xl bg-[#111927] border border-[#1f2d42] p-4 space-y-3 text-xs">
                  <div className="flex items-start justify-between gap-2">
                    <div className="space-y-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <BookOpen className="w-4 h-4 text-sky-400 shrink-0" />
                        <span className="font-semibold text-white">{rb.name}</span>
                        <span
                          className={`px-2 py-0.5 rounded text-[10px] font-semibold border ${
                            rb.signature_verified
                              ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/35'
                              : 'bg-amber-500/15 text-amber-300 border-amber-500/30'
                          }`}
                        >
                          {rb.signature_verified ? 'HMAC Signed' : 'Unsigned'}
                        </span>
                        <span className="px-1.5 py-0.5 rounded bg-[#162032] border border-[#1f2d42] font-mono text-[10px] text-slate-300">
                          prio {rb.priority ?? 100}
                        </span>
                      </div>
                      {rb.description && <p className="text-slate-400">{rb.description}</p>}
                    </div>
                    {isAdmin && (
                      <button
                        type="button"
                        onClick={() => onDeleteRunbook(rb.id)}
                        disabled={busyRunbookId === rb.id}
                        title="Delete runbook"
                        className="p-1.5 rounded-lg text-slate-400 hover:text-rose-300 hover:bg-rose-500/10 disabled:opacity-40"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    )}
                  </div>
                  <div className="grid grid-cols-2 gap-2 rounded-lg bg-[#0b111e] border border-[#1f2d42] p-2.5 font-mono text-[11px]">
                    <div>
                      <span className="text-slate-500">Signals: </span>
                      <span className="text-sky-300">{(rb.signal_types || []).join(', ') || '*'}</span>
                    </div>
                    <div>
                      <span className="text-slate-500">Action: </span>
                      <span className="text-emerald-300">{rb.action}</span>
                    </div>
                    <div>
                      <span className="text-slate-500">Namespace: </span>
                      <span className="text-slate-200">{rb.namespace_pattern || '*'}</span>
                    </div>
                    <div>
                      <span className="text-slate-500">Strategy: </span>
                      <span className="text-slate-200">{rb.patch_strategy || 'auto'}</span>
                    </div>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

        {/* Built-in Deterministic Rules */}
        <div className="space-y-3">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400">Built-In Fast-Path Rules</h3>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            {builtInRules.map((r) => (
              <div key={r.id} className="rounded-xl bg-[#111927]/80 border border-[#1f2d42] p-4 space-y-1.5 text-xs">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono font-semibold text-sky-300">{r.id}</span>
                  <span className="px-2 py-0.5 rounded bg-emerald-500/10 border border-emerald-500/25 text-[10px] font-mono text-emerald-300">
                    {r.action}
                  </span>
                </div>
                <div className="text-[11px] font-mono text-slate-400">Triggers: {r.signal}</div>
                <p className="text-slate-400">{r.desc}</p>
              </div>
            ))}
          </div>
        </div>
      </div>
    );
  }

  // 3. GUARDRAIL POLICIES
  if (nav === 'policies') {
    return (
      <div className="space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-semibold text-white">Guardrail Autonomy Policies ({policies.length})</h2>
            <p className="text-xs text-slate-400">
              Supports <code className="text-sky-300">propose</code>, <code className="text-rose-300">deny</code>, single-cluster <code className="text-emerald-300">auto-git</code>, and V3 guarded cross-cluster policies with canary staging.
            </p>
          </div>
          {canMutate && (
            <button
              type="button"
              onClick={onOpenPolicyModal}
              className="inline-flex items-center gap-1.5 rounded-lg bg-sky-500 hover:bg-sky-400 text-slate-950 font-semibold px-3.5 py-2 text-xs transition"
            >
              <Plus className="w-4 h-4" />
              Add Guardrail Policy
            </button>
          )}
        </div>

        <div className="rounded-xl border border-[#1f2d42] bg-[#111927] overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-[#162032] text-slate-400 border-b border-[#1f2d42] uppercase text-[10px] tracking-wider">
              <tr>
                <th className="px-4 py-3">Policy Name</th>
                <th className="px-4 py-3">Scope</th>
                <th className="px-4 py-3">Target</th>
                <th className="px-4 py-3">Effect</th>
                <th className="px-4 py-3">Priority</th>
                <th className="px-4 py-3">Constraints &amp; Runbooks</th>
                {canMutate && <th className="px-4 py-3 text-right">Actions</th>}
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1f2d42]">
              {policies.map((pol) => (
                <tr key={pol.id} className="hover:bg-[#162032]/70 transition">
                  <td className="px-4 py-3">
                    <div className="font-semibold text-white">{pol.name}</div>
                    <div className="text-[11px] text-slate-400">{pol.description}</div>
                  </td>
                  <td className="px-4 py-3 font-mono text-slate-300">{pol.scope}</td>
                  <td className="px-4 py-3 font-mono text-slate-300">
                    {pol.cluster_id ? clusterNameMap[pol.cluster_id] || pol.cluster_id : '*'}
                    {pol.namespace ? ` / ${pol.namespace}` : ''}
                  </td>
                  <td className="px-4 py-3">
                    <EffectPill effect={pol.effect} />
                  </td>
                  <td className="px-4 py-3 font-mono tabular-nums text-slate-200">{pol.priority}</td>
                  <td className="px-4 py-3 text-slate-300 space-y-0.5">
                    <div className="tabular-nums">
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
                  {canMutate && (
                    <td className="px-4 py-3 text-right">
                      <button
                        type="button"
                        disabled={busyPolicyId === pol.id}
                        onClick={() => onDeletePolicy(pol.id)}
                        title="Delete policy"
                        className="p-1.5 rounded-lg text-slate-400 hover:text-rose-300 hover:bg-rose-500/10 disabled:opacity-45 disabled:cursor-not-allowed"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    );
  }

  // 4. OPT-IN SIDECARS
  if (nav === 'sidecars') {
    return (
      <div className="space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-semibold text-white">Opt-In Workload Observer Sidecars ({sidecars.length})</h2>
            <p className="text-xs text-slate-400">
              Strictly opt-in (<code className="text-sky-300">opencube.io/sidecar-inject: &quot;true&quot;</code>). Non-root, read-only rootfs, drops <code>ALL</code> capabilities, zero Git or LLM credentials.
            </p>
          </div>
          {canMutate && hasClusters && (
            <button
              type="button"
              onClick={onOpenSidecarModal}
              className="inline-flex items-center gap-1.5 rounded-lg bg-sky-500 hover:bg-sky-400 text-slate-950 font-semibold px-3.5 py-2 text-xs transition"
            >
              <Plus className="w-4 h-4" />
              Enable Workload Sidecar
            </button>
          )}
        </div>

        {sidecars.length === 0 ? (
          <div className="rounded-xl border border-[#1f2d42] bg-[#111927] p-10 text-center text-xs text-slate-400">
            No workload sidecars enabled. Workloads remain 100% unmutated unless explicitly opted in.
          </div>
        ) : (
          <div className="rounded-xl border border-[#1f2d42] bg-[#111927] overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-[#162032] text-slate-400 border-b border-[#1f2d42] uppercase text-[10px] tracking-wider">
                <tr>
                  <th className="px-4 py-3">Status</th>
                  <th className="px-4 py-3">Workload</th>
                  <th className="px-4 py-3">Cluster</th>
                  <th className="px-4 py-3">Telemetry Config</th>
                  <th className="px-4 py-3">Security Posture</th>
                  <th className="px-4 py-3 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1f2d42]">
                {sidecars.map((sb) => (
                  <tr key={sb.id} className="hover:bg-[#162032]/70 transition">
                    <td className="px-4 py-3">
                      <span
                        className={`px-2 py-0.5 rounded-full text-[10px] uppercase font-semibold border ${
                          sb.enabled
                            ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30'
                            : 'bg-slate-800 text-slate-400 border-slate-700'
                        }`}
                      >
                        {sb.enabled ? 'enabled' : 'disabled'}
                      </span>
                    </td>
                    <td className="px-4 py-3">
                      <div className="font-mono font-semibold text-white">
                        {sb.namespace}/{sb.workload_name}
                      </div>
                      <div className="text-[11px] font-mono text-slate-400">{sb.workload_kind} · {sb.id}</div>
                    </td>
                    <td className="px-4 py-3 font-mono text-sky-300">
                      {clusterNameMap[sb.cluster_id] || sb.cluster_id}
                    </td>
                    <td className="px-4 py-3 font-mono text-slate-300 tabular-nums">
                      port={sb.metrics_port} · tail={sb.log_tail_lines}
                    </td>
                    <td className="px-4 py-3 font-mono text-[11px] text-emerald-300">
                      readOnlyRootfs · git=none · llm=none
                    </td>
                    <td className="px-4 py-3">
                      <div className="flex items-center justify-end gap-2">
                        <button
                          type="button"
                          onClick={() => onOpenSidecarYaml(sb.id)}
                          className="inline-flex items-center gap-1 rounded-md bg-[#162032] hover:bg-[#1b273d] border border-[#1f2d42] px-2.5 py-1 text-slate-200"
                        >
                          <FileCode2 className="w-3.5 h-3.5 text-sky-400" />
                          SidecarInject YAML
                        </button>
                        {canMutate && sb.enabled && (
                          <button
                            type="button"
                            disabled={busySidecarId === sb.id}
                            onClick={() => onDisableSidecar(sb.id)}
                            className="inline-flex items-center gap-1 rounded-md bg-rose-500/15 hover:bg-rose-500/25 border border-rose-500/30 px-2.5 py-1 text-rose-300"
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                            {busySidecarId === sb.id ? 'Disabling...' : 'Disable'}
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    );
  }

  // 5. FILTERABLE IMMUTABLE AUDIT TRAIL
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-sm font-semibold text-white">Immutable Audit Ledger ({filteredAudits.length})</h2>
          <p className="text-xs text-slate-400">
            Trigger-protected SQLite ledger recording cluster imports, policies, proposals, PR merges, Argo sync, kubeconfig exports, and pod shell diagnostics.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 text-xs">
          {(
            [
              { id: 'all', label: 'All Events' },
              { id: 'cluster', label: 'Clusters & Tenants' },
              { id: 'policy', label: 'Policies' },
              { id: 'proposal', label: 'GitOps & PRs' },
              { id: 'exec', label: 'Kubeconfig & Pod Shell' },
            ] as const
          ).map((f) => (
            <button
              key={f.id}
              type="button"
              onClick={() => setAuditCategory(f.id)}
              className={`px-2.5 py-1 rounded-lg border transition ${
                auditCategory === f.id
                  ? 'bg-sky-500/20 border-sky-500/40 text-sky-200 font-medium'
                  : 'bg-[#111927] border-[#1f2d42] text-slate-400 hover:text-slate-200'
              }`}
            >
              {f.label}
            </button>
          ))}
          <div className="relative w-56">
            <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-2" />
            <input
              type="text"
              value={auditSearch}
              onChange={(e) => setAuditSearch(e.target.value)}
              placeholder="Filter actor, event, command..."
              className="w-full rounded-lg bg-[#111927] border border-[#1f2d42] pl-8 pr-3 py-1 text-white focus:outline-none focus:border-sky-500"
            />
          </div>
        </div>
      </div>

      <div className="rounded-xl border border-[#1f2d42] bg-[#111927] divide-y divide-[#1f2d42]">
        {filteredAudits.length === 0 ? (
          <div className="p-10 text-center text-xs text-slate-500">No audit events match the active filter.</div>
        ) : (
          filteredAudits.map((ev) => (
            <div
              key={ev.id}
              className="px-4 py-3 text-xs flex flex-col md:flex-row md:items-center justify-between gap-2 hover:bg-[#162032]/50"
            >
              <div className="space-y-1 min-w-0">
                <div className="flex flex-wrap items-center gap-2">
                  {typeof ev.seq === 'number' && (
                    <span className="font-mono text-[10px] text-slate-500 tabular-nums">#{ev.seq}</span>
                  )}
                  <span className="font-mono text-[11px] px-2 py-0.5 rounded bg-[#162032] border border-[#1f2d42] text-sky-300">
                    {ev.event_type}
                  </span>
                  {ev.effect && <EffectPill effect={ev.effect} />}
                  <span className="text-slate-200 font-medium">{ev.actor_id}</span>
                  <span className="text-slate-500">({ev.actor_type})</span>
                  {ev.tenant_id && (
                    <span className="font-mono text-[10px] text-slate-400">tenant={ev.tenant_id}</span>
                  )}
                  {ev.cluster_id && (
                    <span className="text-slate-400 font-mono">
                      · cluster={clusterNameMap[ev.cluster_id] || ev.cluster_id}
                    </span>
                  )}
                </div>
                <p className="text-slate-200 font-mono text-[11px] break-all">{ev.evidence}</p>
                {(ev.git_ref || ev.argo_sync_result) && (
                  <div className="text-[11px] text-slate-400 flex flex-wrap gap-4 font-mono">
                    {ev.git_ref && <span>git: {ev.git_ref}</span>}
                    {ev.argo_sync_result && <span className="text-sky-300">argo: {ev.argo_sync_result}</span>}
                  </div>
                )}
              </div>
              <div className="text-[11px] font-mono text-slate-500 shrink-0 tabular-nums">
                {new Date(ev.timestamp).toLocaleString()}
              </div>
            </div>
          ))
        )}
      </div>
    </div>
  );
}
