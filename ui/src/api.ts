export interface HubOverview {
  hub_mode: 'single' | 'multi';
  version: string;
  total_clusters: number;
  healthy_agents: number;
  synced_clusters: number;
  open_incidents: number;
  pending_proposals: number;
  denied_proposals: number;
  synced_proposals: number;
  active_policies: number;
  total_audit_events: number;
}

export interface AgentStatus {
  agent_id: string;
  cluster_id: string;
  version: string;
  service_account: string;
  status: string;
  k8s_version?: string;
  node_count: number;
  last_heartbeat_at: string;
}

export interface GitBinding {
  id: string;
  cluster_id: string;
  provider: 'github' | 'gitlab' | 'local';
  topology: 'repo-per-cluster' | 'mono-repo' | 'hub-of-hubs';
  repo_url: string;
  base_branch: string;
  manifest_root: string;
  app_identity: string;
}

export interface ArgoBinding {
  id: string;
  cluster_id: string;
  mode: 'byo' | 'hub-managed';
  server_url?: string;
  application_name: string;
  app_project: string;
  sync_status: string;
  health_status: string;
  last_synced_rev?: string;
  argo_ui_url?: string;
}

export interface Cluster {
  id: string;
  name: string;
  distribution: string;
  environment: string;
  api_server_url?: string;
  onboarding_path: string;
  monitoring_url?: string;
  prometheus_url?: string;
  status: string;
  created_at: string;
  agent_status?: AgentStatus;
  git_binding?: GitBinding;
  argo_binding?: ArgoBinding;
}

export interface GuardrailPolicy {
  id: string;
  name: string;
  description?: string;
  scope: 'global' | 'cluster' | 'namespace' | 'label-selector';
  cluster_id?: string;
  namespace?: string;
  priority: number;
  effect: 'deny' | 'propose';
  constraints: {
    max_replica_delta?: number;
    max_namespaces?: number;
    allowlisted_namespaces?: string[];
    required_reviewers?: number;
  };
  escalation?: string;
}

export interface Proposal {
  id: string;
  cluster_id: string;
  incident_id: string;
  rule_id: string;
  action: string;
  title: string;
  rationale: string;
  namespace: string;
  resource_kind: string;
  resource_name: string;
  severity: 'info' | 'low' | 'medium' | 'high' | 'critical';
  replica_delta?: number;
  file_path: string;
  unified_diff: string;
  policy_id: string;
  policy_name: string;
  effect: string;
  decision_reason: string;
  required_reviewers: number;
  approvals?: string[];
  status: 'proposed' | 'merging' | 'denied' | 'approved' | 'synced' | 'rejected' | 'failed';
  git_branch?: string;
  git_commit_sha?: string;
  pr_number?: number;
  pr_url?: string;
  approved_by?: string;
  argo_sync_result?: string;
  monitoring_url?: string;
  argo_ui_url?: string;
  actor_id: string;
  created_at: string;
}

export interface AuditEvent {
  seq?: number;
  id: string;
  timestamp: string;
  actor_id: string;
  actor_type: string;
  event_type: string;
  cluster_id?: string;
  proposal_id?: string;
  policy_id?: string;
  effect?: string;
  evidence: string;
  git_ref?: string;
  pr_url?: string;
  argo_sync_result?: string;
}

export class ApiError extends Error {
  status: number;

  constructor(status: number, message: string) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
  }
}

export async function apiFetch<T>(path: string, token: string, init?: RequestInit): Promise<T> {
  const headers: Record<string, string> = {
    ...(init?.headers as Record<string, string> | undefined),
  };
  if (init?.body) {
    headers['Content-Type'] = 'application/json';
  }
  if (token) {
    headers['Authorization'] = `Bearer ${token}`;
  }
  const resp = await fetch(path, { ...init, headers });
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) {
    throw new ApiError(resp.status, data.error || `HTTP ${resp.status}`);
  }
  return data as T;
}
