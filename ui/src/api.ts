export interface Principal {
  actor_id: string;
  name?: string;
  role: 'admin' | 'operator' | 'viewer' | string;
  tenant_id?: string;
}

export interface HubOverview {
  hub_mode: 'single' | 'multi';
  version: string;
  total_tenants?: number;
  total_clusters: number;
  rancher_clusters?: number;
  healthy_agents: number;
  synced_clusters: number;
  open_incidents: number;
  pending_proposals: number;
  denied_proposals: number;
  synced_proposals: number;
  active_policies: number;
  enabled_sidecars: number;
  total_audit_events: number;
}

export interface Tenant {
  id: string;
  name: string;
  slug: string;
  global_policy_repo_url?: string;
  allowed_git_orgs?: string[];
  max_clusters: number;
  created_at: string;
}

export interface AgentStatus {
  agent_id: string;
  cluster_id: string;
  spiffe_id?: string;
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
  policy_repo_url?: string;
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

export interface CAPIClusterSpec {
  infra_provider: 'aws' | 'azure' | 'gcp' | 'vsphere' | 'docker' | string;
  kubernetes_version: string;
  control_plane_nodes: number;
  worker_nodes: number;
  region?: string;
  instance_type?: string;
  cluster_class_name: string;
  namespace?: string;
}

export interface Cluster {
  id: string;
  tenant_id?: string;
  name: string;
  distribution: string;
  environment: string;
  api_server_url?: string;
  labels?: Record<string, string>;
  onboarding_path: 'import' | 'capi' | 'rancher' | string;
  rancher_cluster_id?: string;
  rancher_ui_url?: string;
  monitoring_url?: string;
  prometheus_url?: string;
  status: string;
  capi_spec?: CAPIClusterSpec;
  created_at: string;
  agent_status?: AgentStatus;
  git_binding?: GitBinding;
  argo_binding?: ArgoBinding;
}

export interface CrossClusterConstraints {
  enabled?: boolean;
  max_clusters?: number;
  canary_first?: boolean;
  allow_cross_cluster_auto_git?: boolean;
  required_quorum_reviewers?: number;
}

export interface GuardrailPolicy {
  id: string;
  tenant_id?: string;
  name: string;
  description?: string;
  scope: 'global' | 'cluster' | 'namespace' | 'label-selector';
  cluster_id?: string;
  namespace?: string;
  match?: {
    labels?: Record<string, string>;
  };
  priority: number;
  effect: 'deny' | 'propose' | 'auto-git';
  constraints: {
    max_replica_delta?: number;
    max_namespaces?: number;
    allowlisted_namespaces?: string[];
    required_reviewers?: number;
    allowed_start_utc?: string;
    allowed_end_utc?: string;
    allowlisted_runbooks?: string[];
    min_confidence?: number;
    require_signed_runbook?: boolean;
    cross_cluster?: CrossClusterConstraints;
  };
  escalation?: string;
}

export interface RCAToolStep {
  turn: number;
  tool: string;
  args_summary?: string;
  output_preview?: string;
  output_bytes: number;
  duration_ms: number;
  truncated?: boolean;
  error?: string;
}

export interface RCAReport {
  root_cause: string;
  confidence: number;
  recommended_action: string;
  summary: string;
  provider: string;
  model: string;
  analyzed_at: string;
  tool_trace?: RCAToolStep[];
}

export interface Runbook {
  id: string;
  tenant_id?: string;
  name: string;
  description?: string;
  cluster_id?: string;
  signal_types: string[];
  namespace_pattern?: string;
  action: string;
  patch_strategy?: string;
  patch_params?: Record<string, string>;
  confidence?: number;
  priority?: number;
  signature?: string;
  signature_verified: boolean;
  enabled: boolean;
  created_by?: string;
  created_at?: string;
  updated_at?: string;
}

export interface TunnelStatus {
  cluster_id: string;
  connected: boolean;
  session_id?: string;
  agent_id?: string;
  connected_at?: string;
  last_heartbeat_at?: string;
  in_flight_count: number;
  data_source: 'live-tunnel' | 'gitops-projection' | string;
}

export interface OIDCProviderPublicInfo {
  name: string;
  issuer_url: string;
  login_path: string;
}

export interface OIDCAuthConfig {
  enabled: boolean;
  dev_oidc_enabled: boolean;
  providers: OIDCProviderPublicInfo[];
}

export interface Incident {
  id: string;
  cluster_id: string;
  summary: string;
  severity: 'info' | 'low' | 'medium' | 'high' | 'critical';
  status: 'open' | 'proposed' | 'resolved' | string;
  namespace: string;
  resource_kind: string;
  resource_name: string;
  signal_type: string;
  signal_count: number;
  monitoring_url?: string;
  proposal_id?: string;
  rca?: RCAReport;
  created_at: string;
  updated_at: string;
}

export interface SidecarBinding {
  id: string;
  cluster_id: string;
  namespace: string;
  workload_kind: 'Deployment' | 'StatefulSet' | 'DaemonSet' | string;
  workload_name: string;
  enabled: boolean;
  metrics_port: number;
  log_tail_lines: number;
  service_account?: string;
  created_at: string;
  updated_at: string;
}

export interface Proposal {
  id: string;
  tenant_id?: string;
  coordination_id?: string;
  is_canary?: boolean;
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
  confidence?: number;
  rca_summary?: string;
  replica_delta?: number;
  file_path: string;
  unified_diff: string;
  policy_id: string;
  policy_name: string;
  effect: string;
  decision_reason: string;
  required_reviewers: number;
  approvals?: string[];
  status: 'proposed' | 'merging' | 'denied' | 'approved' | 'synced' | 'rejected' | 'failed' | 'rolled_back';
  git_branch?: string;
  git_commit_sha?: string;
  pr_number?: number;
  pr_url?: string;
  approved_by?: string;
  argo_sync_result?: string;
  monitoring_url?: string;
  argo_ui_url?: string;
  actor_id: string;
  merged_at?: string;
  soak_until?: string;
  verified_at?: string;
  verified_by?: string;
  rolled_back_at?: string;
  rollback_commit_sha?: string;
  rollback_pr_url?: string;
  rollback_reason?: string;
  created_at: string;
}

export interface AuditEvent {
  seq?: number;
  id: string;
  tenant_id?: string;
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

export interface ProviderEntry {
  id: string;
  name: string;
  category: string;
  status: 'active' | 'available' | 'disabled';
  capabilities: string[];
  metadata?: Record<string, string>;
  notes?: string;
}

export interface CompatibilityEntry {
  component: string;
  supported_versions: string;
  integration_role: string;
  constraints?: string;
}

export interface ProviderCatalog {
  hub_version: string;
  signal_adapters: ProviderEntry[];
  git_providers: ProviderEntry[];
  capi_providers: ProviderEntry[];
  llm_providers: ProviderEntry[];
  lifecycle_adapters: ProviderEntry[];
  identity_providers: ProviderEntry[];
  compatibility_matrix: CompatibilityEntry[];
}

// --- Cluster Explorer Models ---

export interface KubeconfigExport {
  cluster_id: string;
  cluster_name: string;
  context_name?: string;
  filename: string;
  kubeconfig_yaml: string;
}

export interface ClusterSummary {
  cluster_id: string;
  cluster_name: string;
  tenant_id: string;
  distribution: string;
  environment: string;
  onboarding_path: string;
  api_server_url: string;
  kubernetes_version: string;
  status: string;
  agent_health: string;
  argo_sync_status: string;
  argo_health_status: string;
  git_repo_url?: string;
  git_branch?: string;
  node_count: number;
  ready_nodes: number;
  namespace_count: number;
  protected_ns_count: number;
  deployment_count: number;
  pod_count: number;
  running_pods: number;
  degraded_pods: number;
  pod_capacity: number;
  pod_used_pct: number;
  crd_count: number;
  service_count: number;
  sidecar_count: number;
  open_incidents: number;
  pending_proposals: number;
  cpu_capacity_cores: number;
  cpu_used_cores: number;
  cpu_used_pct: number;
  mem_capacity_gib: number;
  mem_used_gib: number;
  mem_used_pct: number;
  tunnel_connected?: boolean;
  data_source?: 'live-tunnel' | 'gitops-projection' | string;
}

export interface NodeInfo {
  name: string;
  status: string;
  roles: string[];
  version: string;
  os_image: string;
  container_runtime: string;
  cpu_capacity: number;
  cpu_used_pct: number;
  mem_capacity: string;
  mem_capacity_gib: number;
  mem_used_pct: number;
  age: string;
  internal_ip: string;
}

export interface NamespaceInfo {
  name: string;
  status: string;
  protected: boolean;
  protection_reason?: string;
  deployment_count: number;
  pod_count: number;
  sidecar_count: number;
  open_incidents: number;
  age: string;
  labels?: Record<string, string>;
}

export interface WorkloadDeployment {
  name: string;
  namespace: string;
  kind: string;
  status: string;
  ready_replicas: number;
  desired_replicas: number;
  ready: string;
  image: string;
  containers: string[];
  cpu_request: string;
  memory_limit: string;
  restarts: number;
  age: string;
  has_sidecar: boolean;
  sidecar_id?: string;
  source: string;
  active_incident_id?: string;
  active_signal_type?: string;
  primary_pod: string;
  manifest_yaml: string;
}

export interface WorkloadPod {
  name: string;
  namespace: string;
  workload_name: string;
  workload_kind: string;
  status: string;
  ready_replicas: string;
  ready_containers: number;
  total_containers: number;
  image: string;
  containers: string[];
  restarts: number;
  node: string;
  ip: string;
  age: string;
  has_sidecar: boolean;
  sidecar_id?: string;
  manifest_yaml: string;
}

export interface WorkloadsView {
  cluster_id: string;
  deployments: WorkloadDeployment[];
  pods: WorkloadPod[];
}

export interface ServiceInfo {
  name: string;
  namespace: string;
  type: string;
  cluster_ip: string;
  external_ip?: string;
  ports: string[];
  selector: Record<string, string>;
  age: string;
  manifest_yaml: string;
}

export interface ClusterEvent {
  id: string;
  type: 'Normal' | 'Warning' | string;
  reason: string;
  namespace: string;
  object: string;
  source: string;
  message: string;
  count: number;
  last_seen: string;
}

export interface CRDInfo {
  name: string;
  group: string;
  version: string;
  kind: string;
  scope: 'Namespaced' | 'Cluster' | string;
  short_names?: string[];
  instance_count: number;
  description: string;
}

export interface CRDInstanceItem {
  name: string;
  namespace?: string;
  kind: string;
  api_version: string;
  status?: string;
  summary: string;
  age: string;
  created_at?: string;
  manifest_yaml: string;
}

export interface CRDInstancesResponse {
  cluster_id: string;
  crd: CRDInfo;
  crd_name?: string;
  group?: string;
  version?: string;
  kind?: string;
  scope?: string;
  instances: CRDInstanceItem[];
}

export interface PodLogLine {
  timestamp?: string;
  stream: string;
  level: 'INFO' | 'WARN' | 'ERROR' | string;
  message: string;
}

export interface PodLogsResponse {
  cluster_id: string;
  namespace: string;
  pod: string;
  container: string;
  containers: string[];
  has_sidecar: boolean;
  lines: PodLogLine[];
}

export interface PodExecResponse {
  cluster_id: string;
  namespace: string;
  pod: string;
  container: string;
  command: string;
  allowed: boolean;
  guardrail_effect: 'runtime-allowlist' | 'deny' | string;
  exit_code: number;
  stdout?: string;
  stderr?: string;
  reason?: string;
  executed_at: string;
}

export interface CrossClusterProposalResponse {
  coordination_id: string;
  affected_clusters: number;
  canary_cluster_id: string;
  proposals: Proposal[];
}

export type NavSection =
  | 'explorer-dashboard'
  | 'explorer-nodes'
  | 'explorer-namespaces'
  | 'explorer-workloads'
  | 'explorer-crds'
  | 'explorer-services'
  | 'proposals'
  | 'incidents'
  | 'policies'
  | 'runbooks'
  | 'sidecars'
  | 'audit'
  | 'fleet-clusters'
  | 'tenants'
  | 'providers';

export const NAV_LABELS: Record<NavSection, { group: string; title: string }> = {
  'explorer-dashboard': { group: 'Cluster Explorer', title: 'Cluster Dashboard' },
  'explorer-nodes': { group: 'Cluster Explorer', title: 'Nodes' },
  'explorer-namespaces': { group: 'Cluster Explorer', title: 'Namespaces' },
  'explorer-workloads': { group: 'Cluster Explorer', title: 'Workloads & Pods' },
  'explorer-crds': { group: 'Cluster Explorer', title: 'CustomResourceDefinitions' },
  'explorer-services': { group: 'Cluster Explorer', title: 'Services & Events' },
  proposals: { group: 'Agentic GitOps & Guardrails', title: 'Proposals & PRs' },
  incidents: { group: 'Agentic GitOps & Guardrails', title: 'Incidents & LLM RCA' },
  policies: { group: 'Agentic GitOps & Guardrails', title: 'Guardrail Policies' },
  runbooks: { group: 'Agentic GitOps & Guardrails', title: 'Custom Runbooks' },
  sidecars: { group: 'Agentic GitOps & Guardrails', title: 'Opt-In Sidecars' },
  audit: { group: 'Agentic GitOps & Guardrails', title: 'Audit Trail' },
  'fleet-clusters': { group: 'Fleet & Platform', title: 'Cluster Management' },
  tenants: { group: 'Fleet & Platform', title: 'Tenants & Hub-of-Hubs' },
  providers: { group: 'Fleet & Platform', title: 'Providers & Ecosystem' },
};

export function safeHttpUrl(u?: string): string | undefined {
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

export function downloadTextFile(filename: string, content: string, mimeType = 'text/plain;charset=utf-8'): void {
  const safeName = filename.replace(/[^a-zA-Z0-9._-]/g, '-') || 'download.txt';
  const blob = new Blob([content], { type: mimeType });
  const objectUrl = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = objectUrl;
  a.download = safeName;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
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
  if (init?.body && !headers['Content-Type']) {
    headers['Content-Type'] = 'application/json';
  }
  if (token) {
    headers['Authorization'] = `Bearer ${token}`;
  }
  const resp = await fetch(path, { ...init, headers });
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) {
    throw new ApiError(resp.status, (data as { error?: string }).error || `HTTP ${resp.status}`);
  }
  return data as T;
}

export interface SSEHandlers {
  onOpen?: (resp: Response) => void;
  onEvent: (eventType: string, data: string, id?: string) => void;
  onError?: (err: unknown) => void;
}

// streamSSE consumes a Server-Sent Events stream using fetch + ReadableStream so
// Authorization: Bearer <token> is sent strictly in headers (never in URL query strings).
export async function streamSSE(
  path: string,
  token: string,
  handlers: SSEHandlers,
  signal?: AbortSignal
): Promise<void> {
  const headers: Record<string, string> = {
    Accept: 'text/event-stream',
    'Cache-Control': 'no-cache',
  };
  if (token) {
    headers['Authorization'] = `Bearer ${token}`;
  }
  const resp = await fetch(path, { headers, signal });
  if (!resp.ok) {
    const data = await resp.json().catch(() => ({}));
    throw new ApiError(resp.status, (data as { error?: string }).error || `HTTP ${resp.status}`);
  }
  handlers.onOpen?.(resp);
  if (!resp.body) return;

  const reader = resp.body.getReader();
  const decoder = new TextDecoder();
  let buffer = '';
  let eventType = 'message';
  let eventId: string | undefined;
  let dataLines: string[] = [];

  const flushEvent = () => {
    if (dataLines.length > 0) {
      handlers.onEvent(eventType || 'message', dataLines.join('\n'), eventId);
    }
    eventType = 'message';
    eventId = undefined;
    dataLines = [];
  };

  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      const lines = buffer.split(/\r?\n/);
      buffer = lines.pop() ?? '';
      for (const line of lines) {
        if (line === '') {
          flushEvent();
          continue;
        }
        if (line.startsWith(':')) continue;
        const colonIdx = line.indexOf(':');
        const field = colonIdx === -1 ? line : line.slice(0, colonIdx);
        let val = colonIdx === -1 ? '' : line.slice(colonIdx + 1);
        if (val.startsWith(' ')) val = val.slice(1);
        if (field === 'event') eventType = val;
        else if (field === 'id') eventId = val;
        else if (field === 'data') dataLines.push(val);
      }
    }
    flushEvent();
  } catch (err) {
    if (signal?.aborted) return;
    handlers.onError?.(err);
    throw err;
  } finally {
    try {
      reader.releaseLock();
    } catch {
      // ignore
    }
  }
}
