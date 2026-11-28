package store

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/bugosvi/Opencube/internal/domain"
)

func TestSQLiteV2SchemaUpgradeToV3AndTenantIsolation(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "v2-upgrade-to-v3.db")

	// 1. Seed a genuine V2 SQLite database (no tenants table, no tenant_id, no rancher_cluster_id, no spiffe_id, no coordination_id/is_canary)
	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open raw v2 sqlite: %v", err)
	}
	v2Schema := `
CREATE TABLE clusters (
	id TEXT PRIMARY KEY,
	name TEXT NOT NULL UNIQUE,
	distribution TEXT NOT NULL,
	environment TEXT NOT NULL,
	api_server_url TEXT NOT NULL DEFAULT '',
	labels_json TEXT NOT NULL DEFAULT '{}',
	onboarding_path TEXT NOT NULL DEFAULT 'import',
	monitoring_url TEXT NOT NULL DEFAULT '',
	prometheus_url TEXT NOT NULL DEFAULT '',
	status TEXT NOT NULL DEFAULT 'pending-agent',
	capi_spec_json TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);
CREATE TABLE policies (
	id TEXT PRIMARY KEY,
	name TEXT NOT NULL UNIQUE,
	description TEXT NOT NULL DEFAULT '',
	scope TEXT NOT NULL,
	cluster_id TEXT NOT NULL DEFAULT '',
	namespace TEXT NOT NULL DEFAULT '',
	priority INTEGER NOT NULL DEFAULT 100,
	effect TEXT NOT NULL,
	match_json TEXT NOT NULL DEFAULT '{}',
	constraints_json TEXT NOT NULL DEFAULT '{}',
	escalation TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);
CREATE TABLE agent_statuses (
	cluster_id TEXT PRIMARY KEY REFERENCES clusters(id) ON DELETE CASCADE,
	agent_id TEXT NOT NULL,
	version TEXT NOT NULL,
	service_account TEXT NOT NULL,
	status TEXT NOT NULL,
	k8s_version TEXT NOT NULL DEFAULT '',
	node_count INTEGER NOT NULL DEFAULT 0,
	watched_signals_json TEXT NOT NULL DEFAULT '[]',
	last_heartbeat_at TEXT NOT NULL
);
CREATE TABLE proposals (
	id TEXT PRIMARY KEY,
	cluster_id TEXT NOT NULL REFERENCES clusters(id) ON DELETE CASCADE,
	incident_id TEXT NOT NULL,
	signal_id TEXT NOT NULL,
	rule_id TEXT NOT NULL,
	action TEXT NOT NULL,
	title TEXT NOT NULL,
	rationale TEXT NOT NULL,
	namespace TEXT NOT NULL,
	resource_kind TEXT NOT NULL,
	resource_name TEXT NOT NULL,
	severity TEXT NOT NULL,
	confidence REAL NOT NULL DEFAULT 0,
	rca_summary TEXT NOT NULL DEFAULT '',
	replica_delta INTEGER NOT NULL DEFAULT 0,
	file_path TEXT NOT NULL,
	proposed_manifest TEXT NOT NULL,
	unified_diff TEXT NOT NULL,
	policy_id TEXT NOT NULL,
	policy_name TEXT NOT NULL,
	effect TEXT NOT NULL,
	decision_reason TEXT NOT NULL,
	required_reviewers INTEGER NOT NULL DEFAULT 1,
	approvals_json TEXT NOT NULL DEFAULT '[]',
	status TEXT NOT NULL,
	git_branch TEXT NOT NULL DEFAULT '',
	git_commit_sha TEXT NOT NULL DEFAULT '',
	pr_number INTEGER NOT NULL DEFAULT 0,
	pr_url TEXT NOT NULL DEFAULT '',
	approved_by TEXT NOT NULL DEFAULT '',
	argo_sync_result TEXT NOT NULL DEFAULT '',
	monitoring_url TEXT NOT NULL DEFAULT '',
	argo_ui_url TEXT NOT NULL DEFAULT '',
	actor_id TEXT NOT NULL,
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);
CREATE TABLE audit_events (
	seq INTEGER PRIMARY KEY AUTOINCREMENT,
	id TEXT NOT NULL UNIQUE,
	timestamp TEXT NOT NULL,
	actor_id TEXT NOT NULL,
	actor_type TEXT NOT NULL,
	event_type TEXT NOT NULL,
	cluster_id TEXT NOT NULL DEFAULT '',
	proposal_id TEXT NOT NULL DEFAULT '',
	policy_id TEXT NOT NULL DEFAULT '',
	effect TEXT NOT NULL DEFAULT '',
	evidence TEXT NOT NULL,
	git_ref TEXT NOT NULL DEFAULT '',
	pr_url TEXT NOT NULL DEFAULT '',
	argo_sync_result TEXT NOT NULL DEFAULT ''
);
`
	if _, err := rawDB.Exec(v2Schema); err != nil {
		_ = rawDB.Close()
		t.Fatalf("create v2 schema: %v", err)
	}
	nowStr := time.Now().UTC().Format(time.RFC3339Nano)
	if _, err := rawDB.Exec(`INSERT INTO clusters (id, name, distribution, environment, onboarding_path, status, created_at, updated_at) VALUES ('cls-v2', 'v2-rke2', 'rke2', 'production', 'import', 'healthy', ?, ?)`, nowStr, nowStr); err != nil {
		_ = rawDB.Close()
		t.Fatalf("seed v2 cluster: %v", err)
	}
	if _, err := rawDB.Exec(`INSERT INTO policies (id, name, scope, effect, priority, created_at, updated_at) VALUES ('pol-v2-global', 'v2-global-guardrail', 'global', 'propose', 200, ?, ?)`, nowStr, nowStr); err != nil {
		_ = rawDB.Close()
		t.Fatalf("seed v2 policy: %v", err)
	}
	if _, err := rawDB.Exec(`INSERT INTO audit_events (id, timestamp, actor_id, actor_type, event_type, cluster_id, evidence) VALUES ('aud-v2-1', ?, 'sre@corp', 'admin', 'cluster.imported', 'cls-v2', 'V2 import')`, nowStr); err != nil {
		_ = rawDB.Close()
		t.Fatalf("seed v2 audit: %v", err)
	}
	if _, err := rawDB.Exec(`INSERT INTO agent_statuses (cluster_id, agent_id, version, service_account, status, k8s_version, node_count, watched_signals_json, last_heartbeat_at) VALUES ('cls-v2', 'agent-v2', 'v0.2.0', 'sa/opencube-agent', 'healthy', 'v1.30.1', 3, '["k8s-events","prometheus-baseline"]', ?)`, nowStr); err != nil {
		_ = rawDB.Close()
		t.Fatalf("seed v2 agent_status: %v", err)
	}
	if _, err := rawDB.Exec(`INSERT INTO proposals (id, cluster_id, incident_id, signal_id, rule_id, action, title, rationale, namespace, resource_kind, resource_name, severity, file_path, proposed_manifest, unified_diff, policy_id, policy_name, effect, decision_reason, status, actor_id, created_at, updated_at) VALUES ('prop-v2-1', 'cls-v2', 'inc-v2', 'sig-v2', 'rule-oom', 'rightsize-memory', 'V2 Proposal', 'OOM', 'default', 'Deployment', 'api', 'high', 'workloads/api.yaml', 'yaml', 'diff', 'pol-v2-global', 'v2-global-guardrail', 'propose', 'ok', 'synced', 'sre@corp', ?, ?)`, nowStr, nowStr); err != nil {
		_ = rawDB.Close()
		t.Fatalf("seed v2 proposal: %v", err)
	}
	_ = rawDB.Close()

	// 2. Open with V3 Store -> idempotent PRAGMA table_info upgrade + default tenant seed
	st, err := NewSQLiteStore(dbPath)
	if err != nil {
		t.Fatalf("NewSQLiteStore upgrade V2->V3 failed: %v", err)
	}
	defer st.Close()

	if err := st.migrate(); err != nil {
		t.Fatalf("repeated idempotent migrate() failed: %v", err)
	}

	defTen, err := st.GetTenant(ctx, domain.DefaultTenantID)
	if err != nil || defTen.ID != "default" {
		t.Fatalf("expected seeded default tenant, got %+v err=%v", defTen, err)
	}
	if _, err := st.DeleteTenant(ctx, "default"); !errors.Is(err, ErrDefaultTenantProtected) {
		t.Fatalf("expected ErrDefaultTenantProtected when deleting default tenant, got %v", err)
	}

	clsV2, err := st.GetCluster(ctx, "cls-v2")
	if err != nil || clsV2.TenantID != "default" {
		t.Fatalf("expected upgraded V2 cluster to have tenant_id='default', got %+v err=%v", clsV2, err)
	}
	audList, err := st.ListAuditEventsByTenant(ctx, "default", "", "", 10, 0)
	if err != nil || len(audList) != 1 || audList[0].ID != "aud-v2-1" {
		t.Fatalf("expected upgraded V2 audit event preserved in default tenant, got %+v err=%v", audList, err)
	}

	// 3. Create tenant with MaxClusters=1 quota and verify atomic quota enforcement & non-empty delete protection
	paymentsTen := &domain.Tenant{
		ID:                  "payments",
		Slug:                "payments",
		Name:                "Payments Platform",
		GlobalPolicyRepoURL: "https://github.com/payments-org/global-policies",
		AllowedGitOrgs:      []string{"payments-org"},
		MaxClusters:         1,
	}
	if err := st.CreateTenant(ctx, paymentsTen); err != nil {
		t.Fatalf("CreateTenant: %v", err)
	}

	c1 := &domain.Cluster{
		ID:               "cls-pay-1",
		TenantID:         "payments",
		Name:             "pay-rke2-1",
		Distribution:     "rke2",
		Environment:      "production",
		OnboardingPath:   "rancher",
		RancherClusterID: "c-m-pay1",
		RancherUIURL:     "https://rancher.corp.example/dashboard/c/c-m-pay1/explorer",
	}
	gb1 := &domain.GitBinding{
		ClusterID:    c1.ID,
		Provider:     domain.GitProviderGitHub,
		Topology:     domain.GitTopologyHubOfHubs,
		RepoURL:      "https://github.com/payments-org/pay-rke2-1-gitops",
		BaseBranch:   "main",
		ManifestRoot: "workloads",
	}
	ab1 := &domain.ArgoBinding{
		ClusterID:       c1.ID,
		Mode:            "byo",
		ApplicationName: "pay-rke2-1-workloads",
		AppProject:      "opencube-managed",
	}
	pol1 := &domain.GuardrailPolicy{
		TenantID:  "payments",
		Name:      "default-propose-pay-1",
		Scope:     domain.PolicyScopeCluster,
		ClusterID: c1.ID,
		Effect:    domain.PolicyEffectPropose,
	}
	if err := st.ImportClusterTx(ctx, false, c1, gb1, ab1, pol1); err != nil {
		t.Fatalf("ImportClusterTx 1: %v", err)
	}

	// Second cluster in payments tenant must hit ErrTenantClusterQuota (MaxClusters=1)
	c2 := *c1
	c2.ID = "cls-pay-2"
	c2.Name = "pay-rke2-2"
	c2.RancherClusterID = "c-m-pay2"
	gb2 := *gb1
	gb2.ID = ""
	gb2.ClusterID = c2.ID
	ab2 := *ab1
	ab2.ID = ""
	ab2.ClusterID = c2.ID
	pol2 := *pol1
	pol2.ID = ""
	pol2.Name = "default-propose-pay-2"
	pol2.ClusterID = c2.ID
	if err := st.ImportClusterTx(ctx, false, &c2, &gb2, &ab2, &pol2); !errors.Is(err, ErrTenantClusterQuota) {
		t.Fatalf("expected ErrTenantClusterQuota on second cluster, got %v", err)
	}

	// Deleting non-empty tenant must fail with ErrTenantHasResources
	if _, err := st.DeleteTenant(ctx, "payments"); !errors.Is(err, ErrTenantHasResources) {
		t.Fatalf("expected ErrTenantHasResources when deleting tenant with active cluster, got %v", err)
	}

	// Verify upgraded V2 agent_statuses and proposals round-trip cleanly with V3 columns
	v2Agent, err := st.GetAgentStatus(ctx, "cls-v2")
	if err != nil || v2Agent.AgentID != "agent-v2" || len(v2Agent.WatchedSignals) != 2 {
		t.Fatalf("expected upgraded V2 agent status preserved, got %+v err=%v", v2Agent, err)
	}
	v2Agent.SPIFFEID = "spiffe://opencube.enterprise/ns/opencube-system/sa/opencube-agent/cluster/cls-v2"
	v2Agent.Version = "v0.3.0"
	if err := st.UpsertAgentStatus(ctx, v2Agent); err != nil {
		t.Fatalf("UpsertAgentStatus on upgraded V3 DB: %v", err)
	}
	reloadedAgent, err := st.GetAgentStatus(ctx, "cls-v2")
	if err != nil || reloadedAgent.SPIFFEID != v2Agent.SPIFFEID || reloadedAgent.Version != "v0.3.0" || len(reloadedAgent.WatchedSignals) != 2 {
		t.Fatalf("agent status V3 round-trip mismatch: %+v err=%v", reloadedAgent, err)
	}

	v2Prop, err := st.GetProposal(ctx, "prop-v2-1")
	if err != nil || v2Prop.TenantID != domain.DefaultTenantID || v2Prop.IsCanary {
		t.Fatalf("expected upgraded V2 proposal in default tenant, got %+v err=%v", v2Prop, err)
	}
	v3Prop := &domain.Proposal{
		TenantID:          domain.DefaultTenantID,
		CoordinationID:    "xcoord-upgrade-1",
		IsCanary:          true,
		ClusterID:         "cls-v2",
		RuleID:            "rule-oom",
		Action:            "rightsize-memory",
		Title:             "V3 Coordinated Canary Proposal",
		Rationale:         "OOMKilled",
		Namespace:         "default",
		ResourceKind:      "Deployment",
		ResourceName:      "worker",
		Severity:          domain.SeverityHigh,
		FilePath:          "workloads/worker.yaml",
		ProposedManifest:  "kind: Deployment",
		UnifiedDiff:       "+memory: 512Mi",
		PolicyID:          "pol-v2-global",
		PolicyName:        "v2-global-guardrail",
		Effect:            domain.PolicyEffectPropose,
		DecisionReason:    "canary staged",
		RequiredReviewers: 2,
		Status:            domain.ProposalStatusProposed,
		ActorID:           "sre@corp",
	}
	if err := st.CreateProposal(ctx, v3Prop); err != nil {
		t.Fatalf("CreateProposal on upgraded V3 DB: %v", err)
	}
	gotV3Prop, err := st.GetProposal(ctx, v3Prop.ID)
	if err != nil || gotV3Prop.CoordinationID != "xcoord-upgrade-1" || !gotV3Prop.IsCanary {
		t.Fatalf("V3 proposal round-trip mismatch: %+v err=%v", gotV3Prop, err)
	}
	coordList, err := st.ListProposalsByCoordinationID(ctx, "xcoord-upgrade-1")
	if err != nil || len(coordList) != 1 || coordList[0].ID != v3Prop.ID {
		t.Fatalf("ListProposalsByCoordinationID mismatch: %+v err=%v", coordList, err)
	}

	// Verify global 'default' policy is returned for 'payments' cluster alongside tenant-scoped policy
	forCluster, err := st.ListPoliciesForCluster(ctx, "payments", c1.ID)
	if err != nil || len(forCluster) != 2 {
		t.Fatalf("expected 2 policies (default global + payments cluster policy), got %+v err=%v", forCluster, err)
	}

	// Verify ImportClusterTx returns ErrNotFound when target tenant does not exist
	ghostCls := *c1
	ghostCls.ID = "cls-ghost"
	ghostCls.TenantID = "nonexistent-tenant"
	ghostCls.Name = "ghost-cluster"
	ghostCls.RancherClusterID = ""
	if err := st.ImportClusterTx(ctx, false, &ghostCls, nil, nil, nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for nonexistent tenant in ImportClusterTx, got %v", err)
	}

	// Verify partial unique index rejects duplicate non-empty rancher_cluster_id across tenants
	dupRancher := &domain.Cluster{
		ID:               "cls-dup-rancher",
		TenantID:         domain.DefaultTenantID,
		Name:             "dup-rancher-cls",
		Distribution:     "rke2",
		Environment:      "production",
		OnboardingPath:   "rancher",
		RancherClusterID: "c-m-pay1",
	}
	if err := st.ImportClusterTx(ctx, false, dupRancher, nil, nil, nil); err == nil {
		t.Fatalf("expected partial unique index to reject duplicate non-empty rancher_cluster_id 'c-m-pay1'")
	}

	// Verify UpsertPolicyChecked atomically blocks cross-tenant fake-id + colliding-name overwrite
	// and non-admin default-tenant global policy modification
	hijackPol := &domain.GuardrailPolicy{
		ID:        "fake-pol-id",
		TenantID:  "default",
		Name:      "default-propose-pay-1", // owned by 'payments'
		Scope:     domain.PolicyScopeCluster,
		ClusterID: "cls-v2",
		Effect:    domain.PolicyEffectPropose,
	}
	if err := st.UpsertPolicyChecked(ctx, hijackPol, "default", false); !errors.Is(err, ErrPolicyOwnershipConflict) {
		t.Fatalf("expected ErrPolicyOwnershipConflict on cross-tenant fake-id + colliding-name upsert, got %v", err)
	}
	nonAdminGlobal := &domain.GuardrailPolicy{
		TenantID: domain.DefaultTenantID,
		Name:     "non-admin-platform-global",
		Scope:    domain.PolicyScopeGlobal,
		Effect:   domain.PolicyEffectPropose,
	}
	if err := st.UpsertPolicyChecked(ctx, nonAdminGlobal, domain.DefaultTenantID, false); !errors.Is(err, ErrPolicyOwnershipConflict) {
		t.Fatalf("expected ErrPolicyOwnershipConflict when non-admin writes default-tenant global policy, got %v", err)
	}
}
