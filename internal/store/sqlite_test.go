package store

import (
	"context"
	"database/sql"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bugosvi/Opencube/internal/domain"
)

func TestSQLiteStoreLifecycleAndImmutableAudit(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "hub.db")
	st, err := NewSQLiteStore(dbPath)
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	defer st.Close()

	cls := &domain.Cluster{
		Name:           "eks-prod-eu",
		Distribution:   "eks",
		Environment:    "production",
		OnboardingPath: "import",
		Labels:         map[string]string{"region": "eu-west-1"},
	}
	if err := cls.Validate(); err != nil {
		t.Fatalf("Validate cluster: %v", err)
	}
	if err := st.CreateCluster(ctx, cls); err != nil {
		t.Fatalf("CreateCluster: %v", err)
	}

	gb := &domain.GitBinding{
		ClusterID:    cls.ID,
		Provider:     domain.GitProviderGitHub,
		Topology:     domain.GitTopologyRepoPerCluster,
		RepoURL:      "https://github.com/acme/eks-prod-eu-gitops",
		BaseBranch:   "main",
		ManifestRoot: "workloads",
		AppIdentity:  "github-app:opencube-bridge",
	}
	if err := st.UpsertGitBinding(ctx, gb); err != nil {
		t.Fatalf("UpsertGitBinding: %v", err)
	}

	ab := &domain.ArgoBinding{
		ClusterID:       cls.ID,
		Mode:            "byo",
		ServerURL:       "https://argocd.acme.internal",
		ApplicationName: "eks-prod-eu-workloads",
		AppProject:      "production",
		SyncStatus:      "Synced",
		HealthStatus:    "Healthy",
	}
	if err := st.UpsertArgoBinding(ctx, ab); err != nil {
		t.Fatalf("UpsertArgoBinding: %v", err)
	}

	got, err := st.GetCluster(ctx, "eks-prod-eu")
	if err != nil {
		t.Fatalf("GetCluster: %v", err)
	}
	if got.GitBinding == nil || got.GitBinding.Topology != domain.GitTopologyRepoPerCluster {
		t.Fatalf("expected repo-per-cluster git binding, got %+v", got.GitBinding)
	}
	if got.ArgoBinding == nil || got.ArgoBinding.Mode != "byo" {
		t.Fatalf("expected byo argo binding, got %+v", got.ArgoBinding)
	}

	// Test agent staleness (>60s old heartbeat is reported stale on read)
	staleHB := &domain.AgentStatus{
		AgentID:         "agent-eks",
		ClusterID:       cls.ID,
		Version:         "v0.1.0",
		ServiceAccount:  "system:serviceaccount:opencube-system:opencube-agent",
		Status:          "healthy",
		LastHeartbeatAt: time.Now().UTC().Add(-2 * time.Minute),
	}
	if err := st.UpsertAgentStatus(ctx, staleHB); err != nil {
		t.Fatalf("UpsertAgentStatus: %v", err)
	}
	gotAgent, err := st.GetAgentStatus(ctx, cls.ID)
	if err != nil || gotAgent.Status != "stale" {
		t.Fatalf("expected stale agent status for 2m-old heartbeat, got %+v err=%v", gotAgent, err)
	}
	ov, err := st.ComputeOverview(ctx, domain.HubModeMulti, "v0.1.0")
	if err != nil || ov.HealthyAgents != 0 {
		t.Fatalf("expected 0 healthy agents for stale heartbeat, got %+v err=%v", ov, err)
	}

	// Append multiple audit events and test immutability + pagination
	ev1 := &domain.AuditEvent{
		ActorID:   "alice@acme.io",
		ActorType: "user",
		EventType: "cluster.imported",
		ClusterID: cls.ID,
		Evidence:  "Imported existing EKS cluster eks-prod-eu",
	}
	ev2 := &domain.AuditEvent{
		ActorID:   "alice@acme.io",
		ActorType: "user",
		EventType: "policy.applied",
		ClusterID: cls.ID,
		Evidence:  "Applied default policy",
	}
	if err := st.AppendAuditEvent(ctx, ev1); err != nil {
		t.Fatalf("AppendAuditEvent 1: %v", err)
	}
	if err := st.AppendAuditEvent(ctx, ev2); err != nil {
		t.Fatalf("AppendAuditEvent 2: %v", err)
	}

	// Verify immutability: UPDATE and DELETE must fail at the database layer.
	if _, err := st.db.ExecContext(ctx, `UPDATE audit_events SET evidence = 'tampered' WHERE id = ?`, ev1.ID); err == nil || !strings.Contains(err.Error(), "immutable") {
		t.Fatalf("expected immutable UPDATE error, got: %v", err)
	}
	if _, err := st.db.ExecContext(ctx, `DELETE FROM audit_events WHERE id = ?`, ev1.ID); err == nil || !strings.Contains(err.Error(), "immutable") {
		t.Fatalf("expected immutable DELETE error, got: %v", err)
	}

	page1, err := st.ListAuditEvents(ctx, cls.ID, "", 1, 0)
	if err != nil || len(page1) != 1 || page1[0].ID != ev2.ID || page1[0].Seq <= 0 {
		t.Fatalf("unexpected page1 audit events: %+v, err=%v", page1, err)
	}
	page2, err := st.ListAuditEvents(ctx, cls.ID, "", 10, page1[0].Seq)
	if err != nil || len(page2) != 1 || page2[0].ID != ev1.ID {
		t.Fatalf("unexpected page2 audit events: %+v, err=%v", page2, err)
	}

	// Verify DeleteCluster removes cluster-scoped policies too
	pol := &domain.GuardrailPolicy{
		Name:      "cls-only-policy",
		Scope:     domain.PolicyScopeCluster,
		ClusterID: cls.ID,
		Effect:    domain.PolicyEffectPropose,
	}
	if err := st.UpsertPolicy(ctx, pol); err != nil {
		t.Fatalf("UpsertPolicy: %v", err)
	}
	if err := st.DeleteCluster(ctx, cls.ID); err != nil {
		t.Fatalf("DeleteCluster: %v", err)
	}
	if _, err := st.GetPolicy(ctx, pol.ID); err != ErrNotFound {
		t.Fatalf("expected cluster-scoped policy to be deleted with cluster, got err=%v", err)
	}
}

func TestSQLiteV1SchemaUpgradeToV2PreservesExistingRows(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "v1-upgrade.db")

	// 1. Create a genuine V1 schema database (missing V2 columns: capi_spec_json, rca_json, approvals_json, confidence, rca_summary)
	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open raw v1 sqlite: %v", err)
	}
	v1Schema := `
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
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);
CREATE TABLE incidents (
	id TEXT PRIMARY KEY,
	cluster_id TEXT NOT NULL REFERENCES clusters(id) ON DELETE CASCADE,
	namespace TEXT NOT NULL,
	resource_kind TEXT NOT NULL,
	resource_name TEXT NOT NULL,
	signal_type TEXT NOT NULL,
	severity TEXT NOT NULL,
	status TEXT NOT NULL,
	summary TEXT NOT NULL,
	signal_count INTEGER NOT NULL DEFAULT 1,
	monitoring_url TEXT NOT NULL DEFAULT '',
	proposal_id TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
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
	replica_delta INTEGER NOT NULL DEFAULT 0,
	file_path TEXT NOT NULL,
	proposed_manifest TEXT NOT NULL,
	unified_diff TEXT NOT NULL,
	policy_id TEXT NOT NULL,
	policy_name TEXT NOT NULL,
	effect TEXT NOT NULL,
	decision_reason TEXT NOT NULL,
	required_reviewers INTEGER NOT NULL DEFAULT 1,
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
`
	if _, err := rawDB.Exec(v1Schema); err != nil {
		_ = rawDB.Close()
		t.Fatalf("create v1 schema: %v", err)
	}
	nowStr := time.Now().UTC().Format(time.RFC3339Nano)
	if _, err := rawDB.Exec(`INSERT INTO clusters (id, name, distribution, environment, onboarding_path, status, created_at, updated_at) VALUES ('cls-v1', 'v1-eks', 'eks', 'production', 'import', 'healthy', ?, ?)`, nowStr, nowStr); err != nil {
		_ = rawDB.Close()
		t.Fatalf("seed v1 cluster: %v", err)
	}
	if _, err := rawDB.Exec(`INSERT INTO incidents (id, cluster_id, namespace, resource_kind, resource_name, signal_type, severity, status, summary, signal_count, created_at, updated_at) VALUES ('inc-v1', 'cls-v1', 'payments', 'Deployment', 'checkout-api', 'OOMKilled', 'high', 'open', 'v1 oom event', 2, ?, ?)`, nowStr, nowStr); err != nil {
		_ = rawDB.Close()
		t.Fatalf("seed v1 incident: %v", err)
	}
	if _, err := rawDB.Exec(`INSERT INTO proposals (id, cluster_id, incident_id, signal_id, rule_id, action, title, rationale, namespace, resource_kind, resource_name, severity, replica_delta, file_path, proposed_manifest, unified_diff, policy_id, policy_name, effect, decision_reason, required_reviewers, status, actor_id, created_at, updated_at) VALUES ('prp-v1', 'cls-v1', 'inc-v1', 'sig-v1', 'rule-oom', 'rightsize-memory', 'Rightsize memory', 'OOM', 'payments', 'Deployment', 'checkout-api', 'high', 0, 'workloads/payments/checkout-api.yaml', 'yaml', 'diff', 'pol-1', 'default', 'propose', 'allowed', 2, 'proposed', 'agent-1', ?, ?)`, nowStr, nowStr); err != nil {
		_ = rawDB.Close()
		t.Fatalf("seed v1 proposal: %v", err)
	}
	_ = rawDB.Close()

	// 2. Reopen with V2 Store -> PRAGMA table_info migration must upgrade cleanly without losing rows
	st, err := NewSQLiteStore(dbPath)
	if err != nil {
		t.Fatalf("NewSQLiteStore upgrade from V1 failed: %v", err)
	}
	defer st.Close()

	// Re-running migrate must remain strictly idempotent
	if err := st.migrate(); err != nil {
		t.Fatalf("second idempotent migrate() failed: %v", err)
	}

	cls, err := st.GetCluster(ctx, "cls-v1")
	if err != nil || cls.Name != "v1-eks" {
		t.Fatalf("expected pre-existing V1 cluster intact after upgrade, got %+v err=%v", cls, err)
	}
	inc, err := st.GetIncident(ctx, "inc-v1")
	if err != nil || inc.Summary != "v1 oom event" || inc.RCA != nil {
		t.Fatalf("expected pre-existing V1 incident intact after upgrade, got %+v err=%v", inc, err)
	}
	prop, err := st.GetProposal(ctx, "prp-v1")
	if err != nil || prop.Title != "Rightsize memory" || prop.RequiredReviewers != 2 {
		t.Fatalf("expected pre-existing V1 proposal intact after upgrade, got %+v err=%v", prop, err)
	}

	// Verify V2 UpdateProposal persists effect, required_reviewers, decision_reason
	prop.Effect = domain.PolicyEffectPropose
	prop.RequiredReviewers = 3
	prop.DecisionReason = "upgraded reason"
	if err := st.UpdateProposal(ctx, prop); err != nil {
		t.Fatalf("UpdateProposal: %v", err)
	}
	reloaded, err := st.GetProposal(ctx, "prp-v1")
	if err != nil || reloaded.RequiredReviewers != 3 || reloaded.DecisionReason != "upgraded reason" {
		t.Fatalf("expected UpdateProposal to persist required_reviewers & decision_reason, got %+v err=%v", reloaded, err)
	}

	// Verify partial unique index rejects a duplicate open proposal for the same (cluster, ns, resource, action)
	dupProp := &domain.Proposal{
		ID:                "prp-dup",
		ClusterID:         "cls-v1",
		IncidentID:        "inc-v1",
		SignalID:          "sig-v2",
		RuleID:            "rule-oom",
		Action:            "rightsize-memory",
		Title:             "Duplicate open proposal",
		Rationale:         "race condition",
		Namespace:         "payments",
		ResourceKind:      "Deployment",
		ResourceName:      "checkout-api",
		Severity:          domain.SeverityHigh,
		FilePath:          "workloads/payments/checkout-api.yaml",
		ProposedManifest:  "yaml",
		UnifiedDiff:       "diff",
		PolicyID:          "pol-1",
		PolicyName:        "default",
		Effect:            domain.PolicyEffectAutoGit,
		DecisionReason:    "auto",
		RequiredReviewers: 0,
		Status:            domain.ProposalStatusMerging,
		ActorID:           "agent-1",
	}
	if err := st.CreateProposal(ctx, dupProp); err != ErrDuplicateOpenProposal {
		t.Fatalf("expected ErrDuplicateOpenProposal from partial unique index, got %v", err)
	}

	// Verify FindRecentAutoGitProposal detects recent auto-git merges
	autoProp := &domain.Proposal{
		ID:                "prp-autogit-done",
		ClusterID:         "cls-v1",
		IncidentID:        "inc-v1",
		SignalID:          "sig-v3",
		RuleID:            "rule-scale",
		Action:            "scale-replicas",
		Title:             "Auto scale",
		Rationale:         "CPU saturation",
		Namespace:         "payments",
		ResourceKind:      "Deployment",
		ResourceName:      "checkout-api",
		Severity:          domain.SeverityHigh,
		FilePath:          "workloads/payments/checkout-api.yaml",
		ProposedManifest:  "yaml",
		UnifiedDiff:       "diff",
		PolicyID:          "pol-auto",
		PolicyName:        "auto-policy",
		Effect:            domain.PolicyEffectAutoGit,
		DecisionReason:    "auto-git",
		RequiredReviewers: 0,
		Status:            domain.ProposalStatusSynced,
		ActorID:           "agent-1",
	}
	if err := st.CreateProposal(ctx, autoProp); err != nil {
		t.Fatalf("CreateProposal auto-git: %v", err)
	}
	recent, err := st.FindRecentAutoGitProposal(ctx, "cls-v1", "payments", "checkout-api", "scale-replicas", time.Now().UTC().Add(-10*time.Minute))
	if err != nil || recent.ID != "prp-autogit-done" {
		t.Fatalf("expected FindRecentAutoGitProposal to find prp-autogit-done, got %+v err=%v", recent, err)
	}
}
