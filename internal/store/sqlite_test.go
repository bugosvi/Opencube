package store

import (
	"context"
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
