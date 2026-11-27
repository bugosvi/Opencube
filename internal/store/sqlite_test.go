package store

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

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

	ev := &domain.AuditEvent{
		ActorID:   "alice@acme.io",
		ActorType: "user",
		EventType: "cluster.imported",
		ClusterID: cls.ID,
		Evidence:  "Imported existing EKS cluster eks-prod-eu",
	}
	if err := st.AppendAuditEvent(ctx, ev); err != nil {
		t.Fatalf("AppendAuditEvent: %v", err)
	}

	// Verify immutability: UPDATE and DELETE must fail at the database layer.
	if _, err := st.db.ExecContext(ctx, `UPDATE audit_events SET evidence = 'tampered' WHERE id = ?`, ev.ID); err == nil || !strings.Contains(err.Error(), "immutable") {
		t.Fatalf("expected immutable UPDATE error, got: %v", err)
	}
	if _, err := st.db.ExecContext(ctx, `DELETE FROM audit_events WHERE id = ?`, ev.ID); err == nil || !strings.Contains(err.Error(), "immutable") {
		t.Fatalf("expected immutable DELETE error, got: %v", err)
	}

	events, err := st.ListAuditEvents(ctx, cls.ID, "")
	if err != nil || len(events) != 1 || events[0].Evidence != "Imported existing EKS cluster eks-prod-eu" {
		t.Fatalf("unexpected audit events: %+v, err=%v", events, err)
	}
}
