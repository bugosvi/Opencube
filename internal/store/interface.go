package store

import (
	"context"
	"time"

	"github.com/bugosvi/Opencube/internal/domain"
)

// Store is the persistence abstraction used by the Hub control plane.
// Both SQLiteStore and PostgresStore implement this interface.
type Store interface {
	Close() error
	CreateTenant(ctx context.Context, t *domain.Tenant) error
	GetTenant(ctx context.Context, idOrSlug string) (*domain.Tenant, error)
	ListTenants(ctx context.Context) ([]domain.Tenant, error)
	DeleteTenant(ctx context.Context, idOrSlug string) (*domain.Tenant, error)
	CreateCluster(ctx context.Context, c *domain.Cluster) error
	UpdateClusterStatus(ctx context.Context, clusterID, status string) error
	ImportClusterTx(ctx context.Context, singleClusterMode bool, c *domain.Cluster, gb *domain.GitBinding, ab *domain.ArgoBinding, defPol *domain.GuardrailPolicy) error
	DeleteCluster(ctx context.Context, id string) error
	GetCluster(ctx context.Context, idOrName string) (*domain.Cluster, error)
	ListClusters(ctx context.Context) ([]domain.Cluster, error)
	ListClustersByTenant(ctx context.Context, tenantID string) ([]domain.Cluster, error)
	UpsertGitBinding(ctx context.Context, gb *domain.GitBinding) error
	GetGitBindingByCluster(ctx context.Context, clusterID string) (*domain.GitBinding, error)
	ListGitBindings(ctx context.Context) ([]domain.GitBinding, error)
	ListGitBindingsByTenant(ctx context.Context, tenantID string) ([]domain.GitBinding, error)
	UpsertArgoBinding(ctx context.Context, ab *domain.ArgoBinding) error
	GetArgoBindingByCluster(ctx context.Context, clusterID string) (*domain.ArgoBinding, error)
	ListArgoBindings(ctx context.Context) ([]domain.ArgoBinding, error)
	ListArgoBindingsByTenant(ctx context.Context, tenantID string) ([]domain.ArgoBinding, error)
	UpsertPolicyChecked(ctx context.Context, p *domain.GuardrailPolicy, actorTenantID string, isAdmin bool) error
	UpsertPolicy(ctx context.Context, p *domain.GuardrailPolicy) error
	GetPolicy(ctx context.Context, idOrName string) (*domain.GuardrailPolicy, error)
	ListPolicies(ctx context.Context, clusterID string) ([]domain.GuardrailPolicy, error)
	ListPoliciesByTenant(ctx context.Context, tenantID, clusterID string, includeGlobalDefault bool) ([]domain.GuardrailPolicy, error)
	ListPoliciesForCluster(ctx context.Context, tenantID, clusterID string) ([]domain.GuardrailPolicy, error)
	DeletePolicy(ctx context.Context, idOrName string) error
	UpsertAgentStatus(ctx context.Context, as *domain.AgentStatus) error
	GetAgentStatus(ctx context.Context, clusterID string) (*domain.AgentStatus, error)
	ListAgentStatuses(ctx context.Context) ([]domain.AgentStatus, error)
	ListAgentStatusesByTenant(ctx context.Context, tenantID string) ([]domain.AgentStatus, error)
	CreateSignal(ctx context.Context, sig *domain.Signal) error
	ListSignals(ctx context.Context, clusterID string) ([]domain.Signal, error)
	ListSignalsByTenant(ctx context.Context, tenantID, clusterID string) ([]domain.Signal, error)
	ListSignalsForWorkload(ctx context.Context, clusterID, namespace, resourceName string, limit int) ([]domain.Signal, error)
	CorrelateOrCreateIncident(ctx context.Context, sig *domain.Signal) (*domain.Incident, error)
	UpdateIncidentRCA(ctx context.Context, incidentID string, rca *domain.RCAReport) error
	UpdateIncidentProposalAndStatus(ctx context.Context, incidentID, proposalID, status string) error
	ListIncidents(ctx context.Context, clusterID string) ([]domain.Incident, error)
	ListIncidentsByTenant(ctx context.Context, tenantID, clusterID string) ([]domain.Incident, error)
	GetIncident(ctx context.Context, id string) (*domain.Incident, error)
	CreateProposal(ctx context.Context, p *domain.Proposal) error
	UpdateProposal(ctx context.Context, p *domain.Proposal) error
	RecordApprovalAndMaybeClaimMerge(ctx context.Context, proposalID, actorID string) (*domain.Proposal, bool, error)
	RevertProposalMergeClaim(ctx context.Context, proposalID string, previousApprovals []string) error
	FindOpenProposal(ctx context.Context, clusterID, namespace, resourceName, action string) (*domain.Proposal, error)
	FindRecentAutoGitProposal(ctx context.Context, clusterID, namespace, resourceName, action string, since time.Time) (*domain.Proposal, error)
	FindActiveSoakingProposals(ctx context.Context, clusterID, namespace, resourceName string, now time.Time) ([]domain.Proposal, error)
	ClaimProposalRollback(ctx context.Context, proposalID, reason string) (domain.ProposalStatus, error)
	RevertProposalRollbackClaim(ctx context.Context, proposalID string, prevStatus domain.ProposalStatus) error
	MarkProposalVerified(ctx context.Context, proposalID, verifiedBy string, verifiedAt time.Time) (*domain.Proposal, error)
	GetProposal(ctx context.Context, id string) (*domain.Proposal, error)
	ListProposals(ctx context.Context, clusterID, status string) ([]domain.Proposal, error)
	ListProposalsByTenant(ctx context.Context, tenantID, clusterID, status string) ([]domain.Proposal, error)
	ListProposalsByCoordinationID(ctx context.Context, coordinationID string) ([]domain.Proposal, error)
	AppendAuditEvent(ctx context.Context, ev *domain.AuditEvent) error
	ListAuditEvents(ctx context.Context, clusterID, proposalID string, limit int, beforeSeq int64) ([]domain.AuditEvent, error)
	ListAuditEventsByTenant(ctx context.Context, tenantID, clusterID, proposalID string, limit int, beforeSeq int64) ([]domain.AuditEvent, error)
	UpsertSidecarBinding(ctx context.Context, sb *domain.SidecarBinding) error
	GetSidecarBinding(ctx context.Context, id string) (*domain.SidecarBinding, error)
	ListSidecarBindings(ctx context.Context, clusterID string) ([]domain.SidecarBinding, error)
	ListSidecarBindingsByTenant(ctx context.Context, tenantID, clusterID string) ([]domain.SidecarBinding, error)
	DisableSidecarBinding(ctx context.Context, id string) (*domain.SidecarBinding, error)
	ComputeOverview(ctx context.Context, mode domain.HubMode, version string) (*domain.HubOverview, error)
	ComputeOverviewForTenant(ctx context.Context, mode domain.HubMode, version, tenantID string) (*domain.HubOverview, error)
	UpsertRunbook(ctx context.Context, rb *domain.Runbook) error
	UpsertRunbookChecked(ctx context.Context, rb *domain.Runbook, callerTenantID string, isPlatformAdmin bool) error
	GetRunbook(ctx context.Context, idOrName string) (*domain.Runbook, error)
	ListRunbooks(ctx context.Context, tenantID, clusterID string) ([]domain.Runbook, error)
	ListEnabledRunbooksForTenant(ctx context.Context, tenantID, clusterID string) ([]domain.Runbook, error)
	DeleteRunbook(ctx context.Context, idOrName, callerTenantID string, isPlatformAdmin bool) error
}

var _ Store = (*SQLiteStore)(nil)
