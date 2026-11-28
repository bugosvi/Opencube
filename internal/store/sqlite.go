package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/bugosvi/Opencube/internal/domain"
	"github.com/google/uuid"
	_ "modernc.org/sqlite"
)

const AgentStaleThreshold = 60 * time.Second

var (
	ErrNotFound              = errors.New("resource not found")
	ErrSingleClusterLimit    = errors.New("hub is running in single-cluster mode and already manages a cluster")
	ErrInvalidProposalState  = errors.New("proposal is not in proposed state")
	ErrDuplicateApproval     = errors.New("operator has already approved this proposal")
	ErrDuplicateOpenProposal = errors.New("an open proposal already exists for this workload and action")
)

type Store struct {
	db *sql.DB
}

func applySQLiteDSNPragmas(dsn string) string {
	const pragmas = "_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)"
	if strings.Contains(dsn, "_pragma=foreign_keys") {
		return dsn
	}
	if strings.Contains(dsn, "?") {
		return dsn + "&" + pragmas
	}
	if dsn == ":memory:" {
		return "file::memory:?cache=shared&" + pragmas
	}
	return dsn + "?" + pragmas
}

func NewSQLiteStore(dsn string) (*Store, error) {
	db, err := sql.Open("sqlite", applySQLiteDSNPragmas(dsn))
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	db.SetMaxOpenConns(1)
	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() error {
	return s.db.Close()
}

func NewID(prefix string) string {
	return fmt.Sprintf("%s-%s", prefix, uuid.NewString()[:8])
}

func (s *Store) migrate() error {
	schema := `
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;
PRAGMA busy_timeout = 5000;

CREATE TABLE IF NOT EXISTS clusters (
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

CREATE TABLE IF NOT EXISTS git_bindings (
	id TEXT PRIMARY KEY,
	cluster_id TEXT NOT NULL UNIQUE REFERENCES clusters(id) ON DELETE CASCADE,
	provider TEXT NOT NULL,
	topology TEXT NOT NULL,
	repo_url TEXT NOT NULL,
	repo_owner TEXT NOT NULL DEFAULT '',
	repo_name TEXT NOT NULL DEFAULT '',
	local_path TEXT NOT NULL DEFAULT '',
	base_branch TEXT NOT NULL,
	manifest_root TEXT NOT NULL,
	policy_repo_url TEXT NOT NULL DEFAULT '',
	app_identity TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS argo_bindings (
	id TEXT PRIMARY KEY,
	cluster_id TEXT NOT NULL UNIQUE REFERENCES clusters(id) ON DELETE CASCADE,
	mode TEXT NOT NULL,
	server_url TEXT NOT NULL DEFAULT '',
	application_name TEXT NOT NULL,
	app_project TEXT NOT NULL,
	sync_status TEXT NOT NULL,
	health_status TEXT NOT NULL,
	last_synced_rev TEXT NOT NULL DEFAULT '',
	argo_ui_url TEXT NOT NULL DEFAULT '',
	updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS policies (
	id TEXT PRIMARY KEY,
	name TEXT NOT NULL UNIQUE,
	description TEXT NOT NULL DEFAULT '',
	scope TEXT NOT NULL,
	cluster_id TEXT NOT NULL DEFAULT '',
	namespace TEXT NOT NULL DEFAULT '',
	priority INTEGER NOT NULL DEFAULT 100,
	match_json TEXT NOT NULL DEFAULT '{}',
	effect TEXT NOT NULL,
	constraints_json TEXT NOT NULL DEFAULT '{}',
	escalation TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS agent_statuses (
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

CREATE TABLE IF NOT EXISTS signals (
	id TEXT PRIMARY KEY,
	cluster_id TEXT NOT NULL REFERENCES clusters(id) ON DELETE CASCADE,
	source TEXT NOT NULL,
	type TEXT NOT NULL,
	severity TEXT NOT NULL,
	namespace TEXT NOT NULL,
	kind TEXT NOT NULL,
	resource_name TEXT NOT NULL,
	container_name TEXT NOT NULL DEFAULT '',
	message TEXT NOT NULL,
	metrics_json TEXT NOT NULL DEFAULT '{}',
	labels_json TEXT NOT NULL DEFAULT '{}',
	monitoring_url TEXT NOT NULL DEFAULT '',
	actor_id TEXT NOT NULL,
	observed_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS incidents (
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
	rca_json TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS proposals (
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
	confidence REAL NOT NULL DEFAULT 0,
	rca_summary TEXT NOT NULL DEFAULT '',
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

CREATE TABLE IF NOT EXISTS sidecar_bindings (
	id TEXT PRIMARY KEY,
	cluster_id TEXT NOT NULL REFERENCES clusters(id) ON DELETE CASCADE,
	namespace TEXT NOT NULL,
	workload_kind TEXT NOT NULL,
	workload_name TEXT NOT NULL,
	enabled INTEGER NOT NULL DEFAULT 1,
	metrics_port INTEGER NOT NULL DEFAULT 9090,
	log_tail_lines INTEGER NOT NULL DEFAULT 200,
	service_account TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL,
	UNIQUE(cluster_id, namespace, workload_kind, workload_name)
);

CREATE TABLE IF NOT EXISTS audit_events (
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

CREATE TRIGGER IF NOT EXISTS prevent_audit_update
BEFORE UPDATE ON audit_events
BEGIN
	SELECT RAISE(ABORT, 'audit_events table is immutable: UPDATE forbidden');
END;

CREATE TRIGGER IF NOT EXISTS prevent_audit_delete
BEFORE DELETE ON audit_events
BEGIN
	SELECT RAISE(ABORT, 'audit_events table is immutable: DELETE forbidden');
END;
`
	_, err := s.db.Exec(schema)
	if err != nil {
		return fmt.Errorf("migrate sqlite schema: %w", err)
	}
	// Idempotent V1 -> V2 column upgrades verified via PRAGMA table_info.
	v2Columns := []struct {
		table  string
		column string
		def    string
	}{
		{"proposals", "approvals_json", "TEXT NOT NULL DEFAULT '[]'"},
		{"proposals", "confidence", "REAL NOT NULL DEFAULT 0"},
		{"proposals", "rca_summary", "TEXT NOT NULL DEFAULT ''"},
		{"incidents", "rca_json", "TEXT NOT NULL DEFAULT ''"},
		{"clusters", "capi_spec_json", "TEXT NOT NULL DEFAULT ''"},
	}
	for _, col := range v2Columns {
		if err := s.ensureColumn(col.table, col.column, col.def); err != nil {
			return err
		}
	}

	indexes := []string{
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_proposals_open_unique ON proposals(cluster_id, namespace, resource_name, action) WHERE status IN ('proposed', 'merging')`,
		`CREATE INDEX IF NOT EXISTS idx_policies_cluster_id ON policies(cluster_id)`,
		`CREATE INDEX IF NOT EXISTS idx_signals_cluster_workload ON signals(cluster_id, namespace, resource_name, observed_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_incidents_cluster_status ON incidents(cluster_id, status)`,
		`CREATE INDEX IF NOT EXISTS idx_proposals_cluster_status ON proposals(cluster_id, status)`,
		`CREATE INDEX IF NOT EXISTS idx_proposals_autogit_cooldown ON proposals(cluster_id, namespace, resource_name, action, effect, status, updated_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_sidecar_bindings_cluster ON sidecar_bindings(cluster_id, namespace, enabled)`,
		`CREATE INDEX IF NOT EXISTS idx_audit_events_cluster_seq ON audit_events(cluster_id, seq DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_audit_events_proposal_seq ON audit_events(proposal_id, seq DESC)`,
	}
	for _, idxStmt := range indexes {
		if _, err := s.db.Exec(idxStmt); err != nil {
			return fmt.Errorf("create sqlite index (%s): %w", idxStmt, err)
		}
	}
	return nil
}

func (s *Store) ensureColumn(table, column, colDef string) error {
	rows, err := s.db.Query(fmt.Sprintf(`PRAGMA table_info(%s)`, table))
	if err != nil {
		return fmt.Errorf("inspect table_info(%s): %w", table, err)
	}
	exists := false
	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull, pk int
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			_ = rows.Close()
			return fmt.Errorf("scan table_info(%s): %w", table, err)
		}
		if name == column {
			exists = true
		}
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if exists {
		return nil
	}
	stmt := fmt.Sprintf(`ALTER TABLE %s ADD COLUMN %s %s`, table, column, colDef)
	if _, err := s.db.Exec(stmt); err != nil {
		return fmt.Errorf("migrate column (%s): %w", stmt, err)
	}
	return nil
}

func fmtTime(t time.Time) string {
	if t.IsZero() {
		t = time.Now().UTC()
	}
	return t.UTC().Format(time.RFC3339Nano)
}

func parseTime(v string) time.Time {
	t, _ := time.Parse(time.RFC3339Nano, v)
	return t
}

func (s *Store) CreateCluster(ctx context.Context, c *domain.Cluster) error {
	if c.ID == "" {
		c.ID = NewID("cls")
	}
	now := time.Now().UTC()
	if c.CreatedAt.IsZero() {
		c.CreatedAt = now
	}
	c.UpdatedAt = now
	if c.Status == "" {
		c.Status = "pending-agent"
	}
	labelsJSON, err := json.Marshal(c.Labels)
	if err != nil {
		return err
	}
	var capiSpecJSON string
	if c.CAPISpec != nil {
		raw, err := json.Marshal(c.CAPISpec)
		if err != nil {
			return err
		}
		capiSpecJSON = string(raw)
	}
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO clusters (id, name, distribution, environment, api_server_url, labels_json, onboarding_path, monitoring_url, prometheus_url, status, capi_spec_json, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, c.ID, c.Name, c.Distribution, c.Environment, c.APIServerURL, string(labelsJSON), c.OnboardingPath, c.MonitoringURL, c.PrometheusURL, c.Status, capiSpecJSON, fmtTime(c.CreatedAt), fmtTime(c.UpdatedAt))
	return err
}

func (s *Store) UpdateClusterStatus(ctx context.Context, clusterID, status string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE clusters SET status = ?, updated_at = ? WHERE id = ?`, status, fmtTime(time.Now().UTC()), clusterID)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) ImportClusterTx(ctx context.Context, singleClusterMode bool, c *domain.Cluster, gb *domain.GitBinding, ab *domain.ArgoBinding, defPol *domain.GuardrailPolicy) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if singleClusterMode {
		var cnt int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM clusters`).Scan(&cnt); err != nil {
			return err
		}
		if cnt >= 1 {
			return ErrSingleClusterLimit
		}
	}

	now := time.Now().UTC()
	if c.ID == "" {
		c.ID = NewID("cls")
	}
	if c.CreatedAt.IsZero() {
		c.CreatedAt = now
	}
	c.UpdatedAt = now
	if c.Status == "" {
		c.Status = "pending-agent"
	}
	labelsJSON, err := json.Marshal(c.Labels)
	if err != nil {
		return err
	}
	var capiSpecJSON string
	if c.CAPISpec != nil {
		raw, err := json.Marshal(c.CAPISpec)
		if err != nil {
			return err
		}
		capiSpecJSON = string(raw)
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO clusters (id, name, distribution, environment, api_server_url, labels_json, onboarding_path, monitoring_url, prometheus_url, status, capi_spec_json, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, c.ID, c.Name, c.Distribution, c.Environment, c.APIServerURL, string(labelsJSON), c.OnboardingPath, c.MonitoringURL, c.PrometheusURL, c.Status, capiSpecJSON, fmtTime(c.CreatedAt), fmtTime(c.UpdatedAt)); err != nil {
		return err
	}

	if gb != nil {
		if gb.ID == "" {
			gb.ID = NewID("git")
		}
		gb.ClusterID = c.ID
		if gb.CreatedAt.IsZero() {
			gb.CreatedAt = now
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO git_bindings (id, cluster_id, provider, topology, repo_url, repo_owner, repo_name, local_path, base_branch, manifest_root, policy_repo_url, app_identity, created_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(cluster_id) DO UPDATE SET
				provider = excluded.provider,
				topology = excluded.topology,
				repo_url = excluded.repo_url,
				repo_owner = excluded.repo_owner,
				repo_name = excluded.repo_name,
				local_path = excluded.local_path,
				base_branch = excluded.base_branch,
				manifest_root = excluded.manifest_root,
				policy_repo_url = excluded.policy_repo_url,
				app_identity = excluded.app_identity
		`, gb.ID, gb.ClusterID, string(gb.Provider), string(gb.Topology), gb.RepoURL, gb.RepoOwner, gb.RepoName, gb.LocalPath, gb.BaseBranch, gb.ManifestRoot, gb.PolicyRepoURL, gb.AppIdentity, fmtTime(gb.CreatedAt)); err != nil {
			return err
		}
	}

	if ab != nil {
		if ab.ID == "" {
			ab.ID = NewID("argo")
		}
		ab.ClusterID = c.ID
		ab.UpdatedAt = now
		if ab.SyncStatus == "" {
			ab.SyncStatus = "Pending"
		}
		if ab.HealthStatus == "" {
			ab.HealthStatus = "Unknown"
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO argo_bindings (id, cluster_id, mode, server_url, application_name, app_project, sync_status, health_status, last_synced_rev, argo_ui_url, updated_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(cluster_id) DO UPDATE SET
				mode = excluded.mode,
				server_url = excluded.server_url,
				application_name = excluded.application_name,
				app_project = excluded.app_project,
				sync_status = excluded.sync_status,
				health_status = excluded.health_status,
				last_synced_rev = excluded.last_synced_rev,
				argo_ui_url = excluded.argo_ui_url,
				updated_at = excluded.updated_at
		`, ab.ID, ab.ClusterID, ab.Mode, ab.ServerURL, ab.ApplicationName, ab.AppProject, ab.SyncStatus, ab.HealthStatus, ab.LastSyncedRev, ab.ArgoUIURL, fmtTime(ab.UpdatedAt)); err != nil {
			return err
		}
	}

	if defPol != nil {
		if defPol.ID == "" {
			defPol.ID = NewID("pol")
		}
		defPol.ClusterID = c.ID
		if defPol.CreatedAt.IsZero() {
			defPol.CreatedAt = now
		}
		defPol.UpdatedAt = now
		if defPol.Priority == 0 {
			defPol.Priority = 100
		}
		matchJSON, err := json.Marshal(defPol.Match)
		if err != nil {
			return err
		}
		constraintsJSON, err := json.Marshal(defPol.Constraints)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO policies (id, name, description, scope, cluster_id, namespace, priority, match_json, effect, constraints_json, escalation, created_at, updated_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(name) DO UPDATE SET
				description = excluded.description,
				scope = excluded.scope,
				cluster_id = excluded.cluster_id,
				namespace = excluded.namespace,
				priority = excluded.priority,
				match_json = excluded.match_json,
				effect = excluded.effect,
				constraints_json = excluded.constraints_json,
				escalation = excluded.escalation,
				updated_at = excluded.updated_at
		`, defPol.ID, defPol.Name, defPol.Description, string(defPol.Scope), defPol.ClusterID, defPol.Namespace, defPol.Priority, string(matchJSON), string(defPol.Effect), string(constraintsJSON), defPol.Escalation, fmtTime(defPol.CreatedAt), fmtTime(defPol.UpdatedAt)); err != nil {
			return err
		}
	}

	return tx.Commit()
}

func (s *Store) DeleteCluster(ctx context.Context, id string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, `DELETE FROM policies WHERE cluster_id = ?`, id); err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM clusters WHERE id = ?`, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return tx.Commit()
}

func (s *Store) GetCluster(ctx context.Context, idOrName string) (*domain.Cluster, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, name, distribution, environment, api_server_url, labels_json, onboarding_path, monitoring_url, prometheus_url, status, capi_spec_json, created_at, updated_at
		FROM clusters WHERE id = ? OR name = ?
	`, idOrName, idOrName)
	var c domain.Cluster
	var labelsJSON, capiSpecJSON, createdAt, updatedAt string
	if err := row.Scan(&c.ID, &c.Name, &c.Distribution, &c.Environment, &c.APIServerURL, &labelsJSON, &c.OnboardingPath, &c.MonitoringURL, &c.PrometheusURL, &c.Status, &capiSpecJSON, &createdAt, &updatedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	_ = json.Unmarshal([]byte(labelsJSON), &c.Labels)
	if strings.TrimSpace(capiSpecJSON) != "" && capiSpecJSON != "null" {
		var cs domain.CAPIClusterSpec
		if json.Unmarshal([]byte(capiSpecJSON), &cs) == nil {
			c.CAPISpec = &cs
		}
	}
	c.CreatedAt = parseTime(createdAt)
	c.UpdatedAt = parseTime(updatedAt)

	if gb, err := s.GetGitBindingByCluster(ctx, c.ID); err == nil {
		c.GitBinding = gb
	}
	if ab, err := s.GetArgoBindingByCluster(ctx, c.ID); err == nil {
		c.ArgoBinding = ab
	}
	if as, err := s.GetAgentStatus(ctx, c.ID); err == nil {
		c.AgentStatus = as
	}
	return &c, nil
}

func (s *Store) ListClusters(ctx context.Context) ([]domain.Cluster, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, name, distribution, environment, api_server_url, labels_json, onboarding_path, monitoring_url, prometheus_url, status, capi_spec_json, created_at, updated_at
		FROM clusters ORDER BY created_at ASC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []domain.Cluster
	for rows.Next() {
		var c domain.Cluster
		var labelsJSON, capiSpecJSON, createdAt, updatedAt string
		if err := rows.Scan(&c.ID, &c.Name, &c.Distribution, &c.Environment, &c.APIServerURL, &labelsJSON, &c.OnboardingPath, &c.MonitoringURL, &c.PrometheusURL, &c.Status, &capiSpecJSON, &createdAt, &updatedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(labelsJSON), &c.Labels)
		if strings.TrimSpace(capiSpecJSON) != "" && capiSpecJSON != "null" {
			var cs domain.CAPIClusterSpec
			if json.Unmarshal([]byte(capiSpecJSON), &cs) == nil {
				c.CAPISpec = &cs
			}
		}
		c.CreatedAt = parseTime(createdAt)
		c.UpdatedAt = parseTime(updatedAt)
		list = append(list, c)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range list {
		if gb, err := s.GetGitBindingByCluster(ctx, list[i].ID); err == nil {
			list[i].GitBinding = gb
		}
		if ab, err := s.GetArgoBindingByCluster(ctx, list[i].ID); err == nil {
			list[i].ArgoBinding = ab
		}
		if as, err := s.GetAgentStatus(ctx, list[i].ID); err == nil {
			list[i].AgentStatus = as
		}
	}
	return list, nil
}

func (s *Store) UpsertGitBinding(ctx context.Context, gb *domain.GitBinding) error {
	if gb.ID == "" {
		gb.ID = NewID("git")
	}
	if gb.CreatedAt.IsZero() {
		gb.CreatedAt = time.Now().UTC()
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO git_bindings (id, cluster_id, provider, topology, repo_url, repo_owner, repo_name, local_path, base_branch, manifest_root, policy_repo_url, app_identity, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(cluster_id) DO UPDATE SET
			provider = excluded.provider,
			topology = excluded.topology,
			repo_url = excluded.repo_url,
			repo_owner = excluded.repo_owner,
			repo_name = excluded.repo_name,
			local_path = excluded.local_path,
			base_branch = excluded.base_branch,
			manifest_root = excluded.manifest_root,
			policy_repo_url = excluded.policy_repo_url,
			app_identity = excluded.app_identity
	`, gb.ID, gb.ClusterID, string(gb.Provider), string(gb.Topology), gb.RepoURL, gb.RepoOwner, gb.RepoName, gb.LocalPath, gb.BaseBranch, gb.ManifestRoot, gb.PolicyRepoURL, gb.AppIdentity, fmtTime(gb.CreatedAt))
	return err
}

func (s *Store) GetGitBindingByCluster(ctx context.Context, clusterID string) (*domain.GitBinding, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, cluster_id, provider, topology, repo_url, repo_owner, repo_name, local_path, base_branch, manifest_root, policy_repo_url, app_identity, created_at
		FROM git_bindings WHERE cluster_id = ?
	`, clusterID)
	var gb domain.GitBinding
	var provider, topology, createdAt string
	if err := row.Scan(&gb.ID, &gb.ClusterID, &provider, &topology, &gb.RepoURL, &gb.RepoOwner, &gb.RepoName, &gb.LocalPath, &gb.BaseBranch, &gb.ManifestRoot, &gb.PolicyRepoURL, &gb.AppIdentity, &createdAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	gb.Provider = domain.GitProviderType(provider)
	gb.Topology = domain.GitTopology(topology)
	gb.CreatedAt = parseTime(createdAt)
	return &gb, nil
}

func (s *Store) ListGitBindings(ctx context.Context) ([]domain.GitBinding, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, cluster_id, provider, topology, repo_url, repo_owner, repo_name, local_path, base_branch, manifest_root, policy_repo_url, app_identity, created_at
		FROM git_bindings ORDER BY created_at ASC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.GitBinding
	for rows.Next() {
		var gb domain.GitBinding
		var provider, topology, createdAt string
		if err := rows.Scan(&gb.ID, &gb.ClusterID, &provider, &topology, &gb.RepoURL, &gb.RepoOwner, &gb.RepoName, &gb.LocalPath, &gb.BaseBranch, &gb.ManifestRoot, &gb.PolicyRepoURL, &gb.AppIdentity, &createdAt); err != nil {
			return nil, err
		}
		gb.Provider = domain.GitProviderType(provider)
		gb.Topology = domain.GitTopology(topology)
		gb.CreatedAt = parseTime(createdAt)
		out = append(out, gb)
	}
	return out, rows.Err()
}

func (s *Store) UpsertArgoBinding(ctx context.Context, ab *domain.ArgoBinding) error {
	if ab.ID == "" {
		ab.ID = NewID("argo")
	}
	ab.UpdatedAt = time.Now().UTC()
	if ab.SyncStatus == "" {
		ab.SyncStatus = "Pending"
	}
	if ab.HealthStatus == "" {
		ab.HealthStatus = "Unknown"
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO argo_bindings (id, cluster_id, mode, server_url, application_name, app_project, sync_status, health_status, last_synced_rev, argo_ui_url, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(cluster_id) DO UPDATE SET
			mode = excluded.mode,
			server_url = excluded.server_url,
			application_name = excluded.application_name,
			app_project = excluded.app_project,
			sync_status = excluded.sync_status,
			health_status = excluded.health_status,
			last_synced_rev = excluded.last_synced_rev,
			argo_ui_url = excluded.argo_ui_url,
			updated_at = excluded.updated_at
	`, ab.ID, ab.ClusterID, ab.Mode, ab.ServerURL, ab.ApplicationName, ab.AppProject, ab.SyncStatus, ab.HealthStatus, ab.LastSyncedRev, ab.ArgoUIURL, fmtTime(ab.UpdatedAt))
	return err
}

func (s *Store) GetArgoBindingByCluster(ctx context.Context, clusterID string) (*domain.ArgoBinding, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, cluster_id, mode, server_url, application_name, app_project, sync_status, health_status, last_synced_rev, argo_ui_url, updated_at
		FROM argo_bindings WHERE cluster_id = ?
	`, clusterID)
	var ab domain.ArgoBinding
	var updatedAt string
	if err := row.Scan(&ab.ID, &ab.ClusterID, &ab.Mode, &ab.ServerURL, &ab.ApplicationName, &ab.AppProject, &ab.SyncStatus, &ab.HealthStatus, &ab.LastSyncedRev, &ab.ArgoUIURL, &updatedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	ab.UpdatedAt = parseTime(updatedAt)
	return &ab, nil
}

func (s *Store) ListArgoBindings(ctx context.Context) ([]domain.ArgoBinding, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, cluster_id, mode, server_url, application_name, app_project, sync_status, health_status, last_synced_rev, argo_ui_url, updated_at
		FROM argo_bindings ORDER BY updated_at DESC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.ArgoBinding
	for rows.Next() {
		var ab domain.ArgoBinding
		var updatedAt string
		if err := rows.Scan(&ab.ID, &ab.ClusterID, &ab.Mode, &ab.ServerURL, &ab.ApplicationName, &ab.AppProject, &ab.SyncStatus, &ab.HealthStatus, &ab.LastSyncedRev, &ab.ArgoUIURL, &updatedAt); err != nil {
			return nil, err
		}
		ab.UpdatedAt = parseTime(updatedAt)
		out = append(out, ab)
	}
	return out, rows.Err()
}

func (s *Store) UpsertPolicy(ctx context.Context, p *domain.GuardrailPolicy) error {
	if p.ID == "" {
		p.ID = NewID("pol")
	}
	now := time.Now().UTC()
	if p.CreatedAt.IsZero() {
		p.CreatedAt = now
	}
	p.UpdatedAt = now
	if p.Priority == 0 {
		p.Priority = 100
	}
	matchJSON, err := json.Marshal(p.Match)
	if err != nil {
		return err
	}
	constraintsJSON, err := json.Marshal(p.Constraints)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO policies (id, name, description, scope, cluster_id, namespace, priority, match_json, effect, constraints_json, escalation, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(name) DO UPDATE SET
			description = excluded.description,
			scope = excluded.scope,
			cluster_id = excluded.cluster_id,
			namespace = excluded.namespace,
			priority = excluded.priority,
			match_json = excluded.match_json,
			effect = excluded.effect,
			constraints_json = excluded.constraints_json,
			escalation = excluded.escalation,
			updated_at = excluded.updated_at
	`, p.ID, p.Name, p.Description, string(p.Scope), p.ClusterID, p.Namespace, p.Priority, string(matchJSON), string(p.Effect), string(constraintsJSON), p.Escalation, fmtTime(p.CreatedAt), fmtTime(p.UpdatedAt))
	if err != nil {
		return err
	}
	if existing, err := s.GetPolicy(ctx, p.Name); err == nil {
		*p = *existing
	}
	return nil
}

func (s *Store) GetPolicy(ctx context.Context, idOrName string) (*domain.GuardrailPolicy, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, name, description, scope, cluster_id, namespace, priority, match_json, effect, constraints_json, escalation, created_at, updated_at
		FROM policies WHERE id = ? OR name = ?
	`, idOrName, idOrName)
	var p domain.GuardrailPolicy
	var scope, effect, matchJSON, constraintsJSON, createdAt, updatedAt string
	if err := row.Scan(&p.ID, &p.Name, &p.Description, &scope, &p.ClusterID, &p.Namespace, &p.Priority, &matchJSON, &effect, &constraintsJSON, &p.Escalation, &createdAt, &updatedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	p.Scope = domain.PolicyScope(scope)
	p.Effect = domain.PolicyEffect(effect)
	_ = json.Unmarshal([]byte(matchJSON), &p.Match)
	_ = json.Unmarshal([]byte(constraintsJSON), &p.Constraints)
	p.CreatedAt = parseTime(createdAt)
	p.UpdatedAt = parseTime(updatedAt)
	return &p, nil
}

func (s *Store) ListPolicies(ctx context.Context, clusterID string) ([]domain.GuardrailPolicy, error) {
	query := `
		SELECT id, name, description, scope, cluster_id, namespace, priority, match_json, effect, constraints_json, escalation, created_at, updated_at
		FROM policies
	`
	var args []any
	if clusterID != "" {
		query += ` WHERE cluster_id = '' OR cluster_id = ?`
		args = append(args, clusterID)
	}
	query += ` ORDER BY priority DESC, created_at ASC`

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.GuardrailPolicy
	for rows.Next() {
		var p domain.GuardrailPolicy
		var scope, effect, matchJSON, constraintsJSON, createdAt, updatedAt string
		if err := rows.Scan(&p.ID, &p.Name, &p.Description, &scope, &p.ClusterID, &p.Namespace, &p.Priority, &matchJSON, &effect, &constraintsJSON, &p.Escalation, &createdAt, &updatedAt); err != nil {
			return nil, err
		}
		p.Scope = domain.PolicyScope(scope)
		p.Effect = domain.PolicyEffect(effect)
		_ = json.Unmarshal([]byte(matchJSON), &p.Match)
		_ = json.Unmarshal([]byte(constraintsJSON), &p.Constraints)
		p.CreatedAt = parseTime(createdAt)
		p.UpdatedAt = parseTime(updatedAt)
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Store) DeletePolicy(ctx context.Context, idOrName string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM policies WHERE id = ? OR name = ?`, idOrName, idOrName)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) UpsertAgentStatus(ctx context.Context, as *domain.AgentStatus) error {
	if as.LastHeartbeatAt.IsZero() {
		as.LastHeartbeatAt = time.Now().UTC()
	}
	if as.Status == "" {
		as.Status = "healthy"
	}
	watchedJSON, err := json.Marshal(as.WatchedSignals)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO agent_statuses (cluster_id, agent_id, version, service_account, status, k8s_version, node_count, watched_signals_json, last_heartbeat_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(cluster_id) DO UPDATE SET
			agent_id = excluded.agent_id,
			version = excluded.version,
			service_account = excluded.service_account,
			status = excluded.status,
			k8s_version = excluded.k8s_version,
			node_count = excluded.node_count,
			watched_signals_json = excluded.watched_signals_json,
			last_heartbeat_at = excluded.last_heartbeat_at
	`, as.ClusterID, as.AgentID, as.Version, as.ServiceAccount, as.Status, as.K8sVersion, as.NodeCount, string(watchedJSON), fmtTime(as.LastHeartbeatAt))
	if err != nil {
		return err
	}
	return s.UpdateClusterStatus(ctx, as.ClusterID, as.Status)
}

func applyAgentStaleness(as *domain.AgentStatus, now time.Time) {
	if as.Status == "healthy" && (as.LastHeartbeatAt.IsZero() || now.Sub(as.LastHeartbeatAt) > AgentStaleThreshold) {
		as.Status = "stale"
	}
}

func (s *Store) GetAgentStatus(ctx context.Context, clusterID string) (*domain.AgentStatus, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT cluster_id, agent_id, version, service_account, status, k8s_version, node_count, watched_signals_json, last_heartbeat_at
		FROM agent_statuses WHERE cluster_id = ?
	`, clusterID)
	var as domain.AgentStatus
	var watchedJSON, hb string
	if err := row.Scan(&as.ClusterID, &as.AgentID, &as.Version, &as.ServiceAccount, &as.Status, &as.K8sVersion, &as.NodeCount, &watchedJSON, &hb); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	_ = json.Unmarshal([]byte(watchedJSON), &as.WatchedSignals)
	as.LastHeartbeatAt = parseTime(hb)
	applyAgentStaleness(&as, time.Now().UTC())
	return &as, nil
}

func (s *Store) ListAgentStatuses(ctx context.Context) ([]domain.AgentStatus, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT cluster_id, agent_id, version, service_account, status, k8s_version, node_count, watched_signals_json, last_heartbeat_at
		FROM agent_statuses ORDER BY last_heartbeat_at DESC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	now := time.Now().UTC()
	var out []domain.AgentStatus
	for rows.Next() {
		var as domain.AgentStatus
		var watchedJSON, hb string
		if err := rows.Scan(&as.ClusterID, &as.AgentID, &as.Version, &as.ServiceAccount, &as.Status, &as.K8sVersion, &as.NodeCount, &watchedJSON, &hb); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(watchedJSON), &as.WatchedSignals)
		as.LastHeartbeatAt = parseTime(hb)
		applyAgentStaleness(&as, now)
		out = append(out, as)
	}
	return out, rows.Err()
}

func (s *Store) CreateSignal(ctx context.Context, sig *domain.Signal) error {
	if sig.ID == "" {
		sig.ID = NewID("sig")
	}
	if sig.ObservedAt.IsZero() {
		sig.ObservedAt = time.Now().UTC()
	}
	metricsJSON, _ := json.Marshal(sig.Metrics)
	labelsJSON, _ := json.Marshal(sig.Labels)
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO signals (id, cluster_id, source, type, severity, namespace, kind, resource_name, container_name, message, metrics_json, labels_json, monitoring_url, actor_id, observed_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, sig.ID, sig.ClusterID, sig.Source, sig.Type, string(sig.Severity), sig.Namespace, sig.Kind, sig.ResourceName, sig.ContainerName, sig.Message, string(metricsJSON), string(labelsJSON), sig.MonitoringURL, sig.ActorID, fmtTime(sig.ObservedAt))
	return err
}

func (s *Store) ListSignals(ctx context.Context, clusterID string) ([]domain.Signal, error) {
	query := `
		SELECT id, cluster_id, source, type, severity, namespace, kind, resource_name, container_name, message, metrics_json, labels_json, monitoring_url, actor_id, observed_at
		FROM signals
	`
	var args []any
	if clusterID != "" {
		query += ` WHERE cluster_id = ?`
		args = append(args, clusterID)
	}
	query += ` ORDER BY observed_at DESC LIMIT 200`
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.Signal
	for rows.Next() {
		var sig domain.Signal
		var sev, metricsJSON, labelsJSON, observed string
		if err := rows.Scan(&sig.ID, &sig.ClusterID, &sig.Source, &sig.Type, &sev, &sig.Namespace, &sig.Kind, &sig.ResourceName, &sig.ContainerName, &sig.Message, &metricsJSON, &labelsJSON, &sig.MonitoringURL, &sig.ActorID, &observed); err != nil {
			return nil, err
		}
		sig.Severity = domain.Severity(sev)
		_ = json.Unmarshal([]byte(metricsJSON), &sig.Metrics)
		_ = json.Unmarshal([]byte(labelsJSON), &sig.Labels)
		sig.ObservedAt = parseTime(observed)
		out = append(out, sig)
	}
	return out, rows.Err()
}

func (s *Store) ListSignalsForWorkload(ctx context.Context, clusterID, namespace, resourceName string, limit int) ([]domain.Signal, error) {
	if limit <= 0 {
		limit = 20
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, cluster_id, source, type, severity, namespace, kind, resource_name, container_name, message, metrics_json, labels_json, monitoring_url, actor_id, observed_at
		FROM signals
		WHERE cluster_id = ? AND namespace = ? AND resource_name = ?
		ORDER BY observed_at DESC LIMIT ?
	`, clusterID, namespace, resourceName, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.Signal
	for rows.Next() {
		var sig domain.Signal
		var sev, metricsJSON, labelsJSON, observed string
		if err := rows.Scan(&sig.ID, &sig.ClusterID, &sig.Source, &sig.Type, &sev, &sig.Namespace, &sig.Kind, &sig.ResourceName, &sig.ContainerName, &sig.Message, &metricsJSON, &labelsJSON, &sig.MonitoringURL, &sig.ActorID, &observed); err != nil {
			return nil, err
		}
		sig.Severity = domain.Severity(sev)
		_ = json.Unmarshal([]byte(metricsJSON), &sig.Metrics)
		_ = json.Unmarshal([]byte(labelsJSON), &sig.Labels)
		sig.ObservedAt = parseTime(observed)
		out = append(out, sig)
	}
	return out, rows.Err()
}

func (s *Store) CorrelateOrCreateIncident(ctx context.Context, sig *domain.Signal) (*domain.Incident, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, cluster_id, namespace, resource_kind, resource_name, signal_type, severity, status, summary, signal_count, monitoring_url, proposal_id, rca_json, created_at, updated_at
		FROM incidents
		WHERE cluster_id = ? AND namespace = ? AND resource_kind = ? AND resource_name = ? AND signal_type = ? AND status != 'resolved'
		ORDER BY updated_at DESC LIMIT 1
	`, sig.ClusterID, sig.Namespace, sig.Kind, sig.ResourceName, sig.Type)
	var inc domain.Incident
	var sev, rcaJSON, createdAt, updatedAt string
	err := row.Scan(&inc.ID, &inc.ClusterID, &inc.Namespace, &inc.ResourceKind, &inc.ResourceName, &inc.SignalType, &sev, &inc.Status, &inc.Summary, &inc.SignalCount, &inc.MonitoringURL, &inc.ProposalID, &rcaJSON, &createdAt, &updatedAt)
	if err == nil {
		inc.Severity = domain.Severity(sev)
		if domain.SeverityRank(sig.Severity) > domain.SeverityRank(inc.Severity) {
			inc.Severity = sig.Severity
		}
		if strings.TrimSpace(rcaJSON) != "" && rcaJSON != "null" {
			var rca domain.RCAReport
			if json.Unmarshal([]byte(rcaJSON), &rca) == nil {
				inc.RCA = &rca
			}
		}
		inc.SignalCount++
		inc.Summary = sig.Message
		if sig.MonitoringURL != "" {
			inc.MonitoringURL = sig.MonitoringURL
		}
		inc.CreatedAt = parseTime(createdAt)
		inc.UpdatedAt = time.Now().UTC()
		_, uerr := s.db.ExecContext(ctx, `
			UPDATE incidents SET severity = ?, signal_count = ?, summary = ?, monitoring_url = ?, updated_at = ?
			WHERE id = ?
		`, string(inc.Severity), inc.SignalCount, inc.Summary, inc.MonitoringURL, fmtTime(inc.UpdatedAt), inc.ID)
		return &inc, uerr
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}

	now := time.Now().UTC()
	inc = domain.Incident{
		ID:            NewID("inc"),
		ClusterID:     sig.ClusterID,
		Namespace:     sig.Namespace,
		ResourceKind:  sig.Kind,
		ResourceName:  sig.ResourceName,
		SignalType:    sig.Type,
		Severity:      sig.Severity,
		Status:        "open",
		Summary:       sig.Message,
		SignalCount:   1,
		MonitoringURL: sig.MonitoringURL,
		CreatedAt:     now,
		UpdatedAt:     now,
	}
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO incidents (id, cluster_id, namespace, resource_kind, resource_name, signal_type, severity, status, summary, signal_count, monitoring_url, proposal_id, rca_json, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', ?, ?)
	`, inc.ID, inc.ClusterID, inc.Namespace, inc.ResourceKind, inc.ResourceName, inc.SignalType, string(inc.Severity), inc.Status, inc.Summary, inc.SignalCount, inc.MonitoringURL, inc.ProposalID, fmtTime(inc.CreatedAt), fmtTime(inc.UpdatedAt))
	return &inc, err
}

func (s *Store) UpdateIncidentRCA(ctx context.Context, incidentID string, rca *domain.RCAReport) error {
	var rcaJSON string
	if rca != nil {
		raw, err := json.Marshal(rca)
		if err != nil {
			return err
		}
		rcaJSON = string(raw)
	}
	res, err := s.db.ExecContext(ctx, `
		UPDATE incidents SET rca_json = ?, updated_at = ? WHERE id = ?
	`, rcaJSON, fmtTime(time.Now().UTC()), incidentID)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) UpdateIncidentProposalAndStatus(ctx context.Context, incidentID, proposalID, status string) error {
	_, err := s.db.ExecContext(ctx, `
		UPDATE incidents SET proposal_id = ?, status = ?, updated_at = ? WHERE id = ?
	`, proposalID, status, fmtTime(time.Now().UTC()), incidentID)
	return err
}

func (s *Store) ListIncidents(ctx context.Context, clusterID string) ([]domain.Incident, error) {
	query := `
		SELECT id, cluster_id, namespace, resource_kind, resource_name, signal_type, severity, status, summary, signal_count, monitoring_url, proposal_id, rca_json, created_at, updated_at
		FROM incidents
	`
	var args []any
	if clusterID != "" {
		query += ` WHERE cluster_id = ?`
		args = append(args, clusterID)
	}
	query += ` ORDER BY updated_at DESC`
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.Incident
	for rows.Next() {
		var inc domain.Incident
		var sev, rcaJSON, createdAt, updatedAt string
		if err := rows.Scan(&inc.ID, &inc.ClusterID, &inc.Namespace, &inc.ResourceKind, &inc.ResourceName, &inc.SignalType, &sev, &inc.Status, &inc.Summary, &inc.SignalCount, &inc.MonitoringURL, &inc.ProposalID, &rcaJSON, &createdAt, &updatedAt); err != nil {
			return nil, err
		}
		inc.Severity = domain.Severity(sev)
		if strings.TrimSpace(rcaJSON) != "" && rcaJSON != "null" {
			var rca domain.RCAReport
			if json.Unmarshal([]byte(rcaJSON), &rca) == nil {
				inc.RCA = &rca
			}
		}
		inc.CreatedAt = parseTime(createdAt)
		inc.UpdatedAt = parseTime(updatedAt)
		out = append(out, inc)
	}
	return out, rows.Err()
}

func (s *Store) GetIncident(ctx context.Context, id string) (*domain.Incident, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, cluster_id, namespace, resource_kind, resource_name, signal_type, severity, status, summary, signal_count, monitoring_url, proposal_id, rca_json, created_at, updated_at
		FROM incidents WHERE id = ?
	`, id)
	var inc domain.Incident
	var sev, rcaJSON, createdAt, updatedAt string
	if err := row.Scan(&inc.ID, &inc.ClusterID, &inc.Namespace, &inc.ResourceKind, &inc.ResourceName, &inc.SignalType, &sev, &inc.Status, &inc.Summary, &inc.SignalCount, &inc.MonitoringURL, &inc.ProposalID, &rcaJSON, &createdAt, &updatedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	inc.Severity = domain.Severity(sev)
	if strings.TrimSpace(rcaJSON) != "" && rcaJSON != "null" {
		var rca domain.RCAReport
		if json.Unmarshal([]byte(rcaJSON), &rca) == nil {
			inc.RCA = &rca
		}
	}
	inc.CreatedAt = parseTime(createdAt)
	inc.UpdatedAt = parseTime(updatedAt)
	return &inc, nil
}

func (s *Store) CreateProposal(ctx context.Context, p *domain.Proposal) error {
	if p.ID == "" {
		p.ID = NewID("prp")
	}
	now := time.Now().UTC()
	if p.CreatedAt.IsZero() {
		p.CreatedAt = now
	}
	p.UpdatedAt = now
	approvals := p.Approvals
	if approvals == nil {
		approvals = []string{}
	}
	approvalsJSON, err := json.Marshal(approvals)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO proposals (
			id, cluster_id, incident_id, signal_id, rule_id, action, title, rationale,
			namespace, resource_kind, resource_name, severity, replica_delta, confidence, rca_summary,
			file_path, proposed_manifest, unified_diff,
			policy_id, policy_name, effect, decision_reason, required_reviewers, approvals_json,
			status, git_branch, git_commit_sha, pr_number, pr_url, approved_by, argo_sync_result,
			monitoring_url, argo_ui_url, actor_id, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`,
		p.ID, p.ClusterID, p.IncidentID, p.SignalID, p.RuleID, p.Action, p.Title, p.Rationale,
		p.Namespace, p.ResourceKind, p.ResourceName, string(p.Severity), p.ReplicaDelta, p.Confidence, p.RCASummary,
		p.FilePath, p.ProposedManifest, p.UnifiedDiff,
		p.PolicyID, p.PolicyName, string(p.Effect), p.DecisionReason, p.RequiredReviewers, string(approvalsJSON),
		string(p.Status), p.GitBranch, p.GitCommitSHA, p.PRNumber, p.PRURL, p.ApprovedBy, p.ArgoSyncResult,
		p.MonitoringURL, p.ArgoUIURL, p.ActorID, fmtTime(p.CreatedAt), fmtTime(p.UpdatedAt),
	)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique constraint") {
			return ErrDuplicateOpenProposal
		}
		return err
	}
	return nil
}

func (s *Store) UpdateProposal(ctx context.Context, p *domain.Proposal) error {
	p.UpdatedAt = time.Now().UTC()
	approvals := p.Approvals
	if approvals == nil {
		approvals = []string{}
	}
	approvalsJSON, err := json.Marshal(approvals)
	if err != nil {
		return err
	}
	res, err := s.db.ExecContext(ctx, `
		UPDATE proposals SET
			effect = ?, decision_reason = ?, required_reviewers = ?,
			status = ?, approvals_json = ?, confidence = ?, rca_summary = ?, git_branch = ?, git_commit_sha = ?, pr_number = ?, pr_url = ?,
			approved_by = ?, argo_sync_result = ?, updated_at = ?
		WHERE id = ?
	`, string(p.Effect), p.DecisionReason, p.RequiredReviewers, string(p.Status), string(approvalsJSON), p.Confidence, p.RCASummary, p.GitBranch, p.GitCommitSHA, p.PRNumber, p.PRURL, p.ApprovedBy, p.ArgoSyncResult, fmtTime(p.UpdatedAt), p.ID)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// RecordApprovalAndMaybeClaimMerge atomically records a distinct human approval for a proposed item.
// When len(approvals) reaches RequiredReviewers, it atomically claims the transition to 'merging'
// via UPDATE ... WHERE id = ? AND status = 'proposed' (checking RowsAffected == 1) to prevent double merges.
func (s *Store) RecordApprovalAndMaybeClaimMerge(ctx context.Context, proposalID, actorID string) (*domain.Proposal, bool, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = tx.Rollback() }()

	row := tx.QueryRowContext(ctx, `SELECT `+proposalColumns+` FROM proposals WHERE id = ?`, proposalID)
	p, err := scanProposal(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, false, ErrNotFound
		}
		return nil, false, err
	}
	if p.Status != domain.ProposalStatusProposed {
		return &p, false, fmt.Errorf("%w: current status is %q", ErrInvalidProposalState, p.Status)
	}
	for _, existing := range p.Approvals {
		if existing == actorID {
			return &p, false, ErrDuplicateApproval
		}
	}

	p.Approvals = append(p.Approvals, actorID)
	p.UpdatedAt = time.Now().UTC()
	approvalsJSON, err := json.Marshal(p.Approvals)
	if err != nil {
		return nil, false, err
	}

	required := p.RequiredReviewers
	if required < 1 {
		required = 1
	}

	if len(p.Approvals) < required {
		res, err := tx.ExecContext(ctx, `
			UPDATE proposals SET approvals_json = ?, updated_at = ?
			WHERE id = ? AND status = 'proposed'
		`, string(approvalsJSON), fmtTime(p.UpdatedAt), proposalID)
		if err != nil {
			return nil, false, err
		}
		n, _ := res.RowsAffected()
		if n != 1 {
			return nil, false, ErrInvalidProposalState
		}
		if err := tx.Commit(); err != nil {
			return nil, false, err
		}
		return &p, false, nil
	}

	res, err := tx.ExecContext(ctx, `
		UPDATE proposals SET status = 'merging', approvals_json = ?, updated_at = ?
		WHERE id = ? AND status = 'proposed'
	`, string(approvalsJSON), fmtTime(p.UpdatedAt), proposalID)
	if err != nil {
		return nil, false, err
	}
	n, _ := res.RowsAffected()
	if n != 1 {
		return nil, false, ErrInvalidProposalState
	}
	p.Status = domain.ProposalStatusMerging
	if err := tx.Commit(); err != nil {
		return nil, false, err
	}
	return &p, true, nil
}

// RevertProposalMergeClaim rolls a failed 'merging' claim back to 'proposed' with the prior approval list.
func (s *Store) RevertProposalMergeClaim(ctx context.Context, proposalID string, previousApprovals []string) error {
	if previousApprovals == nil {
		previousApprovals = []string{}
	}
	approvalsJSON, err := json.Marshal(previousApprovals)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `
		UPDATE proposals SET status = 'proposed', approvals_json = ?, updated_at = ?
		WHERE id = ? AND status = 'merging'
	`, string(approvalsJSON), fmtTime(time.Now().UTC()), proposalID)
	return err
}

func (s *Store) FindOpenProposal(ctx context.Context, clusterID, namespace, resourceName, action string) (*domain.Proposal, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT `+proposalColumns+` FROM proposals
		WHERE cluster_id = ? AND namespace = ? AND resource_name = ? AND action = ? AND status IN ('proposed', 'merging')
		ORDER BY created_at DESC LIMIT 1
	`, clusterID, namespace, resourceName, action)
	p, err := scanProposal(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return &p, nil
}

// FindRecentAutoGitProposal returns the most recent completed auto-git proposal for the given
// workload and action whose UpdatedAt is at or after `since`, or ErrNotFound if none exists.
func (s *Store) FindRecentAutoGitProposal(ctx context.Context, clusterID, namespace, resourceName, action string, since time.Time) (*domain.Proposal, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT `+proposalColumns+` FROM proposals
		WHERE cluster_id = ? AND namespace = ? AND resource_name = ? AND action = ?
		  AND effect = 'auto-git' AND status IN ('approved', 'synced')
		ORDER BY updated_at DESC LIMIT 10
	`, clusterID, namespace, resourceName, action)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		p, err := scanProposal(rows)
		if err != nil {
			return nil, err
		}
		if !p.UpdatedAt.Before(since) {
			return &p, nil
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return nil, ErrNotFound
}

func scanProposal(scanner interface{ Scan(dest ...any) error }) (domain.Proposal, error) {
	var p domain.Proposal
	var sev, effect, approvalsJSON, status, createdAt, updatedAt string
	err := scanner.Scan(
		&p.ID, &p.ClusterID, &p.IncidentID, &p.SignalID, &p.RuleID, &p.Action, &p.Title, &p.Rationale,
		&p.Namespace, &p.ResourceKind, &p.ResourceName, &sev, &p.ReplicaDelta, &p.Confidence, &p.RCASummary,
		&p.FilePath, &p.ProposedManifest, &p.UnifiedDiff,
		&p.PolicyID, &p.PolicyName, &effect, &p.DecisionReason, &p.RequiredReviewers, &approvalsJSON,
		&status, &p.GitBranch, &p.GitCommitSHA, &p.PRNumber, &p.PRURL, &p.ApprovedBy, &p.ArgoSyncResult,
		&p.MonitoringURL, &p.ArgoUIURL, &p.ActorID, &createdAt, &updatedAt,
	)
	if err != nil {
		return p, err
	}
	p.Severity = domain.Severity(sev)
	p.Effect = domain.PolicyEffect(effect)
	_ = json.Unmarshal([]byte(approvalsJSON), &p.Approvals)
	p.Status = domain.ProposalStatus(status)
	p.CreatedAt = parseTime(createdAt)
	p.UpdatedAt = parseTime(updatedAt)
	return p, nil
}

const proposalColumns = `
	id, cluster_id, incident_id, signal_id, rule_id, action, title, rationale,
	namespace, resource_kind, resource_name, severity, replica_delta, confidence, rca_summary,
	file_path, proposed_manifest, unified_diff,
	policy_id, policy_name, effect, decision_reason, required_reviewers, approvals_json,
	status, git_branch, git_commit_sha, pr_number, pr_url, approved_by, argo_sync_result,
	monitoring_url, argo_ui_url, actor_id, created_at, updated_at
`

func (s *Store) GetProposal(ctx context.Context, id string) (*domain.Proposal, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+proposalColumns+` FROM proposals WHERE id = ?`, id)
	p, err := scanProposal(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return &p, nil
}

func (s *Store) ListProposals(ctx context.Context, clusterID, status string) ([]domain.Proposal, error) {
	query := `SELECT ` + proposalColumns + ` FROM proposals WHERE 1=1`
	var args []any
	if clusterID != "" {
		query += ` AND cluster_id = ?`
		args = append(args, clusterID)
	}
	if status != "" {
		query += ` AND status = ?`
		args = append(args, status)
	}
	query += ` ORDER BY created_at DESC`
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.Proposal
	for rows.Next() {
		p, err := scanProposal(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Store) AppendAuditEvent(ctx context.Context, ev *domain.AuditEvent) error {
	if ev.ID == "" {
		ev.ID = NewID("aud")
	}
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO audit_events (id, timestamp, actor_id, actor_type, event_type, cluster_id, proposal_id, policy_id, effect, evidence, git_ref, pr_url, argo_sync_result)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, ev.ID, fmtTime(ev.Timestamp), ev.ActorID, ev.ActorType, ev.EventType, ev.ClusterID, ev.ProposalID, ev.PolicyID, string(ev.Effect), ev.Evidence, ev.GitRef, ev.PRURL, ev.ArgoSyncResult)
	return err
}

func (s *Store) ListAuditEvents(ctx context.Context, clusterID, proposalID string, limit int, beforeSeq int64) ([]domain.AuditEvent, error) {
	if limit <= 0 {
		limit = 500
	}
	if limit > 1000 {
		limit = 1000
	}
	query := `
		SELECT seq, id, timestamp, actor_id, actor_type, event_type, cluster_id, proposal_id, policy_id, effect, evidence, git_ref, pr_url, argo_sync_result
		FROM audit_events WHERE 1=1
	`
	var args []any
	if clusterID != "" {
		query += ` AND cluster_id = ?`
		args = append(args, clusterID)
	}
	if proposalID != "" {
		query += ` AND proposal_id = ?`
		args = append(args, proposalID)
	}
	if beforeSeq > 0 {
		query += ` AND seq < ?`
		args = append(args, beforeSeq)
	}
	query += ` ORDER BY seq DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.AuditEvent
	for rows.Next() {
		var ev domain.AuditEvent
		var ts, eff string
		if err := rows.Scan(&ev.Seq, &ev.ID, &ts, &ev.ActorID, &ev.ActorType, &ev.EventType, &ev.ClusterID, &ev.ProposalID, &ev.PolicyID, &eff, &ev.Evidence, &ev.GitRef, &ev.PRURL, &ev.ArgoSyncResult); err != nil {
			return nil, err
		}
		ev.Timestamp = parseTime(ts)
		ev.Effect = domain.PolicyEffect(eff)
		out = append(out, ev)
	}
	return out, rows.Err()
}

func (s *Store) UpsertSidecarBinding(ctx context.Context, sb *domain.SidecarBinding) error {
	if sb.ID == "" {
		sb.ID = NewID("sdc")
	}
	now := time.Now().UTC()
	if sb.CreatedAt.IsZero() {
		sb.CreatedAt = now
	}
	sb.UpdatedAt = now
	enabledInt := 0
	if sb.Enabled {
		enabledInt = 1
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO sidecar_bindings (id, cluster_id, namespace, workload_kind, workload_name, enabled, metrics_port, log_tail_lines, service_account, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(cluster_id, namespace, workload_kind, workload_name) DO UPDATE SET
			enabled = excluded.enabled,
			metrics_port = excluded.metrics_port,
			log_tail_lines = excluded.log_tail_lines,
			service_account = excluded.service_account,
			updated_at = excluded.updated_at
	`, sb.ID, sb.ClusterID, sb.Namespace, sb.WorkloadKind, sb.WorkloadName, enabledInt, sb.MetricsPort, sb.LogTailLines, sb.ServiceAccount, fmtTime(sb.CreatedAt), fmtTime(sb.UpdatedAt))
	if err != nil {
		return err
	}
	row := s.db.QueryRowContext(ctx, `
		SELECT id, cluster_id, namespace, workload_kind, workload_name, enabled, metrics_port, log_tail_lines, service_account, created_at, updated_at
		FROM sidecar_bindings WHERE cluster_id = ? AND namespace = ? AND workload_kind = ? AND workload_name = ?
	`, sb.ClusterID, sb.Namespace, sb.WorkloadKind, sb.WorkloadName)
	saved, scanErr := scanSidecarBinding(row)
	if scanErr == nil {
		*sb = saved
	}
	return nil
}

func scanSidecarBinding(scanner interface{ Scan(dest ...any) error }) (domain.SidecarBinding, error) {
	var sb domain.SidecarBinding
	var enabledInt int
	var createdAt, updatedAt string
	err := scanner.Scan(&sb.ID, &sb.ClusterID, &sb.Namespace, &sb.WorkloadKind, &sb.WorkloadName, &enabledInt, &sb.MetricsPort, &sb.LogTailLines, &sb.ServiceAccount, &createdAt, &updatedAt)
	if err != nil {
		return sb, err
	}
	sb.Enabled = enabledInt != 0
	sb.CreatedAt = parseTime(createdAt)
	sb.UpdatedAt = parseTime(updatedAt)
	return sb, nil
}

func (s *Store) GetSidecarBinding(ctx context.Context, id string) (*domain.SidecarBinding, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, cluster_id, namespace, workload_kind, workload_name, enabled, metrics_port, log_tail_lines, service_account, created_at, updated_at
		FROM sidecar_bindings WHERE id = ?
	`, id)
	sb, err := scanSidecarBinding(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return &sb, nil
}

func (s *Store) ListSidecarBindings(ctx context.Context, clusterID string) ([]domain.SidecarBinding, error) {
	query := `
		SELECT id, cluster_id, namespace, workload_kind, workload_name, enabled, metrics_port, log_tail_lines, service_account, created_at, updated_at
		FROM sidecar_bindings
	`
	var args []any
	if clusterID != "" {
		query += ` WHERE cluster_id = ?`
		args = append(args, clusterID)
	}
	query += ` ORDER BY updated_at DESC`
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.SidecarBinding
	for rows.Next() {
		sb, err := scanSidecarBinding(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, sb)
	}
	return out, rows.Err()
}

func (s *Store) DisableSidecarBinding(ctx context.Context, id string) (*domain.SidecarBinding, error) {
	now := fmtTime(time.Now().UTC())
	res, err := s.db.ExecContext(ctx, `UPDATE sidecar_bindings SET enabled = 0, updated_at = ? WHERE id = ?`, now, id)
	if err != nil {
		return nil, err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return nil, ErrNotFound
	}
	return s.GetSidecarBinding(ctx, id)
}

func (s *Store) ComputeOverview(ctx context.Context, mode domain.HubMode, version string) (*domain.HubOverview, error) {
	ov := &domain.HubOverview{
		HubMode: mode,
		Version: version,
	}
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM clusters`).Scan(&ov.TotalClusters)
	if agents, err := s.ListAgentStatuses(ctx); err == nil {
		for _, a := range agents {
			if a.Status == "healthy" {
				ov.HealthyAgents++
			}
		}
	}
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM argo_bindings WHERE sync_status = 'Synced'`).Scan(&ov.SyncedClusters)
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM incidents WHERE status != 'resolved'`).Scan(&ov.OpenIncidents)
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM proposals WHERE status IN ('proposed', 'merging')`).Scan(&ov.PendingProposals)
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM proposals WHERE status = 'denied'`).Scan(&ov.DeniedProposals)
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM proposals WHERE status = 'synced' OR status = 'approved'`).Scan(&ov.SyncedProposals)
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM policies`).Scan(&ov.ActivePolicies)
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sidecar_bindings WHERE enabled = 1`).Scan(&ov.EnabledSidecars)
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_events`).Scan(&ov.TotalAuditEvents)
	return ov, nil
}
