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
	ErrNotFound               = errors.New("resource not found")
	ErrSingleClusterLimit     = errors.New("hub is running in single-cluster mode and already manages a cluster")
	ErrTenantClusterQuota     = errors.New("tenant has reached its max_clusters quota")
	ErrDefaultTenantProtected = errors.New("default tenant cannot be deleted")
	ErrTenantHasResources     = errors.New("cannot delete tenant while clusters are still assigned to it")
	ErrInvalidProposalState    = errors.New("proposal is not in proposed state")
	ErrDuplicateApproval       = errors.New("operator has already approved this proposal")
	ErrDuplicateOpenProposal    = errors.New("an open proposal already exists for this workload and action")
	ErrPolicyOwnershipConflict  = errors.New("policy ownership conflict: forbidden cross-tenant or platform-global policy modification")
	ErrRunbookOwnershipConflict = errors.New("runbook ownership conflict: forbidden cross-tenant runbook modification")
	ErrProposalAlreadyRolledBack = errors.New("proposal is already rolled back or not eligible for rollback")
)

type sqlCore struct {
	db         *sql.DB
	isPostgres bool
}

func (s *sqlCore) bind(query string) string {
	if s.isPostgres {
		return RebindDollar(query)
	}
	return query
}

func (s *sqlCore) exec(ctx context.Context, query string, args ...any) (sql.Result, error) {
	return s.db.ExecContext(ctx, s.bind(query), args...)
}

func (s *sqlCore) query(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	return s.db.QueryContext(ctx, s.bind(query), args...)
}

func (s *sqlCore) queryRow(ctx context.Context, query string, args ...any) *sql.Row {
	return s.db.QueryRowContext(ctx, s.bind(query), args...)
}

func (s *sqlCore) txExec(ctx context.Context, tx *sql.Tx, query string, args ...any) (sql.Result, error) {
	return tx.ExecContext(ctx, s.bind(query), args...)
}

func (s *sqlCore) txQuery(ctx context.Context, tx *sql.Tx, query string, args ...any) (*sql.Rows, error) {
	return tx.QueryContext(ctx, s.bind(query), args...)
}

func (s *sqlCore) txQueryRow(ctx context.Context, tx *sql.Tx, query string, args ...any) *sql.Row {
	return tx.QueryRowContext(ctx, s.bind(query), args...)
}

type SQLiteStore struct {
	sqlCore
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

func NewSQLiteStore(dsn string) (*SQLiteStore, error) {
	db, err := sql.Open("sqlite", applySQLiteDSNPragmas(dsn))
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	db.SetMaxOpenConns(1)
	s := &SQLiteStore{sqlCore: sqlCore{db: db}}
	if err := s.migrate(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

func (s *sqlCore) Close() error {
	return s.db.Close()
}

func NewID(prefix string) string {
	return fmt.Sprintf("%s-%s", prefix, uuid.NewString()[:8])
}

func (s *SQLiteStore) migrate() error {
	schema := `
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;
PRAGMA busy_timeout = 5000;

CREATE TABLE IF NOT EXISTS tenants (
	id TEXT PRIMARY KEY,
	name TEXT NOT NULL,
	slug TEXT NOT NULL UNIQUE,
	global_policy_repo_url TEXT NOT NULL DEFAULT '',
	allowed_git_orgs_json TEXT NOT NULL DEFAULT '[]',
	max_clusters INTEGER NOT NULL DEFAULT 0,
	created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS clusters (
	id TEXT PRIMARY KEY,
	tenant_id TEXT NOT NULL DEFAULT 'default',
	name TEXT NOT NULL UNIQUE,
	distribution TEXT NOT NULL,
	environment TEXT NOT NULL,
	api_server_url TEXT NOT NULL DEFAULT '',
	labels_json TEXT NOT NULL DEFAULT '{}',
	onboarding_path TEXT NOT NULL DEFAULT 'import',
	rancher_cluster_id TEXT NOT NULL DEFAULT '',
	rancher_ui_url TEXT NOT NULL DEFAULT '',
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
	tenant_id TEXT NOT NULL DEFAULT 'default',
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
	spiffe_id TEXT NOT NULL DEFAULT '',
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
	tenant_id TEXT NOT NULL DEFAULT 'default',
	cluster_id TEXT NOT NULL REFERENCES clusters(id) ON DELETE CASCADE,
	coordination_id TEXT NOT NULL DEFAULT '',
	is_canary INTEGER NOT NULL DEFAULT 0,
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
	merged_at TEXT NOT NULL DEFAULT '',
	soak_until TEXT NOT NULL DEFAULT '',
	verified_at TEXT NOT NULL DEFAULT '',
	verified_by TEXT NOT NULL DEFAULT '',
	rolled_back_at TEXT NOT NULL DEFAULT '',
	rollback_commit_sha TEXT NOT NULL DEFAULT '',
	rollback_pr_url TEXT NOT NULL DEFAULT '',
	rollback_reason TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS runbooks (
	id TEXT PRIMARY KEY,
	tenant_id TEXT NOT NULL DEFAULT 'default',
	name TEXT NOT NULL,
	description TEXT NOT NULL DEFAULT '',
	cluster_id TEXT NOT NULL DEFAULT '',
	signal_types_json TEXT NOT NULL DEFAULT '[]',
	namespace_pattern TEXT NOT NULL DEFAULT '*',
	action TEXT NOT NULL,
	patch_strategy TEXT NOT NULL DEFAULT 'auto',
	patch_params_json TEXT NOT NULL DEFAULT '{}',
	confidence REAL NOT NULL DEFAULT 0.90,
	priority INTEGER NOT NULL DEFAULT 100,
	signature TEXT NOT NULL DEFAULT '',
	signature_verified INTEGER NOT NULL DEFAULT 0,
	enabled INTEGER NOT NULL DEFAULT 1,
	created_by TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL,
	UNIQUE(tenant_id, name)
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
	tenant_id TEXT NOT NULL DEFAULT 'default',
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
	// Idempotent V1 -> V2 -> V3 column upgrades verified via PRAGMA table_info.
	upgradedColumns := []struct {
		table  string
		column string
		def    string
	}{
		{"proposals", "approvals_json", "TEXT NOT NULL DEFAULT '[]'"},
		{"proposals", "confidence", "REAL NOT NULL DEFAULT 0"},
		{"proposals", "rca_summary", "TEXT NOT NULL DEFAULT ''"},
		{"incidents", "rca_json", "TEXT NOT NULL DEFAULT ''"},
		{"clusters", "capi_spec_json", "TEXT NOT NULL DEFAULT ''"},
		{"clusters", "tenant_id", "TEXT NOT NULL DEFAULT 'default'"},
		{"clusters", "rancher_cluster_id", "TEXT NOT NULL DEFAULT ''"},
		{"clusters", "rancher_ui_url", "TEXT NOT NULL DEFAULT ''"},
		{"policies", "tenant_id", "TEXT NOT NULL DEFAULT 'default'"},
		{"agent_statuses", "spiffe_id", "TEXT NOT NULL DEFAULT ''"},
		{"proposals", "tenant_id", "TEXT NOT NULL DEFAULT 'default'"},
		{"proposals", "coordination_id", "TEXT NOT NULL DEFAULT ''"},
		{"proposals", "is_canary", "INTEGER NOT NULL DEFAULT 0"},
		{"proposals", "merged_at", "TEXT NOT NULL DEFAULT ''"},
		{"proposals", "soak_until", "TEXT NOT NULL DEFAULT ''"},
		{"proposals", "verified_at", "TEXT NOT NULL DEFAULT ''"},
		{"proposals", "verified_by", "TEXT NOT NULL DEFAULT ''"},
		{"proposals", "rolled_back_at", "TEXT NOT NULL DEFAULT ''"},
		{"proposals", "rollback_commit_sha", "TEXT NOT NULL DEFAULT ''"},
		{"proposals", "rollback_pr_url", "TEXT NOT NULL DEFAULT ''"},
		{"proposals", "rollback_reason", "TEXT NOT NULL DEFAULT ''"},
		{"audit_events", "tenant_id", "TEXT NOT NULL DEFAULT 'default'"},
	}
	for _, col := range upgradedColumns {
		if err := s.ensureColumn(col.table, col.column, col.def); err != nil {
			return err
		}
	}

	if _, err := s.db.Exec(`
		INSERT INTO tenants (id, name, slug, global_policy_repo_url, allowed_git_orgs_json, max_clusters, created_at)
		VALUES (?, ?, ?, '', '[]', 0, ?)
		ON CONFLICT(id) DO NOTHING
	`, domain.DefaultTenantID, "Default Platform Tenant", domain.DefaultTenantID, fmtTime(time.Now().UTC())); err != nil {
		return fmt.Errorf("seed default tenant: %w", err)
	}

	indexes := []string{
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_proposals_open_unique ON proposals(cluster_id, namespace, resource_name, action) WHERE status IN ('proposed', 'merging')`,
		`CREATE INDEX IF NOT EXISTS idx_clusters_tenant_id ON clusters(tenant_id)`,
		`DROP INDEX IF EXISTS idx_clusters_rancher_id`,
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_clusters_rancher_id_unique ON clusters(rancher_cluster_id) WHERE rancher_cluster_id != ''`,
		`CREATE INDEX IF NOT EXISTS idx_policies_cluster_id ON policies(cluster_id)`,
		`CREATE INDEX IF NOT EXISTS idx_policies_tenant_id ON policies(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_signals_cluster_workload ON signals(cluster_id, namespace, resource_name, observed_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_incidents_cluster_status ON incidents(cluster_id, status)`,
		`CREATE INDEX IF NOT EXISTS idx_proposals_cluster_status ON proposals(cluster_id, status)`,
		`CREATE INDEX IF NOT EXISTS idx_proposals_tenant_id ON proposals(tenant_id, created_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_proposals_coordination_id ON proposals(coordination_id) WHERE coordination_id != ''`,
		`CREATE INDEX IF NOT EXISTS idx_proposals_autogit_cooldown ON proposals(cluster_id, namespace, resource_name, action, effect, status, updated_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_proposals_soak ON proposals(cluster_id, namespace, resource_name, status, soak_until)`,
		`CREATE INDEX IF NOT EXISTS idx_runbooks_tenant_enabled ON runbooks(tenant_id, enabled, priority DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_sidecar_bindings_cluster ON sidecar_bindings(cluster_id, namespace, enabled)`,
		`CREATE INDEX IF NOT EXISTS idx_audit_events_cluster_seq ON audit_events(cluster_id, seq DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_audit_events_proposal_seq ON audit_events(proposal_id, seq DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_audit_events_tenant_seq ON audit_events(tenant_id, seq DESC)`,
	}
	for _, idxStmt := range indexes {
		if _, err := s.db.Exec(idxStmt); err != nil {
			return fmt.Errorf("create sqlite index (%s): %w", idxStmt, err)
		}
	}
	return nil
}

func (s *SQLiteStore) ensureColumn(table, column, colDef string) error {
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

func normTenant(id string) string {
	id = strings.ToLower(strings.TrimSpace(id))
	if id == "" {
		return domain.DefaultTenantID
	}
	return id
}

func (s *sqlCore) CreateTenant(ctx context.Context, t *domain.Tenant) error {
	if err := t.Validate(); err != nil {
		return err
	}
	if t.CreatedAt.IsZero() {
		t.CreatedAt = time.Now().UTC()
	}
	orgs := t.AllowedGitOrgs
	if orgs == nil {
		orgs = []string{}
	}
	orgsJSON, err := json.Marshal(orgs)
	if err != nil {
		return err
	}
	_, err = s.exec(ctx, `
		INSERT INTO tenants (id, name, slug, global_policy_repo_url, allowed_git_orgs_json, max_clusters, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
	`, t.ID, t.Name, t.Slug, t.GlobalPolicyRepoURL, string(orgsJSON), t.MaxClusters, fmtTime(t.CreatedAt))
	return err
}

func scanTenant(scanner interface{ Scan(dest ...any) error }) (domain.Tenant, error) {
	var t domain.Tenant
	var orgsJSON, createdAt string
	if err := scanner.Scan(&t.ID, &t.Name, &t.Slug, &t.GlobalPolicyRepoURL, &orgsJSON, &t.MaxClusters, &createdAt); err != nil {
		return t, err
	}
	_ = json.Unmarshal([]byte(orgsJSON), &t.AllowedGitOrgs)
	t.CreatedAt = parseTime(createdAt)
	return t, nil
}

func (s *sqlCore) GetTenant(ctx context.Context, idOrSlug string) (*domain.Tenant, error) {
	key := strings.ToLower(strings.TrimSpace(idOrSlug))
	row := s.queryRow(ctx, `
		SELECT id, name, slug, global_policy_repo_url, allowed_git_orgs_json, max_clusters, created_at
		FROM tenants WHERE id = ? OR slug = ?
	`, key, key)
	t, err := scanTenant(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return &t, nil
}

func (s *sqlCore) ListTenants(ctx context.Context) ([]domain.Tenant, error) {
	rows, err := s.query(ctx, `
		SELECT id, name, slug, global_policy_repo_url, allowed_git_orgs_json, max_clusters, created_at
		FROM tenants ORDER BY CASE WHEN id = 'default' THEN 0 ELSE 1 END, created_at ASC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.Tenant
	for rows.Next() {
		t, err := scanTenant(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (s *sqlCore) DeleteTenant(ctx context.Context, idOrSlug string) (*domain.Tenant, error) {
	key := strings.ToLower(strings.TrimSpace(idOrSlug))
	if key == domain.DefaultTenantID {
		return nil, ErrDefaultTenantProtected
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	row := s.txQueryRow(ctx, tx, `
		SELECT id, name, slug, global_policy_repo_url, allowed_git_orgs_json, max_clusters, created_at
		FROM tenants WHERE id = ? OR slug = ?
	`, key, key)
	t, err := scanTenant(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	if t.ID == domain.DefaultTenantID || t.Slug == domain.DefaultTenantID {
		return nil, ErrDefaultTenantProtected
	}

	var clusterCount int
	if err := s.txQueryRow(ctx, tx, `SELECT COUNT(*) FROM clusters WHERE tenant_id = ?`, t.ID).Scan(&clusterCount); err != nil {
		return nil, err
	}
	if clusterCount > 0 {
		return nil, ErrTenantHasResources
	}

	if _, err := s.txExec(ctx, tx, `DELETE FROM policies WHERE tenant_id = ?`, t.ID); err != nil {
		return nil, err
	}
	if _, err := s.txExec(ctx, tx, `DELETE FROM tenants WHERE id = ?`, t.ID); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &t, nil
}

func (s *sqlCore) CreateCluster(ctx context.Context, c *domain.Cluster) error {
	if c.ID == "" {
		c.ID = NewID("cls")
	}
	c.TenantID = normTenant(c.TenantID)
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
	_, err = s.exec(ctx, `
		INSERT INTO clusters (id, tenant_id, name, distribution, environment, api_server_url, labels_json, onboarding_path, rancher_cluster_id, rancher_ui_url, monitoring_url, prometheus_url, status, capi_spec_json, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, c.ID, c.TenantID, c.Name, c.Distribution, c.Environment, c.APIServerURL, string(labelsJSON), c.OnboardingPath, c.RancherClusterID, c.RancherUIURL, c.MonitoringURL, c.PrometheusURL, c.Status, capiSpecJSON, fmtTime(c.CreatedAt), fmtTime(c.UpdatedAt))
	return err
}

func (s *sqlCore) UpdateClusterStatus(ctx context.Context, clusterID, status string) error {
	res, err := s.exec(ctx, `UPDATE clusters SET status = ?, updated_at = ? WHERE id = ?`, status, fmtTime(time.Now().UTC()), clusterID)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *sqlCore) ImportClusterTx(ctx context.Context, singleClusterMode bool, c *domain.Cluster, gb *domain.GitBinding, ab *domain.ArgoBinding, defPol *domain.GuardrailPolicy) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if singleClusterMode {
		if s.isPostgres {
			if _, err := s.txExec(ctx, tx, `SELECT pg_advisory_xact_lock(?)`, pgAdvisoryLockSingleCluster); err != nil {
				return err
			}
		}
		var cnt int
		if err := s.txQueryRow(ctx, tx, `SELECT COUNT(*) FROM clusters`).Scan(&cnt); err != nil {
			return err
		}
		if cnt >= 1 {
			return ErrSingleClusterLimit
		}
	}

	c.TenantID = normTenant(c.TenantID)
	var maxClusters int
	tenantQuery := `SELECT max_clusters FROM tenants WHERE id = ?`
	if s.isPostgres {
		tenantQuery += ` FOR UPDATE`
	}
	if err := s.txQueryRow(ctx, tx, tenantQuery, c.TenantID).Scan(&maxClusters); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("%w: tenant %q", ErrNotFound, c.TenantID)
		}
		return err
	}
	if maxClusters > 0 {
		var tenantCnt int
		if err := s.txQueryRow(ctx, tx, `SELECT COUNT(*) FROM clusters WHERE tenant_id = ?`, c.TenantID).Scan(&tenantCnt); err != nil {
			return err
		}
		if tenantCnt >= maxClusters {
			return ErrTenantClusterQuota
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
	if _, err := s.txExec(ctx, tx, `
		INSERT INTO clusters (id, tenant_id, name, distribution, environment, api_server_url, labels_json, onboarding_path, rancher_cluster_id, rancher_ui_url, monitoring_url, prometheus_url, status, capi_spec_json, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, c.ID, c.TenantID, c.Name, c.Distribution, c.Environment, c.APIServerURL, string(labelsJSON), c.OnboardingPath, c.RancherClusterID, c.RancherUIURL, c.MonitoringURL, c.PrometheusURL, c.Status, capiSpecJSON, fmtTime(c.CreatedAt), fmtTime(c.UpdatedAt)); err != nil {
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
		if _, err := s.txExec(ctx, tx, `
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
		if _, err := s.txExec(ctx, tx, `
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
		defPol.TenantID = c.TenantID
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
		var existingOwner string
		if err := s.txQueryRow(ctx, tx, `SELECT tenant_id FROM policies WHERE name = ?`, defPol.Name).Scan(&existingOwner); err == nil {
			if normTenant(existingOwner) != c.TenantID {
				defPol.Name = fmt.Sprintf("%s-%s", defPol.Name, c.ID)
			}
		} else if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if _, err := s.txExec(ctx, tx, `
			INSERT INTO policies (id, tenant_id, name, description, scope, cluster_id, namespace, priority, match_json, effect, constraints_json, escalation, created_at, updated_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
		`, defPol.ID, defPol.TenantID, defPol.Name, defPol.Description, string(defPol.Scope), defPol.ClusterID, defPol.Namespace, defPol.Priority, string(matchJSON), string(defPol.Effect), string(constraintsJSON), defPol.Escalation, fmtTime(defPol.CreatedAt), fmtTime(defPol.UpdatedAt)); err != nil {
			return err
		}
	}

	return tx.Commit()
}

func (s *sqlCore) DeleteCluster(ctx context.Context, id string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := s.txExec(ctx, tx, `DELETE FROM policies WHERE cluster_id = ?`, id); err != nil {
		return err
	}
	res, err := s.txExec(ctx, tx, `DELETE FROM clusters WHERE id = ?`, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return tx.Commit()
}

func (s *sqlCore) GetCluster(ctx context.Context, idOrName string) (*domain.Cluster, error) {
	row := s.queryRow(ctx, `
		SELECT id, tenant_id, name, distribution, environment, api_server_url, labels_json, onboarding_path, rancher_cluster_id, rancher_ui_url, monitoring_url, prometheus_url, status, capi_spec_json, created_at, updated_at
		FROM clusters WHERE id = ? OR name = ?
	`, idOrName, idOrName)
	var c domain.Cluster
	var labelsJSON, capiSpecJSON, createdAt, updatedAt string
	if err := row.Scan(&c.ID, &c.TenantID, &c.Name, &c.Distribution, &c.Environment, &c.APIServerURL, &labelsJSON, &c.OnboardingPath, &c.RancherClusterID, &c.RancherUIURL, &c.MonitoringURL, &c.PrometheusURL, &c.Status, &capiSpecJSON, &createdAt, &updatedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	c.TenantID = normTenant(c.TenantID)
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

func (s *sqlCore) ListClusters(ctx context.Context) ([]domain.Cluster, error) {
	return s.ListClustersByTenant(ctx, "")
}

func (s *sqlCore) ListClustersByTenant(ctx context.Context, tenantID string) ([]domain.Cluster, error) {
	query := `
		SELECT id, tenant_id, name, distribution, environment, api_server_url, labels_json, onboarding_path, rancher_cluster_id, rancher_ui_url, monitoring_url, prometheus_url, status, capi_spec_json, created_at, updated_at
		FROM clusters
	`
	var args []any
	if strings.TrimSpace(tenantID) != "" {
		query += ` WHERE tenant_id = ?`
		args = append(args, normTenant(tenantID))
	}
	query += ` ORDER BY created_at ASC`
	rows, err := s.query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []domain.Cluster
	for rows.Next() {
		var c domain.Cluster
		var labelsJSON, capiSpecJSON, createdAt, updatedAt string
		if err := rows.Scan(&c.ID, &c.TenantID, &c.Name, &c.Distribution, &c.Environment, &c.APIServerURL, &labelsJSON, &c.OnboardingPath, &c.RancherClusterID, &c.RancherUIURL, &c.MonitoringURL, &c.PrometheusURL, &c.Status, &capiSpecJSON, &createdAt, &updatedAt); err != nil {
			return nil, err
		}
		c.TenantID = normTenant(c.TenantID)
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

func (s *sqlCore) UpsertGitBinding(ctx context.Context, gb *domain.GitBinding) error {
	if gb.ID == "" {
		gb.ID = NewID("git")
	}
	if gb.CreatedAt.IsZero() {
		gb.CreatedAt = time.Now().UTC()
	}
	_, err := s.exec(ctx, `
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

func (s *sqlCore) GetGitBindingByCluster(ctx context.Context, clusterID string) (*domain.GitBinding, error) {
	row := s.queryRow(ctx, `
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

func (s *sqlCore) ListGitBindings(ctx context.Context) ([]domain.GitBinding, error) {
	return s.ListGitBindingsByTenant(ctx, "")
}

func (s *sqlCore) ListGitBindingsByTenant(ctx context.Context, tenantID string) ([]domain.GitBinding, error) {
	query := `
		SELECT gb.id, gb.cluster_id, gb.provider, gb.topology, gb.repo_url, gb.repo_owner, gb.repo_name, gb.local_path, gb.base_branch, gb.manifest_root, gb.policy_repo_url, gb.app_identity, gb.created_at
		FROM git_bindings gb
	`
	var args []any
	if strings.TrimSpace(tenantID) != "" {
		query += ` JOIN clusters c ON c.id = gb.cluster_id WHERE c.tenant_id = ?`
		args = append(args, normTenant(tenantID))
	}
	query += ` ORDER BY gb.created_at ASC`
	rows, err := s.query(ctx, query, args...)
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

func (s *sqlCore) UpsertArgoBinding(ctx context.Context, ab *domain.ArgoBinding) error {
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
	_, err := s.exec(ctx, `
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

func (s *sqlCore) GetArgoBindingByCluster(ctx context.Context, clusterID string) (*domain.ArgoBinding, error) {
	row := s.queryRow(ctx, `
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

func (s *sqlCore) ListArgoBindings(ctx context.Context) ([]domain.ArgoBinding, error) {
	return s.ListArgoBindingsByTenant(ctx, "")
}

func (s *sqlCore) ListArgoBindingsByTenant(ctx context.Context, tenantID string) ([]domain.ArgoBinding, error) {
	query := `
		SELECT ab.id, ab.cluster_id, ab.mode, ab.server_url, ab.application_name, ab.app_project, ab.sync_status, ab.health_status, ab.last_synced_rev, ab.argo_ui_url, ab.updated_at
		FROM argo_bindings ab
	`
	var args []any
	if strings.TrimSpace(tenantID) != "" {
		query += ` JOIN clusters c ON c.id = ab.cluster_id WHERE c.tenant_id = ?`
		args = append(args, normTenant(tenantID))
	}
	query += ` ORDER BY ab.updated_at DESC`
	rows, err := s.query(ctx, query, args...)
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

// UpsertPolicyChecked atomically checks ownership of BOTH p.ID and p.Name inside a transaction
// before inserting or updating, preventing cross-tenant overwrites and unauthorized modification
// of platform-global policies.
func (s *sqlCore) UpsertPolicyChecked(ctx context.Context, p *domain.GuardrailPolicy, actorTenantID string, isAdmin bool) error {
	p.TenantID = normTenant(p.TenantID)
	actorTID := normTenant(actorTenantID)

	if !isAdmin {
		if p.TenantID != actorTID {
			return fmt.Errorf("%w: cannot write policy in tenant %q as tenant %q", ErrPolicyOwnershipConflict, p.TenantID, actorTID)
		}
		if p.Scope == domain.PolicyScopeGlobal && p.TenantID == domain.DefaultTenantID {
			return fmt.Errorf("%w: only platform admins may create or modify platform-global policies in the default tenant", ErrPolicyOwnershipConflict)
		}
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

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	type existingPolicyMeta struct {
		id       string
		tenantID string
		name     string
		scope    domain.PolicyScope
	}

	lookupMeta := func(col, val string) (*existingPolicyMeta, error) {
		var m existingPolicyMeta
		var scopeStr string
		q := fmt.Sprintf(`SELECT id, tenant_id, name, scope FROM policies WHERE %s = ?`, col)
		err := s.txQueryRow(ctx, tx, q, val).Scan(&m.id, &m.tenantID, &m.name, &scopeStr)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		m.tenantID = normTenant(m.tenantID)
		m.scope = domain.PolicyScope(scopeStr)
		return &m, nil
	}

	checkOwnership := func(existing *existingPolicyMeta) error {
		if existing == nil {
			return nil
		}
		if !isAdmin {
			if existing.tenantID != actorTID {
				return fmt.Errorf("%w: policy %q belongs to another tenant", ErrPolicyOwnershipConflict, existing.name)
			}
			if existing.scope == domain.PolicyScopeGlobal && existing.tenantID == domain.DefaultTenantID {
				return fmt.Errorf("%w: only platform admins may modify platform-global policy %q", ErrPolicyOwnershipConflict, existing.name)
			}
		}
		if existing.tenantID != p.TenantID {
			return fmt.Errorf("%w: policy %q belongs to tenant %q and cannot be reassigned to %q", ErrPolicyOwnershipConflict, existing.name, existing.tenantID, p.TenantID)
		}
		return nil
	}

	var byID, byName *existingPolicyMeta
	if strings.TrimSpace(p.ID) != "" {
		byID, err = lookupMeta("id", p.ID)
		if err != nil {
			return err
		}
		if err := checkOwnership(byID); err != nil {
			return err
		}
	}
	if strings.TrimSpace(p.Name) != "" {
		byName, err = lookupMeta("name", p.Name)
		if err != nil {
			return err
		}
		if err := checkOwnership(byName); err != nil {
			return err
		}
	}

	var targetID string
	switch {
	case byID != nil:
		if byName != nil && byName.id != byID.id {
			return fmt.Errorf("%w: policy name %q is already owned by another policy (%s)", ErrPolicyOwnershipConflict, p.Name, byName.id)
		}
		targetID = byID.id
		if _, err := s.txExec(ctx, tx, `
			UPDATE policies SET
				name = ?,
				description = ?,
				scope = ?,
				cluster_id = ?,
				namespace = ?,
				priority = ?,
				match_json = ?,
				effect = ?,
				constraints_json = ?,
				escalation = ?,
				updated_at = ?
			WHERE id = ? AND tenant_id = ?
		`, p.Name, p.Description, string(p.Scope), p.ClusterID, p.Namespace, p.Priority, string(matchJSON), string(p.Effect), string(constraintsJSON), p.Escalation, fmtTime(p.UpdatedAt), targetID, p.TenantID); err != nil {
			return err
		}
	case byName != nil:
		targetID = byName.id
		if _, err := s.txExec(ctx, tx, `
			UPDATE policies SET
				description = ?,
				scope = ?,
				cluster_id = ?,
				namespace = ?,
				priority = ?,
				match_json = ?,
				effect = ?,
				constraints_json = ?,
				escalation = ?,
				updated_at = ?
			WHERE id = ? AND tenant_id = ?
		`, p.Description, string(p.Scope), p.ClusterID, p.Namespace, p.Priority, string(matchJSON), string(p.Effect), string(constraintsJSON), p.Escalation, fmtTime(p.UpdatedAt), targetID, p.TenantID); err != nil {
			return err
		}
	default:
		if strings.TrimSpace(p.ID) == "" {
			p.ID = NewID("pol")
		}
		targetID = p.ID
		if _, err := s.txExec(ctx, tx, `
			INSERT INTO policies (id, tenant_id, name, description, scope, cluster_id, namespace, priority, match_json, effect, constraints_json, escalation, created_at, updated_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		`, targetID, p.TenantID, p.Name, p.Description, string(p.Scope), p.ClusterID, p.Namespace, p.Priority, string(matchJSON), string(p.Effect), string(constraintsJSON), p.Escalation, fmtTime(p.CreatedAt), fmtTime(p.UpdatedAt)); err != nil {
			return err
		}
	}

	row := s.txQueryRow(ctx, tx, `
		SELECT id, tenant_id, name, description, scope, cluster_id, namespace, priority, match_json, effect, constraints_json, escalation, created_at, updated_at
		FROM policies WHERE id = ?
	`, targetID)
	saved, err := scanPolicyRow(row)
	if err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	*p = saved
	return nil
}

func (s *sqlCore) UpsertPolicy(ctx context.Context, p *domain.GuardrailPolicy) error {
	return s.UpsertPolicyChecked(ctx, p, normTenant(p.TenantID), true)
}

func scanPolicyRow(scanner interface{ Scan(dest ...any) error }) (domain.GuardrailPolicy, error) {
	var p domain.GuardrailPolicy
	var scope, effect, matchJSON, constraintsJSON, createdAt, updatedAt string
	if err := scanner.Scan(&p.ID, &p.TenantID, &p.Name, &p.Description, &scope, &p.ClusterID, &p.Namespace, &p.Priority, &matchJSON, &effect, &constraintsJSON, &p.Escalation, &createdAt, &updatedAt); err != nil {
		return p, err
	}
	p.TenantID = normTenant(p.TenantID)
	p.Scope = domain.PolicyScope(scope)
	p.Effect = domain.PolicyEffect(effect)
	_ = json.Unmarshal([]byte(matchJSON), &p.Match)
	_ = json.Unmarshal([]byte(constraintsJSON), &p.Constraints)
	p.CreatedAt = parseTime(createdAt)
	p.UpdatedAt = parseTime(updatedAt)
	return p, nil
}

func (s *sqlCore) GetPolicy(ctx context.Context, idOrName string) (*domain.GuardrailPolicy, error) {
	row := s.queryRow(ctx, `
		SELECT id, tenant_id, name, description, scope, cluster_id, namespace, priority, match_json, effect, constraints_json, escalation, created_at, updated_at
		FROM policies WHERE id = ? OR name = ?
	`, idOrName, idOrName)
	p, err := scanPolicyRow(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return &p, nil
}

func (s *sqlCore) ListPolicies(ctx context.Context, clusterID string) ([]domain.GuardrailPolicy, error) {
	return s.ListPoliciesByTenant(ctx, "", clusterID, false)
}

func (s *sqlCore) ListPoliciesByTenant(ctx context.Context, tenantID, clusterID string, includeGlobalDefault bool) ([]domain.GuardrailPolicy, error) {
	query := `
		SELECT id, tenant_id, name, description, scope, cluster_id, namespace, priority, match_json, effect, constraints_json, escalation, created_at, updated_at
		FROM policies WHERE 1=1
	`
	var args []any
	if strings.TrimSpace(tenantID) != "" {
		tid := normTenant(tenantID)
		if includeGlobalDefault {
			query += ` AND (tenant_id = ? OR (scope = 'global' AND tenant_id = ?))`
			args = append(args, tid, domain.DefaultTenantID)
		} else {
			query += ` AND tenant_id = ?`
			args = append(args, tid)
		}
	}
	if clusterID != "" {
		query += ` AND (cluster_id = '' OR cluster_id = ?)`
		args = append(args, clusterID)
	}
	query += ` ORDER BY priority DESC, created_at ASC`

	rows, err := s.query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.GuardrailPolicy
	for rows.Next() {
		p, err := scanPolicyRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// ListPoliciesForCluster returns policies governing target cluster evaluation:
// policies owned by the cluster's tenant (matching cluster_id or tenant-wide) plus platform-global policies in 'default'.
func (s *sqlCore) ListPoliciesForCluster(ctx context.Context, tenantID, clusterID string) ([]domain.GuardrailPolicy, error) {
	return s.ListPoliciesByTenant(ctx, normTenant(tenantID), clusterID, true)
}

func (s *sqlCore) DeletePolicy(ctx context.Context, idOrName string) error {
	res, err := s.exec(ctx, `DELETE FROM policies WHERE id = ? OR name = ?`, idOrName, idOrName)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *sqlCore) UpsertAgentStatus(ctx context.Context, as *domain.AgentStatus) error {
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
	_, err = s.exec(ctx, `
		INSERT INTO agent_statuses (cluster_id, agent_id, version, service_account, spiffe_id, status, k8s_version, node_count, watched_signals_json, last_heartbeat_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(cluster_id) DO UPDATE SET
			agent_id = excluded.agent_id,
			version = excluded.version,
			service_account = excluded.service_account,
			spiffe_id = excluded.spiffe_id,
			status = excluded.status,
			k8s_version = excluded.k8s_version,
			node_count = excluded.node_count,
			watched_signals_json = excluded.watched_signals_json,
			last_heartbeat_at = excluded.last_heartbeat_at
	`, as.ClusterID, as.AgentID, as.Version, as.ServiceAccount, as.SPIFFEID, as.Status, as.K8sVersion, as.NodeCount, string(watchedJSON), fmtTime(as.LastHeartbeatAt))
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

func (s *sqlCore) GetAgentStatus(ctx context.Context, clusterID string) (*domain.AgentStatus, error) {
	row := s.queryRow(ctx, `
		SELECT cluster_id, agent_id, version, service_account, spiffe_id, status, k8s_version, node_count, watched_signals_json, last_heartbeat_at
		FROM agent_statuses WHERE cluster_id = ?
	`, clusterID)
	var as domain.AgentStatus
	var watchedJSON, hb string
	if err := row.Scan(&as.ClusterID, &as.AgentID, &as.Version, &as.ServiceAccount, &as.SPIFFEID, &as.Status, &as.K8sVersion, &as.NodeCount, &watchedJSON, &hb); err != nil {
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

func (s *sqlCore) ListAgentStatuses(ctx context.Context) ([]domain.AgentStatus, error) {
	return s.ListAgentStatusesByTenant(ctx, "")
}

func (s *sqlCore) ListAgentStatusesByTenant(ctx context.Context, tenantID string) ([]domain.AgentStatus, error) {
	query := `
		SELECT a.cluster_id, a.agent_id, a.version, a.service_account, a.spiffe_id, a.status, a.k8s_version, a.node_count, a.watched_signals_json, a.last_heartbeat_at
		FROM agent_statuses a
	`
	var args []any
	if strings.TrimSpace(tenantID) != "" {
		query += ` JOIN clusters c ON c.id = a.cluster_id WHERE c.tenant_id = ?`
		args = append(args, normTenant(tenantID))
	}
	query += ` ORDER BY a.last_heartbeat_at DESC`
	rows, err := s.query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	now := time.Now().UTC()
	var out []domain.AgentStatus
	for rows.Next() {
		var as domain.AgentStatus
		var watchedJSON, hb string
		if err := rows.Scan(&as.ClusterID, &as.AgentID, &as.Version, &as.ServiceAccount, &as.SPIFFEID, &as.Status, &as.K8sVersion, &as.NodeCount, &watchedJSON, &hb); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(watchedJSON), &as.WatchedSignals)
		as.LastHeartbeatAt = parseTime(hb)
		applyAgentStaleness(&as, now)
		out = append(out, as)
	}
	return out, rows.Err()
}

func (s *sqlCore) CreateSignal(ctx context.Context, sig *domain.Signal) error {
	if sig.ID == "" {
		sig.ID = NewID("sig")
	}
	if sig.ObservedAt.IsZero() {
		sig.ObservedAt = time.Now().UTC()
	}
	metricsJSON, _ := json.Marshal(sig.Metrics)
	labelsJSON, _ := json.Marshal(sig.Labels)
	_, err := s.exec(ctx, `
		INSERT INTO signals (id, cluster_id, source, type, severity, namespace, kind, resource_name, container_name, message, metrics_json, labels_json, monitoring_url, actor_id, observed_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, sig.ID, sig.ClusterID, sig.Source, sig.Type, string(sig.Severity), sig.Namespace, sig.Kind, sig.ResourceName, sig.ContainerName, sig.Message, string(metricsJSON), string(labelsJSON), sig.MonitoringURL, sig.ActorID, fmtTime(sig.ObservedAt))
	return err
}

func (s *sqlCore) ListSignals(ctx context.Context, clusterID string) ([]domain.Signal, error) {
	return s.ListSignalsByTenant(ctx, "", clusterID)
}

func (s *sqlCore) ListSignalsByTenant(ctx context.Context, tenantID, clusterID string) ([]domain.Signal, error) {
	query := `
		SELECT sg.id, sg.cluster_id, sg.source, sg.type, sg.severity, sg.namespace, sg.kind, sg.resource_name, sg.container_name, sg.message, sg.metrics_json, sg.labels_json, sg.monitoring_url, sg.actor_id, sg.observed_at
		FROM signals sg
	`
	var args []any
	var conds []string
	if strings.TrimSpace(tenantID) != "" {
		query += ` JOIN clusters c ON c.id = sg.cluster_id`
		conds = append(conds, `c.tenant_id = ?`)
		args = append(args, normTenant(tenantID))
	}
	if clusterID != "" {
		conds = append(conds, `sg.cluster_id = ?`)
		args = append(args, clusterID)
	}
	if len(conds) > 0 {
		query += ` WHERE ` + strings.Join(conds, " AND ")
	}
	query += ` ORDER BY sg.observed_at DESC LIMIT 200`
	rows, err := s.query(ctx, query, args...)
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

func (s *sqlCore) ListSignalsForWorkload(ctx context.Context, clusterID, namespace, resourceName string, limit int) ([]domain.Signal, error) {
	if limit <= 0 {
		limit = 20
	}
	rows, err := s.query(ctx, `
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

func (s *sqlCore) CorrelateOrCreateIncident(ctx context.Context, sig *domain.Signal) (*domain.Incident, error) {
	row := s.queryRow(ctx, `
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
		_, uerr := s.exec(ctx, `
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
	_, err = s.exec(ctx, `
		INSERT INTO incidents (id, cluster_id, namespace, resource_kind, resource_name, signal_type, severity, status, summary, signal_count, monitoring_url, proposal_id, rca_json, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', ?, ?)
	`, inc.ID, inc.ClusterID, inc.Namespace, inc.ResourceKind, inc.ResourceName, inc.SignalType, string(inc.Severity), inc.Status, inc.Summary, inc.SignalCount, inc.MonitoringURL, inc.ProposalID, fmtTime(inc.CreatedAt), fmtTime(inc.UpdatedAt))
	return &inc, err
}

func (s *sqlCore) UpdateIncidentRCA(ctx context.Context, incidentID string, rca *domain.RCAReport) error {
	var rcaJSON string
	if rca != nil {
		raw, err := json.Marshal(rca)
		if err != nil {
			return err
		}
		rcaJSON = string(raw)
	}
	res, err := s.exec(ctx, `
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

func (s *sqlCore) UpdateIncidentProposalAndStatus(ctx context.Context, incidentID, proposalID, status string) error {
	_, err := s.exec(ctx, `
		UPDATE incidents SET proposal_id = ?, status = ?, updated_at = ? WHERE id = ?
	`, proposalID, status, fmtTime(time.Now().UTC()), incidentID)
	return err
}

func (s *sqlCore) ListIncidents(ctx context.Context, clusterID string) ([]domain.Incident, error) {
	return s.ListIncidentsByTenant(ctx, "", clusterID)
}

func (s *sqlCore) ListIncidentsByTenant(ctx context.Context, tenantID, clusterID string) ([]domain.Incident, error) {
	query := `
		SELECT i.id, i.cluster_id, i.namespace, i.resource_kind, i.resource_name, i.signal_type, i.severity, i.status, i.summary, i.signal_count, i.monitoring_url, i.proposal_id, i.rca_json, i.created_at, i.updated_at
		FROM incidents i
	`
	var args []any
	var conds []string
	if strings.TrimSpace(tenantID) != "" {
		query += ` JOIN clusters c ON c.id = i.cluster_id`
		conds = append(conds, `c.tenant_id = ?`)
		args = append(args, normTenant(tenantID))
	}
	if clusterID != "" {
		conds = append(conds, `i.cluster_id = ?`)
		args = append(args, clusterID)
	}
	if len(conds) > 0 {
		query += ` WHERE ` + strings.Join(conds, " AND ")
	}
	query += ` ORDER BY i.updated_at DESC`
	rows, err := s.query(ctx, query, args...)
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

func (s *sqlCore) GetIncident(ctx context.Context, id string) (*domain.Incident, error) {
	row := s.queryRow(ctx, `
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

func (s *sqlCore) CreateProposal(ctx context.Context, p *domain.Proposal) error {
	if p.ID == "" {
		p.ID = NewID("prp")
	}
	p.TenantID = normTenant(p.TenantID)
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
	isCanaryInt := 0
	if p.IsCanary {
		isCanaryInt = 1
	}
	_, err = s.exec(ctx, `
		INSERT INTO proposals (
			id, tenant_id, cluster_id, coordination_id, is_canary, incident_id, signal_id, rule_id, action, title, rationale,
			namespace, resource_kind, resource_name, severity, replica_delta, confidence, rca_summary,
			file_path, proposed_manifest, unified_diff,
			policy_id, policy_name, effect, decision_reason, required_reviewers, approvals_json,
			status, git_branch, git_commit_sha, pr_number, pr_url, approved_by, argo_sync_result,
			monitoring_url, argo_ui_url, actor_id,
			merged_at, soak_until, verified_at, verified_by, rolled_back_at, rollback_commit_sha, rollback_pr_url, rollback_reason,
			created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`,
		p.ID, p.TenantID, p.ClusterID, p.CoordinationID, isCanaryInt, p.IncidentID, p.SignalID, p.RuleID, p.Action, p.Title, p.Rationale,
		p.Namespace, p.ResourceKind, p.ResourceName, string(p.Severity), p.ReplicaDelta, p.Confidence, p.RCASummary,
		p.FilePath, p.ProposedManifest, p.UnifiedDiff,
		p.PolicyID, p.PolicyName, string(p.Effect), p.DecisionReason, p.RequiredReviewers, string(approvalsJSON),
		string(p.Status), p.GitBranch, p.GitCommitSHA, p.PRNumber, p.PRURL, p.ApprovedBy, p.ArgoSyncResult,
		p.MonitoringURL, p.ArgoUIURL, p.ActorID,
		fmtOptTime(p.MergedAt), fmtOptTime(p.SoakUntil), fmtOptTime(p.VerifiedAt), p.VerifiedBy, fmtOptTime(p.RolledBackAt), p.RollbackCommitSHA, p.RollbackPRURL, p.RollbackReason,
		fmtTime(p.CreatedAt), fmtTime(p.UpdatedAt),
	)
	if err != nil {
		if isDuplicateOpenProposalErr(err) {
			return ErrDuplicateOpenProposal
		}
		return err
	}
	return nil
}

func (s *sqlCore) UpdateProposal(ctx context.Context, p *domain.Proposal) error {
	p.UpdatedAt = time.Now().UTC()
	approvals := p.Approvals
	if approvals == nil {
		approvals = []string{}
	}
	approvalsJSON, err := json.Marshal(approvals)
	if err != nil {
		return err
	}
	res, err := s.exec(ctx, `
		UPDATE proposals SET
			effect = ?, decision_reason = ?, required_reviewers = ?,
			status = ?, approvals_json = ?, confidence = ?, rca_summary = ?, git_branch = ?, git_commit_sha = ?, pr_number = ?, pr_url = ?,
			approved_by = ?, argo_sync_result = ?,
			merged_at = ?, soak_until = ?, verified_at = ?, verified_by = ?,
			rolled_back_at = ?, rollback_commit_sha = ?, rollback_pr_url = ?, rollback_reason = ?,
			updated_at = ?
		WHERE id = ?
	`, string(p.Effect), p.DecisionReason, p.RequiredReviewers, string(p.Status), string(approvalsJSON), p.Confidence, p.RCASummary, p.GitBranch, p.GitCommitSHA, p.PRNumber, p.PRURL, p.ApprovedBy, p.ArgoSyncResult,
		fmtOptTime(p.MergedAt), fmtOptTime(p.SoakUntil), fmtOptTime(p.VerifiedAt), p.VerifiedBy,
		fmtOptTime(p.RolledBackAt), p.RollbackCommitSHA, p.RollbackPRURL, p.RollbackReason,
		fmtTime(p.UpdatedAt), p.ID)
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
func (s *sqlCore) RecordApprovalAndMaybeClaimMerge(ctx context.Context, proposalID, actorID string) (*domain.Proposal, bool, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = tx.Rollback() }()

	propQuery := `SELECT ` + proposalColumns + ` FROM proposals WHERE id = ?`
	if s.isPostgres {
		propQuery += ` FOR UPDATE`
	}
	row := s.txQueryRow(ctx, tx, propQuery, proposalID)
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
		res, err := s.txExec(ctx, tx, `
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

	res, err := s.txExec(ctx, tx, `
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
func (s *sqlCore) RevertProposalMergeClaim(ctx context.Context, proposalID string, previousApprovals []string) error {
	if previousApprovals == nil {
		previousApprovals = []string{}
	}
	approvalsJSON, err := json.Marshal(previousApprovals)
	if err != nil {
		return err
	}
	_, err = s.exec(ctx, `
		UPDATE proposals SET status = 'proposed', approvals_json = ?, updated_at = ?
		WHERE id = ? AND status = 'merging'
	`, string(approvalsJSON), fmtTime(time.Now().UTC()), proposalID)
	return err
}

func (s *sqlCore) FindOpenProposal(ctx context.Context, clusterID, namespace, resourceName, action string) (*domain.Proposal, error) {
	row := s.queryRow(ctx, `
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

// FindRecentAutoGitProposal returns the most recent completed or rolled-back auto-git proposal for
// the given workload and action whose UpdatedAt is at or after `since`, or ErrNotFound if none exists.
// Including 'rolled_back' prevents an infinite auto-merge <-> auto-rollback thrashing loop.
func (s *sqlCore) FindRecentAutoGitProposal(ctx context.Context, clusterID, namespace, resourceName, action string, since time.Time) (*domain.Proposal, error) {
	rows, err := s.query(ctx, `
		SELECT `+proposalColumns+` FROM proposals
		WHERE cluster_id = ? AND namespace = ? AND resource_name = ? AND action = ?
		  AND effect = 'auto-git' AND status IN ('approved', 'synced', 'rolled_back')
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
	var isCanaryInt int
	var sev, effect, approvalsJSON, status, mergedAt, soakUntil, verifiedAt, rolledBackAt, createdAt, updatedAt string
	err := scanner.Scan(
		&p.ID, &p.TenantID, &p.ClusterID, &p.CoordinationID, &isCanaryInt, &p.IncidentID, &p.SignalID, &p.RuleID, &p.Action, &p.Title, &p.Rationale,
		&p.Namespace, &p.ResourceKind, &p.ResourceName, &sev, &p.ReplicaDelta, &p.Confidence, &p.RCASummary,
		&p.FilePath, &p.ProposedManifest, &p.UnifiedDiff,
		&p.PolicyID, &p.PolicyName, &effect, &p.DecisionReason, &p.RequiredReviewers, &approvalsJSON,
		&status, &p.GitBranch, &p.GitCommitSHA, &p.PRNumber, &p.PRURL, &p.ApprovedBy, &p.ArgoSyncResult,
		&p.MonitoringURL, &p.ArgoUIURL, &p.ActorID,
		&mergedAt, &soakUntil, &verifiedAt, &p.VerifiedBy, &rolledBackAt, &p.RollbackCommitSHA, &p.RollbackPRURL, &p.RollbackReason,
		&createdAt, &updatedAt,
	)
	if err != nil {
		return p, err
	}
	p.TenantID = normTenant(p.TenantID)
	p.IsCanary = isCanaryInt != 0
	p.Severity = domain.Severity(sev)
	p.Effect = domain.PolicyEffect(effect)
	_ = json.Unmarshal([]byte(approvalsJSON), &p.Approvals)
	p.Status = domain.ProposalStatus(status)
	p.MergedAt = parseOptTime(mergedAt)
	p.SoakUntil = parseOptTime(soakUntil)
	p.VerifiedAt = parseOptTime(verifiedAt)
	p.RolledBackAt = parseOptTime(rolledBackAt)
	p.CreatedAt = parseTime(createdAt)
	p.UpdatedAt = parseTime(updatedAt)
	return p, nil
}

const proposalColumns = `
	id, tenant_id, cluster_id, coordination_id, is_canary, incident_id, signal_id, rule_id, action, title, rationale,
	namespace, resource_kind, resource_name, severity, replica_delta, confidence, rca_summary,
	file_path, proposed_manifest, unified_diff,
	policy_id, policy_name, effect, decision_reason, required_reviewers, approvals_json,
	status, git_branch, git_commit_sha, pr_number, pr_url, approved_by, argo_sync_result,
	monitoring_url, argo_ui_url, actor_id,
	merged_at, soak_until, verified_at, verified_by, rolled_back_at, rollback_commit_sha, rollback_pr_url, rollback_reason,
	created_at, updated_at
`

func fmtOptTime(t *time.Time) string {
	if t == nil || t.IsZero() {
		return ""
	}
	return fmtTime(*t)
}

func parseOptTime(s string) *time.Time {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	t := parseTime(s)
	if t.IsZero() {
		return nil
	}
	return &t
}

// FindActiveSoakingProposals returns recently merged auto-git proposals for the same workload
// whose soak window has not expired and which have neither been verified nor rolled back.
func (s *sqlCore) FindActiveSoakingProposals(ctx context.Context, clusterID, namespace, resourceName string, now time.Time) ([]domain.Proposal, error) {
	rows, err := s.query(ctx, `
		SELECT `+proposalColumns+` FROM proposals
		WHERE cluster_id = ? AND namespace = ? AND resource_name = ?
		  AND effect = 'auto-git'
		  AND status IN ('approved', 'synced')
		  AND soak_until != ''
		  AND verified_at = ''
		  AND rolled_back_at = ''
		ORDER BY merged_at DESC, updated_at DESC LIMIT 10
	`, clusterID, namespace, resourceName)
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
		if p.SoakUntil != nil && now.Before(*p.SoakUntil) {
			out = append(out, p)
		}
	}
	return out, rows.Err()
}

// ClaimProposalRollback atomically claims a merged proposal for rollback, returning the prior status
// so callers can roll back the claim if git revert fails.
func (s *sqlCore) ClaimProposalRollback(ctx context.Context, proposalID, reason string) (domain.ProposalStatus, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer func() { _ = tx.Rollback() }()

	var curStatus string
	if err := s.txQueryRow(ctx, tx, `SELECT status FROM proposals WHERE id = ?`, proposalID).Scan(&curStatus); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", ErrNotFound
		}
		return "", err
	}
	st := domain.ProposalStatus(curStatus)
	if st != domain.ProposalStatusApproved && st != domain.ProposalStatusSynced {
		return st, ErrProposalAlreadyRolledBack
	}
	now := time.Now().UTC()
	res, err := s.txExec(ctx, tx, `
		UPDATE proposals
		SET status = 'rolled_back', rolled_back_at = ?, rollback_reason = ?, updated_at = ?
		WHERE id = ? AND status IN ('approved', 'synced')
	`, fmtTime(now), reason, fmtTime(now), proposalID)
	if err != nil {
		return st, err
	}
	n, _ := res.RowsAffected()
	if n != 1 {
		return st, ErrProposalAlreadyRolledBack
	}
	if err := tx.Commit(); err != nil {
		return st, err
	}
	return st, nil
}

// RevertProposalRollbackClaim restores a proposal's prior status if a git revert fails after claiming.
func (s *sqlCore) RevertProposalRollbackClaim(ctx context.Context, proposalID string, prevStatus domain.ProposalStatus) error {
	_, err := s.exec(ctx, `
		UPDATE proposals
		SET status = ?, rolled_back_at = '', rollback_reason = '', updated_at = ?
		WHERE id = ? AND status = 'rolled_back' AND rollback_commit_sha = ''
	`, string(prevStatus), fmtTime(time.Now().UTC()), proposalID)
	return err
}

// MarkProposalVerified stamps verified_at and verified_by on a merged proposal.
func (s *sqlCore) MarkProposalVerified(ctx context.Context, proposalID, verifiedBy string, verifiedAt time.Time) (*domain.Proposal, error) {
	if verifiedAt.IsZero() {
		verifiedAt = time.Now().UTC()
	}
	res, err := s.exec(ctx, `
		UPDATE proposals
		SET verified_at = ?, verified_by = ?, updated_at = ?
		WHERE id = ? AND status IN ('approved', 'synced')
	`, fmtTime(verifiedAt), verifiedBy, fmtTime(time.Now().UTC()), proposalID)
	if err != nil {
		return nil, err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		if _, gerr := s.GetProposal(ctx, proposalID); gerr != nil {
			return nil, gerr
		}
		return nil, ErrInvalidProposalState
	}
	return s.GetProposal(ctx, proposalID)
}

func (s *sqlCore) GetProposal(ctx context.Context, id string) (*domain.Proposal, error) {
	row := s.queryRow(ctx, `SELECT `+proposalColumns+` FROM proposals WHERE id = ?`, id)
	p, err := scanProposal(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return &p, nil
}

func (s *sqlCore) ListProposals(ctx context.Context, clusterID, status string) ([]domain.Proposal, error) {
	return s.ListProposalsByTenant(ctx, "", clusterID, status)
}

func (s *sqlCore) ListProposalsByTenant(ctx context.Context, tenantID, clusterID, status string) ([]domain.Proposal, error) {
	query := `SELECT ` + proposalColumns + ` FROM proposals WHERE 1=1`
	var args []any
	if strings.TrimSpace(tenantID) != "" {
		query += ` AND tenant_id = ?`
		args = append(args, normTenant(tenantID))
	}
	if clusterID != "" {
		query += ` AND cluster_id = ?`
		args = append(args, clusterID)
	}
	if status != "" {
		query += ` AND status = ?`
		args = append(args, status)
	}
	query += ` ORDER BY created_at DESC`
	rows, err := s.query(ctx, query, args...)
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

func (s *sqlCore) ListProposalsByCoordinationID(ctx context.Context, coordinationID string) ([]domain.Proposal, error) {
	cid := strings.TrimSpace(coordinationID)
	if cid == "" {
		return nil, nil
	}
	rows, err := s.query(ctx, `SELECT `+proposalColumns+` FROM proposals WHERE coordination_id = ? ORDER BY is_canary DESC, created_at ASC`, cid)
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

func (s *sqlCore) AppendAuditEvent(ctx context.Context, ev *domain.AuditEvent) error {
	if ev.ID == "" {
		ev.ID = NewID("aud")
	}
	ev.TenantID = normTenant(ev.TenantID)
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	}
	if s.isPostgres {
		return s.queryRow(ctx, `
			INSERT INTO audit_events (id, tenant_id, timestamp, actor_id, actor_type, event_type, cluster_id, proposal_id, policy_id, effect, evidence, git_ref, pr_url, argo_sync_result)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			RETURNING seq
		`, ev.ID, ev.TenantID, fmtTime(ev.Timestamp), ev.ActorID, ev.ActorType, ev.EventType, ev.ClusterID, ev.ProposalID, ev.PolicyID, string(ev.Effect), ev.Evidence, ev.GitRef, ev.PRURL, ev.ArgoSyncResult).Scan(&ev.Seq)
	}
	_, err := s.exec(ctx, `
		INSERT INTO audit_events (id, tenant_id, timestamp, actor_id, actor_type, event_type, cluster_id, proposal_id, policy_id, effect, evidence, git_ref, pr_url, argo_sync_result)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, ev.ID, ev.TenantID, fmtTime(ev.Timestamp), ev.ActorID, ev.ActorType, ev.EventType, ev.ClusterID, ev.ProposalID, ev.PolicyID, string(ev.Effect), ev.Evidence, ev.GitRef, ev.PRURL, ev.ArgoSyncResult)
	return err
}

func (s *sqlCore) ListAuditEvents(ctx context.Context, clusterID, proposalID string, limit int, beforeSeq int64) ([]domain.AuditEvent, error) {
	return s.ListAuditEventsByTenant(ctx, "", clusterID, proposalID, limit, beforeSeq)
}

func (s *sqlCore) ListAuditEventsByTenant(ctx context.Context, tenantID, clusterID, proposalID string, limit int, beforeSeq int64) ([]domain.AuditEvent, error) {
	if limit <= 0 {
		limit = 500
	}
	if limit > 1000 {
		limit = 1000
	}
	query := `
		SELECT seq, id, tenant_id, timestamp, actor_id, actor_type, event_type, cluster_id, proposal_id, policy_id, effect, evidence, git_ref, pr_url, argo_sync_result
		FROM audit_events WHERE 1=1
	`
	var args []any
	if strings.TrimSpace(tenantID) != "" {
		query += ` AND tenant_id = ?`
		args = append(args, normTenant(tenantID))
	}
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
	rows, err := s.query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.AuditEvent
	for rows.Next() {
		var ev domain.AuditEvent
		var ts, eff string
		if err := rows.Scan(&ev.Seq, &ev.ID, &ev.TenantID, &ts, &ev.ActorID, &ev.ActorType, &ev.EventType, &ev.ClusterID, &ev.ProposalID, &ev.PolicyID, &eff, &ev.Evidence, &ev.GitRef, &ev.PRURL, &ev.ArgoSyncResult); err != nil {
			return nil, err
		}
		ev.TenantID = normTenant(ev.TenantID)
		ev.Timestamp = parseTime(ts)
		ev.Effect = domain.PolicyEffect(eff)
		out = append(out, ev)
	}
	return out, rows.Err()
}

func (s *sqlCore) UpsertSidecarBinding(ctx context.Context, sb *domain.SidecarBinding) error {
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
	_, err := s.exec(ctx, `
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
	row := s.queryRow(ctx, `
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

func (s *sqlCore) GetSidecarBinding(ctx context.Context, id string) (*domain.SidecarBinding, error) {
	row := s.queryRow(ctx, `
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

func (s *sqlCore) ListSidecarBindings(ctx context.Context, clusterID string) ([]domain.SidecarBinding, error) {
	return s.ListSidecarBindingsByTenant(ctx, "", clusterID)
}

func (s *sqlCore) ListSidecarBindingsByTenant(ctx context.Context, tenantID, clusterID string) ([]domain.SidecarBinding, error) {
	query := `
		SELECT sb.id, sb.cluster_id, sb.namespace, sb.workload_kind, sb.workload_name, sb.enabled, sb.metrics_port, sb.log_tail_lines, sb.service_account, sb.created_at, sb.updated_at
		FROM sidecar_bindings sb
	`
	var args []any
	var conds []string
	if strings.TrimSpace(tenantID) != "" {
		query += ` JOIN clusters c ON c.id = sb.cluster_id`
		conds = append(conds, `c.tenant_id = ?`)
		args = append(args, normTenant(tenantID))
	}
	if clusterID != "" {
		conds = append(conds, `sb.cluster_id = ?`)
		args = append(args, clusterID)
	}
	if len(conds) > 0 {
		query += ` WHERE ` + strings.Join(conds, " AND ")
	}
	query += ` ORDER BY sb.updated_at DESC`
	rows, err := s.query(ctx, query, args...)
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

func (s *sqlCore) DisableSidecarBinding(ctx context.Context, id string) (*domain.SidecarBinding, error) {
	now := fmtTime(time.Now().UTC())
	res, err := s.exec(ctx, `UPDATE sidecar_bindings SET enabled = 0, updated_at = ? WHERE id = ?`, now, id)
	if err != nil {
		return nil, err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return nil, ErrNotFound
	}
	return s.GetSidecarBinding(ctx, id)
}

func (s *sqlCore) ComputeOverview(ctx context.Context, mode domain.HubMode, version string) (*domain.HubOverview, error) {
	return s.ComputeOverviewForTenant(ctx, mode, version, "")
}

func (s *sqlCore) ComputeOverviewForTenant(ctx context.Context, mode domain.HubMode, version, tenantID string) (*domain.HubOverview, error) {
	ov := &domain.HubOverview{
		HubMode: mode,
		Version: version,
	}
	if strings.TrimSpace(tenantID) == "" {
		if err := s.queryRow(ctx, `SELECT COUNT(*) FROM tenants`).Scan(&ov.TotalTenants); err != nil {
			return nil, err
		}
		if err := s.queryRow(ctx, `SELECT COUNT(*) FROM clusters`).Scan(&ov.TotalClusters); err != nil {
			return nil, err
		}
		if err := s.queryRow(ctx, `SELECT COUNT(*) FROM clusters WHERE onboarding_path = 'rancher'`).Scan(&ov.RancherClusters); err != nil {
			return nil, err
		}
		agents, err := s.ListAgentStatuses(ctx)
		if err != nil {
			return nil, err
		}
		for _, a := range agents {
			if a.Status == "healthy" {
				ov.HealthyAgents++
			}
		}
		if err := s.queryRow(ctx, `SELECT COUNT(*) FROM argo_bindings WHERE sync_status = 'Synced'`).Scan(&ov.SyncedClusters); err != nil {
			return nil, err
		}
		if err := s.queryRow(ctx, `SELECT COUNT(*) FROM incidents WHERE status != 'resolved'`).Scan(&ov.OpenIncidents); err != nil {
			return nil, err
		}
		if err := s.queryRow(ctx, `SELECT COUNT(*) FROM proposals WHERE status IN ('proposed', 'merging')`).Scan(&ov.PendingProposals); err != nil {
			return nil, err
		}
		if err := s.queryRow(ctx, `SELECT COUNT(*) FROM proposals WHERE status = 'denied'`).Scan(&ov.DeniedProposals); err != nil {
			return nil, err
		}
		if err := s.queryRow(ctx, `SELECT COUNT(*) FROM proposals WHERE status = 'synced' OR status = 'approved'`).Scan(&ov.SyncedProposals); err != nil {
			return nil, err
		}
		if err := s.queryRow(ctx, `SELECT COUNT(*) FROM policies`).Scan(&ov.ActivePolicies); err != nil {
			return nil, err
		}
		if err := s.queryRow(ctx, `SELECT COUNT(*) FROM sidecar_bindings WHERE enabled = 1`).Scan(&ov.EnabledSidecars); err != nil {
			return nil, err
		}
		if err := s.queryRow(ctx, `SELECT COUNT(*) FROM audit_events`).Scan(&ov.TotalAuditEvents); err != nil {
			return nil, err
		}
		return ov, nil
	}

	tid := normTenant(tenantID)
	ov.TotalTenants = 1
	if err := s.queryRow(ctx, `SELECT COUNT(*) FROM clusters WHERE tenant_id = ?`, tid).Scan(&ov.TotalClusters); err != nil {
		return nil, err
	}
	if err := s.queryRow(ctx, `SELECT COUNT(*) FROM clusters WHERE tenant_id = ? AND onboarding_path = 'rancher'`, tid).Scan(&ov.RancherClusters); err != nil {
		return nil, err
	}
	agents, err := s.ListAgentStatusesByTenant(ctx, tid)
	if err != nil {
		return nil, err
	}
	for _, a := range agents {
		if a.Status == "healthy" {
			ov.HealthyAgents++
		}
	}
	if err := s.queryRow(ctx, `SELECT COUNT(*) FROM argo_bindings ab JOIN clusters c ON c.id = ab.cluster_id WHERE c.tenant_id = ? AND ab.sync_status = 'Synced'`, tid).Scan(&ov.SyncedClusters); err != nil {
		return nil, err
	}
	if err := s.queryRow(ctx, `SELECT COUNT(*) FROM incidents i JOIN clusters c ON c.id = i.cluster_id WHERE c.tenant_id = ? AND i.status != 'resolved'`, tid).Scan(&ov.OpenIncidents); err != nil {
		return nil, err
	}
	if err := s.queryRow(ctx, `SELECT COUNT(*) FROM proposals WHERE tenant_id = ? AND status IN ('proposed', 'merging')`, tid).Scan(&ov.PendingProposals); err != nil {
		return nil, err
	}
	if err := s.queryRow(ctx, `SELECT COUNT(*) FROM proposals WHERE tenant_id = ? AND status = 'denied'`, tid).Scan(&ov.DeniedProposals); err != nil {
		return nil, err
	}
	if err := s.queryRow(ctx, `SELECT COUNT(*) FROM proposals WHERE tenant_id = ? AND (status = 'synced' OR status = 'approved')`, tid).Scan(&ov.SyncedProposals); err != nil {
		return nil, err
	}
	if err := s.queryRow(ctx, `SELECT COUNT(*) FROM policies WHERE tenant_id = ? OR (scope = 'global' AND tenant_id = ?)`, tid, domain.DefaultTenantID).Scan(&ov.ActivePolicies); err != nil {
		return nil, err
	}
	if err := s.queryRow(ctx, `SELECT COUNT(*) FROM sidecar_bindings sb JOIN clusters c ON c.id = sb.cluster_id WHERE c.tenant_id = ? AND sb.enabled = 1`, tid).Scan(&ov.EnabledSidecars); err != nil {
		return nil, err
	}
	if err := s.queryRow(ctx, `SELECT COUNT(*) FROM audit_events WHERE tenant_id = ?`, tid).Scan(&ov.TotalAuditEvents); err != nil {
		return nil, err
	}
	return ov, nil
}

// =========================================================================
// Custom Runbooks (Track 2 — declarative tenant-scoped remediation rules)
// =========================================================================

const runbookColumns = `
	id, tenant_id, name, description, cluster_id, signal_types_json, namespace_pattern,
	action, patch_strategy, patch_params_json, confidence, priority,
	signature, signature_verified, enabled, created_by, created_at, updated_at
`

func scanRunbook(scanner interface{ Scan(dest ...any) error }) (domain.Runbook, error) {
	var rb domain.Runbook
	var sigTypesJSON, paramsJSON, createdAt, updatedAt string
	var sigVerified, enabled int
	err := scanner.Scan(
		&rb.ID, &rb.TenantID, &rb.Name, &rb.Description, &rb.ClusterID, &sigTypesJSON, &rb.NamespacePattern,
		&rb.Action, &rb.PatchStrategy, &paramsJSON, &rb.Confidence, &rb.Priority,
		&rb.Signature, &sigVerified, &enabled, &rb.CreatedBy, &createdAt, &updatedAt,
	)
	if err != nil {
		return rb, err
	}
	rb.TenantID = normTenant(rb.TenantID)
	_ = json.Unmarshal([]byte(sigTypesJSON), &rb.SignalTypes)
	_ = json.Unmarshal([]byte(paramsJSON), &rb.PatchParams)
	if rb.PatchParams == nil {
		rb.PatchParams = map[string]string{}
	}
	rb.SignatureVerified = sigVerified != 0
	rb.Enabled = enabled != 0
	rb.CreatedAt = parseTime(createdAt)
	rb.UpdatedAt = parseTime(updatedAt)
	return rb, nil
}

func (s *sqlCore) UpsertRunbook(ctx context.Context, rb *domain.Runbook) error {
	return s.UpsertRunbookChecked(ctx, rb, normTenant(rb.TenantID), true)
}

func (s *sqlCore) UpsertRunbookChecked(ctx context.Context, rb *domain.Runbook, callerTenantID string, isPlatformAdmin bool) error {
	if rb == nil {
		return fmt.Errorf("runbook is required")
	}
	rb.TenantID = normTenant(rb.TenantID)
	if !isPlatformAdmin && normTenant(callerTenantID) != rb.TenantID {
		return ErrRunbookOwnershipConflict
	}
	if err := rb.Validate(); err != nil {
		return err
	}
	if rb.ID == "" {
		rb.ID = NewID("rb")
	}
	now := time.Now().UTC()
	if rb.CreatedAt.IsZero() {
		rb.CreatedAt = now
	}
	rb.UpdatedAt = now
	if rb.Priority == 0 {
		rb.Priority = 100
	}
	if rb.Confidence <= 0 {
		rb.Confidence = 0.90
	}
	if rb.PatchParams == nil {
		rb.PatchParams = map[string]string{}
	}
	sigTypesJSON, err := json.Marshal(rb.SignalTypes)
	if err != nil {
		return err
	}
	paramsJSON, err := json.Marshal(rb.PatchParams)
	if err != nil {
		return err
	}
	sigVerifiedInt := 0
	if rb.SignatureVerified {
		sigVerifiedInt = 1
	}
	enabledInt := 0
	if rb.Enabled {
		enabledInt = 1
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	var existingID, existingTenant string
	var existingSigVerified int
	lookupQuery := `SELECT id, tenant_id, signature_verified FROM runbooks WHERE tenant_id = ? AND name = ?`
	if s.isPostgres {
		lookupQuery += ` FOR UPDATE`
	}
	err = s.txQueryRow(ctx, tx, lookupQuery, rb.TenantID, rb.Name).Scan(&existingID, &existingTenant, &existingSigVerified)
	if err == nil {
		if !isPlatformAdmin && (normTenant(existingTenant) != normTenant(callerTenantID) || existingSigVerified == 1) {
			return ErrRunbookOwnershipConflict
		}
		rb.ID = existingID
	} else if !errors.Is(err, sql.ErrNoRows) {
		return err
	}

	upsertSQL := `
		INSERT INTO runbooks (
			id, tenant_id, name, description, cluster_id, signal_types_json, namespace_pattern,
			action, patch_strategy, patch_params_json, confidence, priority,
			signature, signature_verified, enabled, created_by, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(tenant_id, name) DO UPDATE SET
			description = excluded.description,
			cluster_id = excluded.cluster_id,
			signal_types_json = excluded.signal_types_json,
			namespace_pattern = excluded.namespace_pattern,
			action = excluded.action,
			patch_strategy = excluded.patch_strategy,
			patch_params_json = excluded.patch_params_json,
			confidence = excluded.confidence,
			priority = excluded.priority,
			signature = excluded.signature,
			signature_verified = excluded.signature_verified,
			enabled = excluded.enabled,
			updated_at = excluded.updated_at`
	if !isPlatformAdmin {
		upsertSQL += ` WHERE runbooks.tenant_id = excluded.tenant_id AND runbooks.signature_verified = 0`
	}
	res, err := s.txExec(ctx, tx, upsertSQL, rb.ID, rb.TenantID, rb.Name, rb.Description, rb.ClusterID, string(sigTypesJSON), rb.NamespacePattern,
		rb.Action, rb.PatchStrategy, string(paramsJSON), rb.Confidence, rb.Priority,
		rb.Signature, sigVerifiedInt, enabledInt, rb.CreatedBy, fmtTime(rb.CreatedAt), fmtTime(rb.UpdatedAt))
	if err != nil {
		return err
	}
	if !isPlatformAdmin {
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrRunbookOwnershipConflict
		}
	}
	return tx.Commit()
}

func (s *sqlCore) GetRunbook(ctx context.Context, idOrName string) (*domain.Runbook, error) {
	row := s.queryRow(ctx, `SELECT `+runbookColumns+` FROM runbooks WHERE id = ? OR name = ?`, idOrName, idOrName)
	rb, err := scanRunbook(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return &rb, nil
}

func (s *sqlCore) ListRunbooks(ctx context.Context, tenantID, clusterID string) ([]domain.Runbook, error) {
	query := `SELECT ` + runbookColumns + ` FROM runbooks WHERE 1=1`
	var args []any
	if strings.TrimSpace(tenantID) != "" {
		query += ` AND tenant_id = ?`
		args = append(args, normTenant(tenantID))
	}
	if strings.TrimSpace(clusterID) != "" {
		query += ` AND (cluster_id = '' OR cluster_id = ?)`
		args = append(args, clusterID)
	}
	query += ` ORDER BY priority DESC, created_at ASC`
	rows, err := s.query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.Runbook
	for rows.Next() {
		rb, err := scanRunbook(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rb)
	}
	return out, rows.Err()
}

func (s *sqlCore) ListEnabledRunbooksForTenant(ctx context.Context, tenantID, clusterID string) ([]domain.Runbook, error) {
	query := `SELECT ` + runbookColumns + ` FROM runbooks WHERE enabled = 1 AND tenant_id = ?`
	args := []any{normTenant(tenantID)}
	if strings.TrimSpace(clusterID) != "" {
		query += ` AND (cluster_id = '' OR cluster_id = ?)`
		args = append(args, clusterID)
	}
	query += ` ORDER BY priority DESC, created_at ASC`
	rows, err := s.query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.Runbook
	for rows.Next() {
		rb, err := scanRunbook(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rb)
	}
	return out, rows.Err()
}

func (s *sqlCore) DeleteRunbook(ctx context.Context, idOrName, callerTenantID string, isPlatformAdmin bool) error {
	rb, err := s.GetRunbook(ctx, idOrName)
	if err != nil {
		return err
	}
	if !isPlatformAdmin && normTenant(rb.TenantID) != normTenant(callerTenantID) {
		return ErrRunbookOwnershipConflict
	}
	res, err := s.exec(ctx, `DELETE FROM runbooks WHERE id = ?`, rb.ID)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}
