package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/bugosvi/Opencube/internal/domain"
	"github.com/jackc/pgx/v5/pgconn"
	_ "github.com/jackc/pgx/v5/stdlib"
)

// PostgresStore implements Store backed by PostgreSQL via pgx/v5/stdlib.
type PostgresStore struct {
	sqlCore
}

var _ Store = (*PostgresStore)(nil)

type postgresConfig struct {
	maxOpenConns    int
	maxIdleConns    int
	connMaxLifetime time.Duration
	customDB        *sql.DB
	skipMigrate     bool
}

// PostgresOption configures NewPostgresStore.
type PostgresOption func(*postgresConfig)

func WithMaxOpenConns(n int) PostgresOption {
	return func(c *postgresConfig) {
		if n > 0 {
			c.maxOpenConns = n
		}
	}
}

func WithMaxIdleConns(n int) PostgresOption {
	return func(c *postgresConfig) {
		if n >= 0 {
			c.maxIdleConns = n
		}
	}
}

func WithConnMaxLifetime(d time.Duration) PostgresOption {
	return func(c *postgresConfig) {
		if d > 0 {
			c.connMaxLifetime = d
		}
	}
}

// WithSQLDB injects an already-opened *sql.DB (used for driver/mock testing).
func WithSQLDB(db *sql.DB) PostgresOption {
	return func(c *postgresConfig) {
		c.customDB = db
	}
}

// WithSkipMigrate skips running DDL migrations on connect.
func WithSkipMigrate(skip bool) PostgresOption {
	return func(c *postgresConfig) {
		c.skipMigrate = skip
	}
}

// NewPostgresStore opens a PostgreSQL connection pool via pgx/v5/stdlib,
// verifies connectivity, and applies idempotent V1-V4 DDL + immutable audit triggers.
func NewPostgresStore(ctx context.Context, databaseURL string, opts ...PostgresOption) (*PostgresStore, error) {
	cfg := postgresConfig{
		maxOpenConns:    25,
		maxIdleConns:    5,
		connMaxLifetime: 30 * time.Minute,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	var db *sql.DB
	var err error
	if cfg.customDB != nil {
		db = cfg.customDB
	} else {
		dsn := strings.TrimSpace(databaseURL)
		if dsn == "" {
			return nil, errors.New("postgres database URL is required")
		}
		if err := validatePostgresDSN(dsn); err != nil {
			return nil, err
		}
		db, err = sql.Open("pgx", dsn)
		if err != nil {
			return nil, fmt.Errorf("open postgres: %w", err)
		}
		db.SetMaxOpenConns(cfg.maxOpenConns)
		db.SetMaxIdleConns(cfg.maxIdleConns)
		db.SetConnMaxLifetime(cfg.connMaxLifetime)
	}

	if ctx == nil {
		ctx = context.Background()
	}
	if err := db.PingContext(ctx); err != nil {
		if cfg.customDB == nil {
			_ = db.Close()
		}
		return nil, fmt.Errorf("ping postgres: %w", err)
	}

	ps := &PostgresStore{
		sqlCore: sqlCore{
			db:         db,
			isPostgres: true,
		},
	}
	if !cfg.skipMigrate {
		if err := ps.migrate(ctx); err != nil {
			if cfg.customDB == nil {
				_ = db.Close()
			}
			return nil, err
		}
	}
	return ps, nil
}

func validatePostgresDSN(dsn string) error {
	lower := strings.ToLower(dsn)
	if strings.HasPrefix(lower, "postgres://") || strings.HasPrefix(lower, "postgresql://") {
		u, err := url.Parse(dsn)
		if err != nil {
			return fmt.Errorf("invalid postgres URL: %w", err)
		}
		if strings.TrimSpace(u.Host) == "" {
			return errors.New("invalid postgres URL: missing host")
		}
		return nil
	}
	// Accept libpq key=value format (e.g. "host=localhost port=5432 dbname=opencube sslmode=disable")
	if strings.Contains(lower, "host=") || strings.Contains(lower, "dbname=") {
		return nil
	}
	return errors.New("invalid postgres DSN: expected postgres://, postgresql://, or libpq key=value string")
}

// RedactDatabaseURL masks embedded credentials in a database URL or DSN for safe logging.
func RedactDatabaseURL(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if u, err := url.Parse(trimmed); err == nil && u.Scheme != "" && u.Host != "" {
		if u.User != nil {
			username := u.User.Username()
			if _, hasPass := u.User.Password(); hasPass {
				u.User = url.UserPassword(username, "REDACTED")
			}
		}
		return u.String()
	}
	// Redact password=... (including single/double-quoted values containing spaces) in libpq key=value strings.
	var out strings.Builder
	i := 0
	for i < len(trimmed) {
		// Copy whitespace as-is.
		for i < len(trimmed) && (trimmed[i] == ' ' || trimmed[i] == '\t' || trimmed[i] == '\n' || trimmed[i] == '\r') {
			out.WriteByte(trimmed[i])
			i++
		}
		if i >= len(trimmed) {
			break
		}
		keyStart := i
		for i < len(trimmed) && trimmed[i] != '=' && trimmed[i] != ' ' && trimmed[i] != '\t' {
			i++
		}
		if i >= len(trimmed) || trimmed[i] != '=' {
			out.WriteString(trimmed[keyStart:i])
			continue
		}
		key := trimmed[keyStart:i]
		i++ // skip '='
		valStart := i
		if i < len(trimmed) && (trimmed[i] == '\'' || trimmed[i] == '"') {
			quote := trimmed[i]
			i++
			for i < len(trimmed) {
				if trimmed[i] == '\\' && i+1 < len(trimmed) {
					i += 2
					continue
				}
				if trimmed[i] == quote {
					i++
					break
				}
				i++
			}
		} else {
			for i < len(trimmed) && trimmed[i] != ' ' && trimmed[i] != '\t' && trimmed[i] != '\n' && trimmed[i] != '\r' {
				i++
			}
		}
		if strings.EqualFold(key, "password") {
			out.WriteString("password=REDACTED")
		} else {
			out.WriteString(key)
			out.WriteByte('=')
			out.WriteString(trimmed[valStart:i])
		}
	}
	return out.String()
}

// PostgresDDLStatements returns the ordered, idempotent PostgreSQL DDL statements
// creating all V1-V4 tables, upgrade columns, immutable audit triggers, and indexes.
func PostgresDDLStatements() []string {
	return []string{
		`CREATE TABLE IF NOT EXISTS tenants (
	id TEXT PRIMARY KEY,
	name TEXT NOT NULL,
	slug TEXT NOT NULL UNIQUE,
	global_policy_repo_url TEXT NOT NULL DEFAULT '',
	allowed_git_orgs_json TEXT NOT NULL DEFAULT '[]',
	max_clusters INTEGER NOT NULL DEFAULT 0,
	created_at TEXT NOT NULL
)`,
		`CREATE TABLE IF NOT EXISTS clusters (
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
)`,
		`CREATE TABLE IF NOT EXISTS git_bindings (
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
)`,
		`CREATE TABLE IF NOT EXISTS argo_bindings (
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
)`,
		`CREATE TABLE IF NOT EXISTS policies (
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
)`,
		`CREATE TABLE IF NOT EXISTS agent_statuses (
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
)`,
		`CREATE TABLE IF NOT EXISTS signals (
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
)`,
		`CREATE TABLE IF NOT EXISTS incidents (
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
)`,
		`CREATE TABLE IF NOT EXISTS proposals (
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
	confidence DOUBLE PRECISION NOT NULL DEFAULT 0,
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
)`,
		`CREATE TABLE IF NOT EXISTS runbooks (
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
	confidence DOUBLE PRECISION NOT NULL DEFAULT 0.90,
	priority INTEGER NOT NULL DEFAULT 100,
	signature TEXT NOT NULL DEFAULT '',
	signature_verified INTEGER NOT NULL DEFAULT 0,
	enabled INTEGER NOT NULL DEFAULT 1,
	created_by TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL,
	UNIQUE(tenant_id, name)
)`,
		`CREATE TABLE IF NOT EXISTS sidecar_bindings (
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
)`,
		`CREATE TABLE IF NOT EXISTS audit_events (
	seq BIGSERIAL PRIMARY KEY,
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
)`,
		// Idempotent upgrade columns for pre-existing deployments
		`ALTER TABLE proposals ADD COLUMN IF NOT EXISTS merged_at TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE proposals ADD COLUMN IF NOT EXISTS soak_until TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE proposals ADD COLUMN IF NOT EXISTS verified_at TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE proposals ADD COLUMN IF NOT EXISTS verified_by TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE proposals ADD COLUMN IF NOT EXISTS rolled_back_at TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE proposals ADD COLUMN IF NOT EXISTS rollback_commit_sha TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE proposals ADD COLUMN IF NOT EXISTS rollback_pr_url TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE proposals ADD COLUMN IF NOT EXISTS rollback_reason TEXT NOT NULL DEFAULT ''`,
		// Database-enforced append-only audit immutability trigger (created idempotently without ever dropping an active trigger)
		`CREATE OR REPLACE FUNCTION opencube_prevent_audit_mutation()
RETURNS trigger AS $$
BEGIN
	RAISE EXCEPTION 'audit_events table is immutable: % forbidden', TG_OP;
END;
$$ LANGUAGE plpgsql`,
		`DO $$
BEGIN
	IF NOT EXISTS (
		SELECT 1 FROM pg_trigger
		WHERE tgname = 'prevent_audit_mutation'
		  AND tgrelid = 'audit_events'::regclass
	) THEN
		CREATE TRIGGER prevent_audit_mutation
		BEFORE UPDATE OR DELETE ON audit_events
		FOR EACH ROW EXECUTE FUNCTION opencube_prevent_audit_mutation();
	END IF;
END $$`,
		// Partial unique & operational indexes matching SQLite parity
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_proposals_open_unique ON proposals(cluster_id, namespace, resource_name, action) WHERE status IN ('proposed', 'merging')`,
		`CREATE INDEX IF NOT EXISTS idx_clusters_tenant_id ON clusters(tenant_id)`,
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
}

const (
	pgAdvisoryLockMigrate       int64 = 70636265
	pgAdvisoryLockSingleCluster int64 = 70636266
)

func (s *PostgresStore) migrate(ctx context.Context) error {
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("acquire postgres migration connection: %w", err)
	}
	defer conn.Close()

	if _, err := conn.ExecContext(ctx, `SELECT pg_advisory_lock($1)`, pgAdvisoryLockMigrate); err != nil {
		return fmt.Errorf("acquire postgres migration advisory lock: %w", err)
	}
	defer func() {
		unlockCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_, _ = conn.ExecContext(unlockCtx, `SELECT pg_advisory_unlock($1)`, pgAdvisoryLockMigrate)
	}()

	for i, stmt := range PostgresDDLStatements() {
		if _, err := conn.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("migrate postgres schema statement %d: %w", i+1, err)
		}
	}
	if _, err := conn.ExecContext(ctx, `
		INSERT INTO tenants (id, name, slug, global_policy_repo_url, allowed_git_orgs_json, max_clusters, created_at)
		VALUES ($1, $2, $3, '', '[]', 0, $4)
		ON CONFLICT (id) DO NOTHING
	`, domain.DefaultTenantID, "Default Platform Tenant", domain.DefaultTenantID, fmtTime(time.Now().UTC())); err != nil {
		return fmt.Errorf("seed default tenant in postgres: %w", err)
	}
	return nil
}

// isDuplicateOpenProposalErr normalizes unique-constraint violations on open proposals
// across both SQLite and PostgreSQL (SQLSTATE 23505).
func isDuplicateOpenProposalErr(err error) bool {
	if err == nil {
		return false
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		if pgErr.Code == "23505" {
			c := strings.ToLower(pgErr.ConstraintName)
			return c == "" || strings.Contains(c, "proposals")
		}
		return false
	}
	lower := strings.ToLower(err.Error())
	return strings.Contains(lower, "unique constraint") ||
		strings.Contains(lower, "sqlstate 23505") ||
		strings.Contains(lower, "duplicate key value violates unique constraint")
}
