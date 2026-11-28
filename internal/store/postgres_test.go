package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bugosvi/Opencube/internal/domain"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestPostgresDDLAndDriverContract(t *testing.T) {
	stmts := PostgresDDLStatements()
	if len(stmts) < 20 {
		t.Fatalf("expected full PostgreSQL DDL statement set, got %d", len(stmts))
	}
	joined := strings.Join(stmts, "\n;\n")

	requiredFragments := []string{
		"CREATE TABLE IF NOT EXISTS tenants",
		"CREATE TABLE IF NOT EXISTS clusters",
		"CREATE TABLE IF NOT EXISTS git_bindings",
		"CREATE TABLE IF NOT EXISTS argo_bindings",
		"CREATE TABLE IF NOT EXISTS policies",
		"CREATE TABLE IF NOT EXISTS agent_statuses",
		"CREATE TABLE IF NOT EXISTS signals",
		"CREATE TABLE IF NOT EXISTS incidents",
		"CREATE TABLE IF NOT EXISTS proposals",
		"CREATE TABLE IF NOT EXISTS runbooks",
		"CREATE TABLE IF NOT EXISTS sidecar_bindings",
		"CREATE TABLE IF NOT EXISTS audit_events",
		"seq BIGSERIAL PRIMARY KEY",
		"opencube_prevent_audit_mutation()",
		"BEFORE UPDATE OR DELETE ON audit_events",
		"CREATE UNIQUE INDEX IF NOT EXISTS idx_proposals_open_unique",
		"CREATE UNIQUE INDEX IF NOT EXISTS idx_clusters_rancher_id_unique",
		"merged_at TEXT NOT NULL DEFAULT ''",
		"soak_until TEXT NOT NULL DEFAULT ''",
		"rollback_commit_sha TEXT NOT NULL DEFAULT ''",
	}
	for _, frag := range requiredFragments {
		if !strings.Contains(joined, frag) {
			t.Errorf("PostgreSQL DDL missing expected fragment %q", frag)
		}
	}

	// Ensure pgx stdlib driver is registered.
	foundPGX := false
	for _, d := range sql.Drivers() {
		if d == "pgx" {
			foundPGX = true
			break
		}
	}
	if !foundPGX {
		t.Fatalf("expected pgx driver to be registered via github.com/jackc/pgx/v5/stdlib")
	}

	// Verify DSN validation & credential redaction.
	if err := validatePostgresDSN("postgres://user:supersecret@db.internal:5432/opencube?sslmode=require"); err != nil {
		t.Fatalf("valid postgres URL rejected: %v", err)
	}
	if err := validatePostgresDSN("http://not-postgres:5432/db"); err == nil {
		t.Fatalf("expected invalid scheme to be rejected")
	}
	redacted := RedactDatabaseURL("postgres://opencube:s3cr3tPass@db.internal:5432/opencube?sslmode=require")
	if strings.Contains(redacted, "s3cr3tPass") {
		t.Fatalf("expected password to be redacted, got %q", redacted)
	}
	if !strings.Contains(redacted, "db.internal:5432") {
		t.Fatalf("expected host to remain visible after redaction, got %q", redacted)
	}
	redactedKV := RedactDatabaseURL("host=pg.local port=5432 user=opencube password=topsecret dbname=opencube")
	if strings.Contains(redactedKV, "topsecret") || !strings.Contains(redactedKV, "password=REDACTED") {
		t.Fatalf("expected libpq password to be redacted, got %q", redactedKV)
	}
	redactedQuotedKV := RedactDatabaseURL("host=pg.local user=opencube password='my secret s3cr3tval' dbname=opencube")
	if strings.Contains(redactedQuotedKV, "secret") || strings.Contains(redactedQuotedKV, "s3cr3tval") || !strings.Contains(redactedQuotedKV, "password=REDACTED") || !strings.Contains(redactedQuotedKV, "dbname=opencube") {
		t.Fatalf("expected quoted libpq password with spaces to be fully redacted, got %q", redactedQuotedKV)
	}
}

func TestPostgresDuplicateOpenProposalErrorMapping(t *testing.T) {
	pgDup := &pgconn.PgError{
		Code:           "23505",
		ConstraintName: "idx_proposals_open_unique",
		Message:        "duplicate key value violates unique constraint",
	}
	if !isDuplicateOpenProposalErr(pgDup) {
		t.Fatalf("expected SQLSTATE 23505 on idx_proposals_open_unique to map to ErrDuplicateOpenProposal")
	}
	pgOther := &pgconn.PgError{
		Code:           "23503",
		ConstraintName: "proposals_cluster_id_fkey",
	}
	if isDuplicateOpenProposalErr(pgOther) {
		t.Fatalf("expected foreign key violation 23503 NOT to map to ErrDuplicateOpenProposal")
	}
	pgOtherTable := &pgconn.PgError{
		Code:           "23505",
		ConstraintName: "clusters_name_key",
	}
	if isDuplicateOpenProposalErr(pgOtherTable) {
		t.Fatalf("expected unique violation on clusters_name_key NOT to map to ErrDuplicateOpenProposal")
	}
}

// --- Lightweight recording database/sql driver verifying PostgresStore rebinding & RETURNING seq ---

type pgMockState struct {
	mu          sync.Mutex
	queries     []string
	nextExecErr error
}

type pgMockDriver struct {
	state *pgMockState
}

func (d *pgMockDriver) Open(name string) (driver.Conn, error) {
	return &pgMockConn{state: d.state}, nil
}

type pgMockConn struct {
	state *pgMockState
}

func (c *pgMockConn) Prepare(query string) (driver.Stmt, error) { return nil, errors.New("unused") }
func (c *pgMockConn) Close() error                              { return nil }
func (c *pgMockConn) Begin() (driver.Tx, error)                 { return &pgMockTx{}, nil }
func (c *pgMockConn) Ping(ctx context.Context) error            { return nil }

func (c *pgMockConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	c.state.mu.Lock()
	c.state.queries = append(c.state.queries, query)
	err := c.state.nextExecErr
	c.state.nextExecErr = nil
	c.state.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return driver.RowsAffected(1), nil
}

func (c *pgMockConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	c.state.mu.Lock()
	c.state.queries = append(c.state.queries, query)
	c.state.mu.Unlock()
	if strings.Contains(query, "RETURNING seq") {
		return &pgMockSeqRows{val: 42}, nil
	}
	return &pgMockEmptyRows{}, nil
}

type pgMockTx struct{}

func (t *pgMockTx) Commit() error   { return nil }
func (t *pgMockTx) Rollback() error { return nil }

type pgMockSeqRows struct {
	val  int64
	done bool
}

func (r *pgMockSeqRows) Columns() []string { return []string{"seq"} }
func (r *pgMockSeqRows) Close() error      { return nil }
func (r *pgMockSeqRows) Next(dest []driver.Value) error {
	if r.done {
		return io.EOF
	}
	r.done = true
	dest[0] = r.val
	return nil
}

type pgMockEmptyRows struct{}

func (r *pgMockEmptyRows) Columns() []string              { return []string{} }
func (r *pgMockEmptyRows) Close() error                   { return nil }
func (r *pgMockEmptyRows) Next(dest []driver.Value) error { return io.EOF }

var (
	pgMockDriverOnce sync.Once
	pgMockGlobal     = &pgMockState{}
)

func TestPostgresStoreRebindingAndReturningSeq(t *testing.T) {
	pgMockDriverOnce.Do(func() {
		sql.Register("opencube-pgmock", &pgMockDriver{state: pgMockGlobal})
	})

	pgMockGlobal.mu.Lock()
	pgMockGlobal.queries = nil
	pgMockGlobal.nextExecErr = nil
	pgMockGlobal.mu.Unlock()

	db, err := sql.Open("opencube-pgmock", "")
	if err != nil {
		t.Fatalf("sql.Open mock: %v", err)
	}
	defer db.Close()

	ctx := context.Background()
	ps, err := NewPostgresStore(ctx, "", WithSQLDB(db))
	if err != nil {
		t.Fatalf("NewPostgresStore with mock DB: %v", err)
	}

	ev := &domain.AuditEvent{
		ActorID:   "admin@corp.example",
		ActorType: "admin",
		EventType: "cluster.imported",
		Evidence:  "postgres returning seq test",
	}
	if err := ps.AppendAuditEvent(ctx, ev); err != nil {
		t.Fatalf("AppendAuditEvent: %v", err)
	}
	if ev.Seq != 42 {
		t.Fatalf("expected RETURNING seq=42, got %d", ev.Seq)
	}

	// Simulate SQLSTATE 23505 on CreateProposal -> must map to ErrDuplicateOpenProposal
	pgMockGlobal.mu.Lock()
	pgMockGlobal.nextExecErr = &pgconn.PgError{
		Code:           "23505",
		ConstraintName: "idx_proposals_open_unique",
		Message:        "duplicate key value violates unique constraint",
	}
	pgMockGlobal.mu.Unlock()

	err = ps.CreateProposal(ctx, &domain.Proposal{
		ClusterID: "cls-1",
		Action:    "rightsize-memory",
		Status:    domain.ProposalStatusProposed,
	})
	if !errors.Is(err, ErrDuplicateOpenProposal) {
		t.Fatalf("expected ErrDuplicateOpenProposal on SQLSTATE 23505, got %v", err)
	}

	// Verify all executed parameterized queries used $1..$n (no bare ? placeholders outside literals)
	pgMockGlobal.mu.Lock()
	recorded := append([]string(nil), pgMockGlobal.queries...)
	pgMockGlobal.mu.Unlock()

	foundReturning := false
	foundDollarProposal := false
	for _, q := range recorded {
		if strings.Contains(q, "RETURNING seq") && strings.Contains(q, "$14") {
			foundReturning = true
		}
		if strings.Contains(q, "INSERT INTO proposals") && strings.Contains(q, "$1, $2") {
			foundDollarProposal = true
		}
	}
	if !foundReturning {
		t.Errorf("expected AppendAuditEvent to execute INSERT ... RETURNING seq with $1..$14 placeholders")
	}
	if !foundDollarProposal {
		t.Errorf("expected CreateProposal to execute with PostgreSQL $1..$n placeholders")
	}
}

// TestPostgresStoreLiveIntegration runs full CRUD + audit immutability verification
// when OPENCUBE_TEST_POSTGRES_URL is set in the environment.
func TestPostgresStoreLiveIntegration(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("OPENCUBE_TEST_POSTGRES_URL"))
	if dsn == "" {
		t.Skip("OPENCUBE_TEST_POSTGRES_URL not set; skipping live PostgreSQL integration test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	ps, err := NewPostgresStore(ctx, dsn)
	if err != nil {
		t.Fatalf("NewPostgresStore live: %v", err)
	}
	defer ps.Close()

	ev := &domain.AuditEvent{
		TenantID:  domain.DefaultTenantID,
		ActorID:   "pg-integration-test",
		ActorType: "admin",
		EventType: "postgres.smoke",
		Evidence:  "live immutability test",
	}
	if err := ps.AppendAuditEvent(ctx, ev); err != nil {
		t.Fatalf("AppendAuditEvent live: %v", err)
	}
	if ev.Seq <= 0 {
		t.Fatalf("expected positive BIGSERIAL seq, got %d", ev.Seq)
	}
	if _, err := ps.db.ExecContext(ctx, `UPDATE audit_events SET evidence = 'tampered' WHERE id = $1`, ev.ID); err == nil || !strings.Contains(strings.ToLower(err.Error()), "immutable") {
		t.Fatalf("expected PostgreSQL trigger to block UPDATE on audit_events, got %v", err)
	}
	if _, err := ps.db.ExecContext(ctx, `DELETE FROM audit_events WHERE id = $1`, ev.ID); err == nil || !strings.Contains(strings.ToLower(err.Error()), "immutable") {
		t.Fatalf("expected PostgreSQL trigger to block DELETE on audit_events, got %v", err)
	}
}
