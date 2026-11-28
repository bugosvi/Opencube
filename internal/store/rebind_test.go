package store

import "testing"

func TestRebindDollar(t *testing.T) {
	t.Parallel()
	cases := []struct {
		in, want string
	}{
		{`SELECT 1`, `SELECT 1`},
		{`SELECT * FROM t WHERE id = ?`, `SELECT * FROM t WHERE id = $1`},
		{`INSERT INTO t (a, b) VALUES (?, ?)`, `INSERT INTO t (a, b) VALUES ($1, $2)`},
		{`SELECT '?' AS q, id FROM t WHERE x = ? AND y = ?`, `SELECT '?' AS q, id FROM t WHERE x = $1 AND y = $2`},
		{`SELECT 'it''s fine' FROM t WHERE a = ?`, `SELECT 'it''s fine' FROM t WHERE a = $1`},
	}
	for _, tc := range cases {
		if got := RebindDollar(tc.in); got != tc.want {
			t.Fatalf("RebindDollar(%q)\n got %q\nwant %q", tc.in, got, tc.want)
		}
	}
}
