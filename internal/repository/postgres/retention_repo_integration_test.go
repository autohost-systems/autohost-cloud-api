// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Arturo (AutoHost)

package postgres

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/jmoiron/sqlx"
	_ "github.com/lib/pq"
)

// TestRetentionRepository runs against a real Postgres (AUTOHOST_DB_INTEGRATION=1 and DATABASE_URL), inside
// a transaction that is rolled back, so the purges never touch the database's own data.
func TestRetentionRepository(t *testing.T) {
	if os.Getenv("AUTOHOST_DB_INTEGRATION") != "1" || os.Getenv("DATABASE_URL") == "" {
		t.Skip("set AUTOHOST_DB_INTEGRATION=1 and DATABASE_URL to run")
	}
	db, err := sqlx.Connect("postgres", os.Getenv("DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	tx, err := db.Beginx()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	ctx := context.Background()
	repo := &RetentionRepository{db: tx}

	mustGet := func(dest any, q string, args ...any) {
		t.Helper()
		if err := tx.Get(dest, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	mustExec := func(q string, args ...any) {
		t.Helper()
		if _, err := tx.Exec(q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}

	mustExec(`INSERT INTO plans (id, name, metrics_retention_days) VALUES ('retention-test', 'Retention test', 7)`)
	var planUser, plainUser, adminUser string
	mustGet(&planUser, `INSERT INTO users (email, name, plan_id) VALUES ('retention-plan@autohost.invalid', 't', 'retention-test') RETURNING id`)
	mustGet(&plainUser, `INSERT INTO users (email, name) VALUES ('retention-plain@autohost.invalid', 't') RETURNING id`)
	mustExec(`UPDATE users SET plan_id = NULL WHERE id = $1`, plainUser)
	mustGet(&adminUser, `INSERT INTO users (email, name, role, plan_id) VALUES ('retention-admin@autohost.invalid', 't', 'admin', 'retention-test') RETURNING id`)

	nodes := map[string]string{}
	for name, owner := range map[string]string{"plan": planUser, "plain": plainUser, "admin": adminUser} {
		var id string
		mustGet(&id, `INSERT INTO nodes (hostname, owner_id) VALUES ($1, $2) RETURNING id`, "retention-"+name, owner)
		nodes[name] = id
		// 3, 10 and 40 days old.
		for _, age := range []int{3, 10, 40} {
			at := time.Now().Add(-time.Duration(age) * 24 * time.Hour)
			mustExec(`INSERT INTO node_metrics (node_id, collected_at) VALUES ($1, $2)`, id, at)
			mustExec(`INSERT INTO container_metrics (node_id, container_id, container_name, collected_at) VALUES ($1, 'c', 'c', $2)`, id, at)
		}
	}

	if _, err := repo.PurgeNodeMetrics(ctx, 30, 10_000_000); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.PurgeContainerMetrics(ctx, 30, 10_000_000); err != nil {
		t.Fatal(err)
	}
	// The plan keeps 7 days; no plan and admins (even with a plan) keep the default 30.
	for name, want := range map[string]int{"plan": 1, "plain": 2, "admin": 2} {
		var n, c int
		mustGet(&n, `SELECT count(*) FROM node_metrics WHERE node_id = $1`, nodes[name])
		mustGet(&c, `SELECT count(*) FROM container_metrics WHERE node_id = $1`, nodes[name])
		if n != want || c != want {
			t.Errorf("%s node: %d node metrics and %d container metrics left, want %d", name, n, c, want)
		}
	}

	// Finished jobs before the cutoff go; old pending ones and recent finished ones stay.
	old := time.Now().Add(-40 * 24 * time.Hour)
	var oldDone, oldPending, recentDone string
	mustGet(&oldDone, `INSERT INTO jobs (node_id, command_name, status, created_at, finished_at) VALUES ($1, 'x', 'completed', $2, $2) RETURNING id`, nodes["plan"], old)
	mustGet(&oldPending, `INSERT INTO jobs (node_id, command_name, status, created_at) VALUES ($1, 'x', 'pending', $2) RETURNING id`, nodes["plan"], old)
	mustGet(&recentDone, `INSERT INTO jobs (node_id, command_name, status, finished_at) VALUES ($1, 'x', 'failed', now()) RETURNING id`, nodes["plan"])
	if _, err := repo.PurgeFinishedJobs(ctx, time.Now().Add(-30*24*time.Hour), 10_000_000); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]int{oldDone: 0, oldPending: 1, recentDone: 1} {
		var n int
		mustGet(&n, `SELECT count(*) FROM jobs WHERE id = $1`, id)
		if n != want {
			t.Errorf("job %s: %d rows, want %d", id, n, want)
		}
	}

	mustExec(`INSERT INTO usage_events (user_id, kind, created_at) VALUES ($1, 'ai_diagnostics', $2), ($1, 'ai_diagnostics', now())`, planUser, old.Add(-30*24*time.Hour))
	if _, err := repo.PurgeUsageEvents(ctx, time.Now().Add(-62*24*time.Hour), 10_000_000); err != nil {
		t.Fatal(err)
	}
	var usage int
	mustGet(&usage, `SELECT count(*) FROM usage_events WHERE user_id = $1`, planUser)
	if usage != 1 {
		t.Errorf("%d usage events left, want 1", usage)
	}
}
