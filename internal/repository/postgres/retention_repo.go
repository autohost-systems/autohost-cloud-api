// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Arturo (AutoHost)

package postgres

import (
	"context"
	"fmt"
	"time"

	"github.com/jmoiron/sqlx"
)

// RetentionRepository deletes rows past their retention (retention.Repository).
type RetentionRepository struct {
	db sqlx.ExecerContext
}

func NewRetentionRepository(db *sqlx.DB) *RetentionRepository {
	return &RetentionRepository{db: db}
}

// metricsPurgeSQL deletes up to $2 rows of a metrics table older than the node owner's plan retention.
// Admins and users without a plan (or whose plan leaves it unset) get the server's default ($1 days).
const metricsPurgeSQL = `
	DELETE FROM %[1]s WHERE id IN (
		SELECT m.id FROM %[1]s m
		JOIN nodes n ON n.id = m.node_id
		LEFT JOIN users u ON u.id = n.owner_id
		LEFT JOIN plans p ON p.id = u.plan_id AND u.role <> 'admin'
		WHERE m.collected_at < now() - make_interval(days => COALESCE(p.metrics_retention_days, $1))
		LIMIT $2)`

func (r *RetentionRepository) PurgeNodeMetrics(ctx context.Context, defaultDays, limit int) (int64, error) {
	return r.exec(ctx, "node metrics", fmt.Sprintf(metricsPurgeSQL, "node_metrics"), defaultDays, limit)
}

func (r *RetentionRepository) PurgeContainerMetrics(ctx context.Context, defaultDays, limit int) (int64, error) {
	return r.exec(ctx, "container metrics", fmt.Sprintf(metricsPurgeSQL, "container_metrics"), defaultDays, limit)
}

func (r *RetentionRepository) PurgeFinishedJobs(ctx context.Context, cutoff time.Time, limit int) (int64, error) {
	return r.exec(ctx, "jobs", `
		DELETE FROM jobs WHERE id IN (
			SELECT id FROM jobs
			WHERE status IN ('completed', 'failed') AND COALESCE(finished_at, created_at) < $1
			LIMIT $2)`, cutoff, limit)
}

func (r *RetentionRepository) PurgeUsageEvents(ctx context.Context, cutoff time.Time, limit int) (int64, error) {
	return r.exec(ctx, "usage events", `
		DELETE FROM usage_events WHERE id IN (SELECT id FROM usage_events WHERE created_at < $1 LIMIT $2)`,
		cutoff, limit)
}

func (r *RetentionRepository) exec(ctx context.Context, what, query string, args ...any) (int64, error) {
	res, err := r.db.ExecContext(ctx, query, args...)
	if err != nil {
		return 0, fmt.Errorf("purge %s: %w", what, err)
	}
	return res.RowsAffected()
}
