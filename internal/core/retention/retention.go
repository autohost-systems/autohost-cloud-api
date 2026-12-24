// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Arturo (AutoHost)

// Package retention deletes data that only grows: node and container metrics (kept as long as the node
// owner's plan says, or the server's default), finished jobs and old usage events.
package retention

import (
	"context"
	"log"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	// DefaultMetricsDays is how long metrics are kept when the owner's plan does not say (and
	// METRICS_RETENTION_DAYS is not set). The panel shows at most 30 days.
	DefaultMetricsDays = 30
	// DefaultJobsDays is how long finished jobs are kept (JOBS_RETENTION_DAYS).
	DefaultJobsDays = 30
	// UsageEventsKeep covers the longest quota period (a calendar month) plus the previous one.
	UsageEventsKeep = 62 * 24 * time.Hour

	maxDays = 365
	// batchSize rows go per DELETE, so a large backlog does not hold one long transaction.
	batchSize = 5000
	// maxBatches bounds one run per table; the next run continues.
	maxBatches = 200
)

// Repository deletes old rows; each call removes at most limit rows and returns how many it removed.
type Repository interface {
	// PurgeNodeMetrics deletes node metrics older than the node owner's plan retention, or defaultDays.
	PurgeNodeMetrics(ctx context.Context, defaultDays, limit int) (int64, error)
	// PurgeContainerMetrics is PurgeNodeMetrics for container metrics.
	PurgeContainerMetrics(ctx context.Context, defaultDays, limit int) (int64, error)
	// PurgeFinishedJobs deletes completed or failed jobs that finished before cutoff.
	PurgeFinishedJobs(ctx context.Context, cutoff time.Time, limit int) (int64, error)
	// PurgeUsageEvents deletes usage events created before cutoff.
	PurgeUsageEvents(ctx context.Context, cutoff time.Time, limit int) (int64, error)
}

// Service runs the purges with the server's defaults.
type Service struct {
	repo        Repository
	metricsDays int
	jobsDays    int
	now         func() time.Time
}

// NewService reads METRICS_RETENTION_DAYS and JOBS_RETENTION_DAYS (1 to 365; anything else keeps the
// default and logs a warning).
func NewService(repo Repository) *Service {
	return &Service{
		repo:        repo,
		metricsDays: daysFromEnv("METRICS_RETENTION_DAYS", DefaultMetricsDays),
		jobsDays:    daysFromEnv("JOBS_RETENTION_DAYS", DefaultJobsDays),
		now:         time.Now,
	}
}

func daysFromEnv(key string, def int) int {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return def
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 || n > maxDays {
		log.Printf("[WARN] retention: %s=%q is not 1 to %d days; using %d", key, raw, maxDays, def)
		return def
	}
	return n
}

// MetricsDays is the server's default metrics retention.
func (s *Service) MetricsDays() int { return s.metricsDays }

// Result counts what one run deleted.
type Result struct {
	NodeMetrics      int64
	ContainerMetrics int64
	Jobs             int64
	UsageEvents      int64
}

// Purge deletes everything past its retention. A failing table is logged and the others still run.
func (s *Service) Purge(ctx context.Context) Result {
	now := s.now()
	var res Result
	res.NodeMetrics = s.drain(ctx, "node metrics", func(limit int) (int64, error) {
		return s.repo.PurgeNodeMetrics(ctx, s.metricsDays, limit)
	})
	res.ContainerMetrics = s.drain(ctx, "container metrics", func(limit int) (int64, error) {
		return s.repo.PurgeContainerMetrics(ctx, s.metricsDays, limit)
	})
	jobsCutoff := now.Add(-time.Duration(s.jobsDays) * 24 * time.Hour)
	res.Jobs = s.drain(ctx, "finished jobs", func(limit int) (int64, error) {
		return s.repo.PurgeFinishedJobs(ctx, jobsCutoff, limit)
	})
	usageCutoff := now.Add(-UsageEventsKeep)
	res.UsageEvents = s.drain(ctx, "usage events", func(limit int) (int64, error) {
		return s.repo.PurgeUsageEvents(ctx, usageCutoff, limit)
	})
	return res
}

// drain deletes in batches until a batch comes back short, the context ends or maxBatches is reached.
func (s *Service) drain(ctx context.Context, what string, purge func(limit int) (int64, error)) int64 {
	var total int64
	for i := 0; i < maxBatches; i++ {
		if ctx.Err() != nil {
			break
		}
		n, err := purge(batchSize)
		if err != nil {
			log.Printf("[ERROR] retention: purge %s: %v", what, err)
			break
		}
		total += n
		if n < batchSize {
			break
		}
	}
	return total
}
