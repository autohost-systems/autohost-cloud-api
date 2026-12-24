// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Arturo (AutoHost)

package retention

import (
	"context"
	"errors"
	"testing"
	"time"
)

type fakeRepo struct {
	nodeRows    int64 // rows left to delete
	metricsDays int
	jobsCutoff  time.Time
	usageCutoff time.Time
	failJobs    bool
	usageCalls  int
}

func (f *fakeRepo) PurgeNodeMetrics(_ context.Context, days, limit int) (int64, error) {
	f.metricsDays = days
	n := min(f.nodeRows, int64(limit))
	f.nodeRows -= n
	return n, nil
}
func (f *fakeRepo) PurgeContainerMetrics(context.Context, int, int) (int64, error) { return 0, nil }
func (f *fakeRepo) PurgeFinishedJobs(_ context.Context, cutoff time.Time, _ int) (int64, error) {
	f.jobsCutoff = cutoff
	if f.failJobs {
		return 0, errors.New("db down")
	}
	return 3, nil
}
func (f *fakeRepo) PurgeUsageEvents(_ context.Context, cutoff time.Time, _ int) (int64, error) {
	f.usageCutoff = cutoff
	f.usageCalls++
	return 0, nil
}

func TestPurgeDrainsInBatchesWithServerDefaults(t *testing.T) {
	t.Setenv("METRICS_RETENTION_DAYS", "")
	t.Setenv("JOBS_RETENTION_DAYS", "7")
	repo := &fakeRepo{nodeRows: 2*batchSize + 10}
	s := NewService(repo)
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return now }

	res := s.Purge(context.Background())
	if res.NodeMetrics != 2*batchSize+10 || repo.nodeRows != 0 {
		t.Fatalf("node metrics not drained: %+v, left %d", res, repo.nodeRows)
	}
	if repo.metricsDays != DefaultMetricsDays {
		t.Errorf("metrics default = %d, want %d", repo.metricsDays, DefaultMetricsDays)
	}
	if want := now.Add(-7 * 24 * time.Hour); !repo.jobsCutoff.Equal(want) {
		t.Errorf("jobs cutoff = %v, want %v", repo.jobsCutoff, want)
	}
	if want := now.Add(-UsageEventsKeep); !repo.usageCutoff.Equal(want) {
		t.Errorf("usage cutoff = %v, want %v", repo.usageCutoff, want)
	}
}

func TestPurgeKeepsGoingAfterAFailingTable(t *testing.T) {
	repo := &fakeRepo{failJobs: true}
	res := NewService(repo).Purge(context.Background())
	if res.Jobs != 0 || repo.usageCalls != 1 {
		t.Fatalf("a failing table must not stop the rest: %+v, usage calls %d", res, repo.usageCalls)
	}
}

func TestDaysFromEnv(t *testing.T) {
	for raw, want := range map[string]int{"": 30, "90": 90, "0": 30, "366": 30, "abc": 30, " 14 ": 14} {
		t.Setenv("METRICS_RETENTION_DAYS", raw)
		if got := daysFromEnv("METRICS_RETENTION_DAYS", 30); got != want {
			t.Errorf("METRICS_RETENTION_DAYS=%q: got %d, want %d", raw, got, want)
		}
	}
}
