-- How long a plan's users keep the metrics of their nodes (node_metrics, container_metrics). NULL uses the
-- server's default (METRICS_RETENTION_DAYS, 30 days unless set).
ALTER TABLE plans ADD COLUMN IF NOT EXISTS metrics_retention_days INTEGER
    CHECK (metrics_retention_days BETWEEN 1 AND 365);
