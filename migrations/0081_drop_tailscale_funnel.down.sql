-- Restores the empty Funnel schema of 0054 (the removed routes and settings are not recovered).
ALTER TABLE file_shares ADD COLUMN IF NOT EXISTS funnel_enabled BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE file_shares ADD COLUMN IF NOT EXISTS funnel_url TEXT NOT NULL DEFAULT '';
CREATE TABLE IF NOT EXISTS funnel_routes (
    id               TEXT PRIMARY KEY,
    funnel_port      INTEGER NOT NULL CHECK (funnel_port IN (443, 8443, 10000)),
    path_prefix      TEXT NOT NULL,
    public_url       TEXT NOT NULL DEFAULT '',
    target_node_id   UUID NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    target_node_name TEXT NOT NULL DEFAULT '',
    target_ip        TEXT NOT NULL,
    container_port   INTEGER NOT NULL CHECK (container_port BETWEEN 1 AND 65535),
    upstream         TEXT NOT NULL,
    container_id     TEXT NOT NULL DEFAULT '',
    container_name   TEXT NOT NULL DEFAULT '',
    container_image  TEXT NOT NULL DEFAULT '',
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (funnel_port, path_prefix)
);
