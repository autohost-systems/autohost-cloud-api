-- Tailscale Funnel was removed: folder shares are reached through the panel (/share/<id>) and containers
-- are published with each node's Cloudflare Tunnel or Caddy. Drops its routes, the per-share flag and the
-- Funnel DNS name. A host that had Funnel turned on keeps its `tailscale funnel` config until someone runs
-- `tailscale funnel reset` there.
DROP TABLE IF EXISTS funnel_routes;
ALTER TABLE file_shares DROP COLUMN IF EXISTS funnel_enabled;
ALTER TABLE file_shares DROP COLUMN IF EXISTS funnel_url;
DELETE FROM platform_settings WHERE key = 'funnel.dns_name';
