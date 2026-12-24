-- When the user accepted the terms of service and privacy policy at sign-up (REQUIRE_TERMS_ACCEPTANCE).
ALTER TABLE users ADD COLUMN IF NOT EXISTS terms_accepted_at TIMESTAMPTZ;
