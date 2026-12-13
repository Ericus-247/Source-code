-- ==============================================================================
-- SecureCode AI — PostgreSQL / Supabase Compatible Schema
-- Uses built-in PostgreSQL 13+ gen_random_uuid() (no superuser extensions needed)
-- ==============================================================================

-- 1. User Profiles & Auth Accounts
CREATE TABLE IF NOT EXISTS profiles (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  full_name TEXT NOT NULL,
  email TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('user', 'admin')),
  is_active BOOLEAN NOT NULL DEFAULT TRUE,
  email_verified BOOLEAN NOT NULL DEFAULT FALSE,
  last_login_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Password Reset Tokens (hashed token stored, never raw)
CREATE TABLE IF NOT EXISTS password_reset_tokens (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
  token_hash TEXT NOT NULL UNIQUE,
  expires_at TIMESTAMPTZ NOT NULL,
  used_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 2. Security Scans
CREATE TABLE IF NOT EXISTS security_scans (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
  project_name TEXT NOT NULL,
  source_type TEXT NOT NULL CHECK (source_type IN ('single_file', 'multi_file', 'zip_archive')),
  engines_requested JSONB NOT NULL DEFAULT '["semgrep","gitleaks"]'::jsonb,
  engines_executed JSONB NOT NULL DEFAULT '[]'::jsonb,
  scanner_versions JSONB NOT NULL DEFAULT '{}'::jsonb,
  languages_detected JSONB NOT NULL DEFAULT '[]'::jsonb,
  language_coverage JSONB NOT NULL DEFAULT '[]'::jsonb,
  file_count INTEGER NOT NULL DEFAULT 0,
  total_bytes BIGINT NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'running', 'completed', 'partial_error', 'failed')),
  error_message TEXT,
  duration_ms INTEGER NOT NULL DEFAULT 0,
  summary JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  completed_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_security_scans_user_created ON security_scans(user_id, created_at DESC);

-- 3. Scan File Metadata & Sandboxed Revision Snapshots (for Apply Fix / Rollback)
-- Stores normalized file metadata + working snapshot for user-approved remediation
CREATE TABLE IF NOT EXISTS scan_files (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  scan_id UUID NOT NULL REFERENCES security_scans(id) ON DELETE CASCADE,
  user_id UUID NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
  file_path TEXT NOT NULL,
  language TEXT NOT NULL,
  support_level TEXT NOT NULL DEFAULT 'full',
  size_bytes INTEGER NOT NULL DEFAULT 0,
  sha256_original TEXT NOT NULL,
  original_content TEXT NOT NULL,
  current_content TEXT NOT NULL,
  has_applied_fix BOOLEAN NOT NULL DEFAULT FALSE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE(scan_id, file_path)
);

CREATE INDEX IF NOT EXISTS idx_scan_files_scan ON scan_files(scan_id);

-- 4. Scan Findings (Masked evidence only — raw secrets are never persisted)
CREATE TABLE IF NOT EXISTS scan_findings (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  scan_id UUID NOT NULL REFERENCES security_scans(id) ON DELETE CASCADE,
  user_id UUID NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
  fingerprint TEXT NOT NULL,
  engine TEXT NOT NULL CHECK (engine IN ('semgrep', 'gitleaks', 'static-config')),
  rule_id TEXT NOT NULL,
  title TEXT NOT NULL,
  vulnerability_type TEXT NOT NULL,
  category TEXT NOT NULL,
  severity TEXT NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'informational')),
  confidence TEXT NOT NULL DEFAULT 'medium',
  cwe_id TEXT,
  owasp_category TEXT,
  language TEXT NOT NULL,
  file_path TEXT NOT NULL,
  start_line INTEGER NOT NULL,
  end_line INTEGER NOT NULL,
  masked_snippet TEXT NOT NULL,
  explanation JSONB NOT NULL DEFAULT '{}'::jsonb,
  remediation JSONB,
  fix_status TEXT NOT NULL DEFAULT 'open' CHECK (fix_status IN ('open', 'fix_generated', 'applied', 'validated_passed', 'still_present', 'manual_review', 'rolled_back')),
  validation_result JSONB,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_scan_findings_scan ON scan_findings(scan_id);
CREATE INDEX IF NOT EXISTS idx_scan_findings_user ON scan_findings(user_id);

-- 5. Generated Reports Log
CREATE TABLE IF NOT EXISTS scan_reports (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  scan_id UUID NOT NULL REFERENCES security_scans(id) ON DELETE CASCADE,
  user_id UUID NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
  format TEXT NOT NULL CHECK (format IN ('pdf', 'json')),
  file_name TEXT NOT NULL,
  generated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 6. Scanner Health & Operational Telemetry
CREATE TABLE IF NOT EXISTS scanner_health (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  service_name TEXT NOT NULL,
  overall_status TEXT NOT NULL CHECK (overall_status IN ('online', 'degraded', 'offline')),
  semgrep_status JSONB NOT NULL DEFAULT '{}'::jsonb,
  gitleaks_status JSONB NOT NULL DEFAULT '{}'::jsonb,
  details JSONB NOT NULL DEFAULT '{}'::jsonb,
  checked_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 7. Trusted Scanner Configuration (Admin-managed allowlisted rulesets)
CREATE TABLE IF NOT EXISTS scanner_settings (
  id INTEGER PRIMARY KEY DEFAULT 1 CHECK (id = 1),
  semgrep_rulesets JSONB NOT NULL DEFAULT '["p/default","p/owasp-top-ten"]'::jsonb,
  semgrep_timeout_sec INTEGER NOT NULL DEFAULT 15,
  gitleaks_timeout_sec INTEGER NOT NULL DEFAULT 15,
  max_file_bytes INTEGER NOT NULL DEFAULT 1048576,
  max_total_bytes INTEGER NOT NULL DEFAULT 10485760,
  retention_days INTEGER NOT NULL DEFAULT 30,
  updated_by UUID REFERENCES profiles(id) ON DELETE SET NULL,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO scanner_settings (id) VALUES (1) ON CONFLICT (id) DO NOTHING;

-- 8. Operational Error Logs (Admin visibility)
CREATE TABLE IF NOT EXISTS operational_logs (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  level TEXT NOT NULL CHECK (level IN ('info', 'warn', 'error')),
  component TEXT NOT NULL,
  message TEXT NOT NULL,
  metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ==============================================================================
-- Optional Supabase Row Level Security (RLS) Policies
-- Applied automatically if running on Supabase PostgreSQL with auth.uid()
-- ==============================================================================
-- ALTER TABLE security_scans ENABLE ROW LEVEL SECURITY;
-- ALTER TABLE scan_files ENABLE ROW LEVEL SECURITY;
-- ALTER TABLE scan_findings ENABLE ROW LEVEL SECURITY;
-- ALTER TABLE scan_reports ENABLE ROW LEVEL SECURITY;
--
-- CREATE POLICY "Users view own scans" ON security_scans
--   FOR ALL USING (auth.uid() = user_id);
-- CREATE POLICY "Users view own scan files" ON scan_files
--   FOR ALL USING (auth.uid() = user_id);
-- CREATE POLICY "Users view own findings" ON scan_findings
--   FOR ALL USING (auth.uid() = user_id);
-- CREATE POLICY "Users view own reports" ON scan_reports
--   FOR ALL USING (auth.uid() = user_id);
