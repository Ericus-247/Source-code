export type UserRole = 'user' | 'admin';

export interface User {
  id: string;
  fullName: string;
  email: string;
  role: UserRole;
  emailVerified?: boolean;
  lastLoginAt?: string | null;
  createdAt?: string;
}

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'informational';

export interface LanguageCoverage {
  language: string;
  category: string;
  semgrepSupport: 'full' | 'partial' | 'config_only' | 'secrets_only';
  notes: string;
  fileCount: number;
}

export interface ScanRecord {
  id: string;
  project_name: string;
  source_type: 'single_file' | 'multi_file' | 'zip_archive';
  engines_requested: string[];
  engines_executed: string[];
  scanner_versions: Record<string, string | null>;
  languages_detected: string[];
  language_coverage: LanguageCoverage[];
  file_count: number;
  total_bytes: number;
  status: 'queued' | 'running' | 'completed' | 'partial_error' | 'failed';
  error_message: string | null;
  duration_ms: number;
  summary: {
    totalFindings?: number;
    critical?: number;
    high?: number;
    medium?: number;
    low?: number;
    informational?: number;
    exposedSecrets?: number;
    warnings?: string[];
    errors?: string[];
    skippedFiles?: Array<{ path: string; reason: string }>;
  };
  created_at: string;
  completed_at: string | null;
}

export interface ScanFileRecord {
  id: string;
  file_path: string;
  language: string;
  support_level: string;
  size_bytes: number;
  has_applied_fix: boolean;
  original_content: string;
  current_content: string;
  updated_at: string;
}

export interface ScanFinding {
  id: string;
  scan_id: string;
  engine: 'semgrep' | 'gitleaks' | 'static-config';
  rule_id: string;
  title: string;
  vulnerability_type: string;
  category: string;
  severity: Severity;
  confidence: string;
  cwe_id: string | null;
  owasp_category: string | null;
  language: string;
  file_path: string;
  start_line: number;
  end_line: number;
  masked_snippet: string;
  explanation: {
    whatItIs: string;
    whyVulnerable: string;
    howExploited: string;
    securityImpact: string;
    whyFixIsSafer: string;
  };
  remediation: {
    autoFixReliable: boolean;
    startLine: number;
    endLine: number;
    originalCode: string;
    correctedCode: string;
    patchedFullContent: string | null;
    explanationOfCorrection: string;
    bestPracticesApplied: string[];
    dependenciesRequired: string[];
    configurationInstructions: string[];
    assumptions: string[];
    manualGuidance: string | null;
  } | null;
  fix_status:
    | 'open'
    | 'fix_generated'
    | 'applied'
    | 'validated_passed'
    | 'still_present'
    | 'manual_review'
    | 'rolled_back';
  validation_result: {
    syntaxCheckStatus: 'passed' | 'failed' | 'not_available';
    syntaxDetails: string;
    rescanExecuted: boolean;
    originalFindingRemaining: boolean;
    newFindingsCount: number;
    newFindings: Array<{ rule_id: string; title: string; severity: string; start_line: number }>;
    overallStatus: 'security_rescan_passed' | 'finding_still_present' | 'manual_review_required';
  } | null;
}

export interface SystemHealth {
  backend: { online: boolean; timestamp: string };
  database: { connected: boolean; engine: string; error?: string };
  scannerService: { online: boolean; status: 'online' | 'degraded' | 'offline' };
  semgrep: {
    online: boolean;
    version: string | null;
    rulesets_accessible: boolean;
    test_scan_passed: boolean | null;
    error: string | null;
  };
  gitleaks: {
    online: boolean;
    version: string | null;
    test_scan_passed: boolean | null;
    error: string | null;
  };
  configuredRulesets: string[];
}
