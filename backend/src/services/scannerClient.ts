import { config } from '../config.js';

export interface ScannerFindingRaw {
  engine: 'semgrep' | 'gitleaks' | 'static-config';
  rule_id: string;
  title: string;
  vulnerability_type: string;
  category: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'informational';
  confidence: string;
  cwe_id: string | null;
  owasp_category: string | null;
  language: string;
  file_path: string;
  start_line: number;
  end_line: number;
  masked_snippet: string;
  raw_message: string;
}

export interface ScannerScanResponse {
  scan_id: string;
  status: 'completed' | 'partial_error' | 'failed';
  engines_requested: string[];
  engines_executed: string[];
  scanner_versions: Record<string, string | null>;
  engine_results: Record<string, any>;
  duration_ms: number;
  languages_detected: string[];
  language_coverage: Array<{
    language: string;
    category: string;
    semgrepSupport: string;
    notes: string;
    fileCount: number;
  }>;
  findings: ScannerFindingRaw[];
  warnings: string[];
  errors: string[];
}

export interface ScannerHealthResponse {
  status: 'online' | 'degraded' | 'offline';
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
  allowed_rulesets: string[];
  limits: Record<string, number>;
}

export async function checkScannerHealth(deep = false): Promise<ScannerHealthResponse> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), deep ? 45000 : 15000);
  try {
    const res = await fetch(`${config.scannerServiceUrl}/api/v1/health${deep ? '?deep=true' : ''}`, {
      method: 'GET',
      signal: controller.signal,
    });
    if (!res.ok) {
      throw new Error(`Scanner health check HTTP ${res.status}`);
    }
    return (await res.json()) as ScannerHealthResponse;
  } catch (err) {
    return {
      status: 'offline',
      semgrep: {
        online: false,
        version: null,
        rulesets_accessible: false,
        test_scan_passed: false,
        error: err instanceof Error ? err.message : 'Scanner service unreachable',
      },
      gitleaks: {
        online: false,
        version: null,
        test_scan_passed: false,
        error: err instanceof Error ? err.message : 'Scanner service unreachable',
      },
      allowed_rulesets: [],
      limits: {},
    };
  } finally {
    clearTimeout(timer);
  }
}

export async function invokeScannerService(payload: {
  scan_id: string;
  files: Array<{ path: string; content: string }>;
  engines: Array<'semgrep' | 'gitleaks'>;
  rulesets?: string[];
}): Promise<ScannerScanResponse> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), config.scannerTimeoutMs);
  try {
    const res = await fetch(`${config.scannerServiceUrl}/api/v1/scan`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Scanner-API-Key': config.scannerServiceApiKey,
      },
      body: JSON.stringify(payload),
      signal: controller.signal,
    });

    if (!res.ok) {
      const errBody = await res.text();
      throw new Error(`Scanner service returned ${res.status}: ${errBody}`);
    }
    return (await res.json()) as ScannerScanResponse;
  } finally {
    clearTimeout(timer);
  }
}
