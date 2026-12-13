import { Router, type Response } from 'express';
import { db } from '../database/db.js';
import { requireAuth, type AuthenticatedRequest } from '../security/auth.js';
import { checkScannerHealth } from '../services/scannerClient.js';

const router = Router();

router.get('/health', requireAuth, async (req: AuthenticatedRequest, res: Response) => {
  const deep = req.query.deep === 'true';
  const dbHealth = await db.healthCheck();
  const scanner = await checkScannerHealth(deep);

  // Record health snapshot in database
  await db.query(
    `INSERT INTO scanner_health (service_name, overall_status, semgrep_status, gitleaks_status, details)
     VALUES ('scanner-service', $1, $2::jsonb, $3::jsonb, $4::jsonb)`,
    [
      scanner.status,
      JSON.stringify(scanner.semgrep),
      JSON.stringify(scanner.gitleaks),
      JSON.stringify({ deep, database: dbHealth }),
    ]
  ).catch(() => undefined);

  const settingsRes = await db.query<{ semgrep_rulesets: string[] }>(
    `SELECT semgrep_rulesets FROM scanner_settings WHERE id = 1`
  );

  res.json({
    backend: { online: true, timestamp: new Date().toISOString() },
    database: dbHealth,
    scannerService: {
      online: scanner.status !== 'offline',
      status: scanner.status,
    },
    semgrep: scanner.semgrep,
    gitleaks: scanner.gitleaks,
    configuredRulesets: settingsRes.rows[0]?.semgrep_rulesets || ['p/default', 'p/owasp-top-ten'],
  });
});

router.get('/dashboard/stats', requireAuth, async (req: AuthenticatedRequest, res: Response) => {
  const userId = req.user!.id;

  const scansCountRes = await db.query<{ total: string }>(
    `SELECT COUNT(*)::text AS total FROM security_scans WHERE user_id = $1`,
    [userId]
  );

  const findingsRes = await db.query<{
    severity: string;
    language: string;
    category: string;
    engine: string;
    fix_status: string;
  }>(
    `SELECT severity, language, category, engine, fix_status
     FROM scan_findings WHERE user_id = $1`,
    [userId]
  );

  const bySeverity = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    informational: 0,
  };
  const langMap = new Map<string, number>();
  const catMap = new Map<string, number>();
  let exposedSecrets = 0;
  let fixedVulnerabilities = 0;

  for (const row of findingsRes.rows) {
    if (row.severity in bySeverity) {
      bySeverity[row.severity as keyof typeof bySeverity] += 1;
    }
    langMap.set(row.language, (langMap.get(row.language) || 0) + 1);
    catMap.set(row.category, (catMap.get(row.category) || 0) + 1);
    if (row.engine === 'gitleaks') exposedSecrets += 1;
    if (row.fix_status === 'validated_passed' || row.fix_status === 'applied') {
      fixedVulnerabilities += 1;
    }
  }

  const recentScansRes = await db.query(
    `SELECT id, project_name, source_type, engines_executed, languages_detected, file_count, status, summary, duration_ms, created_at
     FROM security_scans WHERE user_id = $1 ORDER BY created_at DESC LIMIT 6`,
    [userId]
  );

  const timelineRes = await db.query<{ day: string; scans: string; findings: string }>(
    `SELECT TO_CHAR(DATE_TRUNC('day', s.created_at), 'YYYY-MM-DD') AS day,
            COUNT(DISTINCT s.id)::text AS scans,
            COUNT(f.id)::text AS findings
     FROM security_scans s
     LEFT JOIN scan_findings f ON f.scan_id = s.id
     WHERE s.user_id = $1
     GROUP BY DATE_TRUNC('day', s.created_at)
     ORDER BY DATE_TRUNC('day', s.created_at) ASC
     LIMIT 30`,
    [userId]
  );

  const reportsCountRes = await db.query<{ total: string }>(
    `SELECT COUNT(*)::text AS total FROM scan_reports WHERE user_id = $1`,
    [userId]
  );

  res.json({
    totals: {
      totalScans: Number(scansCountRes.rows[0]?.total || 0),
      totalVulnerabilities: findingsRes.rows.length,
      critical: bySeverity.critical,
      high: bySeverity.high,
      medium: bySeverity.medium,
      low: bySeverity.low,
      informational: bySeverity.informational,
      exposedSecrets,
      fixedVulnerabilities,
      reportsGenerated: Number(reportsCountRes.rows[0]?.total || 0),
    },
    charts: {
      bySeverity: [
        { name: 'Critical', value: bySeverity.critical, color: '#EF4444' },
        { name: 'High', value: bySeverity.high, color: '#F97316' },
        { name: 'Medium', value: bySeverity.medium, color: '#EAB308' },
        { name: 'Low', value: bySeverity.low, color: '#3B82F6' },
        { name: 'Info', value: bySeverity.informational, color: '#64748B' },
      ],
      byLanguage: Array.from(langMap.entries())
        .map(([name, count]) => ({ name, count }))
        .sort((a, b) => b.count - a.count)
        .slice(0, 10),
      byCategory: Array.from(catMap.entries())
        .map(([name, count]) => ({ name, count }))
        .sort((a, b) => b.count - a.count)
        .slice(0, 8),
      activityOverTime: timelineRes.rows.map((r) => ({
        date: r.day,
        scans: Number(r.scans),
        findings: Number(r.findings),
      })),
    },
    recentScans: recentScansRes.rows,
  });
});

export default router;
