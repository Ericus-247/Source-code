import { Router, type Response } from 'express';
import { z } from 'zod';
import { db } from '../database/db.js';
import { requireAdmin, requireAuth, type AuthenticatedRequest } from '../security/auth.js';
import { checkScannerHealth } from '../services/scannerClient.js';

const router = Router();
router.use(requireAuth, requireAdmin);

const ALLOWED_TRUSTED_RULESETS = ['local/securecode-baseline', 'p/default', 'p/owasp-top-ten', 'auto'] as const;

router.get('/overview', async (_req: AuthenticatedRequest, res: Response) => {
  const [health, dbHealth, settingsRes, logsRes, usersRes, scanMetricsRes] = await Promise.all([
    checkScannerHealth(true),
    db.healthCheck(),
    db.query(`SELECT * FROM scanner_settings WHERE id = 1`),
    db.query(`SELECT * FROM operational_logs ORDER BY created_at DESC LIMIT 30`),
    db.query(
      `SELECT id, full_name, email, role, is_active, email_verified, last_login_at, created_at
       FROM profiles ORDER BY created_at DESC`
    ),
    db.query<{ total_scans: string; failed_scans: string; total_findings: string }>(
      `SELECT (SELECT COUNT(*) FROM security_scans)::text AS total_scans,
              (SELECT COUNT(*) FROM security_scans WHERE status = 'failed')::text AS failed_scans,
              (SELECT COUNT(*) FROM scan_findings)::text AS total_findings`
    ),
  ]);

  res.json({
    scannerHealth: health,
    databaseHealth: dbHealth,
    settings: settingsRes.rows[0],
    allowedRulesets: ALLOWED_TRUSTED_RULESETS,
    operationalLogs: logsRes.rows,
    users: usersRes.rows,
    platformMetrics: {
      totalScans: Number(scanMetricsRes.rows[0]?.total_scans || 0),
      failedScans: Number(scanMetricsRes.rows[0]?.failed_scans || 0),
      totalFindings: Number(scanMetricsRes.rows[0]?.total_findings || 0),
    },
  });
});

router.put('/settings', async (req: AuthenticatedRequest, res: Response) => {
  const schema = z.object({
    semgrep_rulesets: z.array(z.enum(ALLOWED_TRUSTED_RULESETS)).min(1),
    semgrep_timeout_sec: z.number().int().min(5).max(60),
    gitleaks_timeout_sec: z.number().int().min(5).max(60),
    retention_days: z.number().int().min(1).max(365),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid scanner configuration.' });
    return;
  }

  const updated = await db.query(
    `UPDATE scanner_settings
     SET semgrep_rulesets = $1::jsonb,
         semgrep_timeout_sec = $2,
         gitleaks_timeout_sec = $3,
         retention_days = $4,
         updated_by = $5,
         updated_at = NOW()
     WHERE id = 1
     RETURNING *`,
    [
      JSON.stringify(parsed.data.semgrep_rulesets),
      parsed.data.semgrep_timeout_sec,
      parsed.data.gitleaks_timeout_sec,
      parsed.data.retention_days,
      req.user!.id,
    ]
  );

  res.json({ settings: updated.rows[0], message: 'Trusted scanner rulesets and limits updated.' });
});

router.patch('/users/:userId', async (req: AuthenticatedRequest, res: Response) => {
  const userId = String(req.params.userId);
  if (userId === req.user!.id) {
    res.status(400).json({ error: 'Administrators cannot deactivate or demote their own active session.' });
    return;
  }

  const schema = z.object({
    is_active: z.boolean().optional(),
    role: z.enum(['user', 'admin']).optional(),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid user update fields.' });
    return;
  }

  const existing = await db.query<{ is_active: boolean; role: string }>(
    `SELECT is_active, role FROM profiles WHERE id = $1 LIMIT 1`,
    [userId]
  );
  if (existing.rows.length === 0) {
    res.status(404).json({ error: 'User not found.' });
    return;
  }

  const nextActive = parsed.data.is_active ?? existing.rows[0].is_active;
  const nextRole = parsed.data.role ?? existing.rows[0].role;

  const updated = await db.query(
    `UPDATE profiles SET is_active = $1, role = $2, updated_at = NOW() WHERE id = $3
     RETURNING id, full_name, email, role, is_active`,
    [nextActive, nextRole, userId]
  );
  res.json({ user: updated.rows[0] });
});

export default router;
