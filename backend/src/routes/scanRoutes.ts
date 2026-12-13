import crypto from 'node:crypto';
import AdmZip from 'adm-zip';
import { Router, type Response } from 'express';
import multer from 'multer';
import { config } from '../config.js';
import { db } from '../database/db.js';
import { requireAuth, type AuthenticatedRequest } from '../security/auth.js';
import { UploadValidationError, validateUploadedFiles } from '../security/uploadValidator.js';
import { validateAppliedFix } from '../services/fixValidationService.js';
import { buildExplanation, generateRemediation } from '../services/remediationEngine.js';
import { buildJsonReport, buildPdfReport } from '../services/reportGenerator.js';
import { invokeScannerService } from '../services/scannerClient.js';

const router = Router();
router.use(requireAuth);

const upload = multer({
  storage: multer.memoryStorage(),
  limits: {
    fileSize: config.maxTotalUploadBytes,
    files: 100,
  },
});

function parseRequestedEngines(raw: unknown): Array<'semgrep' | 'gitleaks'> {
  if (Array.isArray(raw)) {
    const valid = raw.filter((e): e is 'semgrep' | 'gitleaks' => e === 'semgrep' || e === 'gitleaks');
    return valid.length ? valid : ['semgrep', 'gitleaks'];
  }
  if (typeof raw === 'string' && raw.trim()) {
    try {
      const parsed = JSON.parse(raw);
      if (Array.isArray(parsed)) return parseRequestedEngines(parsed);
    } catch {
      const split = raw.split(',').map((s) => s.trim());
      return parseRequestedEngines(split);
    }
  }
  return ['semgrep', 'gitleaks'];
}

router.post('/', upload.array('files', 100), async (req: AuthenticatedRequest, res: Response) => {
  const userId = req.user!.id;
  let scanId: string | null = null;

  try {
    const uploaded = (req.files as Express.Multer.File[]) || [];
    const { sourceType, projectName, validatedFiles, skippedFiles } = validateUploadedFiles(uploaded);
    const requestedEngines = parseRequestedEngines(req.body?.engines);
    const customProjectName =
      typeof req.body?.projectName === 'string' && req.body.projectName.trim()
        ? req.body.projectName.trim().slice(0, 120)
        : projectName;

    const totalBytes = validatedFiles.reduce((acc, f) => acc + f.sizeBytes, 0);

    // Load admin-configured trusted Semgrep rulesets
    const settingsRes = await db.query<{ semgrep_rulesets: string[] }>(
      `SELECT semgrep_rulesets FROM scanner_settings WHERE id = 1`
    );
    const rulesets = settingsRes.rows[0]?.semgrep_rulesets || ['p/default', 'p/owasp-top-ten'];

    const scanInsert = await db.query<{ id: string }>(
      `INSERT INTO security_scans (
         user_id, project_name, source_type, engines_requested, file_count, total_bytes, status
       ) VALUES ($1, $2, $3, $4::jsonb, $5, $6, 'running')
       RETURNING id`,
      [userId, customProjectName, sourceType, JSON.stringify(requestedEngines), validatedFiles.length, totalBytes]
    );
    scanId = scanInsert.rows[0].id;

    // Persist file snapshots (original_content preserved separately from current_content)
    for (const vf of validatedFiles) {
      await db.query(
        `INSERT INTO scan_files (
           scan_id, user_id, file_path, language, support_level, size_bytes, sha256_original, original_content, current_content
         ) VALUES ($1, $2, $3, 'Detecting', 'full', $4, $5, $6, $6)`,
        [scanId, userId, vf.path, vf.sizeBytes, vf.sha256, vf.content]
      );
    }

    const scannerResponse = await invokeScannerService({
      scan_id: scanId,
      files: validatedFiles.map((f) => ({ path: f.path, content: f.content })),
      engines: requestedEngines,
      rulesets,
    });

    if (scannerResponse.status === 'failed') {
      const errMsg = scannerResponse.errors.join('; ') || 'All requested scanning engines failed.';
      await db.query(
        `UPDATE security_scans
         SET status = 'failed', error_message = $1, duration_ms = $2, scanner_versions = $3::jsonb,
             languages_detected = $4::jsonb, language_coverage = $5::jsonb, completed_at = NOW()
         WHERE id = $6`,
        [
          errMsg,
          scannerResponse.duration_ms,
          JSON.stringify(scannerResponse.scanner_versions),
          JSON.stringify(scannerResponse.languages_detected),
          JSON.stringify(scannerResponse.language_coverage),
          scanId,
        ]
      );
      await db.query(
        `INSERT INTO operational_logs (level, component, message, metadata) VALUES ('error', 'scanner-service', $1, $2::jsonb)`,
        [errMsg, JSON.stringify({ scanId, userId })]
      );
      res.status(502).json({ error: errMsg, scanId });
      return;
    }

    const fileContentMap = new Map(validatedFiles.map((f) => [f.path, f.content]));
    const langByCoverage = new Map<string, string>();
    for (const f of scannerResponse.findings) {
      langByCoverage.set(f.file_path, f.language);
    }
    const supportMap = new Map(
      scannerResponse.language_coverage.map((c) => [c.language, c.semgrepSupport])
    );

    // Update detected language on scan_files using finding hints or scanner language summary
    for (const vf of validatedFiles) {
      const detectedLang = langByCoverage.get(vf.path) || scannerResponse.languages_detected[0] || 'Plaintext';
      const supportLevel = supportMap.get(detectedLang) || 'partial';
      await db.query(
        `UPDATE scan_files SET language = $1, support_level = $2 WHERE scan_id = $3 AND file_path = $4`,
        [detectedLang, supportLevel, scanId, vf.path]
      );
    }

    // Store normalized masked findings with explanations and remediation proposals
    const severityCounts = { critical: 0, high: 0, medium: 0, low: 0, informational: 0 };
    for (const rawFinding of scannerResponse.findings) {
      severityCounts[rawFinding.severity] = (severityCounts[rawFinding.severity] || 0) + 1;
      const fullContent = fileContentMap.get(rawFinding.file_path) || '';
      const explanation = buildExplanation(rawFinding);
      const remediation = generateRemediation(rawFinding, fullContent);
      const fingerprint = crypto
        .createHash('sha256')
        .update(`${rawFinding.engine}:${rawFinding.rule_id}:${rawFinding.file_path}:${rawFinding.start_line}`)
        .digest('hex');

      await db.query(
        `INSERT INTO scan_findings (
           scan_id, user_id, fingerprint, engine, rule_id, title, vulnerability_type, category,
           severity, confidence, cwe_id, owasp_category, language, file_path, start_line, end_line,
           masked_snippet, explanation, remediation, fix_status
         ) VALUES (
           $1, $2, $3, $4, $5, $6, $7, $8,
           $9, $10, $11, $12, $13, $14, $15, $16,
           $17, $18::jsonb, $19::jsonb, $20
         )`,
        [
          scanId,
          userId,
          fingerprint,
          rawFinding.engine,
          rawFinding.rule_id,
          rawFinding.title,
          rawFinding.vulnerability_type,
          rawFinding.category,
          rawFinding.severity,
          rawFinding.confidence,
          rawFinding.cwe_id,
          rawFinding.owasp_category,
          rawFinding.language,
          rawFinding.file_path,
          rawFinding.start_line,
          rawFinding.end_line,
          rawFinding.masked_snippet,
          JSON.stringify(explanation),
          JSON.stringify(remediation),
          remediation.autoFixReliable ? 'fix_generated' : 'manual_review',
        ]
      );

      // Update file language accurately if detected by scanner finding
      await db.query(
        `UPDATE scan_files SET language = $1, support_level = $2 WHERE scan_id = $3 AND file_path = $4`,
        [rawFinding.language, supportMap.get(rawFinding.language) || 'full', scanId, rawFinding.file_path]
      );
    }

    const summary = {
      totalFindings: scannerResponse.findings.length,
      ...severityCounts,
      exposedSecrets: scannerResponse.findings.filter((f) => f.engine === 'gitleaks').length,
      skippedFiles,
      warnings: scannerResponse.warnings,
      errors: scannerResponse.errors,
    };

    await db.query(
      `UPDATE security_scans
       SET status = $1, engines_executed = $2::jsonb, scanner_versions = $3::jsonb,
           languages_detected = $4::jsonb, language_coverage = $5::jsonb,
           duration_ms = $6, summary = $7::jsonb,
           error_message = $8, completed_at = NOW()
       WHERE id = $9`,
      [
        scannerResponse.status,
        JSON.stringify(scannerResponse.engines_executed),
        JSON.stringify(scannerResponse.scanner_versions),
        JSON.stringify(scannerResponse.languages_detected),
        JSON.stringify(scannerResponse.language_coverage),
        scannerResponse.duration_ms,
        JSON.stringify(summary),
        scannerResponse.errors.length ? scannerResponse.errors.join('; ') : null,
        scanId,
      ]
    );

    if (scannerResponse.errors.length > 0) {
      await db.query(
        `INSERT INTO operational_logs (level, component, message, metadata) VALUES ('warn', 'scanner-service', $1, $2::jsonb)`,
        [scannerResponse.errors.join('; '), JSON.stringify({ scanId, userId })]
      );
    }

    res.status(201).json({
      scanId,
      status: scannerResponse.status,
      summary,
      languagesDetected: scannerResponse.languages_detected,
      languageCoverage: scannerResponse.language_coverage,
      scannerVersions: scannerResponse.scanner_versions,
      durationMs: scannerResponse.duration_ms,
    });
  } catch (err) {
    if (scanId) {
      await db.query(
        `UPDATE security_scans SET status = 'failed', error_message = $1, completed_at = NOW() WHERE id = $2`,
        [err instanceof Error ? err.message : 'Scan execution error', scanId]
      ).catch(() => undefined);
      await db.query(
        `INSERT INTO operational_logs (level, component, message, metadata) VALUES ('error', 'backend-scan', $1, $2::jsonb)`,
        [err instanceof Error ? err.message : 'Scan error', JSON.stringify({ scanId, userId })]
      ).catch(() => undefined);
    }

    if (err instanceof UploadValidationError) {
      res.status(err.statusCode).json({ error: err.message });
      return;
    }
    res.status(500).json({ error: err instanceof Error ? err.message : 'Failed to execute security scan.' });
  }
});

router.get('/', async (req: AuthenticatedRequest, res: Response) => {
  const userId = req.user!.id;
  const page = Math.max(1, Number(req.query.page || 1));
  const limit = Math.min(50, Math.max(1, Number(req.query.limit || 10)));
  const offset = (page - 1) * limit;
  const search = typeof req.query.q === 'string' ? req.query.q.trim() : '';

  const whereClause = search
    ? `WHERE user_id = $1 AND (project_name ILIKE $2 OR id::text ILIKE $2)`
    : `WHERE user_id = $1`;
  const countParams = search ? [userId, `%${search}%`] : [userId];
  const listParams = search ? [userId, `%${search}%`, limit, offset] : [userId, limit, offset];

  const countRes = await db.query<{ count: string }>(
    `SELECT COUNT(*)::text AS count FROM security_scans ${whereClause}`,
    countParams
  );
  const total = Number(countRes.rows[0]?.count || 0);

  const listSql = search
    ? `SELECT id, project_name, source_type, engines_requested, engines_executed, scanner_versions,
              languages_detected, file_count, total_bytes, status, duration_ms, summary, created_at, completed_at
       FROM security_scans
       ${whereClause}
       ORDER BY created_at DESC
       LIMIT $3 OFFSET $4`
    : `SELECT id, project_name, source_type, engines_requested, engines_executed, scanner_versions,
              languages_detected, file_count, total_bytes, status, duration_ms, summary, created_at, completed_at
       FROM security_scans
       ${whereClause}
       ORDER BY created_at DESC
       LIMIT $2 OFFSET $3`;

  const rowsRes = await db.query(listSql, listParams);
  res.json({
    scans: rowsRes.rows,
    pagination: {
      page,
      limit,
      total,
      totalPages: Math.max(1, Math.ceil(total / limit)),
    },
  });
});

router.get('/:id', async (req: AuthenticatedRequest, res: Response) => {
  const userId = req.user!.id;
  const scanId = String(req.params.id);

  const scanRes = await db.query(
    `SELECT * FROM security_scans WHERE id = $1 AND user_id = $2 LIMIT 1`,
    [scanId, userId]
  );
  if (scanRes.rows.length === 0) {
    res.status(404).json({ error: 'Scan record not found.' });
    return;
  }

  const findingsRes = await db.query(
    `SELECT * FROM scan_findings WHERE scan_id = $1 AND user_id = $2
     ORDER BY CASE severity
       WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END,
       file_path ASC, start_line ASC`,
    [scanId, userId]
  );

  const filesRes = await db.query(
    `SELECT id, file_path, language, support_level, size_bytes, has_applied_fix, original_content, current_content, updated_at
     FROM scan_files WHERE scan_id = $1 AND user_id = $2 ORDER BY file_path ASC`,
    [scanId, userId]
  );

  res.json({
    scan: scanRes.rows[0],
    findings: findingsRes.rows,
    files: filesRes.rows,
  });
});

router.post('/:id/findings/:findingId/apply-fix', async (req: AuthenticatedRequest, res: Response) => {
  const userId = req.user!.id;
  const scanId = String(req.params.id);
  const findingId = String(req.params.findingId);
  const { approved, customCode } = req.body || {};

  if (approved !== true) {
    res.status(400).json({ error: 'Explicit user approval (`approved: true`) is required before modifying source code.' });
    return;
  }

  const findingRes = await db.query(
    `SELECT * FROM scan_findings WHERE id = $1 AND scan_id = $2 AND user_id = $3 LIMIT 1`,
    [findingId, scanId, userId]
  );
  if (findingRes.rows.length === 0) {
    res.status(404).json({ error: 'Finding not found.' });
    return;
  }
  const finding = findingRes.rows[0];

  const fileRes = await db.query(
    `SELECT * FROM scan_files WHERE scan_id = $1 AND user_id = $2 AND file_path = $3 LIMIT 1`,
    [scanId, userId, finding.file_path]
  );
  if (fileRes.rows.length === 0) {
    res.status(404).json({ error: 'Associated source file not found.' });
    return;
  }
  const fileRow = fileRes.rows[0];

  let nextContent: string | null = null;
  if (typeof customCode === 'string' && customCode.trim()) {
    nextContent = customCode;
  } else if (finding.remediation?.patchedFullContent) {
    nextContent = finding.remediation.patchedFullContent;
  }

  if (!nextContent) {
    res.status(400).json({
      error: 'No automated patch is available for this finding. Review the manual remediation guidance or supply an approved fix.',
    });
    return;
  }

  // Apply approved change to current_content while preserving original_content for rollback
  await db.query(
    `UPDATE scan_files SET current_content = $1, has_applied_fix = TRUE, updated_at = NOW() WHERE id = $2`,
    [nextContent, fileRow.id]
  );

  const prevFileFindingsRes = await db.query<{ rule_id: string }>(
    `SELECT rule_id FROM scan_findings WHERE scan_id = $1 AND file_path = $2`,
    [scanId, finding.file_path]
  );
  const previousRuleIdsOnFile = prevFileFindingsRes.rows.map((r) => r.rule_id);

  const settingsRes = await db.query<{ semgrep_rulesets: string[] }>(
    `SELECT semgrep_rulesets FROM scanner_settings WHERE id = 1`
  );
  const rulesets = settingsRes.rows[0]?.semgrep_rulesets || ['p/default', 'p/owasp-top-ten'];

  const validation = await validateAppliedFix({
    scanId,
    filePath: finding.file_path,
    updatedContent: nextContent,
    language: finding.language,
    targetRuleId: finding.rule_id,
    targetVulnType: finding.vulnerability_type,
    previousRuleIdsOnFile,
    rulesets,
  });

  const nextStatus =
    validation.overallStatus === 'security_rescan_passed'
      ? 'validated_passed'
      : validation.overallStatus === 'finding_still_present'
      ? 'still_present'
      : 'manual_review';

  const updatedFindingRes = await db.query(
    `UPDATE scan_findings
     SET fix_status = $1, validation_result = $2::jsonb, updated_at = NOW()
     WHERE id = $3
     RETURNING *`,
    [nextStatus, JSON.stringify(validation), findingId]
  );

  res.json({
    finding: updatedFindingRes.rows[0],
    file: {
      id: fileRow.id,
      file_path: fileRow.file_path,
      original_content: fileRow.original_content,
      current_content: nextContent,
      has_applied_fix: true,
    },
    validation,
  });
});

router.post('/:id/findings/:findingId/rollback', async (req: AuthenticatedRequest, res: Response) => {
  const userId = req.user!.id;
  const scanId = String(req.params.id);
  const findingId = String(req.params.findingId);

  const findingRes = await db.query(
    `SELECT * FROM scan_findings WHERE id = $1 AND scan_id = $2 AND user_id = $3 LIMIT 1`,
    [findingId, scanId, userId]
  );
  if (findingRes.rows.length === 0) {
    res.status(404).json({ error: 'Finding not found.' });
    return;
  }
  const finding = findingRes.rows[0];

  const fileRes = await db.query(
    `UPDATE scan_files
     SET current_content = original_content, has_applied_fix = FALSE, updated_at = NOW()
     WHERE scan_id = $1 AND user_id = $2 AND file_path = $3
     RETURNING id, file_path, original_content, current_content, has_applied_fix`,
    [scanId, userId, finding.file_path]
  );

  const updatedFinding = await db.query(
    `UPDATE scan_findings
     SET fix_status = 'rolled_back', validation_result = NULL, updated_at = NOW()
     WHERE id = $1
     RETURNING *`,
    [findingId]
  );

  res.json({
    finding: updatedFinding.rows[0],
    file: fileRes.rows[0],
    message: 'Original source code restored successfully.',
  });
});

router.get('/:id/files/:fileId/download', async (req: AuthenticatedRequest, res: Response) => {
  const userId = req.user!.id;
  const scanId = String(req.params.id);
  const fileId = String(req.params.fileId);

  const fileRes = await db.query<{ file_path: string; current_content: string }>(
    `SELECT file_path, current_content FROM scan_files WHERE id = $1 AND scan_id = $2 AND user_id = $3 LIMIT 1`,
    [fileId, scanId, userId]
  );
  if (fileRes.rows.length === 0) {
    res.status(404).json({ error: 'File not found.' });
    return;
  }

  const file = fileRes.rows[0];
  const fileName = file.file_path.split('/').pop() || 'fixed-file.txt';
  res.setHeader('Content-Type', 'text/plain; charset=utf-8');
  res.setHeader('Content-Disposition', `attachment; filename="${fileName.replace(/"/g, '')}"`);
  res.send(file.current_content);
});

router.get('/:id/download-project', async (req: AuthenticatedRequest, res: Response) => {
  const userId = req.user!.id;
  const scanId = String(req.params.id);

  const scanRes = await db.query<{ project_name: string }>(
    `SELECT project_name FROM security_scans WHERE id = $1 AND user_id = $2 LIMIT 1`,
    [scanId, userId]
  );
  if (scanRes.rows.length === 0) {
    res.status(404).json({ error: 'Scan not found.' });
    return;
  }

  const filesRes = await db.query<{ file_path: string; current_content: string }>(
    `SELECT file_path, current_content FROM scan_files WHERE scan_id = $1 AND user_id = $2`,
    [scanId, userId]
  );

  const zip = new AdmZip();
  for (const f of filesRes.rows) {
    zip.addFile(f.file_path, Buffer.from(f.current_content, 'utf-8'));
  }

  const zipBuf = zip.toBuffer();
  const safeName = scanRes.rows[0].project_name.replace(/[^a-zA-Z0-9._-]/g, '_');
  res.setHeader('Content-Type', 'application/zip');
  res.setHeader('Content-Disposition', `attachment; filename="${safeName}-remediated.zip"`);
  res.send(zipBuf);
});

router.get('/:id/report/json', async (req: AuthenticatedRequest, res: Response) => {
  const userId = req.user!.id;
  const scanId = String(req.params.id);

  const scanRes = await db.query<any>(
    `SELECT * FROM security_scans WHERE id = $1 AND user_id = $2 LIMIT 1`,
    [scanId, userId]
  );
  if (scanRes.rows.length === 0) {
    res.status(404).json({ error: 'Scan not found.' });
    return;
  }

  const findingsRes = await db.query<any>(
    `SELECT * FROM scan_findings WHERE scan_id = $1 AND user_id = $2 ORDER BY file_path ASC, start_line ASC`,
    [scanId, userId]
  );
  const filesRes = await db.query<any>(
    `SELECT file_path, language, size_bytes, has_applied_fix FROM scan_files WHERE scan_id = $1 AND user_id = $2 ORDER BY file_path ASC`,
    [scanId, userId]
  );

  const fileName = `securecode-report-${scanId.slice(0, 8)}.json`;
  await db.query(
    `INSERT INTO scan_reports (scan_id, user_id, format, file_name) VALUES ($1, $2, 'json', $3)`,
    [scanId, userId, fileName]
  );

  const report = buildJsonReport(scanRes.rows[0], findingsRes.rows, filesRes.rows);
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Content-Disposition', `attachment; filename="${fileName}"`);
  res.send(JSON.stringify(report, null, 2));
});

router.get('/:id/report/pdf', async (req: AuthenticatedRequest, res: Response) => {
  const userId = req.user!.id;
  const scanId = String(req.params.id);

  const scanRes = await db.query<any>(
    `SELECT * FROM security_scans WHERE id = $1 AND user_id = $2 LIMIT 1`,
    [scanId, userId]
  );
  if (scanRes.rows.length === 0) {
    res.status(404).json({ error: 'Scan not found.' });
    return;
  }

  const findingsRes = await db.query<any>(
    `SELECT * FROM scan_findings WHERE scan_id = $1 AND user_id = $2 ORDER BY file_path ASC, start_line ASC`,
    [scanId, userId]
  );
  const filesRes = await db.query<any>(
    `SELECT file_path, language, size_bytes, has_applied_fix FROM scan_files WHERE scan_id = $1 AND user_id = $2 ORDER BY file_path ASC`,
    [scanId, userId]
  );

  const fileName = `securecode-report-${scanId.slice(0, 8)}.pdf`;
  await db.query(
    `INSERT INTO scan_reports (scan_id, user_id, format, file_name) VALUES ($1, $2, 'pdf', $3)`,
    [scanId, userId, fileName]
  );

  const pdfBuffer = await buildPdfReport(scanRes.rows[0], findingsRes.rows, filesRes.rows);
  res.setHeader('Content-Type', 'application/pdf');
  res.setHeader('Content-Disposition', `attachment; filename="${fileName}"`);
  res.send(pdfBuffer);
});

router.delete('/:id', async (req: AuthenticatedRequest, res: Response) => {
  const userId = req.user!.id;
  const scanId = String(req.params.id);

  const deleted = await db.query<{ id: string }>(
    `DELETE FROM security_scans WHERE id = $1 AND user_id = $2 RETURNING id`,
    [scanId, userId]
  );
  if (deleted.rows.length === 0) {
    res.status(404).json({ error: 'Scan not found.' });
    return;
  }
  res.json({ message: 'Scan deleted successfully.' });
});

export default router;
