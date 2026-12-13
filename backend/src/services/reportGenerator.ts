import PDFDocument from 'pdfkit';

export interface ReportScanData {
  id: string;
  project_name: string;
  source_type: string;
  engines_requested: string[];
  engines_executed: string[];
  scanner_versions: Record<string, string | null>;
  languages_detected: string[];
  language_coverage: Array<{
    language: string;
    category: string;
    semgrepSupport: string;
    notes: string;
    fileCount: number;
  }>;
  file_count: number;
  total_bytes: number;
  status: string;
  duration_ms: number;
  summary: Record<string, any>;
  created_at: string;
  completed_at: string | null;
}

export interface ReportFindingData {
  id: string;
  engine: string;
  rule_id: string;
  title: string;
  vulnerability_type: string;
  category: string;
  severity: string;
  confidence: string;
  cwe_id: string | null;
  owasp_category: string | null;
  language: string;
  file_path: string;
  start_line: number;
  end_line: number;
  masked_snippet: string;
  explanation: Record<string, string>;
  remediation: Record<string, any> | null;
  fix_status: string;
  validation_result: Record<string, any> | null;
}

export function buildJsonReport(
  scan: ReportScanData,
  findings: ReportFindingData[],
  files: Array<{ file_path: string; language: string; size_bytes: number; has_applied_fix: boolean }>
) {
  const bySeverity: Record<string, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    informational: 0,
  };
  const byCategory: Record<string, number> = {};

  for (const f of findings) {
    bySeverity[f.severity] = (bySeverity[f.severity] || 0) + 1;
    byCategory[f.category] = (byCategory[f.category] || 0) + 1;
  }

  return {
    platform: 'SecureCode AI',
    tagline: 'Detect Vulnerabilities. Understand Risks. Fix Code. Build Secure Software.',
    generatedAt: new Date().toISOString(),
    scan: {
      scanId: scan.id,
      projectName: scan.project_name,
      sourceType: scan.source_type,
      status: scan.status,
      scanDate: scan.created_at,
      completedAt: scan.completed_at,
      durationMs: scan.duration_ms,
      enginesRequested: scan.engines_requested,
      enginesExecuted: scan.engines_executed,
      scannerVersions: scan.scanner_versions,
      languagesDetected: scan.languages_detected,
      languageCoverage: scan.language_coverage,
      fileCount: scan.file_count,
    },
    filesAnalysed: files,
    vulnerabilitySummary: {
      totalFindings: findings.length,
      severityDistribution: bySeverity,
      categories: byCategory,
      exposedSecrets: findings.filter((f) => f.engine === 'gitleaks').length,
      fixedOrValidated: findings.filter(
        (f) => f.fix_status === 'validated_passed' || f.fix_status === 'applied'
      ).length,
    },
    findings: findings.map((f) => ({
      id: f.id,
      engine: f.engine,
      ruleId: f.rule_id,
      title: f.title,
      vulnerabilityType: f.vulnerability_type,
      category: f.category,
      severity: f.severity,
      confidence: f.confidence,
      cweId: f.cwe_id,
      owaspCategory: f.owasp_category,
      language: f.language,
      filePath: f.file_path,
      startLine: f.start_line,
      endLine: f.end_line,
      maskedEvidence: f.masked_snippet,
      explanation: f.explanation,
      recommendedFix: f.remediation
        ? {
            autoFixReliable: f.remediation.autoFixReliable,
            correctedCode: f.remediation.correctedCode,
            explanationOfCorrection: f.remediation.explanationOfCorrection,
            bestPracticesApplied: f.remediation.bestPracticesApplied,
            configurationInstructions: f.remediation.configurationInstructions,
            manualGuidance: f.remediation.manualGuidance,
          }
        : null,
      fixStatus: f.fix_status,
      fixValidation: f.validation_result,
    })),
    overallSecuritySummary:
      findings.length === 0
        ? 'No vulnerabilities or exposed secrets were detected by the executed scanning engines within the analysed files.'
        : `Detected ${findings.length} finding(s): ${bySeverity.critical} critical, ${bySeverity.high} high, ${bySeverity.medium} medium, ${bySeverity.low} low. Sensitive evidence has been masked.`,
  };
}

export function buildPdfReport(
  scan: ReportScanData,
  findings: ReportFindingData[],
  files: Array<{ file_path: string; language: string; size_bytes: number; has_applied_fix: boolean }>
): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const doc = new PDFDocument({ margin: 45, size: 'A4', bufferPages: true });
    const chunks: Buffer[] = [];
    doc.on('data', (chunk) => chunks.push(chunk));
    doc.on('end', () => resolve(Buffer.concat(chunks)));
    doc.on('error', reject);

    const jsonModel = buildJsonReport(scan, findings, files);

    // Branded dark header banner
    doc.rect(0, 0, doc.page.width, 98).fill('#0B1120');
    doc.fillColor('#60A5FA').fontSize(20).font('Helvetica-Bold').text('SecureCode AI', 45, 24);
    doc
      .fillColor('#CBD5E1')
      .fontSize(9.5)
      .font('Helvetica')
      .text('Detect Vulnerabilities. Understand Risks. Fix Code. Build Secure Software.', 45, 49);
    doc
      .fillColor('#94A3B8')
      .fontSize(9)
      .text(`Security Assessment Report  |  Generated ${new Date().toUTCString()}`, 45, 68);

    doc.moveDown(3.2);
    doc.fillColor('#0F172A').fontSize(14).font('Helvetica-Bold').text('1. Scan Metadata & Coverage');
    doc.moveDown(0.4);
    doc.fontSize(9.5).font('Helvetica').fillColor('#1E293B');
    const metaLines = [
      `Scan ID: ${scan.id}`,
      `Project: ${scan.project_name} (${scan.source_type})`,
      `Scan Date: ${new Date(scan.created_at).toUTCString()}`,
      `Status: ${scan.status.toUpperCase()}  |  Duration: ${scan.duration_ms} ms`,
      `Engines Executed: ${(scan.engines_executed || []).join(', ') || 'None'}`,
      `Scanner Versions: Semgrep ${scan.scanner_versions?.semgrep || 'N/A'} | Gitleaks ${scan.scanner_versions?.gitleaks || 'N/A'}`,
      `Languages Detected: ${(scan.languages_detected || []).join(', ') || 'Plaintext / Unsupported'}`,
      `Files Analysed: ${files.length}`,
    ];
    for (const line of metaLines) {
      doc.text(line);
    }

    // Vulnerability Summary
    doc.moveDown(0.8);
    doc.fillColor('#0F172A').fontSize(14).font('Helvetica-Bold').text('2. Vulnerability Summary');
    doc.moveDown(0.4);
    const sev = jsonModel.vulnerabilitySummary.severityDistribution;
    doc
      .fontSize(10)
      .font('Helvetica-Bold')
      .fillColor('#1E293B')
      .text(
        `Total: ${findings.length}   |   Critical: ${sev.critical}   |   High: ${sev.high}   |   Medium: ${sev.medium}   |   Low: ${sev.low}   |   Exposed Secrets: ${jsonModel.vulnerabilitySummary.exposedSecrets}`
      );
    doc.moveDown(0.3);
    doc.fontSize(9.5).font('Helvetica').fillColor('#334155').text(jsonModel.overallSecuritySummary);

    // Files analysed
    doc.moveDown(0.8);
    doc.fillColor('#0F172A').fontSize(13).font('Helvetica-Bold').text('3. Files Analysed');
    doc.moveDown(0.3);
    doc.fontSize(9).font('Helvetica').fillColor('#334155');
    for (const file of files.slice(0, 40)) {
      doc.text(
        `- ${file.file_path}  [${file.language}]  (${file.size_bytes} bytes)${file.has_applied_fix ? '  [FIX APPLIED]' : ''}`
      );
    }
    if (files.length > 40) {
      doc.text(`... and ${files.length - 40} additional files.`);
    }

    // Findings detail
    doc.moveDown(0.8);
    doc.fillColor('#0F172A').fontSize(14).font('Helvetica-Bold').text('4. Detailed Findings & Remediation');
    doc.moveDown(0.4);

    if (findings.length === 0) {
      doc.fontSize(10).font('Helvetica').fillColor('#047857').text('No vulnerabilities or secrets detected.');
    }

    findings.forEach((f, idx) => {
      if (doc.y > 680) doc.addPage();
      doc
        .fillColor('#0F172A')
        .fontSize(11)
        .font('Helvetica-Bold')
        .text(`${idx + 1}. [${f.severity.toUpperCase()}] ${f.title}`);
      doc
        .fontSize(8.8)
        .font('Helvetica')
        .fillColor('#475569')
        .text(
          `File: ${f.file_path}:${f.start_line}-${f.end_line}  |  Engine: ${f.engine}  |  Rule: ${f.rule_id}  |  ${f.cwe_id || 'CWE-N/A'}  |  Status: ${f.fix_status}`
        );
      if (f.owasp_category) {
        doc.text(`OWASP: ${f.owasp_category}`);
      }
      doc.moveDown(0.2);
      doc.fillColor('#1E293B').fontSize(8.5).font('Courier').text(`Masked Evidence:\n${f.masked_snippet || '(none)'}`);
      doc.moveDown(0.2);
      doc.font('Helvetica').fontSize(9).fillColor('#334155');
      if (f.explanation?.whatItIs) {
        doc.text(`Explanation: ${f.explanation.whatItIs} ${f.explanation.whyFixIsSafer || ''}`);
      }
      if (f.remediation?.explanationOfCorrection) {
        doc.text(`Recommended Fix: ${f.remediation.explanationOfCorrection}`);
      }
      if (f.validation_result?.overallStatus) {
        doc.text(
          `Fix Validation: ${f.validation_result.overallStatus} (Syntax: ${f.validation_result.syntaxCheckStatus}, Re-scan: ${f.validation_result.rescanExecuted ? 'Executed' : 'Not Executed'})`
        );
      }
      doc.moveDown(0.6);
    });

    doc.end();
  });
}
