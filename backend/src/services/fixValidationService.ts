import { execFile } from 'node:child_process';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import { config } from '../config.js';
import { invokeScannerService } from './scannerClient.js';

const execFileAsync = promisify(execFile);

export interface FixValidationOutcome {
  syntaxCheckStatus: 'passed' | 'failed' | 'not_available';
  syntaxDetails: string;
  rescanExecuted: boolean;
  originalFindingRemaining: boolean;
  newFindingsCount: number;
  newFindings: Array<{ rule_id: string; title: string; severity: string; start_line: number }>;
  overallStatus: 'security_rescan_passed' | 'finding_still_present' | 'manual_review_required';
}

async function runSyntaxCheck(filePath: string, content: string, language: string): Promise<{
  status: 'passed' | 'failed' | 'not_available';
  details: string;
}> {
  if (language === 'JSON') {
    try {
      JSON.parse(content);
      return { status: 'passed', details: 'Valid JSON syntax verified.' };
    } catch (err) {
      return {
        status: 'failed',
        details: err instanceof Error ? err.message : 'Invalid JSON syntax.',
      };
    }
  }

  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'sc-syntax-'));
  try {
    const tmpFile = path.join(tmpDir, path.basename(filePath));
    await fs.writeFile(tmpFile, content, 'utf-8');

    if (language === 'Python') {
      const pyVenv = path.join(config.repoRoot, 'scanner-service', '.venv', 'Scripts', 'python.exe');
      const pythonCmd = await fs.access(pyVenv).then(() => pyVenv).catch(() => 'python');
      try {
        await execFileAsync(pythonCmd, ['-m', 'py_compile', tmpFile], { timeout: 8000 });
        return { status: 'passed', details: 'Python AST/bytecode compilation (py_compile) passed.' };
      } catch (err: any) {
        return { status: 'failed', details: (err?.stderr || err?.message || 'Python syntax error').toString().trim() };
      }
    }

    if (language === 'JavaScript') {
      try {
        await execFileAsync(process.execPath, ['--check', tmpFile], { timeout: 8000 });
        return { status: 'passed', details: 'Node.js syntax parser (`node --check`) passed.' };
      } catch (err: any) {
        return { status: 'failed', details: (err?.stderr || err?.message || 'JavaScript syntax error').toString().trim() };
      }
    }

    return {
      status: 'not_available',
      details: `No local standalone compiler/syntax checker configured for ${language}; relying on Semgrep/Gitleaks re-scan.`,
    };
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true }).catch(() => undefined);
  }
}

export async function validateAppliedFix(params: {
  scanId: string;
  filePath: string;
  updatedContent: string;
  language: string;
  targetRuleId: string;
  targetVulnType: string;
  previousRuleIdsOnFile: string[];
  rulesets?: string[];
}): Promise<FixValidationOutcome> {
  const syntax = await runSyntaxCheck(params.filePath, params.updatedContent, params.language);

  if (syntax.status === 'failed') {
    return {
      syntaxCheckStatus: 'failed',
      syntaxDetails: syntax.details,
      rescanExecuted: false,
      originalFindingRemaining: true,
      newFindingsCount: 0,
      newFindings: [],
      overallStatus: 'manual_review_required',
    };
  }

  try {
    const rescan = await invokeScannerService({
      scan_id: `${params.scanId}-rescan-${Date.now()}`,
      files: [{ path: params.filePath, content: params.updatedContent }],
      engines: ['semgrep', 'gitleaks'],
      rulesets: params.rulesets,
    });

    if (rescan.status === 'failed') {
      return {
        syntaxCheckStatus: syntax.status,
        syntaxDetails: syntax.details,
        rescanExecuted: false,
        originalFindingRemaining: true,
        newFindingsCount: 0,
        newFindings: [],
        overallStatus: 'manual_review_required',
      };
    }

    const stillPresent = rescan.findings.some(
      (f) => f.rule_id === params.targetRuleId || f.vulnerability_type === params.targetVulnType
    );

    const prevSet = new Set(params.previousRuleIdsOnFile);
    const newlyIntroduced = rescan.findings
      .filter((f) => !prevSet.has(f.rule_id))
      .map((f) => ({
        rule_id: f.rule_id,
        title: f.title,
        severity: f.severity,
        start_line: f.start_line,
      }));

    let overallStatus: FixValidationOutcome['overallStatus'] = 'security_rescan_passed';
    if (stillPresent) {
      overallStatus = 'finding_still_present';
    } else if (newlyIntroduced.length > 0) {
      overallStatus = 'manual_review_required';
    }

    return {
      syntaxCheckStatus: syntax.status,
      syntaxDetails: syntax.details,
      rescanExecuted: true,
      originalFindingRemaining: stillPresent,
      newFindingsCount: newlyIntroduced.length,
      newFindings: newlyIntroduced,
      overallStatus,
    };
  } catch {
    return {
      syntaxCheckStatus: syntax.status,
      syntaxDetails: syntax.details,
      rescanExecuted: false,
      originalFindingRemaining: true,
      newFindingsCount: 0,
      newFindings: [],
      overallStatus: 'manual_review_required',
    };
  }
}
