import React, { useEffect, useMemo, useState } from 'react';
import { useParams } from 'react-router-dom';
import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Download,
  FileArchive,
  FileCode,
  FileJson,
  FileText,
  Filter,
  Loader2,
  RotateCcw,
  ShieldCheck,
  Sparkles,
  Wrench,
} from 'lucide-react';
import { CodeDiffViewer } from '../components/CodeDiffViewer';
import { SeverityBadge } from '../components/SeverityBadge';
import { apiRequest, downloadAuthorizedFile } from '../services/api';
import type { ScanFileRecord, ScanFinding, ScanRecord } from '../types';

const FIX_STATUS_BADGES: Record<string, { label: string; style: string }> = {
  fix_generated: { label: 'Fix Generated', style: 'bg-blue-500/15 text-blue-300 border-blue-500/40' },
  applied: { label: 'Fix Applied', style: 'bg-indigo-500/15 text-indigo-300 border-indigo-500/40' },
  validated_passed: { label: 'Security Re-scan Passed', style: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40' },
  still_present: { label: 'Finding Still Present', style: 'bg-red-500/15 text-red-300 border-red-500/40' },
  manual_review: { label: 'Manual Review Required', style: 'bg-amber-500/15 text-amber-300 border-amber-500/40' },
  rolled_back: { label: 'Rolled Back to Original', style: 'bg-slate-600/20 text-slate-300 border-slate-500/40' },
  open: { label: 'Open', style: 'bg-slate-700/30 text-slate-300 border-slate-600' },
};

export const ScanResultsPage: React.FC = () => {
  const { id } = useParams<{ id: string }>();
  const [scan, setScan] = useState<ScanRecord | null>(null);
  const [findings, setFindings] = useState<ScanFinding[]>([]);
  const [files, setFiles] = useState<ScanFileRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  // Filters
  const [sevFilter, setSevFilter] = useState('all');
  const [typeFilter, setTypeFilter] = useState('all');
  const [langFilter, setLangFilter] = useState('all');
  const [engineFilter, setEngineFilter] = useState('all');
  const [statusFilter, setStatusFilter] = useState('all');
  const [fileFilter, setFileFilter] = useState('');

  // UI interactions
  const [expandedIds, setExpandedIds] = useState<Record<string, boolean>>({});
  const [approvalTarget, setApprovalTarget] = useState<ScanFinding | null>(null);
  const [applyingId, setApplyingId] = useState<string | null>(null);
  const [actionBanner, setActionBanner] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);

  const loadScan = async () => {
    if (!id) return;
    try {
      setError('');
      const res = await apiRequest<{
        scan: ScanRecord;
        findings: ScanFinding[];
        files: ScanFileRecord[];
      }>(`/scans/${id}`);
      setScan(res.scan);
      setFindings(res.findings);
      setFiles(res.files);
      if (res.findings.length > 0 && Object.keys(expandedIds).length === 0) {
        setExpandedIds({ [res.findings[0].id]: true });
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load scan results.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadScan();
  }, [id]);

  const uniqueTypes = useMemo(
    () => Array.from(new Set(findings.map((f) => f.vulnerability_type))).sort(),
    [findings]
  );
  const uniqueLangs = useMemo(
    () => Array.from(new Set(findings.map((f) => f.language))).sort(),
    [findings]
  );

  const filteredFindings = useMemo(() => {
    return findings.filter((f) => {
      if (sevFilter !== 'all' && f.severity !== sevFilter) return false;
      if (typeFilter !== 'all' && f.vulnerability_type !== typeFilter) return false;
      if (langFilter !== 'all' && f.language !== langFilter) return false;
      if (engineFilter !== 'all' && f.engine !== engineFilter) return false;
      if (statusFilter !== 'all' && f.fix_status !== statusFilter) return false;
      if (fileFilter.trim() && !f.file_path.toLowerCase().includes(fileFilter.trim().toLowerCase())) {
        return false;
      }
      return true;
    });
  }, [findings, sevFilter, typeFilter, langFilter, engineFilter, statusFilter, fileFilter]);

  const toggleExpand = (fid: string) => {
    setExpandedIds((prev) => ({ ...prev, [fid]: !prev[fid] }));
  };

  const handleConfirmApplyFix = async () => {
    if (!approvalTarget || !id) return;
    const target = approvalTarget;
    setApprovalTarget(null);
    setApplyingId(target.id);
    setActionBanner(null);

    try {
      const res = await apiRequest<{
        finding: ScanFinding;
        file: ScanFileRecord;
        validation: ScanFinding['validation_result'];
      }>(`/scans/${id}/findings/${target.id}/apply-fix`, {
        method: 'POST',
        body: JSON.stringify({ approved: true }),
      });

      setFindings((prev) => prev.map((f) => (f.id === target.id ? res.finding : f)));
      setFiles((prev) => prev.map((file) => (file.file_path === res.file.file_path ? { ...file, ...res.file } : file)));
      setActionBanner({
        type: res.validation?.overallStatus === 'security_rescan_passed' ? 'ok' : 'err',
        text:
          res.validation?.overallStatus === 'security_rescan_passed'
            ? `Approved fix applied to ${target.file_path} and validated by Semgrep/Gitleaks re-scan.`
            : `Fix applied to ${target.file_path}. Re-scan status: ${res.validation?.overallStatus}. Please inspect details.`,
      });
    } catch (err) {
      setActionBanner({
        type: 'err',
        text: err instanceof Error ? err.message : 'Failed to apply fix.',
      });
    } finally {
      setApplyingId(null);
    }
  };

  const handleRollback = async (finding: ScanFinding) => {
    if (!id) return;
    setApplyingId(finding.id);
    setActionBanner(null);
    try {
      const res = await apiRequest<{ finding: ScanFinding; file: ScanFileRecord; message: string }>(
        `/scans/${id}/findings/${finding.id}/rollback`,
        { method: 'POST' }
      );
      setFindings((prev) => prev.map((f) => (f.id === finding.id ? res.finding : f)));
      setFiles((prev) => prev.map((file) => (file.file_path === res.file.file_path ? { ...file, ...res.file } : file)));
      setActionBanner({ type: 'ok', text: res.message });
    } catch (err) {
      setActionBanner({ type: 'err', text: err instanceof Error ? err.message : 'Rollback failed.' });
    } finally {
      setApplyingId(null);
    }
  };

  if (loading) {
    return (
      <div className="flex items-center justify-center py-20 text-slate-400 gap-2">
        <Loader2 className="h-5 w-5 animate-spin text-blue-400" />
        Loading scan results...
      </div>
    );
  }

  if (error || !scan) {
    return (
      <div className="rounded-2xl border border-red-500/40 bg-red-500/10 p-6 text-sm text-red-300">
        {error || 'Scan not found.'}
      </div>
    );
  }

  const summary = scan.summary || {};

  return (
    <div className="space-y-6">
      {/* Header + Export Actions */}
      <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
        <div>
          <div className="flex flex-wrap items-center gap-2.5">
            <h1 className="text-2xl font-bold text-white tracking-tight">{scan.project_name}</h1>
            <span className="rounded-md bg-slate-800 px-2 py-0.5 text-[11px] font-mono text-slate-300">
              ID: {scan.id.slice(0, 8)}
            </span>
            <span
              className={`rounded-md px-2 py-0.5 text-[11px] font-semibold uppercase ${
                scan.status === 'completed'
                  ? 'bg-emerald-500/15 text-emerald-400'
                  : 'bg-amber-500/15 text-amber-300'
              }`}
            >
              {scan.status}
            </span>
          </div>
          <p className="mt-1 text-xs text-slate-400">
            Scanned {new Date(scan.created_at).toLocaleString()} &bull; {scan.file_count} file(s) &bull;{' '}
            {scan.duration_ms} ms &bull; Semgrep {scan.scanner_versions?.semgrep || 'N/A'} &bull; Gitleaks{' '}
            {scan.scanner_versions?.gitleaks || 'N/A'}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => downloadAuthorizedFile(`/scans/${scan.id}/report/pdf`, `securecode-report-${scan.id.slice(0, 8)}.pdf`)}
            className="inline-flex items-center gap-1.5 rounded-xl bg-gradient-to-r from-blue-600 to-purple-600 px-3.5 py-2 text-xs font-semibold text-white hover:brightness-110 transition"
          >
            <FileText className="h-3.5 w-3.5" />
            Download PDF Report
          </button>
          <button
            type="button"
            onClick={() => downloadAuthorizedFile(`/scans/${scan.id}/report/json`, `securecode-report-${scan.id.slice(0, 8)}.json`)}
            className="inline-flex items-center gap-1.5 rounded-xl border border-slate-700 bg-slate-900 px-3.5 py-2 text-xs font-medium text-slate-200 hover:border-blue-500/50 transition"
          >
            <FileJson className="h-3.5 w-3.5 text-blue-400" />
            Export JSON
          </button>
          <button
            type="button"
            onClick={() => downloadAuthorizedFile(`/scans/${scan.id}/download-project`, `${scan.project_name}-remediated.zip`)}
            className="inline-flex items-center gap-1.5 rounded-xl border border-slate-700 bg-slate-900 px-3.5 py-2 text-xs font-medium text-slate-200 hover:border-emerald-500/50 transition"
          >
            <FileArchive className="h-3.5 w-3.5 text-emerald-400" />
            Download Project ZIP
          </button>
        </div>
      </div>

      {actionBanner && (
        <div
          className={`rounded-xl border px-4 py-3 text-xs flex items-center gap-2 ${
            actionBanner.type === 'ok'
              ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300'
              : 'border-red-500/40 bg-red-500/10 text-red-300'
          }`}
        >
          {actionBanner.type === 'ok' ? <CheckCircle2 className="h-4 w-4 shrink-0" /> : <AlertTriangle className="h-4 w-4 shrink-0" />}
          <span>{actionBanner.text}</span>
        </div>
      )}

      {/* Summary Cards */}
      <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3">
        {[
          { label: 'Total Findings', val: findings.length, cls: 'text-white' },
          { label: 'Critical', val: summary.critical ?? 0, cls: 'text-red-400' },
          { label: 'High', val: summary.high ?? 0, cls: 'text-orange-400' },
          { label: 'Medium', val: summary.medium ?? 0, cls: 'text-amber-300' },
          { label: 'Low', val: summary.low ?? 0, cls: 'text-blue-400' },
          { label: 'Exposed Secrets', val: summary.exposedSecrets ?? 0, cls: 'text-purple-400' },
        ].map((box) => (
          <div key={box.label} className="glass-card rounded-xl p-4">
            <div className="text-[11px] text-slate-400">{box.label}</div>
            <div className={`mt-1 text-2xl font-bold ${box.cls}`}>{box.val}</div>
          </div>
        ))}
      </div>

      {/* Honest Language Detection & Coverage Matrix */}
      <div className="glass-card rounded-2xl p-5">
        <h2 className="text-sm font-semibold text-white mb-3">Detected Languages &amp; Scanner Coverage</h2>
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
          {(scan.language_coverage || []).map((cov) => (
            <div key={cov.language} className="rounded-xl border border-slate-800 bg-slate-950/60 p-3">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-semibold text-white">
                  {cov.language} ({cov.fileCount})
                </span>
                <span
                  className={`rounded px-2 py-0.5 text-[10px] font-semibold uppercase ${
                    cov.semgrepSupport === 'full'
                      ? 'bg-emerald-500/15 text-emerald-400'
                      : cov.semgrepSupport === 'partial' || cov.semgrepSupport === 'config_only'
                      ? 'bg-blue-500/15 text-blue-300'
                      : 'bg-amber-500/15 text-amber-300'
                  }`}
                >
                  {cov.semgrepSupport.replace('_', ' ')}
                </span>
              </div>
              <p className="mt-1.5 text-[11px] text-slate-400">{cov.notes}</p>
            </div>
          ))}
        </div>
      </div>

      {/* Analysed Files & Individual Fixed File Downloads */}
      <div className="glass-card rounded-2xl p-5">
        <h2 className="text-sm font-semibold text-white mb-3">Scanned Files ({files.length})</h2>
        <div className="flex flex-wrap gap-2">
          {files.map((file) => (
            <div
              key={file.id}
              className="inline-flex items-center gap-2 rounded-xl border border-slate-800 bg-slate-950/70 px-3 py-1.5 text-xs"
            >
              <FileCode className="h-3.5 w-3.5 text-blue-400" />
              <span className="font-mono text-slate-200">{file.file_path}</span>
              <span className="text-[10px] text-slate-400">({file.language})</span>
              {file.has_applied_fix && (
                <span className="rounded bg-emerald-500/15 px-1.5 py-0.5 text-[10px] text-emerald-400">
                  Patched
                </span>
              )}
              <button
                type="button"
                onClick={() =>
                  downloadAuthorizedFile(
                    `/scans/${scan.id}/files/${file.id}/download`,
                    file.file_path.split('/').pop() || 'file.txt'
                  )
                }
                title="Download current version of this file"
                className="text-slate-400 hover:text-blue-400"
              >
                <Download className="h-3.5 w-3.5" />
              </button>
            </div>
          ))}
        </div>
      </div>

      {/* Filters */}
      <div className="glass-card rounded-2xl p-4">
        <div className="flex items-center gap-2 text-xs font-semibold text-slate-300 mb-3">
          <Filter className="h-3.5 w-3.5 text-blue-400" />
          Filter Findings ({filteredFindings.length} of {findings.length})
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-6 gap-2.5">
          <select
            value={sevFilter}
            onChange={(e) => setSevFilter(e.target.value)}
            className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-200"
          >
            <option value="all">All Severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
            <option value="informational">Informational</option>
          </select>
          <select
            value={typeFilter}
            onChange={(e) => setTypeFilter(e.target.value)}
            className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-200"
          >
            <option value="all">All Vulnerability Types</option>
            {uniqueTypes.map((t) => (
              <option key={t} value={t}>
                {t}
              </option>
            ))}
          </select>
          <select
            value={langFilter}
            onChange={(e) => setLangFilter(e.target.value)}
            className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-200"
          >
            <option value="all">All Languages</option>
            {uniqueLangs.map((l) => (
              <option key={l} value={l}>
                {l}
              </option>
            ))}
          </select>
          <select
            value={engineFilter}
            onChange={(e) => setEngineFilter(e.target.value)}
            className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-200"
          >
            <option value="all">All Engines</option>
            <option value="semgrep">Semgrep</option>
            <option value="gitleaks">Gitleaks</option>
            <option value="static-config">Static Config</option>
          </select>
          <select
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-200"
          >
            <option value="all">All Fix Statuses</option>
            <option value="fix_generated">Fix Generated</option>
            <option value="validated_passed">Re-scan Passed</option>
            <option value="still_present">Still Present</option>
            <option value="manual_review">Manual Review</option>
            <option value="rolled_back">Rolled Back</option>
          </select>
          <input
            type="text"
            value={fileFilter}
            onChange={(e) => setFileFilter(e.target.value)}
            placeholder="Search file path..."
            className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-200 placeholder-slate-500"
          />
        </div>
      </div>

      {/* Expandable Vulnerability Cards */}
      <div className="space-y-4">
        {filteredFindings.length === 0 ? (
          <div className="glass-card rounded-2xl p-10 text-center">
            <ShieldCheck className="mx-auto h-10 w-10 text-emerald-400 mb-2" />
            <p className="text-sm font-semibold text-white">
              {findings.length === 0
                ? 'No vulnerabilities or exposed secrets detected!'
                : 'No findings match the current filter criteria.'}
            </p>
          </div>
        ) : (
          filteredFindings.map((finding) => {
            const expanded = Boolean(expandedIds[finding.id]);
            const fixBadge = FIX_STATUS_BADGES[finding.fix_status] || FIX_STATUS_BADGES.open;
            const relatedFile = files.find((f) => f.file_path === finding.file_path);

            return (
              <div key={finding.id} className="glass-card rounded-2xl overflow-hidden">
                {/* Card Header */}
                <button
                  type="button"
                  onClick={() => toggleExpand(finding.id)}
                  className="w-full flex flex-col sm:flex-row sm:items-center justify-between gap-3 p-5 text-left hover:bg-slate-900/50 transition"
                >
                  <div className="space-y-1.5 min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <SeverityBadge severity={finding.severity} />
                      <span className="rounded bg-slate-800 px-2 py-0.5 text-[11px] font-mono text-blue-300 uppercase">
                        {finding.engine}
                      </span>
                      {finding.cwe_id && (
                        <span className="rounded bg-purple-500/15 border border-purple-500/30 px-2 py-0.5 text-[11px] font-mono text-purple-300">
                          {finding.cwe_id}
                        </span>
                      )}
                      <span className={`rounded border px-2 py-0.5 text-[11px] font-medium ${fixBadge.style}`}>
                        {fixBadge.label}
                      </span>
                    </div>
                    <h3 className="text-sm sm:text-base font-semibold text-white">{finding.title}</h3>
                    <p className="text-xs text-slate-400 font-mono">
                      {finding.file_path}:{finding.start_line}
                      {finding.end_line !== finding.start_line ? `-${finding.end_line}` : ''} &bull;{' '}
                      {finding.language} &bull; Confidence: {finding.confidence}
                      {finding.owasp_category ? ` • ${finding.owasp_category}` : ''}
                    </p>
                  </div>
                  <div className="shrink-0 text-slate-400">
                    {expanded ? <ChevronUp className="h-5 w-5" /> : <ChevronDown className="h-5 w-5" />}
                  </div>
                </button>

                {/* Expanded Details + Remediation Studio */}
                {expanded && (
                  <div className="border-t border-slate-800/80 p-5 space-y-5 bg-slate-950/35">
                    {/* Masked Evidence Snippet */}
                    <div>
                      <div className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-2">
                        Detected Vulnerable Code (Masked Evidence)
                      </div>
                      <pre className="rounded-xl border border-slate-800 bg-[#070B14] p-3.5 text-xs font-mono text-slate-200 overflow-x-auto">
                        {finding.masked_snippet}
                      </pre>
                    </div>

                    {/* 5-part Beginner + Technical Explanation */}
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                      <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-4 space-y-2">
                        <h4 className="text-xs font-semibold text-blue-300 uppercase tracking-wider">
                          Understanding the Vulnerability
                        </h4>
                        <p className="text-xs text-slate-300">
                          <strong className="text-white">What it is:</strong> {finding.explanation?.whatItIs}
                        </p>
                        <p className="text-xs text-slate-300">
                          <strong className="text-white">Why it is vulnerable:</strong>{' '}
                          {finding.explanation?.whyVulnerable}
                        </p>
                        <p className="text-xs text-slate-300">
                          <strong className="text-white">How it could be exploited:</strong>{' '}
                          {finding.explanation?.howExploited}
                        </p>
                      </div>
                      <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-4 space-y-2">
                        <h4 className="text-xs font-semibold text-purple-300 uppercase tracking-wider">
                          Security Impact &amp; Safer Pattern
                        </h4>
                        <p className="text-xs text-slate-300">
                          <strong className="text-white">Potential impact:</strong>{' '}
                          {finding.explanation?.securityImpact}
                        </p>
                        <p className="text-xs text-slate-300">
                          <strong className="text-white">Why the fix is safer:</strong>{' '}
                          {finding.explanation?.whyFixIsSafer}
                        </p>
                      </div>
                    </div>

                    {/* AI-Assisted Secure Code Remediation */}
                    {finding.remediation && (
                      <div className="space-y-3 rounded-2xl border border-blue-500/25 bg-blue-950/10 p-4">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex items-center gap-2">
                            <Sparkles className="h-4 w-4 text-blue-400" />
                            <h4 className="text-sm font-semibold text-white">
                              AI-Assisted Secure Code Remediation
                            </h4>
                          </div>
                          {!finding.remediation.autoFixReliable && (
                            <span className="rounded-md bg-amber-500/15 border border-amber-500/40 px-2.5 py-0.5 text-[11px] font-medium text-amber-300">
                              Manual Review Recommended
                            </span>
                          )}
                        </div>

                        <p className="text-xs text-slate-300">
                          {finding.remediation.explanationOfCorrection}
                        </p>

                        <CodeDiffViewer
                          originalCode={finding.remediation.originalCode}
                          correctedCode={finding.remediation.correctedCode}
                          language={finding.language}
                        />

                        {finding.remediation.manualGuidance && (
                          <div className="rounded-xl border border-amber-500/30 bg-amber-500/10 p-3 text-xs text-amber-200">
                            <strong>Manual Guidance:</strong> {finding.remediation.manualGuidance}
                          </div>
                        )}

                        <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-[11px] text-slate-300">
                          <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-3">
                            <div className="font-semibold text-slate-200 mb-1">Best Practices Applied</div>
                            <ul className="list-disc pl-4 space-y-0.5 text-slate-400">
                              {(finding.remediation.bestPracticesApplied || []).map((bp, i) => (
                                <li key={i}>{bp}</li>
                              ))}
                            </ul>
                          </div>
                          <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-3">
                            <div className="font-semibold text-slate-200 mb-1">Config &amp; Dependencies</div>
                            <ul className="list-disc pl-4 space-y-0.5 text-slate-400">
                              {[
                                ...(finding.remediation.dependenciesRequired || []),
                                ...(finding.remediation.configurationInstructions || []),
                              ].length > 0 ? (
                                [
                                  ...(finding.remediation.dependenciesRequired || []),
                                  ...(finding.remediation.configurationInstructions || []),
                                ].map((item, i) => <li key={i}>{item}</li>)
                              ) : (
                                <li>No extra dependencies required.</li>
                              )}
                            </ul>
                          </div>
                          <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-3">
                            <div className="font-semibold text-slate-200 mb-1">Remediation Assumptions</div>
                            <ul className="list-disc pl-4 space-y-0.5 text-slate-400">
                              {(finding.remediation.assumptions || []).length > 0 ? (
                                finding.remediation.assumptions.map((a, i) => <li key={i}>{a}</li>)
                              ) : (
                                <li>Standard runtime behavior preserved.</li>
                              )}
                            </ul>
                          </div>
                        </div>

                        {/* Validation Status Box */}
                        {finding.validation_result && (
                          <div className="rounded-xl border border-slate-700 bg-slate-900/80 p-3.5 text-xs space-y-1">
                            <div className="font-semibold text-white">Fix Validation Report</div>
                            <p className="text-slate-300">
                              Syntax Check:{' '}
                              <span className="font-mono text-blue-300">
                                {finding.validation_result.syntaxCheckStatus}
                              </span>{' '}
                              — {finding.validation_result.syntaxDetails}
                            </p>
                            <p className="text-slate-300">
                              Security Re-scan:{' '}
                              <span
                                className={
                                  finding.validation_result.overallStatus === 'security_rescan_passed'
                                    ? 'text-emerald-400 font-semibold'
                                    : 'text-amber-300 font-semibold'
                                }
                              >
                                {finding.validation_result.overallStatus}
                              </span>{' '}
                              (Original finding remaining:{' '}
                              {finding.validation_result.originalFindingRemaining ? 'Yes' : 'No'}, New findings:{' '}
                              {finding.validation_result.newFindingsCount})
                            </p>
                          </div>
                        )}

                        {/* Remediation Action Buttons */}
                        <div className="flex flex-wrap items-center gap-2.5 pt-1">
                          {finding.remediation.patchedFullContent && (
                            <button
                              type="button"
                              disabled={applyingId === finding.id}
                              onClick={() => setApprovalTarget(finding)}
                              className="inline-flex items-center gap-1.5 rounded-xl bg-gradient-to-r from-emerald-600 to-teal-600 px-4 py-2 text-xs font-semibold text-white hover:brightness-110 disabled:opacity-50 transition"
                            >
                              {applyingId === finding.id ? (
                                <Loader2 className="h-3.5 w-3.5 animate-spin" />
                              ) : (
                                <Wrench className="h-3.5 w-3.5" />
                              )}
                              Apply Fix &amp; Validate
                            </button>
                          )}

                          {relatedFile?.has_applied_fix && (
                            <button
                              type="button"
                              disabled={applyingId === finding.id}
                              onClick={() => handleRollback(finding)}
                              className="inline-flex items-center gap-1.5 rounded-xl border border-slate-700 bg-slate-900 px-3.5 py-2 text-xs font-medium text-slate-200 hover:border-amber-500/50 transition"
                            >
                              <RotateCcw className="h-3.5 w-3.5" />
                              Rollback to Original
                            </button>
                          )}

                          {relatedFile && (
                            <button
                              type="button"
                              onClick={() =>
                                downloadAuthorizedFile(
                                  `/scans/${scan.id}/files/${relatedFile.id}/download`,
                                  relatedFile.file_path.split('/').pop() || 'fixed-file.txt'
                                )
                              }
                              className="inline-flex items-center gap-1.5 rounded-xl border border-slate-700 bg-slate-900 px-3.5 py-2 text-xs font-medium text-slate-200 hover:border-blue-500/50 transition"
                            >
                              <Download className="h-3.5 w-3.5" />
                              Download Fixed File
                            </button>
                          )}
                        </div>
                      </div>
                    )}
                  </div>
                )}
              </div>
            );
          })
        )}
      </div>

      {/* Explicit User Approval Modal before modifying stored source code */}
      {approvalTarget && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4">
          <div className="w-full max-w-lg glass-card rounded-2xl p-6 space-y-4">
            <h3 className="text-lg font-bold text-white">Approve &amp; Apply Security Fix</h3>
            <p className="text-xs text-slate-300 leading-relaxed">
              You are about to apply the proposed patch to{' '}
              <span className="font-mono text-blue-300">{approvalTarget.file_path}</span>. Your original source file
              will be preserved so you can roll back at any time. After applying, SecureCode AI will run syntax
              checks and re-scan the updated file with Semgrep and Gitleaks.
            </p>
            <pre className="max-h-48 overflow-auto rounded-xl border border-emerald-500/30 bg-emerald-950/20 p-3 text-xs font-mono text-emerald-200">
              {approvalTarget.remediation?.correctedCode}
            </pre>
            <div className="flex justify-end gap-2.5">
              <button
                type="button"
                onClick={() => setApprovalTarget(null)}
                className="rounded-xl border border-slate-700 px-4 py-2 text-xs font-medium text-slate-300 hover:bg-slate-800"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={handleConfirmApplyFix}
                className="rounded-xl bg-emerald-600 px-4 py-2 text-xs font-semibold text-white hover:bg-emerald-500"
              >
                Approve &amp; Apply Fix
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
