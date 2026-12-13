import React, { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { FileJson, FileText, ShieldCheck } from 'lucide-react';
import { apiRequest, downloadAuthorizedFile } from '../services/api';
import type { ScanRecord } from '../types';

export const ReportsPage: React.FC = () => {
  const [scans, setScans] = useState<ScanRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  useEffect(() => {
    apiRequest<{ scans: ScanRecord[] }>('/scans?limit=50')
      .then((res) => setScans(res.scans))
      .catch((err) => setError(err instanceof Error ? err.message : 'Failed to load reports.'))
      .finally(() => setLoading(false));
  }, []);

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-white tracking-tight">Security Reports</h1>
        <p className="text-sm text-slate-400">
          Generate and download audit-ready PDF or JSON security assessment reports with masked secret evidence.
        </p>
      </div>

      {error && (
        <div className="rounded-xl border border-red-500/40 bg-red-500/10 px-4 py-3 text-xs text-red-300">
          {error}
        </div>
      )}

      {loading ? (
        <p className="text-xs text-slate-400">Loading available scan reports...</p>
      ) : scans.length === 0 ? (
        <div className="glass-card rounded-2xl p-10 text-center space-y-3">
          <ShieldCheck className="mx-auto h-9 w-9 text-blue-400" />
          <p className="text-sm text-slate-300">Complete a security scan to generate PDF or JSON reports.</p>
          <Link
            to="/scanner"
            className="inline-flex rounded-xl bg-blue-600 px-4 py-2 text-xs font-semibold text-white"
          >
            Go to Code Scanner
          </Link>
        </div>
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {scans.map((s) => (
            <div key={s.id} className="glass-card rounded-2xl p-5 flex flex-col justify-between gap-4">
              <div>
                <div className="flex items-center justify-between gap-2">
                  <h2 className="text-sm font-semibold text-white">{s.project_name}</h2>
                  <span className="font-mono text-[11px] text-slate-400">{s.id.slice(0, 8)}</span>
                </div>
                <p className="mt-1 text-xs text-slate-400">
                  {new Date(s.created_at).toLocaleString()} &bull; {s.file_count} files &bull;{' '}
                  {s.summary?.totalFindings ?? 0} findings
                </p>
                <p className="mt-1.5 text-[11px] text-slate-400">
                  Languages: {(s.languages_detected || []).join(', ') || 'Plaintext'}
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2 pt-2 border-t border-slate-800">
                <button
                  type="button"
                  onClick={() => downloadAuthorizedFile(`/scans/${s.id}/report/pdf`, `securecode-report-${s.id.slice(0, 8)}.pdf`)}
                  className="inline-flex items-center gap-1.5 rounded-xl bg-gradient-to-r from-blue-600 to-purple-600 px-3.5 py-2 text-xs font-semibold text-white"
                >
                  <FileText className="h-3.5 w-3.5" />
                  Download PDF
                </button>
                <button
                  type="button"
                  onClick={() => downloadAuthorizedFile(`/scans/${s.id}/report/json`, `securecode-report-${s.id.slice(0, 8)}.json`)}
                  className="inline-flex items-center gap-1.5 rounded-xl border border-slate-700 bg-slate-900 px-3.5 py-2 text-xs font-medium text-slate-200 hover:border-blue-500/50"
                >
                  <FileJson className="h-3.5 w-3.5 text-blue-400" />
                  Export JSON
                </button>
                <Link
                  to={`/scans/${s.id}`}
                  className="ml-auto text-xs font-medium text-blue-400 hover:text-blue-300"
                >
                  View Findings
                </Link>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
};
