import React, { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { ArrowUpRight, FileJson, FileText, Search, Trash2 } from 'lucide-react';
import { apiRequest, downloadAuthorizedFile } from '../services/api';
import type { ScanRecord } from '../types';

export const HistoryPage: React.FC = () => {
  const [scans, setScans] = useState<ScanRecord[]>([]);
  const [page, setPage] = useState(1);
  const [totalPages, setTotalPages] = useState(1);
  const [total, setTotal] = useState(0);
  const [query, setQuery] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const loadHistory = async (targetPage = page, q = query) => {
    setLoading(true);
    setError('');
    try {
      const params = new URLSearchParams({
        page: String(targetPage),
        limit: '10',
        ...(q.trim() ? { q: q.trim() } : {}),
      });
      const res = await apiRequest<{
        scans: ScanRecord[];
        pagination: { page: number; total: number; totalPages: number };
      }>(`/scans?${params.toString()}`);
      setScans(res.scans);
      setPage(res.pagination.page);
      setTotal(res.pagination.total);
      setTotalPages(res.pagination.totalPages);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load scan history.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadHistory(1, '');
  }, []);

  const handleSearch = (e: React.FormEvent) => {
    e.preventDefault();
    loadHistory(1, query);
  };

  const handleDelete = async (scanId: string) => {
    try {
      await apiRequest(`/scans/${scanId}`, { method: 'DELETE' });
      loadHistory(page, query);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to delete scan.');
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-white tracking-tight">Scan History</h1>
          <p className="text-sm text-slate-400">
            Browse your previous security analyses ({total} total scans)
          </p>
        </div>

        <form onSubmit={handleSearch} className="flex items-center gap-2">
          <div className="relative">
            <Search className="absolute left-3 top-2.5 h-4 w-4 text-slate-500" />
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search project or Scan ID..."
              className="w-60 rounded-xl border border-slate-700 bg-slate-900 pl-9 pr-3 py-2 text-xs text-white placeholder-slate-500 focus:border-blue-500 focus:outline-none"
            />
          </div>
          <button
            type="submit"
            className="rounded-xl bg-blue-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-blue-500"
          >
            Search
          </button>
        </form>
      </div>

      {error && (
        <div className="rounded-xl border border-red-500/40 bg-red-500/10 px-4 py-3 text-xs text-red-300">
          {error}
        </div>
      )}

      <div className="glass-card rounded-2xl p-5 overflow-x-auto">
        {loading ? (
          <p className="text-xs text-slate-400 py-8 text-center">Loading scan history...</p>
        ) : scans.length === 0 ? (
          <div className="py-10 text-center space-y-3">
            <p className="text-sm text-slate-400">No scans found.</p>
            <Link
              to="/scanner"
              className="inline-flex rounded-xl bg-blue-600 px-4 py-2 text-xs font-semibold text-white"
            >
              Start Your First Scan
            </Link>
          </div>
        ) : (
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-800 text-slate-400">
                <th className="py-2.5 pr-4 font-medium">Scan ID</th>
                <th className="py-2.5 pr-4 font-medium">Date &amp; Time</th>
                <th className="py-2.5 pr-4 font-medium">Project / File</th>
                <th className="py-2.5 pr-4 font-medium">Languages</th>
                <th className="py-2.5 pr-4 font-medium">Engines</th>
                <th className="py-2.5 pr-4 font-medium">Findings</th>
                <th className="py-2.5 pr-4 font-medium">Status</th>
                <th className="py-2.5 text-right font-medium">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {scans.map((s) => (
                <tr key={s.id} className="hover:bg-slate-900/50">
                  <td className="py-3 pr-4 font-mono text-slate-300">{s.id.slice(0, 8)}</td>
                  <td className="py-3 pr-4 text-slate-400">{new Date(s.created_at).toLocaleString()}</td>
                  <td className="py-3 pr-4 font-medium text-white">{s.project_name}</td>
                  <td className="py-3 pr-4 text-slate-300">
                    {(s.languages_detected || []).join(', ') || 'Plaintext'}
                  </td>
                  <td className="py-3 pr-4 uppercase text-slate-400">
                    {(s.engines_executed || []).join(' + ') || '-'}
                  </td>
                  <td className="py-3 pr-4 font-semibold text-white">{s.summary?.totalFindings ?? 0}</td>
                  <td className="py-3 pr-4">
                    <span
                      className={`rounded px-2 py-0.5 text-[10px] font-semibold uppercase ${
                        s.status === 'completed'
                          ? 'bg-emerald-500/15 text-emerald-400'
                          : s.status === 'partial_error'
                          ? 'bg-amber-500/15 text-amber-300'
                          : 'bg-red-500/15 text-red-400'
                      }`}
                    >
                      {s.status}
                    </span>
                  </td>
                  <td className="py-3 text-right">
                    <div className="inline-flex items-center gap-2">
                      <Link
                        to={`/scans/${s.id}`}
                        className="inline-flex items-center gap-1 rounded-lg bg-blue-600/20 border border-blue-500/30 px-2.5 py-1 text-blue-300 hover:bg-blue-600/30"
                      >
                        View
                        <ArrowUpRight className="h-3 w-3" />
                      </Link>
                      <button
                        type="button"
                        onClick={() => downloadAuthorizedFile(`/scans/${s.id}/report/pdf`, `report-${s.id.slice(0, 8)}.pdf`)}
                        title="Download PDF Report"
                        className="rounded-lg border border-slate-700 p-1.5 text-slate-300 hover:text-blue-400"
                      >
                        <FileText className="h-3.5 w-3.5" />
                      </button>
                      <button
                        type="button"
                        onClick={() => downloadAuthorizedFile(`/scans/${s.id}/report/json`, `report-${s.id.slice(0, 8)}.json`)}
                        title="Download JSON Report"
                        className="rounded-lg border border-slate-700 p-1.5 text-slate-300 hover:text-purple-400"
                      >
                        <FileJson className="h-3.5 w-3.5" />
                      </button>
                      <button
                        type="button"
                        onClick={() => handleDelete(s.id)}
                        title="Delete Scan"
                        className="rounded-lg border border-slate-700 p-1.5 text-slate-400 hover:text-red-400 hover:border-red-500/40"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}

        {/* Pagination */}
        {totalPages > 1 && (
          <div className="mt-4 flex items-center justify-between border-t border-slate-800 pt-4 text-xs text-slate-400">
            <span>
              Page {page} of {totalPages}
            </span>
            <div className="flex gap-2">
              <button
                type="button"
                disabled={page <= 1}
                onClick={() => loadHistory(page - 1, query)}
                className="rounded-lg border border-slate-700 px-3 py-1 disabled:opacity-40"
              >
                Previous
              </button>
              <button
                type="button"
                disabled={page >= totalPages}
                onClick={() => loadHistory(page + 1, query)}
                className="rounded-lg border border-slate-700 px-3 py-1 disabled:opacity-40"
              >
                Next
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
