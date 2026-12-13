import React, { useEffect, useState } from 'react';
import { RefreshCw, Save, ShieldAlert, Users } from 'lucide-react';
import { apiRequest } from '../services/api';
import type { SystemHealth } from '../types';

interface AdminOverview {
  scannerHealth: {
    status: string;
    semgrep: SystemHealth['semgrep'];
    gitleaks: SystemHealth['gitleaks'];
  };
  databaseHealth: { connected: boolean; engine: string };
  settings: {
    semgrep_rulesets: string[];
    semgrep_timeout_sec: number;
    gitleaks_timeout_sec: number;
    retention_days: number;
  };
  allowedRulesets: string[];
  operationalLogs: Array<{
    id: string;
    level: string;
    component: string;
    message: string;
    created_at: string;
  }>;
  users: Array<{
    id: string;
    full_name: string;
    email: string;
    role: 'user' | 'admin';
    is_active: boolean;
    last_login_at: string | null;
  }>;
  platformMetrics: {
    totalScans: number;
    failedScans: number;
    totalFindings: number;
  };
}

export const AdminPage: React.FC = () => {
  const [data, setData] = useState<AdminOverview | null>(null);
  const [rulesets, setRulesets] = useState<string[]>([]);
  const [sgTimeout, setSgTimeout] = useState(15);
  const [glTimeout, setGlTimeout] = useState(15);
  const [retentionDays, setRetentionDays] = useState(30);
  const [loading, setLoading] = useState(true);
  const [msg, setMsg] = useState('');
  const [err, setErr] = useState('');

  const loadOverview = async () => {
    setLoading(true);
    setErr('');
    try {
      const res = await apiRequest<AdminOverview>('/admin/overview');
      setData(res);
      setRulesets(res.settings.semgrep_rulesets || []);
      setSgTimeout(res.settings.semgrep_timeout_sec);
      setGlTimeout(res.settings.gitleaks_timeout_sec);
      setRetentionDays(res.settings.retention_days);
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'Failed to load administrator overview.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadOverview();
  }, []);

  const toggleRuleset = (rs: string) => {
    setRulesets((prev) =>
      prev.includes(rs) ? (prev.length > 1 ? prev.filter((item) => item !== rs) : prev) : [...prev, rs]
    );
  };

  const handleSaveSettings = async (e: React.FormEvent) => {
    e.preventDefault();
    setMsg('');
    setErr('');
    try {
      const res = await apiRequest<{ message: string }>('/admin/settings', {
        method: 'PUT',
        body: JSON.stringify({
          semgrep_rulesets: rulesets,
          semgrep_timeout_sec: sgTimeout,
          gitleaks_timeout_sec: glTimeout,
          retention_days: retentionDays,
        }),
      });
      setMsg(res.message);
      loadOverview();
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'Failed to save scanner settings.');
    }
  };

  const handleToggleActive = async (userId: string, currentActive: boolean) => {
    setErr('');
    try {
      await apiRequest(`/admin/users/${userId}`, {
        method: 'PATCH',
        body: JSON.stringify({ is_active: !currentActive }),
      });
      loadOverview();
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'Failed to update user status.');
    }
  };

  if (loading && !data) {
    return <p className="text-xs text-slate-400">Loading Administrator Console...</p>;
  }

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-white tracking-tight flex items-center gap-2">
            <ShieldAlert className="h-6 w-6 text-purple-400" />
            Administrator Operations Console
          </h1>
          <p className="text-sm text-slate-400">
            Manage trusted scanner rulesets, verify live test scans, inspect errors, and administer user accounts
          </p>
        </div>
        <button
          type="button"
          onClick={loadOverview}
          className="inline-flex items-center gap-1.5 rounded-xl border border-slate-700 bg-slate-900 px-3.5 py-2 text-xs text-slate-200 hover:border-blue-500/40"
        >
          <RefreshCw className="h-3.5 w-3.5" />
          Refresh Telemetry
        </button>
      </div>

      {err && (
        <div className="rounded-xl border border-red-500/40 bg-red-500/10 px-4 py-3 text-xs text-red-300">
          {err}
        </div>
      )}
      {msg && (
        <div className="rounded-xl border border-emerald-500/40 bg-emerald-500/10 px-4 py-3 text-xs text-emerald-300">
          {msg}
        </div>
      )}

      {/* Platform Health & Metrics */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="glass-card rounded-2xl p-4">
          <div className="text-xs text-slate-400">Semgrep Deep Test</div>
          <div className="mt-1 text-lg font-bold text-white">
            {data?.scannerHealth.semgrep.test_scan_passed ? 'Passed' : 'Attention Required'}
          </div>
          <div className="text-[11px] text-slate-400">
            Version {data?.scannerHealth.semgrep.version || 'N/A'}
          </div>
        </div>
        <div className="glass-card rounded-2xl p-4">
          <div className="text-xs text-slate-400">Gitleaks Deep Test</div>
          <div className="mt-1 text-lg font-bold text-white">
            {data?.scannerHealth.gitleaks.test_scan_passed ? 'Passed' : 'Attention Required'}
          </div>
          <div className="text-[11px] text-slate-400">
            Version {data?.scannerHealth.gitleaks.version || 'N/A'}
          </div>
        </div>
        <div className="glass-card rounded-2xl p-4">
          <div className="text-xs text-slate-400">Platform Total Scans</div>
          <div className="mt-1 text-lg font-bold text-white">{data?.platformMetrics.totalScans ?? 0}</div>
          <div className="text-[11px] text-slate-400">
            Failed: {data?.platformMetrics.failedScans ?? 0}
          </div>
        </div>
        <div className="glass-card rounded-2xl p-4">
          <div className="text-xs text-slate-400">Database Engine</div>
          <div className="mt-1 text-lg font-bold text-emerald-400">
            {data?.databaseHealth.connected ? 'Connected' : 'Error'}
          </div>
          <div className="text-[11px] text-slate-400">{data?.databaseHealth.engine}</div>
        </div>
      </div>

      {/* Trusted Rulesets & Timeout Configuration */}
      <form onSubmit={handleSaveSettings} className="glass-card rounded-2xl p-6 space-y-4">
        <h2 className="text-sm font-semibold text-white">Trusted Semgrep Ruleset Configuration</h2>
        <p className="text-xs text-slate-400">
          Only pinned, allowlisted rulesets may be enabled. Arbitrary user-supplied rule files are blocked.
        </p>

        <div className="flex flex-wrap gap-3">
          {(data?.allowedRulesets || []).map((rs) => (
            <label
              key={rs}
              className={`inline-flex items-center gap-2 rounded-xl border px-3.5 py-2 text-xs cursor-pointer ${
                rulesets.includes(rs)
                  ? 'border-blue-500 bg-blue-500/15 text-blue-200'
                  : 'border-slate-700 bg-slate-950 text-slate-400'
              }`}
            >
              <input
                type="checkbox"
                checked={rulesets.includes(rs)}
                onChange={() => toggleRuleset(rs)}
                className="rounded border-slate-600"
              />
              <span className="font-mono">{rs}</span>
            </label>
          ))}
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-3 gap-4 pt-2">
          <div>
            <label className="block text-xs text-slate-300 mb-1">Semgrep Timeout (sec)</label>
            <input
              type="number"
              min={5}
              max={60}
              value={sgTimeout}
              onChange={(e) => setSgTimeout(Number(e.target.value))}
              className="w-full rounded-xl border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white"
            />
          </div>
          <div>
            <label className="block text-xs text-slate-300 mb-1">Gitleaks Timeout (sec)</label>
            <input
              type="number"
              min={5}
              max={60}
              value={glTimeout}
              onChange={(e) => setGlTimeout(Number(e.target.value))}
              className="w-full rounded-xl border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white"
            />
          </div>
          <div>
            <label className="block text-xs text-slate-300 mb-1">Data Retention (days)</label>
            <input
              type="number"
              min={1}
              max={365}
              value={retentionDays}
              onChange={(e) => setRetentionDays(Number(e.target.value))}
              className="w-full rounded-xl border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white"
            />
          </div>
        </div>

        <button
          type="submit"
          className="inline-flex items-center gap-1.5 rounded-xl bg-gradient-to-r from-blue-600 to-purple-600 px-4 py-2 text-xs font-semibold text-white"
        >
          <Save className="h-3.5 w-3.5" />
          Save Scanner Policy
        </button>
      </form>

      {/* User Management */}
      <div className="glass-card rounded-2xl p-6 overflow-x-auto">
        <div className="flex items-center gap-2 text-sm font-semibold text-white mb-4">
          <Users className="h-4 w-4 text-blue-400" />
          User Accounts ({data?.users.length ?? 0})
        </div>
        <table className="w-full text-left text-xs">
          <thead>
            <tr className="border-b border-slate-800 text-slate-400">
              <th className="py-2 pr-4">Name</th>
              <th className="py-2 pr-4">Email</th>
              <th className="py-2 pr-4">Role</th>
              <th className="py-2 pr-4">Status</th>
              <th className="py-2 text-right">Action</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70">
            {(data?.users || []).map((u) => (
              <tr key={u.id}>
                <td className="py-2.5 pr-4 font-medium text-white">{u.full_name}</td>
                <td className="py-2.5 pr-4 text-slate-300">{u.email}</td>
                <td className="py-2.5 pr-4 uppercase font-semibold text-purple-300">{u.role}</td>
                <td className="py-2.5 pr-4">
                  <span
                    className={`rounded px-2 py-0.5 text-[10px] font-semibold uppercase ${
                      u.is_active ? 'bg-emerald-500/15 text-emerald-400' : 'bg-red-500/15 text-red-400'
                    }`}
                  >
                    {u.is_active ? 'Active' : 'Disabled'}
                  </span>
                </td>
                <td className="py-2.5 text-right">
                  <button
                    type="button"
                    onClick={() => handleToggleActive(u.id, u.is_active)}
                    className="rounded-lg border border-slate-700 px-2.5 py-1 text-[11px] text-slate-200 hover:border-blue-500/40"
                  >
                    {u.is_active ? 'Disable' : 'Enable'}
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {/* Operational Error Logs */}
      <div className="glass-card rounded-2xl p-6">
        <h2 className="text-sm font-semibold text-white mb-3">Operational Logs</h2>
        {data?.operationalLogs.length ? (
          <div className="space-y-2 max-h-64 overflow-y-auto text-xs">
            {data.operationalLogs.map((log) => (
              <div key={log.id} className="rounded-lg border border-slate-800 bg-slate-950/70 px-3 py-2">
                <div className="flex items-center justify-between text-[11px] text-slate-400">
                  <span className="font-mono uppercase text-amber-300">
                    [{log.level}] {log.component}
                  </span>
                  <span>{new Date(log.created_at).toLocaleString()}</span>
                </div>
                <p className="mt-1 text-slate-200">{log.message}</p>
              </div>
            ))}
          </div>
        ) : (
          <p className="text-xs text-slate-500">No operational errors logged.</p>
        )}
      </div>
    </div>
  );
};
