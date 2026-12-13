import React, { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  Activity,
  AlertTriangle,
  ArrowUpRight,
  CheckCircle2,
  Database,
  FileWarning,
  KeyRound,
  RefreshCw,
  ScanSearch,
  Server,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { apiRequest } from '../services/api';
import type { ScanRecord, SystemHealth } from '../types';

interface DashboardStats {
  totals: {
    totalScans: number;
    totalVulnerabilities: number;
    critical: number;
    high: number;
    medium: number;
    low: number;
    informational: number;
    exposedSecrets: number;
    fixedVulnerabilities: number;
    reportsGenerated: number;
  };
  charts: {
    bySeverity: Array<{ name: string; value: number; color: string }>;
    byLanguage: Array<{ name: string; count: number }>;
    byCategory: Array<{ name: string; count: number }>;
    activityOverTime: Array<{ date: string; scans: number; findings: number }>;
  };
  recentScans: ScanRecord[];
}

export const DashboardPage: React.FC = () => {
  const [stats, setStats] = useState<DashboardStats | null>(null);
  const [health, setHealth] = useState<SystemHealth | null>(null);
  const [loading, setLoading] = useState(true);
  const [checkingHealth, setCheckingHealth] = useState(false);
  const [error, setError] = useState('');

  const loadData = async (deepHealth = false) => {
    try {
      setError('');
      const [statsRes, healthRes] = await Promise.all([
        apiRequest<DashboardStats>('/dashboard/stats'),
        apiRequest<SystemHealth>(`/health${deepHealth ? '?deep=true' : ''}`),
      ]);
      setStats(statsRes);
      setHealth(healthRes);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load dashboard telemetry.');
    } finally {
      setLoading(false);
      setCheckingHealth(false);
    }
  };

  useEffect(() => {
    loadData(false);
  }, []);

  const handleDeepHealthCheck = async () => {
    setCheckingHealth(true);
    await loadData(true);
  };

  if (loading) {
    return (
      <div className="space-y-6 animate-pulse">
        <div className="h-10 w-64 rounded-xl bg-slate-800" />
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
          {Array.from({ length: 8 }).map((_, idx) => (
            <div key={idx} className="h-28 rounded-2xl bg-slate-900 border border-slate-800" />
          ))}
        </div>
      </div>
    );
  }

  const totals = stats?.totals;

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-white tracking-tight">Security Overview</h1>
          <p className="text-sm text-slate-400">
            Live vulnerability analytics, remediation metrics, and verified scanner health
          </p>
        </div>
        <div className="flex items-center gap-3">
          <button
            type="button"
            onClick={handleDeepHealthCheck}
            disabled={checkingHealth}
            className="inline-flex items-center gap-2 rounded-xl border border-slate-700 bg-slate-900 px-3.5 py-2 text-xs font-medium text-slate-200 hover:border-blue-500/50 transition"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${checkingHealth ? 'animate-spin' : ''}`} />
            {checkingHealth ? 'Verifying Scanners...' : 'Run Deep Health Check'}
          </button>
          <Link
            to="/scanner"
            className="inline-flex items-center gap-2 rounded-xl bg-gradient-to-r from-blue-600 to-purple-600 px-4 py-2 text-xs font-semibold text-white shadow-lg shadow-blue-950/50 hover:brightness-110 transition"
          >
            <ScanSearch className="h-4 w-4" />
            New Security Scan
          </Link>
        </div>
      </div>

      {error && (
        <div className="rounded-xl border border-red-500/40 bg-red-500/10 px-4 py-3 text-sm text-red-300">
          {error}
        </div>
      )}

      {/* Real Scanner & Infrastructure Health Indicators */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        {[
          {
            label: 'Semgrep SAST',
            online: Boolean(health?.semgrep.online),
            detail: health?.semgrep.version ? `v${health.semgrep.version}` : health?.semgrep.error || 'Offline',
            icon: ShieldCheck,
          },
          {
            label: 'Gitleaks Secrets',
            online: Boolean(health?.gitleaks.online),
            detail: health?.gitleaks.version ? `v${health.gitleaks.version}` : health?.gitleaks.error || 'Offline',
            icon: KeyRound,
          },
          {
            label: 'Backend API',
            online: Boolean(health?.backend.online),
            detail: health?.backend.online ? 'Operational' : 'Unavailable',
            icon: Server,
          },
          {
            label: 'Database Engine',
            online: Boolean(health?.database.connected),
            detail: health?.database.connected ? health.database.engine : health?.database.error || 'Disconnected',
            icon: Database,
          },
        ].map((item) => {
          const Icon = item.icon;
          return (
            <div key={item.label} className="glass-card rounded-2xl p-4 flex items-center justify-between gap-3">
              <div className="flex items-center gap-3 min-w-0">
                <div
                  className={`flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border ${
                    item.online
                      ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-400'
                      : 'bg-red-500/10 border-red-500/30 text-red-400'
                  }`}
                >
                  <Icon className="h-5 w-5" />
                </div>
                <div className="min-w-0">
                  <div className="text-xs font-semibold text-white">{item.label}</div>
                  <div className="truncate text-[11px] text-slate-400">{item.detail}</div>
                </div>
              </div>
              <span
                className={`inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[10px] font-bold uppercase ${
                  item.online
                    ? 'bg-emerald-500/15 text-emerald-400 border border-emerald-500/30'
                    : 'bg-red-500/15 text-red-400 border border-red-500/30'
                }`}
              >
                <span className={`h-1.5 w-1.5 rounded-full ${item.online ? 'bg-emerald-400' : 'bg-red-400'}`} />
                {item.online ? 'Online' : 'Offline'}
              </span>
            </div>
          );
        })}
      </div>

      {/* KPI Metrics Grid */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        {[
          { label: 'Total Scans Performed', value: totals?.totalScans ?? 0, icon: Activity, accent: 'text-blue-400' },
          { label: 'Total Vulnerabilities', value: totals?.totalVulnerabilities ?? 0, icon: FileWarning, accent: 'text-indigo-400' },
          { label: 'Critical Findings', value: totals?.critical ?? 0, icon: ShieldAlert, accent: 'text-red-400' },
          { label: 'High Severity', value: totals?.high ?? 0, icon: AlertTriangle, accent: 'text-orange-400' },
          { label: 'Medium Severity', value: totals?.medium ?? 0, icon: AlertTriangle, accent: 'text-amber-300' },
          { label: 'Low Severity', value: totals?.low ?? 0, icon: AlertTriangle, accent: 'text-sky-400' },
          { label: 'Exposed Secrets', value: totals?.exposedSecrets ?? 0, icon: KeyRound, accent: 'text-purple-400' },
          { label: 'Fixed / Validated', value: totals?.fixedVulnerabilities ?? 0, icon: CheckCircle2, accent: 'text-emerald-400' },
        ].map((kpi) => {
          const Icon = kpi.icon;
          return (
            <div key={kpi.label} className="glass-card rounded-2xl p-4">
              <div className="flex items-center justify-between">
                <span className="text-xs font-medium text-slate-400">{kpi.label}</span>
                <Icon className={`h-4 w-4 ${kpi.accent}`} />
              </div>
              <div className="mt-2 text-2xl font-bold text-white">{kpi.value}</div>
            </div>
          );
        })}
      </div>

      {/* Charts Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="glass-card rounded-2xl p-5">
          <h2 className="text-sm font-semibold text-white mb-4">Vulnerabilities by Severity</h2>
          {totals?.totalVulnerabilities ? (
            <div className="h-64">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={stats?.charts.bySeverity.filter((d) => d.value > 0)}
                    dataKey="value"
                    nameKey="name"
                    innerRadius={55}
                    outerRadius={88}
                    paddingAngle={3}
                  >
                    {stats?.charts.bySeverity
                      .filter((d) => d.value > 0)
                      .map((entry) => (
                        <Cell key={entry.name} fill={entry.color} />
                      ))}
                  </Pie>
                  <Tooltip
                    contentStyle={{ backgroundColor: '#0F172A', borderColor: '#334155', borderRadius: 10 }}
                  />
                </PieChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <div className="h-64 flex items-center justify-center text-xs text-slate-500">
              No findings recorded yet. Run a scan to view severity distribution.
            </div>
          )}
        </div>

        <div className="glass-card rounded-2xl p-5">
          <h2 className="text-sm font-semibold text-white mb-4">Vulnerabilities by Programming Language</h2>
          {stats?.charts.byLanguage.length ? (
            <div className="h-64">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={stats.charts.byLanguage}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                  <XAxis dataKey="name" stroke="#94A3B8" fontSize={11} />
                  <YAxis stroke="#94A3B8" fontSize={11} allowDecimals={false} />
                  <Tooltip
                    contentStyle={{ backgroundColor: '#0F172A', borderColor: '#334155', borderRadius: 10 }}
                  />
                  <Bar dataKey="count" fill="#3B82F6" radius={[6, 6, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <div className="h-64 flex items-center justify-center text-xs text-slate-500">
              No language statistics yet.
            </div>
          )}
        </div>

        <div className="glass-card rounded-2xl p-5">
          <h2 className="text-sm font-semibold text-white mb-4">Vulnerabilities by Category</h2>
          {stats?.charts.byCategory.length ? (
            <div className="h-64">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={stats.charts.byCategory} layout="vertical" margin={{ left: 24 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                  <XAxis type="number" stroke="#94A3B8" fontSize={11} allowDecimals={false} />
                  <YAxis type="category" dataKey="name" stroke="#94A3B8" fontSize={11} width={120} />
                  <Tooltip
                    contentStyle={{ backgroundColor: '#0F172A', borderColor: '#334155', borderRadius: 10 }}
                  />
                  <Bar dataKey="count" fill="#8B5CF6" radius={[0, 6, 6, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <div className="h-64 flex items-center justify-center text-xs text-slate-500">
              No category breakdown yet.
            </div>
          )}
        </div>

        <div className="glass-card rounded-2xl p-5">
          <h2 className="text-sm font-semibold text-white mb-4">Scan Activity Over Time</h2>
          {stats?.charts.activityOverTime.length ? (
            <div className="h-64">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={stats.charts.activityOverTime}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                  <XAxis dataKey="date" stroke="#94A3B8" fontSize={11} />
                  <YAxis stroke="#94A3B8" fontSize={11} allowDecimals={false} />
                  <Tooltip
                    contentStyle={{ backgroundColor: '#0F172A', borderColor: '#334155', borderRadius: 10 }}
                  />
                  <Area type="monotone" dataKey="scans" stroke="#3B82F6" fill="#3B82F6" fillOpacity={0.2} />
                  <Area type="monotone" dataKey="findings" stroke="#A855F7" fill="#A855F7" fillOpacity={0.2} />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <div className="h-64 flex items-center justify-center text-xs text-slate-500">
              Scan timeline will appear after your first scan.
            </div>
          )}
        </div>
      </div>

      {/* Recent Scanning Activities */}
      <div className="glass-card rounded-2xl p-5">
        <div className="flex items-center justify-between mb-4">
          <h2 className="text-sm font-semibold text-white">Recent Scanning Activities</h2>
          <Link to="/history" className="text-xs font-medium text-blue-400 hover:text-blue-300">
            View all history
          </Link>
        </div>

        {stats?.recentScans.length ? (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-800 text-slate-400">
                  <th className="py-2.5 pr-4 font-medium">Project / File</th>
                  <th className="py-2.5 pr-4 font-medium">Languages</th>
                  <th className="py-2.5 pr-4 font-medium">Engines</th>
                  <th className="py-2.5 pr-4 font-medium">Findings</th>
                  <th className="py-2.5 pr-4 font-medium">Status</th>
                  <th className="py-2.5 text-right font-medium">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {stats.recentScans.map((scan) => (
                  <tr key={scan.id} className="hover:bg-slate-900/50">
                    <td className="py-3 pr-4 font-medium text-white">{scan.project_name}</td>
                    <td className="py-3 pr-4 text-slate-300">
                      {(scan.languages_detected || []).join(', ') || 'Plaintext'}
                    </td>
                    <td className="py-3 pr-4 text-slate-400 uppercase">
                      {(scan.engines_executed || []).join(' + ') || '-'}
                    </td>
                    <td className="py-3 pr-4 font-semibold text-slate-200">
                      {scan.summary?.totalFindings ?? 0}
                    </td>
                    <td className="py-3 pr-4">
                      <span
                        className={`rounded-md px-2 py-0.5 text-[11px] font-semibold uppercase ${
                          scan.status === 'completed'
                            ? 'bg-emerald-500/15 text-emerald-400'
                            : scan.status === 'partial_error'
                            ? 'bg-amber-500/15 text-amber-300'
                            : 'bg-red-500/15 text-red-400'
                        }`}
                      >
                        {scan.status}
                      </span>
                    </td>
                    <td className="py-3 text-right">
                      <Link
                        to={`/scans/${scan.id}`}
                        className="inline-flex items-center gap-1 text-blue-400 hover:text-blue-300 font-medium"
                      >
                        Results
                        <ArrowUpRight className="h-3.5 w-3.5" />
                      </Link>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="rounded-xl border border-dashed border-slate-800 p-8 text-center">
            <p className="text-sm text-slate-400">No security scans performed yet.</p>
            <Link
              to="/scanner"
              className="mt-3 inline-flex items-center gap-1.5 rounded-xl bg-blue-600 px-4 py-2 text-xs font-semibold text-white"
            >
              Upload Code to Scan
            </Link>
          </div>
        )}
      </div>
    </div>
  );
};
