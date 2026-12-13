import React, { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { CheckCircle2, KeyRound, LogOut, RefreshCw, ShieldCheck, User as UserIcon } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { apiRequest } from '../services/api';
import type { SystemHealth } from '../types';

export const SettingsPage: React.FC = () => {
  const { user, refreshUser, logout } = useAuth();
  const navigate = useNavigate();

  const [fullName, setFullName] = useState(user?.fullName || '');
  const [email, setEmail] = useState(user?.email || '');
  const [profileMsg, setProfileMsg] = useState('');
  const [profileErr, setProfileErr] = useState('');

  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [pwdMsg, setPwdMsg] = useState('');
  const [pwdErr, setPwdErr] = useState('');

  const [health, setHealth] = useState<SystemHealth | null>(null);
  const [checking, setChecking] = useState(false);

  const loadHealth = async (deep = false) => {
    setChecking(true);
    try {
      const res = await apiRequest<SystemHealth>(`/health${deep ? '?deep=true' : ''}`);
      setHealth(res);
    } catch {
      setHealth(null);
    } finally {
      setChecking(false);
    }
  };

  useEffect(() => {
    loadHealth(false);
  }, []);

  const handleProfileSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setProfileMsg('');
    setProfileErr('');
    try {
      const res = await apiRequest<{ message: string }>('/auth/profile', {
        method: 'PATCH',
        body: JSON.stringify({ fullName: fullName.trim(), email: email.trim() }),
      });
      await refreshUser();
      setProfileMsg(res.message);
    } catch (err) {
      setProfileErr(err instanceof Error ? err.message : 'Failed to update profile.');
    }
  };

  const handlePasswordChange = async (e: React.FormEvent) => {
    e.preventDefault();
    setPwdMsg('');
    setPwdErr('');
    try {
      const res = await apiRequest<{ message: string }>('/auth/change-password', {
        method: 'POST',
        body: JSON.stringify({ currentPassword, newPassword, confirmPassword }),
      });
      setPwdMsg(res.message);
      setCurrentPassword('');
      setNewPassword('');
      setConfirmPassword('');
    } catch (err) {
      setPwdErr(err instanceof Error ? err.message : 'Failed to update password.');
    }
  };

  const handleLogout = async () => {
    await logout();
    navigate('/login');
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-white tracking-tight">Account &amp; Scanner Settings</h1>
        <p className="text-sm text-slate-400">
          Manage your account credentials and inspect live security engine availability
        </p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Profile Settings */}
        <form onSubmit={handleProfileSave} className="glass-card rounded-2xl p-6 space-y-4">
          <div className="flex items-center gap-2 text-sm font-semibold text-white">
            <UserIcon className="h-4 w-4 text-blue-400" />
            Profile Information
          </div>
          {profileMsg && <div className="text-xs text-emerald-400">{profileMsg}</div>}
          {profileErr && <div className="text-xs text-red-400">{profileErr}</div>}

          <div>
            <label className="block text-xs text-slate-300 mb-1">Full Name</label>
            <input
              type="text"
              required
              value={fullName}
              onChange={(e) => setFullName(e.target.value)}
              className="w-full rounded-xl border border-slate-700 bg-slate-950 px-3.5 py-2 text-sm text-white"
            />
          </div>
          <div>
            <label className="block text-xs text-slate-300 mb-1">Email Address</label>
            <input
              type="email"
              required
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              className="w-full rounded-xl border border-slate-700 bg-slate-950 px-3.5 py-2 text-sm text-white"
            />
          </div>
          <div className="text-xs text-slate-400">
            Role: <span className="font-semibold uppercase text-blue-300">{user?.role}</span>
          </div>
          <div className="flex items-center justify-between pt-2">
            <button
              type="submit"
              className="rounded-xl bg-blue-600 px-4 py-2 text-xs font-semibold text-white hover:bg-blue-500"
            >
              Save Profile
            </button>
            <button
              type="button"
              onClick={handleLogout}
              className="inline-flex items-center gap-1.5 rounded-xl border border-slate-700 px-3.5 py-2 text-xs text-slate-300 hover:border-red-500/40 hover:text-red-300"
            >
              <LogOut className="h-3.5 w-3.5" />
              Logout
            </button>
          </div>
        </form>

        {/* Password Management */}
        <form onSubmit={handlePasswordChange} className="glass-card rounded-2xl p-6 space-y-4">
          <div className="flex items-center gap-2 text-sm font-semibold text-white">
            <KeyRound className="h-4 w-4 text-purple-400" />
            Password Management
          </div>
          {pwdMsg && <div className="text-xs text-emerald-400">{pwdMsg}</div>}
          {pwdErr && <div className="text-xs text-red-400">{pwdErr}</div>}

          <div>
            <label className="block text-xs text-slate-300 mb-1">Current Password</label>
            <input
              type="password"
              required
              value={currentPassword}
              onChange={(e) => setCurrentPassword(e.target.value)}
              className="w-full rounded-xl border border-slate-700 bg-slate-950 px-3.5 py-2 text-sm text-white"
            />
          </div>
          <div>
            <label className="block text-xs text-slate-300 mb-1">New Password</label>
            <input
              type="password"
              required
              value={newPassword}
              onChange={(e) => setNewPassword(e.target.value)}
              className="w-full rounded-xl border border-slate-700 bg-slate-950 px-3.5 py-2 text-sm text-white"
            />
          </div>
          <div>
            <label className="block text-xs text-slate-300 mb-1">Confirm New Password</label>
            <input
              type="password"
              required
              value={confirmPassword}
              onChange={(e) => setConfirmPassword(e.target.value)}
              className="w-full rounded-xl border border-slate-700 bg-slate-950 px-3.5 py-2 text-sm text-white"
            />
          </div>
          <button
            type="submit"
            className="rounded-xl bg-purple-600 px-4 py-2 text-xs font-semibold text-white hover:bg-purple-500"
          >
            Update Password
          </button>
        </form>
      </div>

      {/* Scanner Status Panel */}
      <div className="glass-card rounded-2xl p-6 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2 text-sm font-semibold text-white">
            <ShieldCheck className="h-4 w-4 text-emerald-400" />
            Scanner Service Status
          </div>
          <button
            type="button"
            onClick={() => loadHealth(true)}
            disabled={checking}
            className="inline-flex items-center gap-1.5 rounded-xl border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs text-slate-200 hover:border-blue-500/40"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${checking ? 'animate-spin' : ''}`} />
            Verify Live Test Scans
          </button>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-xs">
          <div className="rounded-xl border border-slate-800 bg-slate-950/60 p-4 space-y-1">
            <div className="font-semibold text-white">Semgrep CLI</div>
            <p className="text-slate-400">
              Status:{' '}
              <span className={health?.semgrep.online ? 'text-emerald-400' : 'text-red-400'}>
                {health?.semgrep.online ? 'Installed & Online' : 'Offline'}
              </span>
            </p>
            <p className="text-slate-400">Version: {health?.semgrep.version || 'N/A'}</p>
            <p className="text-slate-400">
              Rulesets: {(health?.configuredRulesets || []).join(', ') || 'Default'}
            </p>
          </div>

          <div className="rounded-xl border border-slate-800 bg-slate-950/60 p-4 space-y-1">
            <div className="font-semibold text-white">Gitleaks CLI</div>
            <p className="text-slate-400">
              Status:{' '}
              <span className={health?.gitleaks.online ? 'text-emerald-400' : 'text-red-400'}>
                {health?.gitleaks.online ? 'Installed & Online' : 'Offline'}
              </span>
            </p>
            <p className="text-slate-400">Version: {health?.gitleaks.version || 'N/A'}</p>
            <p className="text-slate-400">Masking: Automatic redaction enabled</p>
          </div>

          <div className="rounded-xl border border-slate-800 bg-slate-950/60 p-4 space-y-1">
            <div className="font-semibold text-white">Scanner API &amp; Database</div>
            <p className="text-slate-400">
              Scanner API:{' '}
              <span className={health?.scannerService.online ? 'text-emerald-400' : 'text-red-400'}>
                {health?.scannerService.status || 'Unknown'}
              </span>
            </p>
            <p className="text-slate-400">
              Database: {health?.database.connected ? health.database.engine : 'Disconnected'}
            </p>
            <p className="text-slate-400 inline-flex items-center gap-1">
              <CheckCircle2 className="h-3.5 w-3.5 text-emerald-400" />
              Checked {health?.backend.timestamp ? new Date(health.backend.timestamp).toLocaleTimeString() : '-'}
            </p>
          </div>
        </div>
      </div>
    </div>
  );
};
