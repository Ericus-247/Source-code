import React from 'react';
import { Link } from 'react-router-dom';
import {
  ArrowRight,
  CheckCircle2,
  Code2,
  Container,
  FileDown,
  KeyRound,
  Lock,
  ShieldCheck,
  Sparkles,
} from 'lucide-react';
import { SecureCodeLogo } from '../components/Logo';
import { useAuth } from '../context/AuthContext';

const SUPPORTED_HIGHLIGHTS = [
  { group: 'Web & Backend', items: 'Python, JavaScript, TypeScript, JSX, TSX, PHP, Java, Go, Ruby, C#, Kotlin, Scala' },
  { group: 'Systems & Mobile', items: 'C, C++, Rust, Swift, Dart, Lua, R, Elixir, Clojure, Bash, PowerShell, SQL' },
  { group: 'IaC, Config & Smart Contracts', items: 'Dockerfile, Terraform, Kubernetes YAML, Solidity, Apex, HTML, JSON, XML, YAML' },
];

export const LandingPage: React.FC = () => {
  const { user } = useAuth();

  return (
    <div className="min-h-screen bg-[#060913] text-slate-100 cyber-grid-bg">
      {/* Top Navbar */}
      <header className="sticky top-0 z-30 border-b border-slate-800/80 bg-[#060913]/85 backdrop-blur-md">
        <div className="mx-auto flex max-w-7xl items-center justify-between px-4 sm:px-6 py-4">
          <SecureCodeLogo />
          <div className="flex items-center gap-3">
            {user ? (
              <Link
                to="/dashboard"
                className="inline-flex items-center gap-2 rounded-xl bg-gradient-to-r from-blue-600 to-purple-600 px-4 py-2 text-sm font-semibold text-white shadow-lg shadow-blue-900/40 hover:opacity-95 transition"
              >
                Go to Dashboard
                <ArrowRight className="h-4 w-4" />
              </Link>
            ) : (
              <>
                <Link
                  to="/login"
                  className="rounded-xl border border-slate-700 bg-slate-900/70 px-4 py-2 text-sm font-medium text-slate-200 hover:border-slate-500 transition"
                >
                  Sign In
                </Link>
                <Link
                  to="/register"
                  className="inline-flex items-center gap-1.5 rounded-xl bg-gradient-to-r from-blue-600 to-purple-600 px-4 py-2 text-sm font-semibold text-white shadow-lg shadow-blue-900/40 hover:opacity-95 transition"
                >
                  Create Account
                  <ArrowRight className="h-4 w-4" />
                </Link>
              </>
            )}
          </div>
        </div>
      </header>

      {/* Hero Section */}
      <section className="mx-auto max-w-7xl px-4 sm:px-6 pt-16 pb-20 lg:pt-24 lg:pb-24">
        <div className="mx-auto max-w-3xl text-center">
          <div className="mb-5 inline-flex items-center gap-2 rounded-full border border-blue-500/30 bg-blue-500/10 px-3.5 py-1.5 text-xs font-semibold text-blue-300">
            <ShieldCheck className="h-4 w-4 text-blue-400" />
            Powered by Real Semgrep SAST &amp; Gitleaks Secret Detection
          </div>
          <h1 className="text-4xl sm:text-5xl lg:text-6xl font-extrabold tracking-tight text-white leading-tight">
            Ship Secure Software Without{' '}
            <span className="bg-gradient-to-r from-blue-400 via-indigo-400 to-purple-400 bg-clip-text text-transparent">
              Hidden Vulnerabilities
            </span>
          </h1>
          <p className="mt-5 text-base sm:text-lg text-slate-300 leading-relaxed">
            Detect Vulnerabilities. Understand Risks. Fix Code. Build Secure Software. Upload files or entire
            repositories to run isolated static analysis, detect exposed secrets, inspect clear beginner-friendly
            explanations, and validate secure code fixes.
          </p>
          <div className="mt-8 flex flex-wrap items-center justify-center gap-4">
            <Link
              to={user ? '/scanner' : '/register'}
              className="inline-flex items-center gap-2 rounded-xl bg-gradient-to-r from-blue-600 via-indigo-600 to-purple-600 px-6 py-3.5 text-sm font-semibold text-white shadow-xl shadow-blue-900/40 hover:brightness-110 transition"
            >
              Start Security Scan
              <ArrowRight className="h-4 w-4" />
            </Link>
            <Link
              to="/login"
              className="inline-flex items-center gap-2 rounded-xl border border-slate-700 bg-slate-900/80 px-6 py-3.5 text-sm font-semibold text-slate-200 hover:border-blue-500/50 transition"
            >
              Sign In to Console
            </Link>
          </div>
        </div>

        {/* Core Feature Grid */}
        <div className="mt-16 grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-5">
          {[
            {
              icon: Code2,
              title: 'Semgrep SAST Analysis',
              desc: 'Detects SQL injection, XSS, command injection, path traversal, weak cryptography, insecure TLS, and IaC misconfigurations.',
            },
            {
              icon: KeyRound,
              title: 'Gitleaks Secret Scanning',
              desc: 'Identifies leaked API keys, AWS tokens, GitHub PATs, private keys, JWT secrets, and database credentials with automatic evidence masking.',
            },
            {
              icon: Sparkles,
              title: 'AI-Assisted Remediation & Re-Scan',
              desc: 'Generates language-preserving code fixes, shows side-by-side diffs, requires explicit approval, and re-runs scanners to validate.',
            },
            {
              icon: Container,
              title: 'Isolated Scanner Architecture',
              desc: 'Uploaded code is never executed or installed. Scans run inside disposable workspaces with strict size, path, and timeout protections.',
            },
            {
              icon: Lock,
              title: 'Role-Based Access & Ownership',
              desc: 'Encrypted password hashing, protected sessions, user-scoped scan history, and dedicated administrator telemetry.',
            },
            {
              icon: FileDown,
              title: 'PDF & JSON Security Reports',
              desc: 'Export audit-ready PDF and structured JSON reports with CWE/OWASP mappings, masked evidence, and validation summaries.',
            },
          ].map((feat) => {
            const Icon = feat.icon;
            return (
              <div key={feat.title} className="glass-card rounded-2xl p-6 hover:border-blue-500/40 transition">
                <div className="mb-4 inline-flex h-11 w-11 items-center justify-center rounded-xl bg-blue-500/15 border border-blue-500/30 text-blue-400">
                  <Icon className="h-5 w-5" />
                </div>
                <h3 className="text-base font-semibold text-white">{feat.title}</h3>
                <p className="mt-2 text-sm text-slate-400 leading-relaxed">{feat.desc}</p>
              </div>
            );
          })}
        </div>

        {/* Honest Multi-Language Coverage */}
        <div className="mt-16 glass-card rounded-2xl p-6 sm:p-8">
          <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4 border-b border-slate-800 pb-5">
            <div>
              <h2 className="text-xl font-bold text-white">Transparent Multi-Language Coverage</h2>
              <p className="mt-1 text-sm text-slate-400">
                SecureCode AI automatically detects languages and explicitly communicates actual Semgrep SAST vs. Gitleaks coverage.
              </p>
            </div>
            <span className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-500/10 border border-emerald-500/30 px-3 py-1.5 text-xs font-medium text-emerald-300">
              <CheckCircle2 className="h-4 w-4" />
              No Fabricated Findings
            </span>
          </div>
          <div className="mt-6 grid grid-cols-1 md:grid-cols-3 gap-5">
            {SUPPORTED_HIGHLIGHTS.map((item) => (
              <div key={item.group} className="rounded-xl border border-slate-800 bg-slate-950/60 p-4">
                <h3 className="text-sm font-semibold text-blue-300">{item.group}</h3>
                <p className="mt-2 text-xs text-slate-400 leading-relaxed">{item.items}</p>
              </div>
            ))}
          </div>
        </div>
      </section>
    </div>
  );
};
