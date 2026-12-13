import React from 'react';

interface LogoProps {
  compact?: boolean;
  showTagline?: boolean;
}

export const SecureCodeLogo: React.FC<LogoProps> = ({ compact = false, showTagline = false }) => {
  return (
    <div className="flex items-center gap-3 select-none">
      <div className="relative flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-gradient-to-br from-blue-500/20 via-indigo-500/20 to-purple-600/25 border border-blue-500/40 shadow-lg shadow-blue-950/50">
        <svg
          viewBox="0 0 36 36"
          className="h-7 w-7"
          fill="none"
          xmlns="http://www.w3.org/2000/svg"
          aria-hidden="true"
        >
          <defs>
            <linearGradient id="scShieldGrad" x1="4" y1="3" x2="32" y2="33" gradientUnits="userSpaceOnUse">
              <stop offset="0%" stopColor="#60A5FA" />
              <stop offset="55%" stopColor="#6366F1" />
              <stop offset="100%" stopColor="#A855F7" />
            </linearGradient>
          </defs>
          <path
            d="M18 3L6 8V16.8C6 24.4 11.1 30.9 18 33C24.9 30.9 30 24.4 30 16.8V8L18 3Z"
            fill="url(#scShieldGrad)"
            fillOpacity="0.18"
            stroke="url(#scShieldGrad)"
            strokeWidth="2"
            strokeLinejoin="round"
          />
          <path
            d="M14 14.5L10.8 17.5L14 20.5M22 14.5L25.2 17.5L22 20.5M19.5 13L16.5 22"
            stroke="#E2E8F0"
            strokeWidth="2"
            strokeLinecap="round"
            strokeLinejoin="round"
          />
        </svg>
      </div>
      {!compact && (
        <div className="flex flex-col">
          <div className="flex items-center gap-1.5">
            <span className="text-lg font-bold tracking-tight text-white">SecureCode</span>
            <span className="rounded-md bg-gradient-to-r from-blue-500 to-purple-500 px-1.5 py-0.5 text-[10px] font-bold uppercase tracking-wider text-white">
              AI
            </span>
          </div>
          {showTagline && (
            <span className="text-[11px] text-slate-400">
              Detect Vulnerabilities. Understand Risks. Fix Code. Build Secure Software.
            </span>
          )}
        </div>
      )}
    </div>
  );
};
