import React from 'react';
import type { Severity } from '../types';

const SEVERITY_STYLES: Record<Severity, string> = {
  critical: 'bg-red-500/15 text-red-400 border-red-500/40',
  high: 'bg-orange-500/15 text-orange-400 border-orange-500/40',
  medium: 'bg-amber-500/15 text-amber-300 border-amber-500/40',
  low: 'bg-blue-500/15 text-blue-400 border-blue-500/40',
  informational: 'bg-slate-500/15 text-slate-300 border-slate-500/40',
};

export const SeverityBadge: React.FC<{ severity: Severity }> = ({ severity }) => (
  <span
    className={`inline-flex items-center rounded-md border px-2 py-0.5 text-[11px] font-semibold uppercase tracking-wide ${
      SEVERITY_STYLES[severity] || SEVERITY_STYLES.informational
    }`}
  >
    {severity}
  </span>
);
