import React, { useState } from 'react';
import { Check, Copy, Columns, Code2 } from 'lucide-react';

interface CodeDiffViewerProps {
  originalCode: string;
  correctedCode: string;
  language: string;
}

export const CodeDiffViewer: React.FC<CodeDiffViewerProps> = ({
  originalCode,
  correctedCode,
  language,
}) => {
  const [tab, setTab] = useState<'compare' | 'original' | 'corrected'>('compare');
  const [copied, setCopied] = useState(false);

  const handleCopy = async () => {
    await navigator.clipboard.writeText(correctedCode);
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  };

  const origLines = (originalCode || '').split('\n');
  const fixLines = (correctedCode || '').split('\n');

  return (
    <div className="rounded-xl border border-slate-800 bg-[#070B14] overflow-hidden">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 bg-slate-900/70 px-3 py-2">
        <div className="flex items-center gap-1.5">
          <button
            type="button"
            onClick={() => setTab('compare')}
            className={`inline-flex items-center gap-1.5 rounded-lg px-2.5 py-1 text-xs font-medium transition ${
              tab === 'compare'
                ? 'bg-blue-600/20 text-blue-300 border border-blue-500/40'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            <Columns className="h-3.5 w-3.5" />
            Compare Changes
          </button>
          <button
            type="button"
            onClick={() => setTab('original')}
            className={`inline-flex items-center gap-1.5 rounded-lg px-2.5 py-1 text-xs font-medium transition ${
              tab === 'original'
                ? 'bg-red-500/15 text-red-300 border border-red-500/40'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            <Code2 className="h-3.5 w-3.5" />
            Original Code
          </button>
          <button
            type="button"
            onClick={() => setTab('corrected')}
            className={`inline-flex items-center gap-1.5 rounded-lg px-2.5 py-1 text-xs font-medium transition ${
              tab === 'corrected'
                ? 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/40'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            <Code2 className="h-3.5 w-3.5" />
            Corrected Code
          </button>
        </div>
        <div className="flex items-center gap-2">
          <span className="text-[11px] font-mono text-slate-400">{language}</span>
          <button
            type="button"
            onClick={handleCopy}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800/80 px-2.5 py-1 text-xs text-slate-200 hover:bg-slate-700 transition"
          >
            {copied ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
            {copied ? 'Copied' : 'Copy Fixed Code'}
          </button>
        </div>
      </div>

      {tab === 'compare' && (
        <div className="grid grid-cols-1 lg:grid-cols-2 divide-y lg:divide-y-0 lg:divide-x divide-slate-800">
          <div className="p-3 overflow-x-auto bg-red-950/10">
            <div className="mb-1.5 text-[11px] font-semibold uppercase tracking-wider text-red-400">
              Original Vulnerable Code (Masked)
            </div>
            <pre className="text-xs font-mono leading-relaxed text-slate-200">
              {origLines.map((line, i) => (
                <div key={i} className="bg-red-500/10 border-l-2 border-red-500/70 pl-2 pr-2 py-0.5">
                  <span className="select-none text-red-400/80 mr-2">-</span>
                  {line}
                </div>
              ))}
            </pre>
          </div>
          <div className="p-3 overflow-x-auto bg-emerald-950/10">
            <div className="mb-1.5 text-[11px] font-semibold uppercase tracking-wider text-emerald-400">
              Proposed Secure Replacement
            </div>
            <pre className="text-xs font-mono leading-relaxed text-slate-200">
              {fixLines.map((line, i) => (
                <div key={i} className="bg-emerald-500/10 border-l-2 border-emerald-500/70 pl-2 pr-2 py-0.5">
                  <span className="select-none text-emerald-400/80 mr-2">+</span>
                  {line}
                </div>
              ))}
            </pre>
          </div>
        </div>
      )}

      {tab === 'original' && (
        <pre className="p-3 text-xs font-mono leading-relaxed text-red-200 overflow-x-auto bg-red-950/10">
          {originalCode}
        </pre>
      )}

      {tab === 'corrected' && (
        <pre className="p-3 text-xs font-mono leading-relaxed text-emerald-200 overflow-x-auto bg-emerald-950/10">
          {correctedCode}
        </pre>
      )}
    </div>
  );
};
