import React, { useMemo, useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  AlertCircle,
  Archive,
  CheckCircle2,
  FileCode2,
  KeyRound,
  Loader2,
  Shield,
  Trash2,
  UploadCloud,
} from 'lucide-react';
import { apiRequest } from '../services/api';

const EXT_LANG_HINT: Record<string, string> = {
  '.py': 'Python',
  '.js': 'JavaScript',
  '.ts': 'TypeScript',
  '.jsx': 'JSX',
  '.tsx': 'TSX',
  '.php': 'PHP',
  '.java': 'Java',
  '.c': 'C',
  '.cpp': 'C++',
  '.cs': 'C#',
  '.go': 'Go',
  '.rb': 'Ruby',
  '.rs': 'Rust',
  '.kt': 'Kotlin',
  '.swift': 'Swift',
  '.dart': 'Dart',
  '.sql': 'SQL',
  '.sh': 'Bash',
  '.ps1': 'PowerShell',
  '.lua': 'Lua',
  '.r': 'R',
  '.scala': 'Scala',
  '.ex': 'Elixir',
  '.clj': 'Clojure',
  '.cls': 'Apex',
  '.sol': 'Solidity',
  '.html': 'HTML',
  '.css': 'CSS',
  '.json': 'JSON',
  '.xml': 'XML',
  '.yml': 'YAML',
  '.yaml': 'YAML',
  '.graphql': 'GraphQL',
  '.tf': 'Terraform',
  '.zip': 'ZIP Project Archive',
};

function guessLanguageHint(fileName: string): string {
  const lower = fileName.toLowerCase();
  if (lower === 'dockerfile' || lower.endsWith('.dockerfile')) return 'Dockerfile';
  const dot = lower.lastIndexOf('.');
  if (dot >= 0) {
    return EXT_LANG_HINT[lower.slice(dot)] || 'Auto-detect on scan';
  }
  return 'Auto-detect on scan';
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export const ScannerPage: React.FC = () => {
  const navigate = useNavigate();
  const inputRef = useRef<HTMLInputElement | null>(null);

  const [files, setFiles] = useState<File[]>([]);
  const [projectName, setProjectName] = useState('');
  const [engineMode, setEngineMode] = useState<'both' | 'semgrep' | 'gitleaks'>('both');
  const [dragging, setDragging] = useState(false);
  const [scanning, setScanning] = useState(false);
  const [progressStage, setProgressStage] = useState('');
  const [error, setError] = useState('');

  const addFiles = (incoming: FileList | null) => {
    if (!incoming) return;
    setError('');
    const list = Array.from(incoming);
    setFiles((prev) => {
      const merged = [...prev];
      for (const f of list) {
        if (!merged.some((existing) => existing.name === f.name && existing.size === f.size)) {
          merged.push(f);
        }
      }
      return merged;
    });
  };

  const removeFile = (index: number) => {
    setFiles((prev) => prev.filter((_, i) => i !== index));
  };

  const totalSize = useMemo(() => files.reduce((acc, f) => acc + f.size, 0), [files]);

  const selectedEngines = useMemo(() => {
    if (engineMode === 'semgrep') return ['semgrep'];
    if (engineMode === 'gitleaks') return ['gitleaks'];
    return ['semgrep', 'gitleaks'];
  }, [engineMode]);

  const handleStartScan = async (e: React.FormEvent) => {
    e.preventDefault();
    if (files.length === 0) {
      setError('Please upload at least one source file or a ZIP project archive.');
      return;
    }

    setError('');
    setScanning(true);
    setProgressStage('Validating upload & creating isolated workspace...');

    try {
      const formData = new FormData();
      for (const f of files) {
        formData.append('files', f);
      }
      formData.append('engines', JSON.stringify(selectedEngines));
      if (projectName.trim()) {
        formData.append('projectName', projectName.trim());
      }

      setTimeout(() => {
        setProgressStage('Running Semgrep SAST & Gitleaks secret detection in isolated scanner...');
      }, 600);

      const res = await apiRequest<{ scanId: string }>('/scans', {
        method: 'POST',
        body: formData,
      });

      navigate(`/scans/${res.scanId}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Security scan failed.');
      setScanning(false);
      setProgressStage('');
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-white tracking-tight">Code Security Scanner</h1>
        <p className="text-sm text-slate-400">
          Upload individual source files, multi-file sets, or ZIP archives (max 1 MiB/file, 10 MiB total). Code is analysed statically and never executed.
        </p>
      </div>

      {error && (
        <div className="flex items-start gap-2.5 rounded-xl border border-red-500/40 bg-red-500/10 px-4 py-3 text-sm text-red-300">
          <AlertCircle className="h-5 w-5 shrink-0 mt-0.5 text-red-400" />
          <div>
            <p className="font-semibold">Scan Blocked or Failed</p>
            <p className="text-xs text-red-200/90 mt-0.5">{error}</p>
          </div>
        </div>
      )}

      <form onSubmit={handleStartScan} className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="lg:col-span-2 space-y-5">
          {/* Drag and Drop Area */}
          <div
            onDragOver={(e) => {
              e.preventDefault();
              setDragging(true);
            }}
            onDragLeave={() => setDragging(false)}
            onDrop={(e) => {
              e.preventDefault();
              setDragging(false);
              addFiles(e.dataTransfer.files);
            }}
            onClick={() => inputRef.current?.click()}
            className={`cursor-pointer rounded-2xl border-2 border-dashed p-10 text-center transition ${
              dragging
                ? 'border-blue-400 bg-blue-500/10'
                : 'border-slate-700 bg-slate-900/50 hover:border-blue-500/60 hover:bg-slate-900/80'
            }`}
          >
            <input
              ref={inputRef}
              type="file"
              multiple
              onChange={(e) => addFiles(e.target.files)}
              className="hidden"
            />
            <div className="mx-auto mb-3 flex h-14 w-14 items-center justify-center rounded-2xl bg-blue-500/15 border border-blue-500/30 text-blue-400">
              <UploadCloud className="h-7 w-7" />
            </div>
            <p className="text-sm font-semibold text-white">
              Drag &amp; drop source code files or a .zip project archive here
            </p>
            <p className="mt-1 text-xs text-slate-400">
              Supports Python, JS/TS, PHP, Java, Go, C/C++, C#, Rust, Ruby, Solidity, Terraform, Dockerfile, Kubernetes YAML &amp; more
            </p>
            <button
              type="button"
              className="mt-4 rounded-xl border border-slate-700 bg-slate-800 px-4 py-2 text-xs font-medium text-slate-200 hover:bg-slate-700"
            >
              Browse Files
            </button>
          </div>

          {/* Uploaded File Queue */}
          <div className="glass-card rounded-2xl p-5">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3 mb-3">
              <div className="text-sm font-semibold text-white">
                Selected Files ({files.length})
              </div>
              <div className="text-xs text-slate-400">
                Total Size: <span className="font-mono text-slate-200">{formatBytes(totalSize)}</span> / 10 MB
              </div>
            </div>

            {files.length === 0 ? (
              <p className="text-xs text-slate-500 py-6 text-center">No files queued yet.</p>
            ) : (
              <div className="divide-y divide-slate-800/70 max-h-72 overflow-y-auto">
                {files.map((file, idx) => (
                  <div key={`${file.name}-${idx}`} className="flex items-center justify-between gap-3 py-2.5">
                    <div className="flex items-center gap-3 min-w-0">
                      {file.name.toLowerCase().endsWith('.zip') ? (
                        <Archive className="h-4 w-4 shrink-0 text-purple-400" />
                      ) : (
                        <FileCode2 className="h-4 w-4 shrink-0 text-blue-400" />
                      )}
                      <div className="min-w-0">
                        <p className="truncate text-xs font-medium text-white">{file.name}</p>
                        <p className="text-[11px] text-slate-400">
                          {guessLanguageHint(file.name)} &bull; {formatBytes(file.size)}
                        </p>
                      </div>
                    </div>
                    <div className="flex items-center gap-2">
                      <span className="inline-flex items-center gap-1 rounded bg-emerald-500/10 px-2 py-0.5 text-[10px] font-medium text-emerald-400">
                        <CheckCircle2 className="h-3 w-3" />
                        Ready
                      </span>
                      <button
                        type="button"
                        onClick={() => removeFile(idx)}
                        className="rounded-lg p-1 text-slate-400 hover:bg-red-500/10 hover:text-red-400"
                        aria-label={`Remove ${file.name}`}
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>

        {/* Configuration Sidebar */}
        <div className="glass-card rounded-2xl p-5 h-fit space-y-5">
          <div>
            <label htmlFor="projectName" className="block text-xs font-medium text-slate-300 mb-1.5">
              Project / Scan Name (Optional)
            </label>
            <input
              id="projectName"
              type="text"
              value={projectName}
              onChange={(e) => setProjectName(e.target.value)}
              placeholder="e.g. Payment Gateway API"
              className="w-full rounded-xl border border-slate-700 bg-slate-950/80 px-3.5 py-2 text-sm text-white placeholder-slate-500 focus:border-blue-500 focus:outline-none"
            />
          </div>

          <div>
            <span className="block text-xs font-medium text-slate-300 mb-2">Select Scanning Engines</span>
            <div className="space-y-2">
              {[
                {
                  id: 'both' as const,
                  title: 'Both Engines (Recommended)',
                  desc: 'Semgrep SAST + Gitleaks secret detection',
                  icon: Shield,
                },
                {
                  id: 'semgrep' as const,
                  title: 'Semgrep SAST Only',
                  desc: 'Static code vulnerability & IaC rules',
                  icon: FileCode2,
                },
                {
                  id: 'gitleaks' as const,
                  title: 'Gitleaks Secrets Only',
                  desc: 'API keys, tokens, passwords & private keys',
                  icon: KeyRound,
                },
              ].map((opt) => {
                const Icon = opt.icon;
                const active = engineMode === opt.id;
                return (
                  <button
                    key={opt.id}
                    type="button"
                    onClick={() => setEngineMode(opt.id)}
                    className={`w-full text-left rounded-xl border p-3 transition flex items-start gap-3 ${
                      active
                        ? 'border-blue-500 bg-blue-500/10'
                        : 'border-slate-800 bg-slate-950/50 hover:border-slate-700'
                    }`}
                  >
                    <Icon className={`h-4 w-4 mt-0.5 shrink-0 ${active ? 'text-blue-400' : 'text-slate-400'}`} />
                    <div>
                      <div className="text-xs font-semibold text-white">{opt.title}</div>
                      <div className="text-[11px] text-slate-400">{opt.desc}</div>
                    </div>
                  </button>
                );
              })}
            </div>
          </div>

          <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-3 text-[11px] text-slate-400 space-y-1">
            <div className="font-semibold text-slate-300">Isolation Protections Active</div>
            <p>&bull; Path traversal &amp; ZIP bomb checks enforced</p>
            <p>&bull; Binary files &amp; build script execution blocked</p>
            <p>&bull; Secrets automatically masked before storage</p>
          </div>

          <button
            type="submit"
            disabled={scanning || files.length === 0}
            className="w-full inline-flex items-center justify-center gap-2 rounded-xl bg-gradient-to-r from-blue-600 to-purple-600 py-3 text-sm font-semibold text-white shadow-lg shadow-blue-950/50 hover:brightness-110 disabled:opacity-50 transition"
          >
            {scanning ? (
              <>
                <Loader2 className="h-4 w-4 animate-spin" />
                Scanning Code...
              </>
            ) : (
              'Launch Security Scan'
            )}
          </button>

          {scanning && progressStage && (
            <div className="rounded-xl border border-blue-500/30 bg-blue-500/10 p-3 text-xs text-blue-200">
              {progressStage}
            </div>
          )}
        </div>
      </form>
    </div>
  );
};
