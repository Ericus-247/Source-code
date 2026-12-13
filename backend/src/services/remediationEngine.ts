import type { ScannerFindingRaw } from './scannerClient.js';

export interface VulnerabilityExplanation {
  whatItIs: string;
  whyVulnerable: string;
  howExploited: string;
  securityImpact: string;
  whyFixIsSafer: string;
}

export interface RemediationProposal {
  autoFixReliable: boolean;
  startLine: number;
  endLine: number;
  originalCode: string;
  correctedCode: string;
  patchedFullContent: string | null;
  explanationOfCorrection: string;
  bestPracticesApplied: string[];
  dependenciesRequired: string[];
  configurationInstructions: string[];
  assumptions: string[];
  manualGuidance: string | null;
}

export function buildExplanation(finding: ScannerFindingRaw): VulnerabilityExplanation {
  const vtype = finding.vulnerability_type;

  switch (vtype) {
    case 'SQL Injection':
      return {
        whatItIs:
          'SQL Injection (CWE-89) occurs when untrusted user input is concatenated or formatted directly into a database query string.',
        whyVulnerable:
          'Because input is merged into the SQL command text before parsing, the database cannot distinguish SQL syntax from data.',
        howExploited:
          "An attacker can supply crafted input such as `' OR '1'='1` or `UNION SELECT` payloads to alter query logic, bypass authentication, or dump tables.",
        securityImpact:
          'Unauthorized database read/modification, account takeover, full data exfiltration, or destructive schema tampering.',
        whyFixIsSafer:
          'Parameterized queries (prepared statements) send SQL structure and parameter values separately so the database treats input strictly as literal data.',
      };
    case 'Cross-Site Scripting (XSS)':
      return {
        whatItIs:
          'Cross-Site Scripting (CWE-79) happens when untrusted data is rendered into HTML or the DOM without context-appropriate encoding or sanitization.',
        whyVulnerable:
          'Inserting raw strings into HTML sinks (`innerHTML`, `dangerouslySetInnerHTML`, unescaped templates) allows browser parsers to interpret data as executable JavaScript.',
        howExploited:
          'Attackers inject `<script>` tags or event handlers like `<img src=x onerror=...>` into input fields or URL parameters viewed by other users.',
        securityImpact:
          'Session hijacking, token theft, unauthorized actions on behalf of victims, and phishing overlays.',
        whyFixIsSafer:
          'Using safe text APIs (`textContent`) or explicit HTML escaping neutralizes active markup characters so browsers render them strictly as text.',
      };
    case 'Command Injection':
      return {
        whatItIs:
          'OS Command Injection (CWE-78) occurs when untrusted input is passed into a system shell interpreter (`os.system`, `shell=True`, `child_process.exec`).',
        whyVulnerable:
          'Shell interpreters parse metacharacters (`;`, `&&`, `|`, backticks, `$()`) to chain additional OS commands.',
        howExploited:
          'Supplying `; cat /etc/passwd` or `&& whoami` inside a filename or argument field executes arbitrary OS commands with server privileges.',
        securityImpact:
          'Complete host compromise, lateral movement, data theft, ransomware deployment, or service destruction.',
        whyFixIsSafer:
          'Invoking binaries directly with an argument array (`shell=False` / `execFile`) bypasses the shell interpreter so arguments cannot spawn extra commands.',
      };
    case 'Hardcoded Credentials':
      return {
        whatItIs:
          'Hardcoded Credentials / Exposed Secrets (CWE-798) means API keys, passwords, tokens, or private keys are embedded directly in source code or configuration files.',
        whyVulnerable:
          'Anyone with repository access, build logs, or compiled artifacts can extract plaintext secrets; secrets also persist in Git history.',
        howExploited:
          'Automated scanners and attackers continuously harvest leaked keys from source repositories to authenticate against cloud APIs and databases.',
        securityImpact:
          'Immediate unauthorized access to production databases, cloud infrastructure, third-party billing, or signing keys.',
        whyFixIsSafer:
          'Loading credentials from environment variables or a dedicated secrets manager decouples secret lifecycle from source code and supports rotation.',
      };
    case 'Path Traversal':
      return {
        whatItIs:
          'Path Traversal (CWE-22) occurs when user-supplied filenames or paths are joined with a base directory without canonicalization and boundary checking.',
        whyVulnerable:
          'Sequences like `../` or `..\\` cause the filesystem to walk upward out of the intended folder.',
        howExploited:
          'Requesting `../../../../etc/passwd` or `..\\\\..\\\\.env` tricks the application into reading or overwriting sensitive host files.',
        securityImpact:
          'Disclosure of source code, environment secrets, OS credentials, or arbitrary file write leading to code execution.',
        whyFixIsSafer:
          'Resolving the canonical real path (`realpath` / `path.resolve`) and verifying it starts with the resolved base directory blocks directory escape.',
      };
    case 'Insecure TLS Configuration':
      return {
        whatItIs:
          'Insecure TLS Certificate Validation (CWE-295) disables verification of the remote server’s X.509 certificate or hostname.',
        whyVulnerable:
          'With `verify=False`, `rejectUnauthorized: false`, or `InsecureSkipVerify: true`, the client accepts self-signed, expired, or forged certificates.',
        howExploited:
          'An attacker on the network path can intercept HTTPS traffic (Man-in-the-Middle) using a spoofed certificate without raising an error.',
        securityImpact:
          'Silent interception and tampering of credentials, API tokens, and sensitive payloads in transit.',
        whyFixIsSafer:
          'Enabling strict TLS verification ensures cryptographic identity validation against trusted Certificate Authorities.',
      };
    case 'Weak Cryptography':
      return {
        whatItIs:
          'Weak Cryptography (CWE-327) relies on broken algorithms like MD5, SHA-1, DES, or ECB block mode.',
        whyVulnerable:
          'MD5 and SHA-1 suffer from practical collision attacks, DES uses an easily brute-forced 56-bit key, and ECB leaks plaintext patterns.',
        howExploited:
          'Attackers can forge colliding hashes, crack unsalted fast hashes with GPUs, or infer encrypted blocks in ECB mode.',
        securityImpact:
          'Broken data integrity, forged signatures, and compromised confidentiality.',
        whyFixIsSafer:
          'Modern SHA-256/SHA-3 digests (or Argon2/bcrypt for passwords) and authenticated AES-GCM encryption resist known cryptanalysis.',
      };
    case 'Insecure Deserialization':
      return {
        whatItIs:
          'Insecure Deserialization (CWE-502) reconstructs native objects from untrusted byte streams or YAML documents using unsafe loaders.',
        whyVulnerable:
          'Formats like Python `pickle` or `yaml.load(..., Loader=yaml.Loader)` can invoke arbitrary constructors and functions during parsing.',
        howExploited:
          'An attacker sends a crafted serialized payload that triggers `__reduce__` or YAML object tags to execute OS commands upon load.',
        securityImpact:
          'Immediate Remote Code Execution (RCE) or denial of service.',
        whyFixIsSafer:
          'Using data-only parsers such as `json.loads()` or `yaml.safe_load()` prevents instantiation of arbitrary executable types.',
      };
    case 'Unsafe Code Evaluation':
      return {
        whatItIs:
          'Dynamic Code Evaluation (CWE-94) passes runtime strings to `eval()` or `new Function()`.',
        whyVulnerable:
          'If any portion of the evaluated string comes from external data, it executes directly with the application’s privileges.',
        howExploited:
          'Injecting JavaScript expressions accesses `process`, environment variables, or DOM state.',
        securityImpact:
          'Remote code execution in Node.js or Cross-Site Scripting in browsers.',
        whyFixIsSafer:
          'Replacing `eval()` with `JSON.parse()` for structured data avoids executing arbitrary code.',
      };
    case 'Buffer Overflow':
      return {
        whatItIs:
          'Unbounded Buffer Copy (CWE-120) uses C/C++ functions (`strcpy`, `strcat`, `gets`, `sprintf`) that do not check destination buffer capacity.',
        whyVulnerable:
          'If source input exceeds the allocated buffer length, adjacent stack or heap memory is overwritten.',
        howExploited:
          'Oversized input corrupts return addresses or function pointers to hijack control flow.',
        securityImpact:
          'Application crashes (DoS) or arbitrary native code execution.',
        whyFixIsSafer:
          'Bounded functions (`snprintf`, `strncpy` with explicit null-termination, or `fgets`) enforce buffer limits before writing.',
      };
    case 'Security Misconfiguration':
      return {
        whatItIs:
          'Security Misconfiguration (CWE-250 / A05:2021) exposes overly permissive privileges, network access, or unsafe parser defaults.',
        whyVulnerable:
          'Running containers as `root`, enabling Kubernetes `privileged: true`, or opening `0.0.0.0/0` expands blast radius if an app flaw is exploited.',
        howExploited:
          'Attackers who compromise a single service can escape containers, pivot across networks, or access sensitive resources.',
        securityImpact:
          'Privilege escalation, host compromise, and unauthorized lateral access.',
        whyFixIsSafer:
          'Applying least privilege (`USER appuser`, `privileged: false`, restricted CIDRs) limits attacker capabilities.',
      };
    default:
      return {
        whatItIs: `${finding.title} (${finding.cwe_id || 'Security Pattern'}) indicates a potentially unsafe implementation pattern.`,
        whyVulnerable: finding.raw_message,
        howExploited:
          'Depending on data flow and exposure, an attacker may abuse this pattern to bypass validation or weaken security guarantees.',
        securityImpact: 'Potential compromise of confidentiality, integrity, or availability.',
        whyFixIsSafer:
          'Applying strict validation, safe framework APIs, and least-privilege configuration removes the unsafe primitive.',
      };
  }
}

function replaceLinesRange(
  fullContent: string,
  startLine: number,
  endLine: number,
  replacementSnippet: string
): string {
  const lines = fullContent.split(/\r?\n/);
  const sIdx = Math.max(0, startLine - 1);
  const eIdx = Math.min(lines.length - 1, endLine - 1);
  const replacementLines = replacementSnippet.split(/\r?\n/);
  const updated = [...lines.slice(0, sIdx), ...replacementLines, ...lines.slice(eIdx + 1)];
  return updated.join('\n');
}

function extractLines(fullContent: string, startLine: number, endLine: number): string {
  const lines = fullContent.split(/\r?\n/);
  const sIdx = Math.max(0, startLine - 1);
  const eIdx = Math.min(lines.length - 1, endLine - 1);
  return lines.slice(sIdx, eIdx + 1).join('\n');
}

function envVarNameFromLine(line: string): string {
  const m = line.match(/\b([A-Za-z_][A-Za-z0-9_]*)\s*[:=]/);
  if (m && m[1]) {
    return m[1].toUpperCase().replace(/[^A-Z0-9_]/g, '_');
  }
  return 'APP_SECRET_KEY';
}

export function generateRemediation(
  finding: ScannerFindingRaw,
  fullContent: string
): RemediationProposal {
  const originalCode = extractLines(fullContent, finding.start_line, finding.end_line);
  const indent = (originalCode.match(/^(\s*)/)?.[1]) || '';
  const lang = finding.language;
  const vtype = finding.vulnerability_type;

  // 1. Hardcoded Credentials (Gitleaks or Semgrep)
  if (vtype === 'Hardcoded Credentials') {
    const envName = envVarNameFromLine(originalCode);
    let corrected: string | null = null;
    const deps: string[] = [];
    const cfgSteps: string[] = [
      `Set ${envName} in your environment or secrets manager (for local dev, add ${envName}=... to an untracked .env file).`,
      'Rotate and revoke the previously exposed credential immediately.',
    ];

    if (lang === 'Python') {
      const m = originalCode.match(/^(\s*)([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(['"`]).*\3(.*)$/);
      if (m) {
        corrected = `${m[1]}${m[2]} = os.environ.get("${envName}", "")${m[4] || ''}`;
        if (!fullContent.includes('import os')) {
          deps.push('Ensure `import os` is present at the top of the Python file.');
        }
      }
    } else if (['JavaScript', 'TypeScript', 'JSX', 'TSX'].includes(lang)) {
      const m = originalCode.match(/^(\s*(?:const|let|var)?\s*)([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(['"`]).*\3(.*)$/);
      if (m) {
        corrected = `${m[1]}${m[2]} = process.env.${envName} ?? ''${m[4] || ''}`;
      } else {
        const prop = originalCode.match(/^(\s*)([A-Za-z_$][A-Za-z0-9_$]*)\s*:\s*(['"`]).*\3(,?)$/);
        if (prop) {
          corrected = `${prop[1]}${prop[2]}: process.env.${envName} ?? ''${prop[4]}`;
        }
      }
    } else if (lang === 'PHP') {
      const m = originalCode.match(/^(\s*)(\$[A-Za-z_][A-Za-z0-9_]*)\s*=\s*(['"]).*\3(\s*;?)$/);
      if (m) {
        corrected = `${m[1]}${m[2]} = getenv('${envName}') ?: ''${m[4] || ';'}`;
      }
    } else if (lang === 'Go') {
      const m = originalCode.match(/^(\s*)([A-Za-z_][A-Za-z0-9_]*)\s*(:?=)\s*".*"(.*)$/);
      if (m) {
        corrected = `${m[1]}${m[2]} ${m[3]} os.Getenv("${envName}")${m[4] || ''}`;
        deps.push('Ensure `"os"` is imported in the Go file.');
      }
    } else if (lang === 'YAML' || lang === 'Dockerfile') {
      if (lang === 'Dockerfile') {
        const m = originalCode.match(/^(\s*ENV\s+)([A-Za-z_][A-Za-z0-9_]*)[=\s]+.*$/i);
        if (m) {
          corrected = `${indent}# Pass ${m[2]} securely at runtime via --env-file or secrets manager instead of baking into image`;
        }
      } else {
        const m = originalCode.match(/^(\s*)([A-Za-z0-9_.-]+)\s*[:=]\s*.*$/);
        if (m) {
          corrected = `${m[1]}${m[2]}: \${${envName}}`;
        }
      }
    }

    if (corrected !== null) {
      let patched = replaceLinesRange(fullContent, finding.start_line, finding.end_line, corrected);
      if (lang === 'Python' && !patched.includes('import os')) {
        patched = `import os\n${patched}`;
      }
      return {
        autoFixReliable: true,
        startLine: finding.start_line,
        endLine: finding.end_line,
        originalCode: finding.masked_snippet,
        correctedCode: corrected,
        patchedFullContent: patched,
        explanationOfCorrection: `Replaced hardcoded secret literal with environment variable lookup (${envName}) so no credential is stored in source code.`,
        bestPracticesApplied: ['Externalized secret management', 'Zero plaintext credentials in source'],
        dependenciesRequired: deps,
        configurationInstructions: cfgSteps,
        assumptions: [`Application runtime provides ${envName} via environment or secret manager.`],
        manualGuidance: null,
      };
    }
  }

  // 2. SQL Injection
  if (vtype === 'SQL Injection') {
    if (lang === 'Python') {
      // Handle cursor.execute(f"SELECT ... {var} ...") or "... %s" % var
      const fstr = originalCode.match(/^(\s*)([A-Za-z_][A-Za-z0-9_.]*)\.execute\(\s*f(['"])(.*?)\3\s*\)(.*)$/);
      if (fstr) {
        const vars: string[] = [];
        const parameterizedSql = fstr[4].replace(/\{([^}]+)\}/g, (_, expr) => {
          vars.push(expr.trim());
          return '?';
        });
        const tupleArg = vars.length === 1 ? `(${vars[0]},)` : `(${vars.join(', ')})`;
        const corrected = `${fstr[1]}${fstr[2]}.execute("${parameterizedSql}", ${tupleArg})${fstr[5] || ''}`;
        return {
          autoFixReliable: true,
          startLine: finding.start_line,
          endLine: finding.end_line,
          originalCode,
          correctedCode: corrected,
          patchedFullContent: replaceLinesRange(fullContent, finding.start_line, finding.end_line, corrected),
          explanationOfCorrection:
            'Replaced f-string SQL interpolation with parameterized placeholders (?) and a bound parameter tuple.',
          bestPracticesApplied: ['Parameterized SQL execution', 'Strict separation of query syntax and user data'],
          dependenciesRequired: [],
          configurationInstructions: [
            'If using psycopg2/PostgreSQL instead of sqlite3, replace `?` placeholders with `%s`.',
          ],
          assumptions: ['Database driver uses `?` (sqlite3/pyodbc) parameter placeholders; adjust to `%s` for psycopg2/MySQLdb.'],
          manualGuidance: null,
        };
      }
    }

    if (['JavaScript', 'TypeScript'].includes(lang)) {
      const tpl = originalCode.match(/^(\s*)(?:await\s+)?([A-Za-z_$][A-Za-z0-9_$.]*)\.(query|execute)\(\s*`([^`]*)`(.*)$/);
      if (tpl) {
        const vars: string[] = [];
        let idx = 1;
        const sql = tpl[4].replace(/\$\{([^}]+)\}/g, (_, expr) => {
          vars.push(expr.trim());
          return `$${idx++}`;
        });
        const prefix = originalCode.includes('await ') ? `${tpl[1]}await ` : tpl[1];
        const corrected = `${prefix}${tpl[2]}.${tpl[3]}('${sql.replace(/'/g, "\\'")}', [${vars.join(', ')}]);`;
        return {
          autoFixReliable: true,
          startLine: finding.start_line,
          endLine: finding.end_line,
          originalCode,
          correctedCode: corrected,
          patchedFullContent: replaceLinesRange(fullContent, finding.start_line, finding.end_line, corrected),
          explanationOfCorrection:
            'Converted interpolated template literal query into a parameterized query with positional bind parameters ($1, $2, ...).',
          bestPracticesApplied: ['Parameterized prepared statement', 'Prevention of SQL syntax injection'],
          dependenciesRequired: [],
          configurationInstructions: ['For mysql2 instead of pg, use `?` placeholders instead of `$1`.'],
          assumptions: ['Driver accepts PostgreSQL-style `$1` positional parameters (`pg`).'],
          manualGuidance: null,
        };
      }
    }
  }

  // 3. Cross-Site Scripting (XSS)
  if (vtype === 'Cross-Site Scripting (XSS)') {
    if (['JavaScript', 'TypeScript', 'JSX', 'TSX'].includes(lang)) {
      const inner = originalCode.match(/^(\s*)([A-Za-z_$][A-Za-z0-9_$.]*)\.innerHTML\s*=\s*(.+?);?\s*$/);
      if (inner) {
        const corrected = `${inner[1]}${inner[2]}.textContent = ${inner[3]};`;
        return {
          autoFixReliable: true,
          startLine: finding.start_line,
          endLine: finding.end_line,
          originalCode,
          correctedCode: corrected,
          patchedFullContent: replaceLinesRange(fullContent, finding.start_line, finding.end_line, corrected),
          explanationOfCorrection:
            'Replaced unsafe `innerHTML` assignment with `textContent`, ensuring any HTML metacharacters are rendered harmlessly as literal text.',
          bestPracticesApplied: ['Safe DOM text API', 'Context-appropriate output encoding'],
          dependenciesRequired: [],
          configurationInstructions: ['If rich HTML rendering is strictly required, sanitize with DOMPurify.sanitize() first.'],
          assumptions: ['The target element only needs to display text rather than raw HTML markup.'],
          manualGuidance: null,
        };
      }
    }
    if (lang === 'PHP') {
      const echoMatch = originalCode.match(/^(\s*)echo\s+(\$_(?:GET|POST|REQUEST)\[[^\]]+\])\s*;?\s*$/);
      if (echoMatch) {
        const corrected = `${echoMatch[1]}echo htmlspecialchars((string)(${echoMatch[2]} ?? ''), ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');`;
        return {
          autoFixReliable: true,
          startLine: finding.start_line,
          endLine: finding.end_line,
          originalCode,
          correctedCode: corrected,
          patchedFullContent: replaceLinesRange(fullContent, finding.start_line, finding.end_line, corrected),
          explanationOfCorrection:
            'Wrapped unescaped PHP superglobal output in `htmlspecialchars(..., ENT_QUOTES | ENT_SUBSTITUTE, "UTF-8")`.',
          bestPracticesApplied: ['HTML entity encoding', 'Strict UTF-8 character handling'],
          dependenciesRequired: [],
          configurationInstructions: [],
          assumptions: ['Output context is standard HTML body or quoted attribute.'],
          manualGuidance: null,
        };
      }
    }
  }

  // 4. Command Injection
  if (vtype === 'Command Injection') {
    if (lang === 'Python') {
      if (originalCode.includes('shell=True')) {
        const corrected = originalCode
          .replace(/,\s*shell\s*=\s*True/g, ', shell=False')
          .replace(/shell\s*=\s*True\s*,\s*/g, 'shell=False, ');
        // Also convert simple f-string or string command if obvious, otherwise advise list args
        const note = corrected.includes('f"') || corrected.includes("f'")
          ? `${indent}# Note: pass command and arguments as a list, e.g. ["cmd", arg] with shell=False\n${corrected}`
          : corrected;
        return {
          autoFixReliable: !note.includes('# Note:'),
          startLine: finding.start_line,
          endLine: finding.end_line,
          originalCode,
          correctedCode: note,
          patchedFullContent: replaceLinesRange(fullContent, finding.start_line, finding.end_line, note),
          explanationOfCorrection: 'Disabled `shell=True` so subprocess executes directly without invoking `/bin/sh` or `cmd.exe`.',
          bestPracticesApplied: ['Direct process execution (`shell=False`)', 'Shell interpreter avoidance'],
          dependenciesRequired: [],
          configurationInstructions: ['Ensure the command argument passed to subprocess is an array of strings (e.g., `["ping", "-c", "1", host]`).'],
          assumptions: ['The command does not depend on shell pipelines or shell globbing.'],
          manualGuidance: note.includes('# Note:')
            ? 'Split the interpolated command string into an explicit argument list (`["binary", validated_arg]`) alongside `shell=False`.'
            : null,
        };
      }
      const sys = originalCode.match(/^(\s*)os\.system\(\s*(.+?)\s*\)\s*$/);
      if (sys) {
        const corrected = `${sys[1]}subprocess.run(shlex.split(${sys[2]}), shell=False, check=True)`;
        let patched = replaceLinesRange(fullContent, finding.start_line, finding.end_line, corrected);
        if (!patched.includes('import subprocess')) patched = `import subprocess\n${patched}`;
        if (!patched.includes('import shlex')) patched = `import shlex\n${patched}`;
        return {
          autoFixReliable: false,
          startLine: finding.start_line,
          endLine: finding.end_line,
          originalCode,
          correctedCode: corrected,
          patchedFullContent: patched,
          explanationOfCorrection:
            'Replaced `os.system()` with `subprocess.run(..., shell=False)` using `shlex.split`, avoiding OS shell invocation.',
          bestPracticesApplied: ['Avoidance of `os.system`', 'Explicit `shell=False` execution'],
          dependenciesRequired: ['Standard library `subprocess` and `shlex`'],
          configurationInstructions: ['Validate any user-controlled arguments against an allowlist before building the argument list.'],
          assumptions: ['Prefer passing a fixed argument list `["tool", validated_arg]` directly rather than splitting a dynamic string.'],
          manualGuidance:
            'Automatic replacement removes shell invocation, but if user input is embedded in the string, also validate every argument against a strict allowlist.',
        };
      }
    }

    if (['JavaScript', 'TypeScript'].includes(lang)) {
      const execCall = originalCode.match(/^(\s*)(?:child_process\.)?exec(?:Sync)?\(/);
      if (execCall) {
        const corrected = `${indent}// Replace shell-based exec with execFile / execFileSync and validated argument array:\n${originalCode.replace(
          /\bexec(Sync)?\(/,
          'execFile$1('
        )}`;
        return {
          autoFixReliable: false,
          startLine: finding.start_line,
          endLine: finding.end_line,
          originalCode,
          correctedCode: corrected,
          patchedFullContent: null,
          explanationOfCorrection:
            'Shell-invoking `exec` must be replaced with `child_process.execFile(binary, [arg1, arg2])` where arguments cannot be parsed by a shell.',
          bestPracticesApplied: ['Use `execFile` / `spawn` with `shell: false`', 'Argument allowlisting'],
          dependenciesRequired: [],
          configurationInstructions: ['Pass the executable name as the first argument and user values as separate elements in the args array.'],
          assumptions: [],
          manualGuidance:
            'Refactor the command string into `execFile("binary", [validatedArg], callback)` so no shell metacharacters are interpreted.',
        };
      }
    }
  }

  // 5. Insecure TLS Configuration
  if (vtype === 'Insecure TLS Configuration') {
    if (lang === 'Python' && originalCode.includes('verify=False')) {
      const corrected = originalCode.replace(/verify\s*=\s*False/g, 'verify=True');
      return {
        autoFixReliable: true,
        startLine: finding.start_line,
        endLine: finding.end_line,
        originalCode,
        correctedCode: corrected,
        patchedFullContent: replaceLinesRange(fullContent, finding.start_line, finding.end_line, corrected),
        explanationOfCorrection: 'Re-enabled TLS certificate verification (`verify=True`) on outbound HTTPS request.',
        bestPracticesApplied: ['Strict X.509 certificate verification', 'MitM prevention'],
        dependenciesRequired: [],
        configurationInstructions: ['If connecting to an internal CA, pass `verify="/path/to/ca-bundle.crt"` instead of disabling TLS.'],
        assumptions: ['Target HTTPS endpoint presents a valid certificate signed by a trusted CA.'],
        manualGuidance: null,
      };
    }
    if (['JavaScript', 'TypeScript'].includes(lang) && originalCode.includes('rejectUnauthorized: false')) {
      const corrected = originalCode.replace(/rejectUnauthorized\s*:\s*false/g, 'rejectUnauthorized: true');
      return {
        autoFixReliable: true,
        startLine: finding.start_line,
        endLine: finding.end_line,
        originalCode,
        correctedCode: corrected,
        patchedFullContent: replaceLinesRange(fullContent, finding.start_line, finding.end_line, corrected),
        explanationOfCorrection: 'Set `rejectUnauthorized: true` so TLS connections validate server certificates.',
        bestPracticesApplied: ['TLS certificate validation enforced'],
        dependenciesRequired: [],
        configurationInstructions: ['Configure custom internal CAs via `NODE_EXTRA_CA_CERTS` rather than disabling verification.'],
        assumptions: ['Remote server presents a valid trusted certificate.'],
        manualGuidance: null,
      };
    }
    if (lang === 'Go' && originalCode.includes('InsecureSkipVerify: true')) {
      const corrected = originalCode.replace(/InsecureSkipVerify\s*:\s*true/g, 'InsecureSkipVerify: false');
      return {
        autoFixReliable: true,
        startLine: finding.start_line,
        endLine: finding.end_line,
        originalCode,
        correctedCode: corrected,
        patchedFullContent: replaceLinesRange(fullContent, finding.start_line, finding.end_line, corrected),
        explanationOfCorrection: 'Set `InsecureSkipVerify: false` in `tls.Config` to enforce certificate and hostname checks.',
        bestPracticesApplied: ['Go `crypto/tls` verification enforced'],
        dependenciesRequired: [],
        configurationInstructions: [],
        assumptions: [],
        manualGuidance: null,
      };
    }
  }

  // 6. Weak Cryptography
  if (vtype === 'Weak Cryptography') {
    if (lang === 'Python' && /hashlib\.(md5|sha1)\(/.test(originalCode)) {
      const corrected = originalCode.replace(/hashlib\.(md5|sha1)\(/g, 'hashlib.sha256(');
      return {
        autoFixReliable: true,
        startLine: finding.start_line,
        endLine: finding.end_line,
        originalCode,
        correctedCode: corrected,
        patchedFullContent: replaceLinesRange(fullContent, finding.start_line, finding.end_line, corrected),
        explanationOfCorrection: 'Upgraded deprecated MD5/SHA-1 digest call to collision-resistant SHA-256.',
        bestPracticesApplied: ['Modern cryptographic digest (`SHA-256`)'],
        dependenciesRequired: [],
        configurationInstructions: ['If hashing user passwords rather than checksums, use `bcrypt`, `argon2-cffi`, or `hashlib.scrypt`.'],
        assumptions: ['Downstream consumers accept SHA-256 hex/digest output length.'],
        manualGuidance: null,
      };
    }
    if (['JavaScript', 'TypeScript'].includes(lang) && /createHash\(\s*['"](md5|sha1)['"]\s*\)/.test(originalCode)) {
      const corrected = originalCode.replace(/createHash\(\s*['"](md5|sha1)['"]\s*\)/g, "createHash('sha256')");
      return {
        autoFixReliable: true,
        startLine: finding.start_line,
        endLine: finding.end_line,
        originalCode,
        correctedCode: corrected,
        patchedFullContent: replaceLinesRange(fullContent, finding.start_line, finding.end_line, corrected),
        explanationOfCorrection: "Replaced broken MD5/SHA-1 hash algorithm with `crypto.createHash('sha256')`.",
        bestPracticesApplied: ['Modern cryptographic digest (`SHA-256`)'],
        dependenciesRequired: [],
        configurationInstructions: ['For password storage, use `crypto.scrypt`, `bcrypt`, or `argon2` instead of a fast hash.'],
        assumptions: ['Callers expect a SHA-256 digest rather than legacy MD5/SHA-1 checksums.'],
        manualGuidance: null,
      };
    }
  }

  // 7. Insecure Deserialization / Unsafe Eval
  if (vtype === 'Insecure Deserialization' && lang === 'Python') {
    if (/yaml\.load\(|yaml\.unsafe_load\(/.test(originalCode)) {
      const corrected = originalCode
        .replace(/yaml\.unsafe_load\(/g, 'yaml.safe_load(')
        .replace(/yaml\.load\(([^,)]+),\s*Loader\s*=\s*yaml\.Loader\s*\)/g, 'yaml.safe_load($1)');
      return {
        autoFixReliable: true,
        startLine: finding.start_line,
        endLine: finding.end_line,
        originalCode,
        correctedCode: corrected,
        patchedFullContent: replaceLinesRange(fullContent, finding.start_line, finding.end_line, corrected),
        explanationOfCorrection: 'Replaced unsafe YAML loader with `yaml.safe_load()` to block arbitrary Python object construction.',
        bestPracticesApplied: ['Safe data-only YAML deserialization'],
        dependenciesRequired: [],
        configurationInstructions: [],
        assumptions: ['Input YAML contains standard scalar/list/mapping structures rather than custom Python object tags.'],
        manualGuidance: null,
      };
    }
    if (/pickle\.loads?\(/.test(originalCode)) {
      const corrected = originalCode.replace(/pickle\.loads?\(/g, 'json.loads(');
      let patched = replaceLinesRange(fullContent, finding.start_line, finding.end_line, corrected);
      if (!patched.includes('import json')) patched = `import json\n${patched}`;
      return {
        autoFixReliable: false,
        startLine: finding.start_line,
        endLine: finding.end_line,
        originalCode,
        correctedCode: corrected,
        patchedFullContent: patched,
        explanationOfCorrection: 'Replaced `pickle` deserialization with `json.loads()` to eliminate arbitrary code execution risk.',
        bestPracticesApplied: ['Data-only JSON serialization instead of pickle'],
        dependenciesRequired: ['Standard library `json`'],
        configurationInstructions: ['Ensure the producer serializes data as JSON instead of pickle bytes.'],
        assumptions: ['Payload can be migrated to JSON format.'],
        manualGuidance: 'Verify that upstream producers send UTF-8 JSON strings rather than binary pickle streams before applying.',
      };
    }
  }

  if (vtype === 'Unsafe Code Evaluation' && ['JavaScript', 'TypeScript'].includes(lang)) {
    const evalMatch = originalCode.match(/^(\s*.*)eval\(\s*(.+?)\s*\)(.*)$/);
    if (evalMatch) {
      const corrected = `${evalMatch[1]}JSON.parse(${evalMatch[2]})${evalMatch[3]}`;
      return {
        autoFixReliable: false,
        startLine: finding.start_line,
        endLine: finding.end_line,
        originalCode,
        correctedCode: corrected,
        patchedFullContent: replaceLinesRange(fullContent, finding.start_line, finding.end_line, corrected),
        explanationOfCorrection: 'Replaced `eval()` with `JSON.parse()` so input is parsed strictly as JSON data, never executable code.',
        bestPracticesApplied: ['Elimination of dynamic code evaluation'],
        dependenciesRequired: [],
        configurationInstructions: [],
        assumptions: ['The input string is JSON data rather than arbitrary JavaScript expressions.'],
        manualGuidance: 'If evaluating mathematical or rule expressions rather than JSON, use a safe parser or explicit allowlisted switch logic.',
      };
    }
  }

  // 8. Path Traversal
  if (vtype === 'Path Traversal') {
    if (['JavaScript', 'TypeScript'].includes(lang)) {
      const fsMatch = originalCode.match(/path\.join\(\s*([^,]+)\s*,\s*([^)]+)\s*\)/);
      if (fsMatch) {
        const baseExpr = fsMatch[1].trim();
        const inputExpr = fsMatch[2].trim();
        const guard = [
          `${indent}const safeBaseDir = path.resolve(${baseExpr});`,
          `${indent}const safeTargetPath = path.resolve(safeBaseDir, String(${inputExpr}));`,
          `${indent}if (!safeTargetPath.startsWith(safeBaseDir + path.sep)) {`,
          `${indent}  throw new Error('Access denied: path traversal detected');`,
          `${indent}}`,
          originalCode.replace(/path\.join\(\s*[^,]+,\s*[^)]+\s*\)/, 'safeTargetPath'),
        ].join('\n');
        return {
          autoFixReliable: true,
          startLine: finding.start_line,
          endLine: finding.end_line,
          originalCode,
          correctedCode: guard,
          patchedFullContent: replaceLinesRange(fullContent, finding.start_line, finding.end_line, guard),
          explanationOfCorrection:
            'Added canonical path resolution (`path.resolve`) and strict prefix verification to ensure resolved file access remains inside the base directory.',
          bestPracticesApplied: ['Canonical path resolution', 'Directory boundary containment check'],
          dependenciesRequired: ['Node.js built-in `path` module'],
          configurationInstructions: [],
          assumptions: ['`safeBaseDir` is an existing directory and caller handles thrown Error (or return HTTP 400/403).'],
          manualGuidance: null,
        };
      }
    }
    if (lang === 'Python') {
      const pyMatch = originalCode.match(/os\.path\.join\(\s*([^,]+)\s*,\s*([^)]+)\s*\)/);
      if (pyMatch) {
        const baseExpr = pyMatch[1].trim();
        const inputExpr = pyMatch[2].trim();
        const guard = [
          `${indent}_base_dir = os.path.realpath(${baseExpr})`,
          `${indent}_target_path = os.path.realpath(os.path.join(_base_dir, ${inputExpr}))`,
          `${indent}if not _target_path.startswith(_base_dir + os.sep):`,
          `${indent}    raise ValueError("Access denied: path traversal detected")`,
          originalCode.replace(/os\.path\.join\(\s*[^,]+,\s*[^)]+\s*\)/, '_target_path'),
        ].join('\n');
        return {
          autoFixReliable: true,
          startLine: finding.start_line,
          endLine: finding.end_line,
          originalCode,
          correctedCode: guard,
          patchedFullContent: replaceLinesRange(fullContent, finding.start_line, finding.end_line, guard),
          explanationOfCorrection:
            'Canonicalized both base and target paths with `os.path.realpath` and enforced a strict directory prefix check.',
          bestPracticesApplied: ['Symlink-aware canonicalization (`os.path.realpath`)', 'Boundary containment guard'],
          dependenciesRequired: ['Python standard library `os`'],
          configurationInstructions: [],
          assumptions: ['Calling route or handler catches `ValueError` and returns an authorization/validation error.'],
          manualGuidance: null,
        };
      }
    }
  }

  // 9. Container / Kubernetes / Terraform Misconfigurations
  if (vtype === 'Security Misconfiguration') {
    if (lang === 'Dockerfile' && /^\s*USER\s+root\b/i.test(originalCode)) {
      const corrected = `${indent}RUN groupadd -r appgroup && useradd -r -g appgroup appuser\n${indent}USER appuser`;
      return {
        autoFixReliable: true,
        startLine: finding.start_line,
        endLine: finding.end_line,
        originalCode,
        correctedCode: corrected,
        patchedFullContent: replaceLinesRange(fullContent, finding.start_line, finding.end_line, corrected),
        explanationOfCorrection: 'Created and switched to a dedicated non-root user (`appuser`) inside the container image.',
        bestPracticesApplied: ['Container least-privilege execution'],
        dependenciesRequired: [],
        configurationInstructions: ['Ensure file permissions for application directories are readable by `appuser`.'],
        assumptions: ['Debian/Ubuntu-based image with `groupadd`/`useradd` (for Alpine, use `addgroup -S` / `adduser -S`).'],
        manualGuidance: null,
      };
    }
    if ((lang === 'Kubernetes' || lang === 'YAML') && originalCode.includes('privileged: true')) {
      const corrected = originalCode.replace(/privileged:\s*true/, 'privileged: false');
      return {
        autoFixReliable: true,
        startLine: finding.start_line,
        endLine: finding.end_line,
        originalCode,
        correctedCode: corrected,
        patchedFullContent: replaceLinesRange(fullContent, finding.start_line, finding.end_line, corrected),
        explanationOfCorrection: 'Set `privileged: false` to prevent the Kubernetes pod from acquiring full host kernel capabilities.',
        bestPracticesApplied: ['Pod Security Standards (Restricted/Baseline)'],
        dependenciesRequired: [],
        configurationInstructions: ['Also set `allowPrivilegeEscalation: false` and `readOnlyRootFilesystem: true` where possible.'],
        assumptions: ['Workload does not require raw host device/kernel access.'],
        manualGuidance: null,
      };
    }
    if ((lang === 'Kubernetes' || lang === 'YAML') && originalCode.includes('allowPrivilegeEscalation: true')) {
      const corrected = originalCode.replace(/allowPrivilegeEscalation:\s*true/, 'allowPrivilegeEscalation: false');
      return {
        autoFixReliable: true,
        startLine: finding.start_line,
        endLine: finding.end_line,
        originalCode,
        correctedCode: corrected,
        patchedFullContent: replaceLinesRange(fullContent, finding.start_line, finding.end_line, corrected),
        explanationOfCorrection: 'Disabled `allowPrivilegeEscalation` in container `securityContext`.',
        bestPracticesApplied: ['Container privilege escalation prevention'],
        dependenciesRequired: [],
        configurationInstructions: [],
        assumptions: [],
        manualGuidance: null,
      };
    }
  }

  // Fallback: Honest manual remediation guidance (no fabricated auto-fix)
  return {
    autoFixReliable: false,
    startLine: finding.start_line,
    endLine: finding.end_line,
    originalCode: finding.masked_snippet || originalCode,
    correctedCode: `${indent}// Manual review required: see remediation guidance below`,
    patchedFullContent: null,
    explanationOfCorrection:
      'An automatic drop-in replacement cannot be safely synthesized without risking alteration of surrounding business logic or API contracts.',
    bestPracticesApplied: ['Honest manual verification recommended'],
    dependenciesRequired: [],
    configurationInstructions: [],
    assumptions: ['Code semantics around this line depend on external callers or framework configuration.'],
    manualGuidance: `Review ${finding.file_path} lines ${finding.start_line}-${finding.end_line} (${finding.vulnerability_type}): ${buildExplanation(finding).whyFixIsSafer}`,
  };
}
