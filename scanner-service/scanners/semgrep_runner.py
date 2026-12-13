from __future__ import annotations
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from scanners.language_detector import detect_language
from scanners.masker import mask_snippet

BASE_DIR = Path(__file__).resolve().parent.parent
LOCAL_BASELINE_RULES = BASE_DIR / "configuration" / "securecode-baseline.yml"

# Strict allowlist of trusted Semgrep rulesets (never accept arbitrary user rules)
ALLOWED_RULESETS = {
    "local/securecode-baseline": str(LOCAL_BASELINE_RULES),
    "p/default": "p/default",
    "p/owasp-top-ten": "p/owasp-top-ten",
    "auto": "auto",
}


def resolve_semgrep_binary() -> Optional[str]:
    env_bin = os.environ.get("SEMGREP_BIN")
    if env_bin and Path(env_bin).is_file():
        return env_bin
    venv_win = Path(sys.executable).parent / "semgrep.exe"
    if venv_win.is_file():
        return str(venv_win)
    venv_unix = Path(sys.executable).parent / "semgrep"
    if venv_unix.is_file():
        return str(venv_unix)
    return shutil.which("semgrep")


def get_semgrep_version() -> Tuple[bool, Optional[str], Optional[str]]:
    binary = resolve_semgrep_binary()
    if not binary:
        return False, None, "semgrep binary not found"
    env = os.environ.copy()
    env["SEMGREP_SEND_METRICS"] = "off"
    env["SEMGREP_ENABLE_VERSION_CHECK"] = "0"
    try:
        res = subprocess.run(
            [binary, "--version"],
            capture_output=True,
            text=True,
            timeout=15,
            env=env,
            check=False,
        )
        if res.returncode != 0:
            return False, None, (res.stderr or res.stdout or "semgrep --version failed").strip()
        return True, res.stdout.strip().splitlines()[0], None
    except Exception as exc:
        return False, None, str(exc)


def _map_semgrep_severity(raw_sev: str, vuln_type: str, rule_id: str) -> str:
    sev = (raw_sev or "WARNING").upper()
    vlow = f"{vuln_type} {rule_id}".lower()
    if sev == "ERROR":
        if any(k in vlow for k in ("sql-injection", "sql injection", "command-injection", "command injection", "deserialization", "buffer", "rce")):
            return "critical"
        return "high"
    if sev == "WARNING":
        return "medium"
    if sev == "INFO":
        return "low"
    return "informational"


def _infer_vuln_type(rule_id: str, message: str, meta: Dict[str, Any]) -> Tuple[str, str]:
    if meta.get("vulnerability_type") and meta.get("category"):
        return str(meta["vulnerability_type"]), str(meta["category"])
    text = f"{rule_id} {message}".lower()
    if "sql" in text:
        return "SQL Injection", "Injection"
    if "xss" in text or "cross-site scripting" in text or "innerhtml" in text:
        return "Cross-Site Scripting (XSS)", "Cross-Site Scripting"
    if "command" in text or "subprocess" in text or "os.system" in text or "exec" in text:
        return "Command Injection", "Injection"
    if "path" in text or "traversal" in text:
        return "Path Traversal", "Access Control"
    if "deserial" in text or "pickle" in text or "yaml.load" in text:
        return "Insecure Deserialization", "Insecure Deserialization"
    if "tls" in text or "ssl" in text or "certificate" in text or "verify=false" in text:
        return "Insecure TLS Configuration", "Cryptographic Failures"
    if "md5" in text or "sha1" in text or "crypto" in text or "cipher" in text or "des" in text:
        return "Weak Cryptography", "Cryptographic Failures"
    if "secret" in text or "password" in text or "credential" in text or "hardcoded" in text:
        return "Hardcoded Credentials", "Secrets & Credentials"
    if "ssrf" in text:
        return "Server-Side Request Forgery (SSRF)", "SSRF"
    if "csrf" in text:
        return "Cross-Site Request Forgery (CSRF)", "Access Control"
    if "jwt" in text or "auth" in text:
        return "Insecure Authentication", "Authentication"
    if "docker" in text or "kubernetes" in text or "privileged" in text or "root" in text:
        return "Security Misconfiguration", "Security Misconfiguration"
    return "Unsafe Coding Pattern", "Code Security"


def _execute_semgrep_cmd(
    binary: str,
    configs: List[str],
    workspace_dir: str,
    timeout_sec: int,
    max_target_bytes: int,
) -> subprocess.CompletedProcess[str]:
    cmd = [binary, "scan"]
    for cfg in configs:
        cmd.extend(["--config", cfg])
    cmd.extend(
        [
            "--json",
            "--timeout",
            str(timeout_sec),
            "--max-target-bytes",
            str(max_target_bytes),
            "--disable-version-check",
            "--no-git-ignore",
            workspace_dir,
        ]
    )
    env = os.environ.copy()
    env["SEMGREP_SEND_METRICS"] = "off"
    env["SEMGREP_ENABLE_VERSION_CHECK"] = "0"
    env["PYTHONUTF8"] = "1"
    return subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=max(timeout_sec + 15, 25),
        env=env,
        check=False,
    )


def run_semgrep_scan(
    workspace_dir: str,
    file_contents: Dict[str, str],
    requested_rulesets: Optional[List[str]] = None,
    timeout_sec: int = 15,
    max_target_bytes: int = 1048576,
) -> Dict[str, Any]:
    binary = resolve_semgrep_binary()
    if not binary:
        return {
            "status": "error",
            "version": None,
            "rulesets_used": [],
            "findings": [],
            "error": "Semgrep binary is not installed or unavailable.",
        }

    ok_ver, version, ver_err = get_semgrep_version()
    if not ok_ver:
        return {
            "status": "error",
            "version": None,
            "rulesets_used": [],
            "findings": [],
            "error": ver_err or "Failed to verify Semgrep installation.",
        }

    # Filter rulesets strictly through allowlist and always include local pinned baseline
    selected_labels: List[str] = ["local/securecode-baseline"]
    for rs in requested_rulesets or ["p/default", "p/owasp-top-ten"]:
        if rs in ALLOWED_RULESETS and rs not in selected_labels:
            selected_labels.append(rs)

    configs_to_try = [ALLOWED_RULESETS[label] for label in selected_labels]
    used_labels = list(selected_labels)
    warnings: List[str] = []

    try:
        proc = _execute_semgrep_cmd(binary, configs_to_try, workspace_dir, timeout_sec, max_target_bytes)
        # If remote registry rulesets failed (e.g., offline isolated container with no egress),
        # retry with local pinned baseline ruleset only and record an explicit warning.
        if proc.returncode not in (0, 1) and len(configs_to_try) > 1:
            warnings.append(
                "Remote Semgrep rulesets could not be reached (offline/isolated mode); executed pinned local baseline ruleset."
            )
            used_labels = ["local/securecode-baseline"]
            proc = _execute_semgrep_cmd(
                binary,
                [ALLOWED_RULESETS["local/securecode-baseline"]],
                workspace_dir,
                timeout_sec,
                max_target_bytes,
            )
    except subprocess.TimeoutExpired:
        return {
            "status": "error",
            "version": version,
            "rulesets_used": used_labels,
            "findings": [],
            "error": f"Semgrep timed out after {timeout_sec}s.",
        }
    except Exception as exc:
        return {
            "status": "error",
            "version": version,
            "rulesets_used": used_labels,
            "findings": [],
            "error": f"Semgrep execution failed: {exc}",
        }

    if proc.returncode not in (0, 1) and not proc.stdout.strip():
        return {
            "status": "error",
            "version": version,
            "rulesets_used": used_labels,
            "findings": [],
            "error": (proc.stderr or f"Semgrep exited with code {proc.returncode}").strip(),
        }

    try:
        payload = json.loads(proc.stdout) if proc.stdout.strip() else {}
    except json.JSONDecodeError as exc:
        return {
            "status": "error",
            "version": version,
            "rulesets_used": used_labels,
            "findings": [],
            "error": f"Failed to parse Semgrep JSON output: {exc}",
        }

    findings: List[Dict[str, Any]] = []
    for item in payload.get("results", []):
        raw_path = str(item.get("path", ""))
        try:
            rel_path = os.path.relpath(raw_path, workspace_dir).replace("\\", "/")
        except ValueError:
            rel_path = raw_path.replace("\\", "/")
        if rel_path.startswith("../"):
            rel_path = os.path.basename(raw_path)

        src = file_contents.get(rel_path, "")
        lang_info = detect_language(rel_path, src)
        start_line = int((item.get("start") or {}).get("line") or 1)
        end_line = int((item.get("end") or {}).get("line") or start_line)

        extra = item.get("extra") or {}
        meta = extra.get("metadata") or {}
        rule_id = str(item.get("check_id") or "semgrep.finding")
        message = str(extra.get("message") or "Security issue detected by Semgrep.")

        lines = src.splitlines()
        if lines and 1 <= start_line <= len(lines):
            ctx_start = max(1, start_line - 1)
            ctx_end = min(len(lines), end_line + 1)
            raw_snippet = "\n".join(lines[ctx_start - 1 : ctx_end])
        else:
            raw_snippet = str(extra.get("lines") or "")

        masked_snippet = mask_snippet(raw_snippet)
        vuln_type, category = _infer_vuln_type(rule_id, message, meta)
        severity = _map_semgrep_severity(str(extra.get("severity") or "WARNING"), vuln_type, rule_id)

        cwe_raw = meta.get("cwe")
        if isinstance(cwe_raw, list) and cwe_raw:
            cwe_id = str(cwe_raw[0]).split(":")[0].strip()
        elif isinstance(cwe_raw, str):
            cwe_id = cwe_raw.split(":")[0].strip()
        else:
            cwe_id = None

        owasp_raw = meta.get("owasp")
        if isinstance(owasp_raw, list) and owasp_raw:
            owasp_cat = str(owasp_raw[0])
        elif isinstance(owasp_raw, str):
            owasp_cat = owasp_raw
        else:
            owasp_cat = None

        confidence = str(meta.get("confidence") or "medium").lower()
        short_title = rule_id.split(".")[-1].replace("-", " ").replace("_", " ").title()

        findings.append(
            {
                "engine": "semgrep",
                "rule_id": rule_id,
                "title": f"{vuln_type}: {short_title}",
                "vulnerability_type": vuln_type,
                "category": category,
                "severity": severity,
                "confidence": confidence,
                "cwe_id": cwe_id,
                "owasp_category": owasp_cat,
                "language": lang_info.name,
                "file_path": rel_path,
                "start_line": start_line,
                "end_line": end_line,
                "masked_snippet": masked_snippet,
                "raw_message": message,
            }
        )

    for err in payload.get("errors", []):
        msg = err.get("message") or str(err)
        if msg:
            warnings.append(msg)

    return {
        "status": "ok",
        "version": version,
        "rulesets_used": used_labels,
        "findings": findings,
        "warnings": warnings,
        "error": None,
    }


def run_semgrep_health_test(timeout_sec: int = 15) -> Dict[str, Any]:
    rules_ok = LOCAL_BASELINE_RULES.is_file()
    with tempfile.TemporaryDirectory(prefix="sg-health-") as tmp_dir:
        probe_py = Path(tmp_dir) / "probe.py"
        code = "import os\nos.system('echo ' + user_input)\n"
        probe_py.write_text(code, encoding="utf-8")
        res = run_semgrep_scan(
            tmp_dir,
            {"probe.py": code},
            requested_rulesets=["local/securecode-baseline"],
            timeout_sec=timeout_sec,
        )
        passed = res["status"] == "ok" and len(res["findings"]) >= 1
        return {
            "online": res["status"] == "ok",
            "version": res.get("version"),
            "rulesets_accessible": rules_ok,
            "test_scan_passed": passed,
            "error": res.get("error"),
        }
