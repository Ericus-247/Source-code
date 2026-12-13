from __future__ import annotations
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from scanners.language_detector import detect_language
from scanners.masker import mask_snippet

BASE_DIR = Path(__file__).resolve().parent.parent


def resolve_gitleaks_binary() -> Optional[str]:
    env_bin = os.environ.get("GITLEAKS_BIN")
    if env_bin and Path(env_bin).is_file():
        return env_bin
    local_win = BASE_DIR / "bin" / "gitleaks.exe"
    if local_win.is_file():
        return str(local_win)
    local_unix = BASE_DIR / "bin" / "gitleaks"
    if local_unix.is_file():
        return str(local_unix)
    return shutil.which("gitleaks")


def get_gitleaks_version() -> Tuple[bool, Optional[str], Optional[str]]:
    binary = resolve_gitleaks_binary()
    if not binary:
        return False, None, "gitleaks binary not found"
    try:
        res = subprocess.run(
            [binary, "version"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        if res.returncode != 0:
            return False, None, (res.stderr or res.stdout or "gitleaks version failed").strip()
        return True, res.stdout.strip().splitlines()[0], None
    except Exception as exc:
        return False, None, str(exc)


def _infer_secret_severity(rule_id: str, description: str) -> str:
    text = f"{rule_id} {description}".lower()
    if any(k in text for k in ("private-key", "aws", "stripe", "github", "gcp", "azure", "jwt", "database", "db-")):
        return "critical"
    if any(k in text for k in ("api-key", "token", "secret", "password", "oauth", "slack", "bearer")):
        return "high"
    return "high"


def run_gitleaks_scan(
    workspace_dir: str,
    file_contents: Dict[str, str],
    timeout_sec: int = 15,
) -> Dict[str, Any]:
    binary = resolve_gitleaks_binary()
    if not binary:
        return {
            "status": "error",
            "version": None,
            "findings": [],
            "error": "Gitleaks binary is not installed or unavailable.",
        }

    ok_ver, version, ver_err = get_gitleaks_version()
    if not ok_ver:
        return {
            "status": "error",
            "version": None,
            "findings": [],
            "error": ver_err or "Failed to verify Gitleaks binary.",
        }

    with tempfile.TemporaryDirectory(prefix="gl-report-") as report_dir:
        report_path = os.path.join(report_dir, "gitleaks.json")
        cmd = [
            binary,
            "dir",
            workspace_dir,
            "--no-banner",
            "--no-color",
            "--redact=100",
            "--report-format",
            "json",
            "--report-path",
            report_path,
            "--exit-code",
            "0",
        ]
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout_sec,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return {
                "status": "error",
                "version": version,
                "findings": [],
                "error": f"Gitleaks timed out after {timeout_sec}s.",
            }
        except Exception as exc:
            return {
                "status": "error",
                "version": version,
                "findings": [],
                "error": f"Gitleaks execution error: {exc}",
            }

        if proc.returncode not in (0, 1):
            return {
                "status": "error",
                "version": version,
                "findings": [],
                "error": (proc.stderr or proc.stdout or f"Gitleaks exited with code {proc.returncode}").strip(),
            }

        raw_items: List[Dict[str, Any]] = []
        if os.path.isfile(report_path):
            content = Path(report_path).read_text(encoding="utf-8", errors="replace").strip()
            if content:
                parsed = json.loads(content)
                if isinstance(parsed, list):
                    raw_items = parsed

        findings: List[Dict[str, Any]] = []
        for item in raw_items:
            raw_file = str(item.get("File", ""))
            # Normalize relative path to workspace_dir
            try:
                rel_path = os.path.relpath(raw_file, workspace_dir).replace("\\", "/")
            except ValueError:
                rel_path = raw_file.replace("\\", "/")
            if rel_path.startswith("../"):
                rel_path = os.path.basename(raw_file)

            src = file_contents.get(rel_path, "")
            lang_info = detect_language(rel_path, src)
            start_line = int(item.get("StartLine") or 1)
            end_line = int(item.get("EndLine") or start_line)
            secret_val = str(item.get("Secret") or "")
            match_val = str(item.get("Match") or "")

            # Build masked context snippet from actual source lines
            lines = src.splitlines()
            if lines and 1 <= start_line <= len(lines):
                ctx_start = max(1, start_line - 1)
                ctx_end = min(len(lines), end_line + 1)
                raw_snippet = "\n".join(lines[ctx_start - 1 : ctx_end])
            else:
                raw_snippet = match_val

            masked_snippet = mask_snippet(raw_snippet, exact_secret=secret_val)
            rule_id = str(item.get("RuleID") or "generic-secret")
            desc = str(item.get("Description") or "Exposed Secret Detected")

            findings.append(
                {
                    "engine": "gitleaks",
                    "rule_id": f"gitleaks.{rule_id}",
                    "title": f"Exposed Secret: {desc}",
                    "vulnerability_type": "Hardcoded Credentials",
                    "category": "Secrets & Credentials",
                    "severity": _infer_secret_severity(rule_id, desc),
                    "confidence": "high",
                    "cwe_id": "CWE-798",
                    "owasp_category": "A07:2021 - Identification and Authentication Failures",
                    "language": lang_info.name,
                    "file_path": rel_path,
                    "start_line": start_line,
                    "end_line": end_line,
                    "masked_snippet": masked_snippet,
                    "raw_message": f"{desc} detected by Gitleaks rule '{rule_id}'.",
                }
            )

        return {
            "status": "ok",
            "version": version,
            "findings": findings,
            "error": None,
        }


def run_gitleaks_health_test(timeout_sec: int = 10) -> Dict[str, Any]:
    ok_ver, version, ver_err = get_gitleaks_version()
    if not ok_ver:
        return {"online": False, "version": None, "test_scan_passed": False, "error": ver_err}

    with tempfile.TemporaryDirectory(prefix="gl-health-") as tmp_dir:
        test_file = Path(tmp_dir) / "health_probe.env"
        # Synthetic non-real canary string shaped like a GitHub PAT for Gitleaks self-test
        canary = "GITHUB_TOKEN=" + "ghp_" + "1234567890abcdef1234567890abcdef1234\n"
        test_file.write_text(canary, encoding="utf-8")
        res = run_gitleaks_scan(tmp_dir, {"health_probe.env": canary}, timeout_sec=timeout_sec)
        passed = res["status"] == "ok" and len(res["findings"]) >= 1
        return {
            "online": res["status"] == "ok",
            "version": version,
            "test_scan_passed": passed,
            "error": res.get("error"),
        }
