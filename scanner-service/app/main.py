from __future__ import annotations
import os
import posixpath
import shutil
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Literal, Optional

from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

from scanners.gitleaks_runner import (
    get_gitleaks_version,
    run_gitleaks_health_test,
    run_gitleaks_scan,
)
from scanners.language_detector import summarize_language_coverage
from scanners.semgrep_runner import (
    ALLOWED_RULESETS,
    get_semgrep_version,
    run_semgrep_health_test,
    run_semgrep_scan,
)
from scanners.static_checks import run_deterministic_config_checks

SCANNER_API_KEY = os.environ.get("SCANNER_SERVICE_API_KEY", "dev-scanner-internal-key")
SEMGREP_TIMEOUT_SEC = int(os.environ.get("SEMGREP_TIMEOUT_SEC", "15"))
GITLEAKS_TIMEOUT_SEC = int(os.environ.get("GITLEAKS_TIMEOUT_SEC", "15"))
MAX_FILE_BYTES = int(os.environ.get("MAX_FILE_BYTES", str(1024 * 1024)))
MAX_TOTAL_UPLOAD_BYTES = int(os.environ.get("MAX_TOTAL_UPLOAD_BYTES", str(10 * 1024 * 1024)))

app = FastAPI(
    title="SecureCode AI Isolated Scanner Service",
    version="1.0.0",
    docs_url=None,
    redoc_url=None,
)


class ScanFilePayload(BaseModel):
    path: str = Field(..., min_length=1, max_length=512)
    content: str = Field(..., max_length=MAX_FILE_BYTES + 4096)


class ScanRequest(BaseModel):
    scan_id: str = Field(..., min_length=1, max_length=128)
    files: List[ScanFilePayload] = Field(..., min_length=1, max_length=500)
    engines: List[Literal["semgrep", "gitleaks"]] = Field(default=["semgrep", "gitleaks"], min_length=1)
    rulesets: Optional[List[str]] = Field(default=None)


def _verify_api_key(x_scanner_api_key: Optional[str]) -> None:
    if not x_scanner_api_key or x_scanner_api_key != SCANNER_API_KEY:
        raise HTTPException(status_code=401, detail="Unauthorized scanner service request.")


def _sanitize_relative_path(raw_path: str) -> str:
    norm = raw_path.replace("\\", "/").strip()
    if not norm or norm.startswith("/") or ":" in norm.split("/")[0]:
        raise HTTPException(status_code=400, detail=f"Invalid file path rejected: {raw_path}")
    clean = posixpath.normpath(norm)
    if clean in (".", "..") or clean.startswith("../") or "/../" in clean:
        raise HTTPException(status_code=400, detail=f"Path traversal rejected: {raw_path}")
    return clean


def _deduplicate_findings(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    seen = set()
    unique: List[Dict[str, Any]] = []
    for f in findings:
        key = (
            f["engine"],
            f["rule_id"],
            f["file_path"],
            f["start_line"],
            f["end_line"],
        )
        if key not in seen:
            seen.add(key)
            unique.append(f)
    severity_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}
    unique.sort(key=lambda x: (severity_rank.get(x["severity"], 5), x["file_path"], x["start_line"]))
    return unique


@app.get("/api/v1/health")
def health_check(deep: bool = False) -> Dict[str, Any]:
    sg_ok, sg_ver, sg_err = get_semgrep_version()
    gl_ok, gl_ver, gl_err = get_gitleaks_version()

    if deep:
        sg_health = run_semgrep_health_test(timeout_sec=SEMGREP_TIMEOUT_SEC)
        gl_health = run_gitleaks_health_test(timeout_sec=GITLEAKS_TIMEOUT_SEC)
    else:
        sg_health = {
            "online": sg_ok,
            "version": sg_ver,
            "rulesets_accessible": (Path(__file__).resolve().parent.parent / "configuration" / "securecode-baseline.yml").is_file(),
            "test_scan_passed": None,
            "error": sg_err,
        }
        gl_health = {
            "online": gl_ok,
            "version": gl_ver,
            "test_scan_passed": None,
            "error": gl_err,
        }

    overall = "online" if (sg_health["online"] and gl_health["online"]) else ("degraded" if (sg_health["online"] or gl_health["online"]) else "offline")
    return {
        "status": overall,
        "semgrep": sg_health,
        "gitleaks": gl_health,
        "allowed_rulesets": sorted(ALLOWED_RULESETS.keys()),
        "limits": {
            "max_file_bytes": MAX_FILE_BYTES,
            "max_total_upload_bytes": MAX_TOTAL_UPLOAD_BYTES,
            "semgrep_timeout_sec": SEMGREP_TIMEOUT_SEC,
            "gitleaks_timeout_sec": GITLEAKS_TIMEOUT_SEC,
        },
    }


@app.post("/api/v1/scan")
def execute_scan(
    req: ScanRequest,
    x_scanner_api_key: Optional[str] = Header(default=None, alias="X-Scanner-API-Key"),
) -> Dict[str, Any]:
    _verify_api_key(x_scanner_api_key)

    start_ts = time.perf_counter()
    total_bytes = 0
    file_map: Dict[str, str] = {}

    for f in req.files:
        rel_path = _sanitize_relative_path(f.path)
        raw_bytes = f.content.encode("utf-8", errors="replace")
        if len(raw_bytes) > MAX_FILE_BYTES:
            raise HTTPException(status_code=413, detail=f"File exceeds {MAX_FILE_BYTES} bytes limit: {rel_path}")
        total_bytes += len(raw_bytes)
        if total_bytes > MAX_TOTAL_UPLOAD_BYTES:
            raise HTTPException(status_code=413, detail=f"Aggregate upload exceeds {MAX_TOTAL_UPLOAD_BYTES} bytes limit.")
        file_map[rel_path] = f.content

    languages_detected, language_coverage = summarize_language_coverage(list(file_map.items()))

    # Create disposable temporary workspace and always delete it on exit/failure/timeout
    workspace_dir = tempfile.mkdtemp(prefix=f"sc-{req.scan_id[:8]}-")
    try:
        for rel_path, content in file_map.items():
            target = Path(workspace_dir) / rel_path
            resolved = target.resolve()
            if not str(resolved).startswith(str(Path(workspace_dir).resolve())):
                raise HTTPException(status_code=400, detail=f"Unsafe path rejected: {rel_path}")
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8", errors="replace")

        all_findings: List[Dict[str, Any]] = []
        engine_results: Dict[str, Any] = {}
        scanner_versions: Dict[str, Optional[str]] = {}
        engines_executed: List[str] = []
        warnings: List[str] = []
        engine_errors: List[str] = []

        if "semgrep" in req.engines:
            sg_res = run_semgrep_scan(
                workspace_dir=workspace_dir,
                file_contents=file_map,
                requested_rulesets=req.rulesets,
                timeout_sec=SEMGREP_TIMEOUT_SEC,
                max_target_bytes=MAX_FILE_BYTES,
            )
            scanner_versions["semgrep"] = sg_res.get("version")
            engine_results["semgrep"] = {
                "status": sg_res["status"],
                "rulesets_used": sg_res.get("rulesets_used", []),
                "finding_count": len(sg_res.get("findings", [])),
                "error": sg_res.get("error"),
            }
            if sg_res["status"] == "ok":
                engines_executed.append("semgrep")
                all_findings.extend(sg_res["findings"])
                warnings.extend(sg_res.get("warnings", []))
                # Also run deterministic config checks for XML/K8s/Terraform/Dockerfile
                all_findings.extend(run_deterministic_config_checks(file_map))
            else:
                engine_errors.append(f"Semgrep: {sg_res.get('error')}")

        if "gitleaks" in req.engines:
            gl_res = run_gitleaks_scan(
                workspace_dir=workspace_dir,
                file_contents=file_map,
                timeout_sec=GITLEAKS_TIMEOUT_SEC,
            )
            scanner_versions["gitleaks"] = gl_res.get("version")
            engine_results["gitleaks"] = {
                "status": gl_res["status"],
                "finding_count": len(gl_res.get("findings", [])),
                "error": gl_res.get("error"),
            }
            if gl_res["status"] == "ok":
                engines_executed.append("gitleaks")
                all_findings.extend(gl_res["findings"])
            else:
                engine_errors.append(f"Gitleaks: {gl_res.get('error')}")

        deduped = _deduplicate_findings(all_findings)
        duration_ms = int((time.perf_counter() - start_ts) * 1000)

        if len(engine_errors) == len(req.engines):
            scan_status = "failed"
        elif engine_errors:
            scan_status = "partial_error"
        else:
            scan_status = "completed"

        return {
            "scan_id": req.scan_id,
            "status": scan_status,
            "engines_requested": req.engines,
            "engines_executed": engines_executed,
            "scanner_versions": scanner_versions,
            "engine_results": engine_results,
            "duration_ms": duration_ms,
            "languages_detected": languages_detected,
            "language_coverage": language_coverage,
            "findings": deduped,
            "warnings": warnings,
            "errors": engine_errors,
        }
    finally:
        shutil.rmtree(workspace_dir, ignore_errors=True)
