from __future__ import annotations
import re
from typing import Any, Dict, List

from scanners.language_detector import detect_language
from scanners.masker import mask_snippet


def run_deterministic_config_checks(file_contents: Dict[str, str]) -> List[Dict[str, Any]]:
    """
    Deterministic security checks for configuration/markup formats where Semgrep AST
    coverage is partial or unavailable (XML, Kubernetes, Terraform, Dockerfile, GraphQL).
    """
    findings: List[Dict[str, Any]] = []

    for rel_path, content in file_contents.items():
        lang = detect_language(rel_path, content).name
        lines = content.splitlines()

        if lang == "XML":
            for idx, line in enumerate(lines, start=1):
                if re.search(r"<!ENTITY\s+\S+\s+(SYSTEM|PUBLIC)\b", line, re.IGNORECASE):
                    findings.append(
                        {
                            "engine": "static-config",
                            "rule_id": "static.xml.xxe-external-entity",
                            "title": "XML External Entity (XXE) Declaration",
                            "vulnerability_type": "Security Misconfiguration",
                            "category": "Injection",
                            "severity": "high",
                            "confidence": "high",
                            "cwe_id": "CWE-611",
                            "owasp_category": "A05:2021 - Security Misconfiguration",
                            "language": lang,
                            "file_path": rel_path,
                            "start_line": idx,
                            "end_line": idx,
                            "masked_snippet": mask_snippet(line),
                            "raw_message": "XML DOCTYPE/ENTITY declaration references an external SYSTEM or PUBLIC resource (XXE risk).",
                        }
                    )

        elif lang == "Kubernetes":
            for idx, line in enumerate(lines, start=1):
                if re.search(r"^\s*allowPrivilegeEscalation:\s*true\b", line):
                    findings.append(
                        {
                            "engine": "static-config",
                            "rule_id": "static.k8s.allow-privilege-escalation",
                            "title": "Kubernetes Container Allows Privilege Escalation",
                            "vulnerability_type": "Security Misconfiguration",
                            "category": "Security Misconfiguration",
                            "severity": "high",
                            "confidence": "high",
                            "cwe_id": "CWE-250",
                            "owasp_category": "A05:2021 - Security Misconfiguration",
                            "language": lang,
                            "file_path": rel_path,
                            "start_line": idx,
                            "end_line": idx,
                            "masked_snippet": mask_snippet(line),
                            "raw_message": "allowPrivilegeEscalation is enabled on a Kubernetes container.",
                        }
                    )
                if re.search(r"^\s*hostNetwork:\s*true\b", line):
                    findings.append(
                        {
                            "engine": "static-config",
                            "rule_id": "static.k8s.host-network",
                            "title": "Kubernetes Pod Shares Host Network Namespace",
                            "vulnerability_type": "Security Misconfiguration",
                            "category": "Security Misconfiguration",
                            "severity": "medium",
                            "confidence": "high",
                            "cwe_id": "CWE-250",
                            "owasp_category": "A05:2021 - Security Misconfiguration",
                            "language": lang,
                            "file_path": rel_path,
                            "start_line": idx,
                            "end_line": idx,
                            "masked_snippet": mask_snippet(line),
                            "raw_message": "hostNetwork: true exposes host network interfaces to the container.",
                        }
                    )

        elif lang == "Terraform":
            for idx, line in enumerate(lines, start=1):
                if re.search(r'"0\.0\.0\.0/0"', line) and any(
                    "ingress" in l.lower() or "cidr" in l.lower()
                    for l in lines[max(0, idx - 6) : min(len(lines), idx + 3)]
                ):
                    findings.append(
                        {
                            "engine": "static-config",
                            "rule_id": "static.tf.open-cidr-ingress",
                            "title": "Terraform Security Group Open to 0.0.0.0/0",
                            "vulnerability_type": "Security Misconfiguration",
                            "category": "Security Misconfiguration",
                            "severity": "high",
                            "confidence": "medium",
                            "cwe_id": "CWE-284",
                            "owasp_category": "A01:2021 - Broken Access Control",
                            "language": lang,
                            "file_path": rel_path,
                            "start_line": idx,
                            "end_line": idx,
                            "masked_snippet": mask_snippet(line),
                            "raw_message": "Ingress CIDR 0.0.0.0/0 allows unrestricted public network access.",
                        }
                    )

        elif lang == "Dockerfile":
            for idx, line in enumerate(lines, start=1):
                if re.search(r"^\s*ADD\s+https?://", line, re.IGNORECASE):
                    findings.append(
                        {
                            "engine": "static-config",
                            "rule_id": "static.dockerfile.remote-add",
                            "title": "Dockerfile Uses ADD With Remote HTTP/HTTPS URL",
                            "vulnerability_type": "Security Misconfiguration",
                            "category": "Security Misconfiguration",
                            "severity": "medium",
                            "confidence": "high",
                            "cwe_id": "CWE-494",
                            "owasp_category": "A08:2021 - Software and Data Integrity Failures",
                            "language": lang,
                            "file_path": rel_path,
                            "start_line": idx,
                            "end_line": idx,
                            "masked_snippet": mask_snippet(line),
                            "raw_message": "Using ADD with remote URLs skips checksum verification; prefer curl/wget with sha256sum verification.",
                        }
                    )

    return findings
