from __future__ import annotations
import os
import re
from dataclasses import dataclass
from typing import Dict, List, Tuple


@dataclass(frozen=True)
class LanguageInfo:
    name: str
    category: str  # "programming" | "markup_config"
    semgrep_support: str  # "full" | "partial" | "config_only" | "secrets_only"
    notes: str


LANGUAGE_CATALOG: Dict[str, LanguageInfo] = {
    "Python": LanguageInfo("Python", "programming", "full", "Semgrep SAST rules + Gitleaks secret detection"),
    "JavaScript": LanguageInfo("JavaScript", "programming", "full", "Semgrep SAST rules + Gitleaks secret detection"),
    "TypeScript": LanguageInfo("TypeScript", "programming", "full", "Semgrep SAST rules + Gitleaks secret detection"),
    "JSX": LanguageInfo("JSX", "programming", "full", "Semgrep React/JS SAST rules + Gitleaks secret detection"),
    "TSX": LanguageInfo("TSX", "programming", "full", "Semgrep React/TS SAST rules + Gitleaks secret detection"),
    "PHP": LanguageInfo("PHP", "programming", "full", "Semgrep PHP SAST rules + Gitleaks secret detection"),
    "Java": LanguageInfo("Java", "programming", "full", "Semgrep Java SAST rules + Gitleaks secret detection"),
    "C": LanguageInfo("C", "programming", "full", "Semgrep C SAST rules + Gitleaks secret detection"),
    "C++": LanguageInfo("C++", "programming", "full", "Semgrep C++ SAST rules + Gitleaks secret detection"),
    "C#": LanguageInfo("C#", "programming", "full", "Semgrep C# SAST rules + Gitleaks secret detection"),
    "Go": LanguageInfo("Go", "programming", "full", "Semgrep Go SAST rules + Gitleaks secret detection"),
    "Ruby": LanguageInfo("Ruby", "programming", "full", "Semgrep Ruby SAST rules + Gitleaks secret detection"),
    "Rust": LanguageInfo("Rust", "programming", "full", "Semgrep Rust SAST rules + Gitleaks secret detection"),
    "Kotlin": LanguageInfo("Kotlin", "programming", "full", "Semgrep Kotlin SAST rules + Gitleaks secret detection"),
    "Swift": LanguageInfo("Swift", "programming", "partial", "Semgrep Swift rules (community/partial) + Gitleaks secret detection"),
    "Dart": LanguageInfo("Dart", "programming", "partial", "Semgrep generic/Dart patterns + Gitleaks secret detection"),
    "SQL": LanguageInfo("SQL", "programming", "partial", "Semgrep generic SQL pattern rules + Gitleaks secret detection"),
    "Bash": LanguageInfo("Bash", "programming", "full", "Semgrep Bash SAST rules + Gitleaks secret detection"),
    "PowerShell": LanguageInfo("PowerShell", "programming", "partial", "Semgrep generic/baseline rules + Gitleaks secret detection (limited AST coverage)"),
    "Lua": LanguageInfo("Lua", "programming", "partial", "Semgrep Lua/generic rules + Gitleaks secret detection"),
    "R": LanguageInfo("R", "programming", "partial", "Semgrep generic rules + Gitleaks secret detection (limited AST coverage)"),
    "Scala": LanguageInfo("Scala", "programming", "full", "Semgrep Scala SAST rules + Gitleaks secret detection"),
    "Elixir": LanguageInfo("Elixir", "programming", "partial", "Semgrep Elixir/generic rules + Gitleaks secret detection"),
    "Clojure": LanguageInfo("Clojure", "programming", "partial", "Semgrep Clojure/generic rules + Gitleaks secret detection"),
    "Apex": LanguageInfo("Apex", "programming", "partial", "Semgrep Apex/generic rules + Gitleaks secret detection"),
    "Solidity": LanguageInfo("Solidity", "programming", "full", "Semgrep Solidity smart-contract rules + Gitleaks secret detection"),
    "HTML": LanguageInfo("HTML", "markup_config", "partial", "Semgrep HTML/XSS pattern checks + Gitleaks secret detection"),
    "CSS": LanguageInfo("CSS", "markup_config", "secrets_only", "Gitleaks secret detection (no SAST AST coverage for CSS)"),
    "JSON": LanguageInfo("JSON", "markup_config", "config_only", "Semgrep JSON rules + Gitleaks secret detection"),
    "XML": LanguageInfo("XML", "markup_config", "partial", "Deterministic XXE/config checks + Gitleaks secret detection"),
    "YAML": LanguageInfo("YAML", "markup_config", "config_only", "Semgrep YAML rules + Gitleaks secret detection"),
    "GraphQL": LanguageInfo("GraphQL", "markup_config", "secrets_only", "Gitleaks secret detection + deterministic introspection checks"),
    "Dockerfile": LanguageInfo("Dockerfile", "markup_config", "full", "Semgrep Dockerfile security rules + Gitleaks secret detection"),
    "Terraform": LanguageInfo("Terraform", "markup_config", "full", "Semgrep Terraform/IaC rules + Gitleaks secret detection"),
    "Kubernetes": LanguageInfo("Kubernetes", "markup_config", "full", "Semgrep Kubernetes manifest rules + deterministic pod security checks + Gitleaks"),
}

EXTENSION_MAP: Dict[str, str] = {
    ".py": "Python",
    ".pyw": "Python",
    ".js": "JavaScript",
    ".mjs": "JavaScript",
    ".cjs": "JavaScript",
    ".ts": "TypeScript",
    ".mts": "TypeScript",
    ".cts": "TypeScript",
    ".jsx": "JSX",
    ".tsx": "TSX",
    ".php": "PHP",
    ".phtml": "PHP",
    ".java": "Java",
    ".c": "C",
    ".h": "C",
    ".cpp": "C++",
    ".cc": "C++",
    ".cxx": "C++",
    ".hpp": "C++",
    ".hxx": "C++",
    ".cs": "C#",
    ".go": "Go",
    ".rb": "Ruby",
    ".erb": "Ruby",
    ".rs": "Rust",
    ".kt": "Kotlin",
    ".kts": "Kotlin",
    ".swift": "Swift",
    ".dart": "Dart",
    ".sql": "SQL",
    ".sh": "Bash",
    ".bash": "Bash",
    ".zsh": "Bash",
    ".ps1": "PowerShell",
    ".psm1": "PowerShell",
    ".psd1": "PowerShell",
    ".lua": "Lua",
    ".r": "R",
    ".scala": "Scala",
    ".sc": "Scala",
    ".ex": "Elixir",
    ".exs": "Elixir",
    ".clj": "Clojure",
    ".cljs": "Clojure",
    ".cljc": "Clojure",
    ".cls": "Apex",
    ".trigger": "Apex",
    ".sol": "Solidity",
    ".html": "HTML",
    ".htm": "HTML",
    ".css": "CSS",
    ".scss": "CSS",
    ".json": "JSON",
    ".xml": "XML",
    ".yml": "YAML",
    ".yaml": "YAML",
    ".graphql": "GraphQL",
    ".gql": "GraphQL",
    ".dockerfile": "Dockerfile",
    ".tf": "Terraform",
    ".tfvars": "Terraform",
    ".env": "YAML",
    ".ini": "YAML",
    ".conf": "YAML",
    ".toml": "YAML",
}

K8S_KINDS = (
    "Deployment",
    "Pod",
    "StatefulSet",
    "DaemonSet",
    "Job",
    "CronJob",
    "Service",
    "Ingress",
    "ConfigMap",
    "Secret",
    "Role",
    "ClusterRole",
    "ServiceAccount",
)


def detect_language(file_path: str, content: str) -> LanguageInfo:
    base = os.path.basename(file_path).lower()
    _, ext = os.path.splitext(base)

    # Filename-based detection
    if base == "dockerfile" or base.startswith("dockerfile.") or ext == ".dockerfile":
        return LANGUAGE_CATALOG["Dockerfile"]

    if ext in (".yml", ".yaml"):
        if re.search(r"(?m)^\s*apiVersion:\s*\S+", content) and re.search(
            r"(?m)^\s*kind:\s*(" + "|".join(K8S_KINDS) + r")\b", content
        ):
            return LANGUAGE_CATALOG["Kubernetes"]
        return LANGUAGE_CATALOG["YAML"]

    if ext in EXTENSION_MAP:
        lang_name = EXTENSION_MAP[ext]
        return LANGUAGE_CATALOG[lang_name]

    # Content-based / shebang detection
    first_line = content.splitlines()[0].strip() if content else ""
    if first_line.startswith("#!"):
        low = first_line.lower()
        if "python" in low:
            return LANGUAGE_CATALOG["Python"]
        if "node" in low or "deno" in low:
            return LANGUAGE_CATALOG["JavaScript"]
        if "bash" in low or "/sh" in low or "zsh" in low:
            return LANGUAGE_CATALOG["Bash"]
        if "ruby" in low:
            return LANGUAGE_CATALOG["Ruby"]
        if "php" in low:
            return LANGUAGE_CATALOG["PHP"]
        if "pwsh" in low or "powershell" in low:
            return LANGUAGE_CATALOG["PowerShell"]
        if "lua" in low:
            return LANGUAGE_CATALOG["Lua"]

    if re.search(r"(?i)^\s*FROM\s+[a-z0-9._/-]+", content, re.MULTILINE) and re.search(
        r"(?i)^\s*(RUN|COPY|ADD|CMD|ENTRYPOINT|EXPOSE)\s+", content, re.MULTILINE
    ):
        return LANGUAGE_CATALOG["Dockerfile"]

    if re.search(r"<\?php\b", content):
        return LANGUAGE_CATALOG["PHP"]

    return LanguageInfo(
        name="Unsupported / Plaintext",
        category="unsupported",
        semgrep_support="secrets_only",
        notes="File extension/language is outside Semgrep AST support; only Gitleaks secret scanning applies.",
    )


def summarize_language_coverage(files: List[Tuple[str, str]]) -> Tuple[List[str], List[dict]]:
    grouped: Dict[str, dict] = {}
    for path, content in files:
        info = detect_language(path, content)
        entry = grouped.setdefault(
            info.name,
            {
                "language": info.name,
                "category": info.category,
                "semgrepSupport": info.semgrep_support,
                "notes": info.notes,
                "fileCount": 0,
            },
        )
        entry["fileCount"] += 1

    detected = sorted([k for k in grouped.keys() if k != "Unsupported / Plaintext"])
    coverage = sorted(grouped.values(), key=lambda x: (-x["fileCount"], x["language"]))
    return detected, coverage
