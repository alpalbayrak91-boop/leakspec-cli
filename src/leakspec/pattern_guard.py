# SPDX-License-Identifier: MIT
"""
Zero-dependency Pattern & Credential Leakage Scanner for LeakSpec CLI.

Scans text files or directories for accidental credential exposure using
deterministic pattern rules (LS-SEC-001..008) plus Shannon entropy
validation, comment-anchored inline ignore suppression, glob exclusions,
severity filtering, value redaction, and OASIS SARIF v2.1.0 audit receipts.
"""

from __future__ import annotations

import fnmatch
import hashlib
import json
import math
import os
import re
from pathlib import Path
from typing import Dict, List, Mapping, Sequence, Tuple

from .sarif_taxonomy import sanitize_sarif_uri

REPO_URI = "https://github.com/alpalbayrak91-boop/leakspec-cli"
SARIF_SCHEMA_URI = (
    "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/"
    "sarif-schema-2.1.0.json"
)

SEVERITY_RANK: Mapping[str, int] = {"warning": 1, "error": 2}
_RE_INLINE_IGNORE = re.compile(r"(?i)(?:#|//)\s*leakspec" + r":ignore\b")

SKIP_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".venv",
        "venv",
        "node_modules",
    }
)

PLACEHOLDER_TOKENS = frozenset(
    {
        "changeme",
        "example",
        "example_value",
        "your_api_key",
        "your_api_key_here",
        "your_token_here",
        "replace_me",
        "placeholder",
        "dummy",
        "test_placeholder",
        "none",
        "null",
        "empty",
        "not_set",
        "todo",
    }
)

SECRET_RULES: Tuple[Dict[str, str], ...] = (
    {
        "id": "LS-SEC-001",
        "name": "Cloud Access Key ID",
        "severity": "error",
        "description": "Detected cloud access key ID prefix pattern",
    },
    {
        "id": "LS-SEC-002",
        "name": "VCS Personal Access Token",
        "severity": "error",
        "description": "Detected VCS personal access token prefix pattern",
    },
    {
        "id": "LS-SEC-003",
        "name": "Generic High-Entropy Assignment",
        "severity": "error",
        "description": "Detected high-entropy API key, token, or password assignment",
    },
    {
        "id": "LS-SEC-004",
        "name": "PEM Private Key Header",
        "severity": "error",
        "description": "Detected PEM-encoded private key block header",
    },
    {
        "id": "LS-SEC-005",
        "name": "JSON Web Token (JWT)",
        "severity": "warning",
        "description": "Detected three-segment Base64URL JWT credential",
    },
    {
        "id": "LS-SEC-006",
        "name": "Database URI Embedded Credentials",
        "severity": "error",
        "description": "Detected database connection URI containing embedded user and pass",
    },
    {
        "id": "LS-SEC-007",
        "name": "Slack Workspace Token",
        "severity": "error",
        "description": "Detected Slack bot, user, or app token prefix pattern",
    },
    {
        "id": "LS-SEC-008",
        "name": "Provider API Key Prefix",
        "severity": "error",
        "description": "Detected cloud or AI provider API key prefix pattern",
    },
)

_AWS_PFX = "AK" + "IA"
_GH_PFX = "gh" + "[pousr]_"
_GH_PAT_PFX = "github" + "_pat_"
_PEM_HEAD = "-" * 5 + "BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE " + "KEY" + "-" * 5
_JWT_PFX = "ey" + "J"
_SLACK_PFX = "xox" + "[baprs]-"
_SK_PFX = "sk" + "-"
_GAPI_PFX = "AI" + "za"

_RE_AWS_KEY = re.compile(rf"\b({_AWS_PFX}[0-9A-Z]{{16}})\b")
_RE_GITHUB_TOKEN = re.compile(
    rf"\b({_GH_PFX}[A-Za-z0-9]{{36}}|{_GH_PAT_PFX}[A-Za-z0-9_]{{22,82}})\b"
)
_RE_PEM_PRIVATE_KEY = re.compile(rf"({_PEM_HEAD})")
_RE_JWT = re.compile(
    rf"\b({_JWT_PFX}[A-Za-z0-9_-]{{8,}}\.{_JWT_PFX}[A-Za-z0-9_-]{{8,}}\.[A-Za-z0-9_-]{{8,}})\b"
)
_RE_DB_URI = re.compile(
    r"\b((?:postgres|postgresql|mysql|mongodb|redis)://[^:\s/'\"]+:[^@\s/'\"]+@[^\s'\"]+)"
)
_RE_SLACK_TOKEN = re.compile(rf"\b({_SLACK_PFX}[0-9A-Za-z-]{{10,}})\b")
_RE_PROVIDER_API_KEY = re.compile(
    rf"\b({_SK_PFX}[A-Za-z0-9_-]{{20,}}|{_GAPI_PFX}[0-9A-Za-z_-]{{35}})\b"
)
_RE_GENERIC_ASSIGN = re.compile(
    r"(?i)(?:^|[\s,{\[\"'])(?:api[_-]?key|secret[_-]?key|client[_-]?secret|access[_-]?token|"
    r"auth[_-]?token|private[_-]?token|password|passwd|db[_-]?pass(?:word)?)[\"']?"
    r"\s*[:=]\s*['\"]?([A-Za-z0-9_\-./+=]{12,})['\"]?"
)


def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not text:
        return 0.0
    counts: Dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    n = float(len(text))
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def redact_secret(value: str) -> str:
    """Redact a matched value so raw credentials are never printed in full."""
    n = len(value)
    if n <= 8:
        return "*" * n
    return f"{value[:4]}...{value[-4:]}"


def _is_placeholder(val: str) -> bool:
    low = val.strip().lower()
    if low in PLACEHOLDER_TOKENS:
        return True
    if low.startswith(("your_", "example_", "placeholder_", "dummy_")):
        return True
    if len(set(low)) <= 2:
        return True
    return False


def _is_binary_bytes(sample: bytes) -> bool:
    return b"\x00" in sample


def _scan_text_internal(
    text: str,
    *,
    file_label: str = "<memory>",
    min_severity: str = "warning",
) -> Tuple[List[Dict[str, object]], int]:
    if min_severity not in SEVERITY_RANK:
        raise ValueError(f"min_severity must be one of {sorted(SEVERITY_RANK)}, got {min_severity!r}")
    min_rank = SEVERITY_RANK[min_severity]

    findings: List[Dict[str, object]] = []
    seen_keys: set[Tuple[str, int, int, str]] = set()
    suppressed_lines = 0

    direct_specs: Sequence[Tuple[str, str, str, re.Pattern[str]]] = (
        ("LS-SEC-001", "Cloud Access Key ID", "error", _RE_AWS_KEY),
        ("LS-SEC-002", "VCS Personal Access Token", "error", _RE_GITHUB_TOKEN),
        ("LS-SEC-004", "PEM Private Key Header", "error", _RE_PEM_PRIVATE_KEY),
        ("LS-SEC-005", "JSON Web Token (JWT)", "warning", _RE_JWT),
        ("LS-SEC-006", "Database URI Embedded Credentials", "error", _RE_DB_URI),
        ("LS-SEC-007", "Slack Workspace Token", "error", _RE_SLACK_TOKEN),
        ("LS-SEC-008", "Provider API Key Prefix", "error", _RE_PROVIDER_API_KEY),
    )

    for line_no, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if _RE_INLINE_IGNORE.search(line):
            suppressed_lines += 1
            continue

        matched_spans: List[Tuple[int, int]] = []
        for rule_id, rule_name, severity, pattern in direct_specs:
            for m in pattern.finditer(line):
                val = m.group(1)
                col = m.start(1) + 1
                matched_spans.append((m.start(1), m.end(1)))
                if SEVERITY_RANK[severity] < min_rank:
                    continue
                val_sha = hashlib.sha256(val.encode("utf-8")).hexdigest()
                dedup_key = (rule_id, line_no, col, val_sha)
                if dedup_key in seen_keys:
                    continue
                seen_keys.add(dedup_key)
                findings.append(
                    {
                        "column": col,
                        "entropy_bits": round(shannon_entropy(val), 4),
                        "file": file_label,
                        "line": line_no,
                        "match_sha256": val_sha,
                        "redacted_match": redact_secret(val),
                        "rule_id": rule_id,
                        "rule_name": rule_name,
                        "severity": severity,
                    }
                )

        if SEVERITY_RANK["error"] >= min_rank:
            for m in _RE_GENERIC_ASSIGN.finditer(line):
                val = m.group(1)
                start, end = m.start(1), m.end(1)
                if any(not (end <= s or start >= e) for s, e in matched_spans):
                    continue
                if _is_placeholder(val):
                    continue
                ent = shannon_entropy(val)
                if ent < 2.6:
                    continue
                col = start + 1
                val_sha = hashlib.sha256(val.encode("utf-8")).hexdigest()
                dedup_key = ("LS-SEC-003", line_no, col, val_sha)
                if dedup_key in seen_keys:
                    continue
                seen_keys.add(dedup_key)
                findings.append(
                    {
                        "column": col,
                        "entropy_bits": round(ent, 4),
                        "file": file_label,
                        "line": line_no,
                        "match_sha256": val_sha,
                        "redacted_match": redact_secret(val),
                        "rule_id": "LS-SEC-003",
                        "rule_name": "Generic High-Entropy Assignment",
                        "severity": "error",
                    }
                )

    findings.sort(key=lambda r: (str(r["file"]), int(r["line"]), int(r["column"]), str(r["rule_id"])))
    return findings, suppressed_lines


def scan_text_for_secrets(
    text: str,
    *,
    file_label: str = "<memory>",
    min_severity: str = "warning",
) -> List[Dict[str, object]]:
    """Scan UTF-8 text line by line and return deterministic, redacted findings."""
    findings, _ = _scan_text_internal(text, file_label=file_label, min_severity=min_severity)
    return findings


def _iter_target_files_with_symlink_count(target: Path) -> Tuple[List[Path], int]:
    if target.is_symlink():
        raise ValueError(f"Symlink target rejected (fail-closed): {target}")
    if not target.exists():
        raise FileNotFoundError(f"Target path does not exist: {target}")
    if target.is_file():
        return [target], 0
    base_resolved = target.resolve()
    files: List[Path] = []
    skipped_symlinks = 0
    for root, dirs, filenames in os.walk(target, followlinks=False):
        kept_dirs: List[str] = []
        for d in sorted(dirs):
            if d in SKIP_DIRS:
                continue
            dp = Path(root) / d
            if dp.is_symlink():
                skipped_symlinks += 1
                continue
            kept_dirs.append(d)
        dirs[:] = kept_dirs
        for fn in sorted(filenames):
            fp = Path(root) / fn
            if fp.is_symlink():
                skipped_symlinks += 1
                continue
            try:
                fp.resolve().relative_to(base_resolved)
            except ValueError:
                skipped_symlinks += 1
                continue
            files.append(fp)
    files.sort(key=lambda p: p.as_posix())
    return files, skipped_symlinks


def _iter_target_files(target: Path) -> List[Path]:
    files, _ = _iter_target_files_with_symlink_count(target)
    return files


def _matches_exclude(rel_label: str, filename: str, exclude_globs: Sequence[str]) -> bool:
    for pat in exclude_globs:
        if fnmatch.fnmatch(rel_label, pat) or fnmatch.fnmatch(filename, pat):
            return True
    return False


def scan_path_for_secrets(
    target_path: str | os.PathLike[str],
    *,
    max_file_bytes: int = 1_048_576,
    exclude_globs: Sequence[str] = (),
    min_severity: str = "warning",
) -> Dict[str, object]:
    """Scan a file or directory for accidental secret leaks and emit a canonical JSON receipt."""
    if max_file_bytes <= 0:
        raise ValueError(f"max_file_bytes must be > 0, got {max_file_bytes}")
    if min_severity not in SEVERITY_RANK:
        raise ValueError(f"min_severity must be one of {sorted(SEVERITY_RANK)}, got {min_severity!r}")

    target = Path(target_path)
    files, files_skipped_symlink = _iter_target_files_with_symlink_count(target)
    base_dir = target.parent if target.is_file() else target
    norm_excludes = tuple(str(g) for g in exclude_globs if str(g).strip())

    findings: List[Dict[str, object]] = []
    files_scanned = 0
    files_skipped_binary = 0
    files_skipped_large = 0
    files_skipped_excluded = 0
    suppressed_lines_count = 0

    for fp in files:
        rel_label = fp.relative_to(base_dir).as_posix()
        if norm_excludes and _matches_exclude(rel_label, fp.name, norm_excludes):
            files_skipped_excluded += 1
            continue
        try:
            size = fp.stat().st_size
        except OSError:
            continue
        if size > max_file_bytes:
            files_skipped_large += 1
            continue
        raw = fp.read_bytes()
        if _is_binary_bytes(raw[:8192]):
            files_skipped_binary += 1
            continue
        text = raw.decode("utf-8", errors="replace")
        files_scanned += 1
        file_findings, suppressed = _scan_text_internal(
            text, file_label=rel_label, min_severity=min_severity
        )
        findings.extend(file_findings)
        suppressed_lines_count += suppressed

    findings.sort(key=lambda r: (str(r["file"]), int(r["line"]), int(r["column"]), str(r["rule_id"])))
    verdict = "SECRET_LEAK_DETECTED" if findings else "SECRET_CLEAN"
    exit_code = 2 if findings else 0

    report: Dict[str, object] = {
        "exclude_globs": list(norm_excludes),
        "exit_code_recommended": exit_code,
        "files_scanned": files_scanned,
        "files_skipped_binary": files_skipped_binary,
        "files_skipped_excluded": files_skipped_excluded,
        "files_skipped_symlink": files_skipped_symlink,
        "files_skipped_large": files_skipped_large,
        "findings": findings,
        "findings_count": len(findings),
        "min_severity": min_severity,
        "schema_version": "leakspec-secret-scan-v1.1",
        "suppressed_lines_count": suppressed_lines_count,
        "target_path": str(target_path),
        "verdict": verdict,
    }
    canon = json.dumps(report, sort_keys=True, separators=(",", ":")).encode("utf-8")
    report["receipt_sha256"] = hashlib.sha256(canon).hexdigest()
    return report


def build_secret_sarif_report(scan_report: Mapping[str, object]) -> Dict[str, object]:
    """Build an OASIS SARIF v2.1.0 report from a secret-scan receipt."""
    from . import __version__

    rule_index_map = {r["id"]: idx for idx, r in enumerate(SECRET_RULES)}
    sarif_rules = [
        {
            "helpUri": f"{REPO_URI}#{r['id'].lower()}",
            "id": r["id"],
            "shortDescription": {"text": r["description"]},
        }
        for r in SECRET_RULES
    ]

    results: List[Dict[str, object]] = []
    for f in scan_report.get("findings", []):
        rule_id = str(f["rule_id"])
        file_uri = sanitize_sarif_uri(f["file"], fallback="artifact.unknown")
        line_no = int(f["line"])
        col_no = int(f["column"])
        redacted = str(f["redacted_match"])
        msg_txt = f"{f['rule_name']} detected ({redacted}) at {file_uri}:{line_no}:{col_no}."
        fp_hex = hashlib.sha256(
            f"{rule_id}|{file_uri}|{line_no}|{f['match_sha256']}".encode("utf-8")
        ).hexdigest()[:32]
        results.append(
            {
                "level": str(f.get("severity", "error")),
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": file_uri},
                            "region": {"startColumn": col_no, "startLine": line_no},
                        }
                    }
                ],
                "message": {"text": msg_txt},
                "partialFingerprints": {"primaryLocationLineHash": fp_hex},
                "properties": {
                    "entropy_bits": f.get("entropy_bits"),
                    "match_sha256": f.get("match_sha256"),
                    "redacted_match": redacted,
                },
                "ruleId": rule_id,
                "ruleIndex": rule_index_map.get(rule_id, 0),
            }
        )

    return {
        "\x24schema": SARIF_SCHEMA_URI,
        "runs": [
            {
                "properties": {
                    "findings_count": scan_report.get("findings_count", 0),
                    "min_severity": scan_report.get("min_severity", "warning"),
                    "receipt_sha256": scan_report.get("receipt_sha256", ""),
                    "suppressed_lines_count": scan_report.get("suppressed_lines_count", 0),
                    "verdict": scan_report.get("verdict", "SECRET_CLEAN"),
                },
                "results": results,
                "tool": {
                    "driver": {
                        "informationUri": REPO_URI,
                        "name": "LeakSpec Secret Scanner",
                        "rules": sarif_rules,
                        "version": __version__,
                    }
                },
            }
        ],
        "version": "2.1.0",
    }
