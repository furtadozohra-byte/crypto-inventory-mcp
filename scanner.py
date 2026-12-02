"""Quantum-readiness encryption inventory.

Reads a folder of code (it never runs it), finds where encryption is used,
rates each finding against published guidance, and writes:
  - a plain-English report (Markdown) with a human sign-off table
  - a CBOM (Cryptography Bill of Materials) in the open CycloneDX 1.6 format

Usage:  python3 scanner.py <folder> [--out <folder>]
"""
import argparse
import datetime as dt
import json
import os
import re
import uuid
from collections import defaultdict

from rules import PRIVATE_KEY_PEM, RATINGS, RULES, RULES_BY_ID, SOURCES

TOOL_NAME = "crypto-inventory-mcp"
TOOL_VERSION = "0.1.0"

CODE_EXT = {
    ".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".java", ".kt", ".scala", ".go", ".rs",
    ".c", ".h", ".cc", ".cpp", ".hpp", ".cs", ".rb", ".php", ".swift", ".sh", ".tf",
}
CONFIG_EXT = {
    ".yaml", ".yml", ".json", ".toml", ".ini", ".cfg", ".conf", ".xml", ".properties",
    ".pem", ".crt", ".cer", ".key", ".pub",
}
SKIP_DIRS = {".git", "node_modules", "venv", ".venv", "__pycache__", "dist", "build", ".tox", ".mypy_cache"}
MAX_FILE_BYTES = 2_000_000

COMMENT_PREFIXES = ("#", "//", "/*", "*", "--", ";")
BASE64_RUN = re.compile(r"[A-Za-z0-9+/=]{40,}")


def _is_comment(line: str) -> bool:
    return line.lstrip().startswith(COMMENT_PREFIXES)


def _clean_snippet(line: str) -> str:
    """Short, safe excerpt: trims long lines and hides anything that looks like key material."""
    s = BASE64_RUN.sub("[hidden]", line.strip())
    return s if len(s) <= 140 else s[:137] + "..."


def iter_files(root):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for name in sorted(filenames):
            ext = os.path.splitext(name)[1].lower()
            if ext in CODE_EXT or ext in CONFIG_EXT:
                path = os.path.join(dirpath, name)
                if os.path.islink(path):  # never follow links out of the scanned folder
                    continue
                try:
                    if os.path.getsize(path) <= MAX_FILE_BYTES:
                        yield path
                except OSError:
                    continue


def scan_text(text: str, is_python: bool = False):
    """Return findings for one file's text: list of (line_no, rule_id, matched_text, snippet).

    Comment lines and Python docstrings are skipped: a comment that says "RSA" is not RSA in use.
    Each piece of text is claimed by the first rule that matches it, so one name is never counted twice.
    """
    findings = []
    in_docstring = False
    for no, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if is_python:
            quotes = stripped.count('"""') + stripped.count("'''")
            if in_docstring:
                if quotes % 2 == 1:
                    in_docstring = False
                continue
            if stripped.startswith(('"""', "'''", 'r"""', "r'''")):
                if quotes % 2 == 1:
                    in_docstring = True
                continue
        if not stripped or _is_comment(line):
            continue
        claimed = []  # (start, end) spans already counted on this line
        for rule in RULES:
            for m in rule["pattern"].finditer(line):
                a, b = m.span()
                if any(a < e and s < b for s, e in claimed):
                    continue
                claimed.append((a, b))
                findings.append((no, rule["id"], m.group(0), _clean_snippet(line)))
    return findings


def scan_path(root: str):
    """Scan a folder. Returns a dict with findings, per-algorithm summary and warnings."""
    root = os.path.abspath(root)
    findings, warnings = [], []
    files_scanned = 0
    for path in iter_files(root):
        rel = os.path.relpath(path, root)
        try:
            with open(path, encoding="utf-8", errors="ignore") as fh:
                text = fh.read()
        except OSError:
            continue
        files_scanned += 1
        if PRIVATE_KEY_PEM.search(text):
            warnings.append({"file": rel, "issue": "A private key appears to be stored in the code. "
                                                   "Check it is a test key, not a live secret."})
        for no, rule_id, matched, snippet in scan_text(text, is_python=path.endswith(".py")):
            findings.append({"file": rel, "line": no, "rule": rule_id, "matched": matched, "snippet": snippet})

    summary = defaultdict(lambda: {"count": 0, "files": set()})
    for f in findings:
        summary[f["rule"]]["count"] += 1
        summary[f["rule"]]["files"].add(f["file"])

    algorithms = []
    for rule_id, data in summary.items():
        rule = RULES_BY_ID[rule_id]
        rating = RATINGS[rule["rating"]]
        algorithms.append({
            "id": rule_id,
            "name": rule["name"],
            "rating": rule["rating"],
            "rating_label": rating["label"],
            "action": rating["action"],
            "occurrences": data["count"],
            "files": sorted(data["files"]),
            "sources": rule["source"],
        })
    algorithms.sort(key=lambda a: (RATINGS[a["rating"]]["order"], -a["occurrences"]))
    return {
        "target": os.path.basename(root.rstrip(os.sep)) or root,
        "scanned_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "files_scanned": files_scanned,
        "findings": findings,
        "algorithms": algorithms,
        "warnings": warnings,
    }


def to_cbom(result: dict) -> dict:
    """CycloneDX 1.6 BOM with one cryptographic-asset component per algorithm found."""
    components = []
    by_rule = defaultdict(list)
    for f in result["findings"]:
        by_rule[f["rule"]].append(f)
    for alg in result["algorithms"]:
        rule = RULES_BY_ID[alg["id"]]
        algo_props = {"primitive": rule["primitive"]}
        if rule["nistq"] is not None:
            algo_props["nistQuantumSecurityLevel"] = rule["nistq"]
        components.append({
            "type": "cryptographic-asset",
            "bom-ref": f"crypto-{alg['id']}",
            "name": alg["name"],
            "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": algo_props},
            "evidence": {"occurrences": [
                {"location": f["file"], "line": f["line"]} for f in by_rule[alg["id"]]
            ]},
            "properties": [
                {"name": f"{TOOL_NAME}:rating", "value": alg["rating"]},
                {"name": f"{TOOL_NAME}:rating-label", "value": alg["rating_label"]},
                {"name": f"{TOOL_NAME}:sources", "value": "; ".join(SOURCES[s]["url"] for s in alg["sources"])},
            ],
        })
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": result["scanned_at"],
            "tools": {"components": [{"type": "application", "name": TOOL_NAME, "version": TOOL_VERSION}]},
            "component": {"type": "application", "name": result["target"], "bom-ref": "target"},
        },
        "components": components,
    }


def to_markdown(result: dict) -> str:
    counts = defaultdict(int)
    for a in result["algorithms"]:
        counts[a["rating"]] += a["occurrences"]
    lines = [
        f"# Quantum-readiness encryption inventory: {result['target']}",
        "",
        f"Scanned {result['files_scanned']} files on {result['scanned_at']} with {TOOL_NAME} {TOOL_VERSION}.",
        "The tool reads code and never runs it. It finds encryption by name, so every finding needs a human check.",
        "",
        "## Headline",
        "",
    ]
    for key in sorted(RATINGS, key=lambda k: RATINGS[k]["order"]):
        if counts[key]:
            lines.append(f"- **{RATINGS[key]['label']}:** {counts[key]} places")
    if result["warnings"]:
        lines.append(f"- **Private keys stored in code:** {len(result['warnings'])} files")
    lines += ["", "## What was found", "",
              "| Encryption | Rating | Places | Files | What to do |", "|---|---|---|---|---|"]
    for a in result["algorithms"]:
        lines.append(f"| {a['name']} | {a['rating_label']} | {a['occurrences']} | {len(a['files'])} | {a['action']} |")
    if result["warnings"]:
        lines += ["", "## Warnings", ""]
        lines += [f"- `{w['file']}`: {w['issue']}" for w in result["warnings"]]
    lines += ["", "## Human sign-off",
              "",
              "A scan is a starting point, not a decision. Each line needs an owner to confirm it and decide what happens next.",
              "",
              "| Encryption | Confirmed real use? | Owner | Decision | Date |", "|---|---|---|---|---|"]
    lines += [f"| {a['name']} |  |  |  |  |" for a in result["algorithms"]]
    used = sorted({s for a in result["algorithms"] for s in a["sources"]} | {"NCSC_TIMELINES"})
    lines += ["", "## Sources", ""]
    lines += [f"- {SOURCES[s]['title']}: {SOURCES[s]['says']} <{SOURCES[s]['url']}>" for s in used]
    return "\n".join(lines) + "\n"


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("folder")
    ap.add_argument("--out", default="out")
    args = ap.parse_args()
    result = scan_path(args.folder)
    os.makedirs(args.out, exist_ok=True)
    base = os.path.join(args.out, result["target"])
    with open(base + ".cbom.json", "w") as fh:
        json.dump(to_cbom(result), fh, indent=2)
    with open(base + ".report.md", "w") as fh:
        fh.write(to_markdown(result))
    with open(base + ".findings.json", "w") as fh:
        json.dump(result, fh, indent=2)
    print(f"{result['target']}: {result['files_scanned']} files, {len(result['findings'])} findings, "
          f"{len(result['algorithms'])} algorithms -> {base}.report.md / .cbom.json")


if __name__ == "__main__":
    main()
