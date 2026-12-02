"""MCP server for the quantum-readiness encryption inventory.

MCP (Model Context Protocol) is the plug standard agent platforms use to call tools.
Any MCP-compatible agent can connect to this server and ask it to scan a folder.

Run:  python3 server.py   (speaks MCP over stdio)
"""
import os

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError

from rules import RATINGS, RULES_BY_ID, SOURCES
from scanner import scan_path, to_cbom, to_markdown

server = MCPServer(
    name="crypto-inventory-mcp",
    instructions="Finds where encryption is used in a folder of code and rates each finding for "
                 "quantum readiness against NIST and NCSC guidance. Read-only: it never runs or changes code.",
)

# Only folders under this root may be scanned, so an agent cannot point the tool at the whole machine.
ALLOWED_ROOT = os.path.realpath(os.environ.get("QI_ALLOWED_ROOT", os.getcwd()))


def _safe_path(folder: str) -> str:
    path = os.path.realpath(os.path.join(ALLOWED_ROOT, folder))  # resolves links before the check
    if os.path.commonpath([path, ALLOWED_ROOT]) != ALLOWED_ROOT or not os.path.isdir(path):
        raise ToolError("Blocked: the folder must exist inside the allowed scan area.")
    return path


@server.tool()
def scan_folder(folder: str) -> dict:
    """Scan a folder of code and return each encryption algorithm found, its quantum-readiness rating,
    what to do about it, and how many places it appears."""
    result = scan_path(_safe_path(folder))
    return {
        "target": result["target"],
        "files_scanned": result["files_scanned"],
        "algorithms": result["algorithms"],
        "warnings": result["warnings"],
    }


@server.tool()
def get_report(folder: str) -> str:
    """Scan a folder and return a plain-English report (Markdown) with a human sign-off table."""
    return to_markdown(scan_path(_safe_path(folder)))


@server.tool()
def get_cbom(folder: str) -> dict:
    """Scan a folder and return a CBOM (Cryptography Bill of Materials) in CycloneDX 1.6 format."""
    return to_cbom(scan_path(_safe_path(folder)))


@server.tool()
def explain_rating(algorithm_id: str) -> dict:
    """Explain why an algorithm got its rating, with the published sources behind it.
    algorithm_id examples: rsa, ecdsa, ml-kem, aes, sha1."""
    rule = RULES_BY_ID.get(algorithm_id)
    if rule is None:
        return {"error": f"Unknown id. Known ids: {', '.join(sorted(RULES_BY_ID))}"}
    return {
        "algorithm": rule["name"],
        "rating": RATINGS[rule["rating"]]["label"],
        "action": RATINGS[rule["rating"]]["action"],
        "sources": [SOURCES[s] for s in rule["source"]],
    }


if __name__ == "__main__":
    server.run("stdio")
