import argparse
import json
import sys
from pathlib import Path
from typing import List

from .formatters import human, json_output, sarif
from .mcp_stdio import serve_stdio
from .model import Finding
from .rules import scan_manifest
from .server import serve


def _files(path: Path) -> List[Path]:
    if path.is_file():
        return [path]
    return sorted(p for p in path.rglob("*.json") if p.is_file())


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="frontier-guard", description="Offline MCP and AI-agent manifest scanner")
    sub = parser.add_subparsers(dest="command", required=True)
    scan = sub.add_parser("scan", help="scan a JSON manifest or directory")
    scan.add_argument("path", type=Path)
    scan.add_argument("--format", choices=("human", "json", "sarif"), default="human")
    server = sub.add_parser("serve", help="serve the scanner as an HTTP API")
    server.add_argument("--host", default="0.0.0.0")
    server.add_argument("--port", type=int, default=8080)
    sub.add_parser("mcp", help="run the scanner as an MCP stdio server")
    args = parser.parse_args(argv)

    if args.command == "serve":
        serve(args.host, args.port)
        return 0
    if args.command == "mcp":
        serve_stdio()
        return 0

    findings: List[Finding] = []
    for path in _files(args.path):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            print(f"error: {path}: {exc}", file=sys.stderr)
            return 2
        findings.extend(scan_manifest(data, str(path)))

    if args.format == "json":
        print(json_output(findings))
    elif args.format == "sarif":
        print(sarif(findings))
    else:
        print(human(findings))
    return 1 if any(f.severity in ("critical", "high") for f in findings) else 0


if __name__ == "__main__":
    raise SystemExit(main())
