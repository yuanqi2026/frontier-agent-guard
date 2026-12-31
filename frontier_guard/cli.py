import argparse
import json
import sys
from pathlib import Path
from typing import List

from .formatters import human, json_output, sarif
from .model import Finding
from .rules import scan_manifest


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
    args = parser.parse_args(argv)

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

