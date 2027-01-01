"""Small HTTP adapter for running Frontier Agent Guard in an isolated VM."""

from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from .formatters import human, json_output, sarif
from .rules import scan_manifest


class ScanHandler(BaseHTTPRequestHandler):
    server_version = "FrontierAgentGuard/0.1"

    def _send_json(self, status: int, payload: Any) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802 - stdlib handler API
        if self.path == "/health":
            self._send_json(200, {"ok": True, "service": "frontier-agent-guard"})
            return
        self._send_json(404, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802 - stdlib handler API
        if self.path != "/scan":
            self._send_json(404, {"error": "not found"})
            return

        try:
            length = int(self.headers.get("Content-Length", "0"))
            manifest = json.loads(self.rfile.read(length).decode("utf-8"))
            findings = scan_manifest(manifest, "request.json")
            output = self.headers.get("Accept", "application/json")
            if "sarif" in output:
                result: Any = json.loads(sarif(findings))
            elif "text/plain" in output:
                result = {"report": human(findings)}
            else:
                result = {"findings": [finding.to_dict() for finding in findings]}
            self._send_json(200, result)
        except (ValueError, json.JSONDecodeError) as exc:
            self._send_json(400, {"error": f"invalid JSON: {exc}"})

    def log_message(self, _format: str, *_args: Any) -> None:
        return


def serve(host: str = "0.0.0.0", port: int = 8080) -> None:
    """Serve the scanner API; the VM can expose only this port to its caller."""
    ThreadingHTTPServer((host, port), ScanHandler).serve_forever()

