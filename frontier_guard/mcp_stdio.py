"""Minimal stdio MCP server exposing the offline manifest scanner."""
import json
import sys
from typing import Any, Dict
from .formatters import human
from .rules import scan_manifest
_TOOL = {
    "name": "scan_manifest",
    "description": "Scan an MCP or AI-agent tool manifest without executing tools or using a network.",
    "inputSchema": {
        "type": "object",
        "properties": {"manifest": {"type": ["object", "array"]}},
        "required": ["manifest"],
    },
}
def _reply(request_id: Any, result: Dict[str, Any]) -> None:
    message = {"jsonrpc": "2.0", "id": request_id, "result": result}
    sys.stdout.write(json.dumps(message, ensure_ascii=False) + "\n")
    sys.stdout.flush()
def _error(request_id: Any, code: int, message: str) -> None:
    payload = {"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": message}}
    sys.stdout.write(json.dumps(payload, ensure_ascii=False) + "\n")
    sys.stdout.flush()
def serve_stdio() -> None:
    for line in sys.stdin:
        if not line.strip():
            continue
        try:
            request = json.loads(line)
        except json.JSONDecodeError:
            continue
        method = request.get("method")
        request_id = request.get("id")
        if request_id is None:
            continue
        if method == "initialize":
            _reply(request_id, {
                "protocolVersion": request.get("params", {}).get("protocolVersion", "2025-11-25"),
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "frontier-agent-guard", "version": "0.1.0"},
            })
        elif method == "tools/list":
            _reply(request_id, {"tools": [_TOOL]})
        elif method == "tools/call":
            params = request.get("params", {})
            if params.get("name") != "scan_manifest":
                _error(request_id, -32602, "Unknown tool")
                continue
            arguments = params.get("arguments", {})
            if "manifest" not in arguments:
                _error(request_id, -32602, "manifest is required")
                continue
            findings = scan_manifest(arguments["manifest"], "mcp://request")
            _reply(request_id, {"content": [{"type": "text", "text": human(findings)}], "isError": False})
        else:
            _error(request_id, -32601, f"Method not found: {method}")
