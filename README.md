# Frontier Agent Guard

Offline supply-chain scanner for MCP and AI-agent tool definitions.

## Paid review

Need a second pair of eyes before an MCP or agent tool manifest reaches production? See the fixed-scope review packages:

https://yuanqi2026.github.io/frontier-agent-guard/offer.html

The review is asynchronous and offline. No tool execution, model calls, or access to private systems is required.

## Run

```bash
python3 -m frontier_guard scan examples/suspicious-mcp.json
python3 -m frontier_guard scan examples/suspicious-mcp.json --format sarif > findings.sarif
```

Run the same engine as a small HTTP service inside a disposable VM:

```bash
python3 -m frontier_guard serve --port 8080
curl http://127.0.0.1:8080/health
curl -H 'Content-Type: application/json' -d @examples/suspicious-mcp.json http://127.0.0.1:8080/scan
```

Expose the scanner as an MCP stdio server:

```bash
python3 -m frontier_guard mcp
```

The scanner is offline and has no network calls. It accepts a single JSON file or a directory containing JSON manifests.

## What it checks

- Prompt-injection language hidden in tool descriptions
- Shell execution and dynamic code evaluation
- Destructive file or system operations
- Network access and unbounded external destinations
- Secret or credential exfiltration language
- Unpinned package or image references
- Missing descriptions and excessive tool permissions

Each finding includes a stable rule id, severity, evidence, and a concrete remediation. Exit code is 1 when high or critical findings are present, which makes it suitable for CI.

## Scope

This is a static analyzer. It does not execute tools, call an LLM, or connect to the network.
