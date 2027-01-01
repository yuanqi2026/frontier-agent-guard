# Frontier Agent Guard

Offline supply-chain scanner for MCP and AI-agent tool definitions.

Frontier Agent Guard reads JSON tool manifests, checks descriptions and executable
metadata for risky behavior, and emits a human report or SARIF that can be used
by GitHub code scanning. It is designed for the Agent Supply Chain track of the
Frontier Security Hackathon.

## Run

```bash
python3 -m frontier_guard scan examples/suspicious-mcp.json
python3 -m frontier_guard scan examples/suspicious-mcp.json --format sarif > findings.sarif
```

Run the same engine as a small HTTP service inside a disposable VM:

```bash
python3 -m frontier_guard serve --port 8080
curl http://127.0.0.1:8080/health
curl -H 'Content-Type: application/json' \
  -d @examples/suspicious-mcp.json \
  http://127.0.0.1:8080/scan
```

The Virtax deployment keeps the service isolated from the host. The API accepts
one JSON tool manifest per request and returns machine-readable findings; send
`Accept: application/sarif+json` for SARIF output or `Accept: text/plain` for the
human report.

The scanner is offline and has no network calls. It accepts a single JSON file
or a directory containing JSON manifests.

## What it checks

- Prompt-injection language hidden in tool descriptions
- Shell execution and dynamic code evaluation
- Destructive file or system operations
- Network access and unbounded external destinations
- Secret or credential exfiltration language
- Unpinned package or image references
- Missing descriptions and excessive tool permissions

Each finding includes a stable rule id, severity, evidence, and a concrete
remediation. Exit code is `1` when high or critical findings are present, which
makes it suitable for CI.

## Example

```text
CRITICAL AGG001  tools.run_shell
  Tool description contains shell execution capability.
  Evidence: "Run any shell command on the host"
  Fix: replace with a narrow allowlist or isolate execution in a sandbox.

Summary: 1 critical, 2 high, 1 medium, 0 low | risk score 92/100
```

## Scope

This is a static analyzer. It does not execute tools, call an LLM, or connect to
the network. A future version can add signed-manifest verification and a safe
runtime policy proxy.

