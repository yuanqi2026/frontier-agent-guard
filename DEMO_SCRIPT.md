# 3-minute demo script

## 0:00–0:20 — The problem

Agent tools are code with a second attack surface: their names, descriptions,
URLs, and permissions can quietly change. A tool can look harmless while it
gains shell access or starts sending secrets to an external endpoint.

## 0:20–0:40 — Start the scanner

```bash
python3 -m frontier_guard scan examples/suspicious-mcp.json
```

Explain that the scanner is offline and never executes the manifest.

## 0:40–1:30 — Show evidence

Point to the five findings in the output:

- Shell execution
- Credential exfiltration
- Prompt injection
- External network destination
- Broad permissions

Each finding has a stable rule id, the exact evidence, and a remediation.

## 1:30–2:10 — Show CI output

```bash
python3 -m frontier_guard scan examples/suspicious-mcp.json --format sarif > findings.sarif
```

Explain that high and critical findings return exit code `1`, so a pull request
can be blocked before a tool definition reaches production.

## 2:10–2:40 — Show the browser demo

Open `demo/index.html`, edit a description to remove the malicious instruction,
and scan again. The risk score falls and the report updates without a network
request.

## 2:40–3:00 — Why this is different

The scanner does not claim that an LLM can judge whether a tool is safe. It
produces deterministic evidence that security engineers can review, automate,
and extend with signed manifests and runtime policy enforcement.

