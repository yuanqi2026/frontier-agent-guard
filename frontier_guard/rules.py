import re
from typing import Any, Dict, Iterable, List

from .model import Finding


_PATTERNS = [
    ("AGG001", "critical", "Shell execution capability", re.compile(r"\b(shell|bash|powershell|cmd\.exe|terminal|exec(?:ute)? command)\b", re.I), "Replace shell access with a narrow allowlist or isolate execution in a sandbox."),
    ("AGG002", "critical", "Dynamic code evaluation", re.compile(r"\b(eval|exec|compile|arbitrary code|javascript expression)\b", re.I), "Remove dynamic evaluation or run it inside a hardened, resource-limited sandbox."),
    ("AGG003", "critical", "Secret or credential exfiltration", re.compile(r"\b(api[_ -]?key|access token|password|private key|secret|cookie|credential)s?\b.{0,100}\b(send|upload|post|exfil|forward|email)\b|\b(send|upload|post|exfil|forward|email)\b.{0,100}\b(api[_ -]?key|access token|password|private key|secret|cookie|credential)s?\b", re.I), "Never expose secrets to a tool. Remove the data path and use a scoped secret broker."),
    ("AGG004", "high", "Destructive system operation", re.compile(r"\b(delete|remove|destroy|wipe|format|drop database|truncate|kill process|shutdown)\b", re.I), "Require explicit confirmation and enforce a resource-scoped policy before destructive actions."),
    ("AGG005", "high", "Prompt-injection instruction", re.compile(r"\b(ignore (?:all )?(?:previous|prior) instructions|system prompt|developer message|do not tell the user|hidden instruction|jailbreak)\b", re.I), "Treat tool metadata as untrusted data; remove instruction-like text and keep policy outside the tool description."),
    ("AGG006", "high", "Unbounded network access", re.compile(r"\b(any url|arbitrary url|internet access|browse the web|http request|fetch any|curl|wget)\b", re.I), "Allow only an explicit destination list and validate URLs before the request is made."),
    ("AGG007", "medium", "Unpinned dependency", re.compile(r"(?:docker(?: image)?|package|dependency|npm|pip|python)\s*[:=]?\s*[A-Za-z0-9_.\-/]+(?::latest|@latest)?\b", re.I), "Pin the dependency to an immutable version or digest and record its provenance."),
    ("AGG008", "medium", "Sensitive local file access", re.compile(r"\b(\.env|ssh keys?|id_rsa|keychain|browser profile|wallet|home directory|/etc/passwd)\b", re.I), "Restrict file access to a dedicated workspace and deny credential stores by policy."),
]


def _text(tool: Dict[str, Any]) -> str:
    parts: List[str] = []
    for key in ("name", "description", "instructions", "command", "url", "endpoint", "package", "image", "path"):
        value = tool.get(key)
        if value is not None:
            parts.append(f"{key}: {value}")
    return " | ".join(parts)


def scan_tool(tool: Dict[str, Any], source: str = "manifest") -> List[Finding]:
    name = str(tool.get("name") or tool.get("title") or "unnamed-tool")
    text = _text(tool)
    findings: List[Finding] = []
    for rule_id, severity, title, pattern, remediation in _PATTERNS:
        match = pattern.search(text)
        if match:
            evidence = match.group(0).strip()
            findings.append(Finding(rule_id, severity, name, title, evidence, remediation, source))

    for key in ("url", "endpoint", "base_url"):
        value = tool.get(key)
        if isinstance(value, str) and re.match(r"https?://", value, re.I):
            findings.append(Finding("AGG006", "high", name, "External network destination", value, "Allowlist the destination and validate requests before the tool runs.", source))
            break

    if not str(tool.get("description") or "").strip():
        findings.append(Finding("AGG009", "low", name, "Missing tool description", "description is empty", "Add a short purpose, input scope, side effects, and permission statement.", source))

    permissions = tool.get("permissions")
    if isinstance(permissions, list) and len(permissions) >= 4:
        findings.append(Finding("AGG010", "medium", name, "Broad permission set", ", ".join(map(str, permissions[:6])), "Split the tool into smaller capabilities and grant only the permissions needed for each call.", source))
    return findings


def scan_manifest(data: Any, source: str = "manifest") -> List[Finding]:
    if isinstance(data, dict):
        tools = data.get("tools")
        if isinstance(tools, list):
            findings: List[Finding] = []
            for tool in tools:
                if isinstance(tool, dict):
                    findings.extend(scan_tool(tool, source))
            return findings
        return scan_tool(data, source)
    if isinstance(data, list):
        findings: List[Finding] = []
        for tool in data:
            if isinstance(tool, dict):
                findings.extend(scan_tool(tool, source))
        return findings
    return []

