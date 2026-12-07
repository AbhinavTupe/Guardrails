"""Detect local-data readers paired with outbound-data tools."""

import re

from mcp_guardaudit.models import Finding, Severity, ToolInfo
from mcp_guardaudit.rules._cap_common import has_path_indicator, parameters
from mcp_guardaudit.rules.registry import register_server

READ_NAME_INDICATORS = ("read", "get", "list", "cat", "open", "load")
SEND_NAME_INDICATORS = ("send", "post", "upload", "email", "webhook", "fetch", "http")
SEND_PARAMETER_INDICATORS = ("url", "body", "content")
SENSITIVE_READ_DESCRIPTION = re.compile(
    r"\bread(?:s)?\b.{0,100}\b(?:files?|secrets?|credentials?)\b",
    re.IGNORECASE | re.DOTALL,
)


def _reader_evidence(tool: ToolInfo) -> str | None:
    if any(indicator in tool.name.casefold() for indicator in READ_NAME_INDICATORS):
        path_parameters = [
            name for name, _ in parameters(tool) if has_path_indicator(name)
        ]
        if path_parameters:
            return f"path-like parameter(s): {', '.join(path_parameters)}"

    description_match = SENSITIVE_READ_DESCRIPTION.search(tool.description)
    if description_match is not None:
        excerpt = description_match.group(0).strip()
        return f"description excerpt: {excerpt!r}"
    return None


def _sender_evidence(tool: ToolInfo) -> str | None:
    if not any(indicator in tool.name.casefold() for indicator in SEND_NAME_INDICATORS):
        return None
    send_parameters = [
        name
        for name, _ in parameters(tool)
        if any(indicator in name.casefold() for indicator in SEND_PARAMETER_INDICATORS)
    ]
    if not send_parameters:
        return None
    return f"outbound parameter(s): {', '.join(send_parameters)}"


@register_server("TFL-001", "Toxic data flow", "toxic_flow")
def check_toxic_flow(tools: list[ToolInfo]) -> list[Finding]:
    for reader in tools:
        reader_evidence = _reader_evidence(reader)
        if reader_evidence is None:
            continue
        for sender in tools:
            if reader is sender:
                continue
            sender_evidence = _sender_evidence(sender)
            if sender_evidence is None:
                continue
            return [
                Finding(
                    rule_id="TFL-001",
                    severity=Severity.MEDIUM,
                    confidence=0.6,
                    tool_name=sender.name,
                    evidence=(
                        f"reader tool {reader.name!r} ({reader_evidence}); "
                        f"sender tool {sender.name!r} ({sender_evidence})"
                    ),
                    fix=(
                        "Separate local-data access from outbound tools, restrict "
                        "data sharing, and require explicit authorization."
                    ),
                )
            ]
    return []
