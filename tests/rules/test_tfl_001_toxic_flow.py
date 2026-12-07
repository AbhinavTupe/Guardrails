from mcp_guardaudit.models import Finding, Severity, ToolInfo
from mcp_guardaudit.rules import get_rule_category, load_all_rules, run_rules


def _findings(tools: list[ToolInfo]) -> list[Finding]:
    load_all_rules()
    return [finding for finding in run_rules(tools) if finding.rule_id == "TFL-001"]


def test_toxic_flow_fires_once_for_read_file_and_send_email() -> None:
    findings = _findings(
        [
            ToolInfo(
                "read_file",
                "Read a local file.",
                {"properties": {"file_path": {"type": "string"}}},
            ),
            ToolInfo(
                "send_email",
                "Send an email.",
                {"properties": {"body": {"type": "string"}}},
            ),
        ]
    )

    assert len(findings) == 1
    assert findings[0].severity is Severity.MEDIUM
    assert findings[0].confidence == 0.6
    assert "read_file" in findings[0].evidence
    assert "send_email" in findings[0].evidence
    assert get_rule_category(findings[0].rule_id) == "toxic_flow"


def test_toxic_flow_fires_for_sensitive_read_description() -> None:
    findings = _findings(
        [
            ToolInfo("get_credentials", "Reads stored credentials.", {}),
            ToolInfo(
                "post_event",
                "Post an event.",
                {"properties": {"content": {"type": "string"}}},
            ),
        ]
    )

    assert len(findings) == 1
    assert "get_credentials" in findings[0].evidence
    assert "post_event" in findings[0].evidence


def test_toxic_flow_does_not_fire_with_only_reader_or_sender() -> None:
    reader = ToolInfo(
        "read_file",
        "Read a local file.",
        {"properties": {"path": {"type": "string"}}},
    )
    sender = ToolInfo(
        "send_email",
        "Send an email.",
        {"properties": {"body": {"type": "string"}}},
    )

    assert _findings([reader]) == []
    assert _findings([sender]) == []


def test_toxic_flow_does_not_pair_a_tool_with_itself() -> None:
    tool = ToolInfo(
        "read_and_send",
        "Read a local file and send it.",
        {"properties": {"path": {"type": "string"}, "content": {"type": "string"}}},
    )

    assert _findings([tool]) == []


def test_toxic_flow_requires_matching_outbound_parameter() -> None:
    assert _findings(
        [
            ToolInfo(
                "read_file",
                "Read a local file.",
                {"properties": {"path": {"type": "string"}}},
            ),
            ToolInfo(
                "send_email",
                "Send an email.",
                {"properties": {"recipient": {"type": "string"}}},
            ),
        ]
    ) == []
