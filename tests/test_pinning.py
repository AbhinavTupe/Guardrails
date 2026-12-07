import json
from pathlib import Path

import pytest

from mcp_guardaudit.models import Severity, ToolInfo
from mcp_guardaudit.pinning import (
    BaselineError,
    compare_pins,
    create_baseline,
    load_baseline,
    save_baseline,
)


def test_create_and_save_baseline_has_format_and_no_descriptions(tmp_path: Path) -> None:
    tool = ToolInfo(
        name="example",
        description="This raw description must not be stored",
        input_schema={"type": "object", "properties": {"x": {"type": "string"}}},
    )
    path = tmp_path / "pins.json"

    save_baseline(path, [tool])
    parsed = json.loads(path.read_text(encoding="utf-8"))

    assert parsed["format_version"] == 1
    assert len(parsed["tools"]) == 1
    assert parsed["tools"][0]["name"] == "example"
    assert len(parsed["tools"][0]["sha256"]) == 64
    assert "description" not in path.read_text(encoding="utf-8")
    assert load_baseline(path) == {
        "example": parsed["tools"][0]["sha256"],
    }


def test_changed_hash_produces_pin_001_without_description() -> None:
    old = ToolInfo("example", "Old description", {})
    baseline = create_baseline([old])
    pins = {item["name"]: item["sha256"] for item in baseline["tools"]}
    new = ToolInfo("example", "Secret new description", {})

    findings = compare_pins([new], pins)

    assert len(findings) == 1
    assert findings[0].rule_id == "PIN-001"
    assert findings[0].severity == Severity.HIGH
    assert "old=" in findings[0].evidence
    assert "new=" in findings[0].evidence
    assert "Secret new description" not in findings[0].evidence


def test_new_tool_produces_pin_002() -> None:
    findings = compare_pins([ToolInfo("new-tool", "Description", {})], {})

    assert len(findings) == 1
    assert findings[0].rule_id == "PIN-002"
    assert findings[0].severity == Severity.MEDIUM
    assert findings[0].tool_name == "new-tool"


def test_missing_tool_produces_pin_003() -> None:
    old = ToolInfo("missing-tool", "Description", {})
    pins = {
        item["name"]: item["sha256"]
        for item in create_baseline([old])["tools"]
    }

    findings = compare_pins([], pins)

    assert len(findings) == 1
    assert findings[0].rule_id == "PIN-003"
    assert findings[0].severity == Severity.INFO
    assert findings[0].tool_name == "missing-tool"


def test_missing_and_invalid_baseline_are_clear_errors(tmp_path: Path) -> None:
    missing = tmp_path / "missing.json"
    with pytest.raises(BaselineError, match="Baseline file not found"):
        load_baseline(missing)

    invalid = tmp_path / "invalid.json"
    invalid.write_text("{}", encoding="utf-8")
    with pytest.raises(BaselineError, match="unsupported format_version"):
        load_baseline(invalid)
