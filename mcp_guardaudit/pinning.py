"""Tool metadata pinning and rug-pull comparison."""

import hashlib
import json
from pathlib import Path
from typing import TypedDict

from mcp_guardaudit.models import Finding, Severity, ToolInfo

BASELINE_FORMAT_VERSION = 1


class BaselineError(ValueError):
    """Raised when a tool baseline cannot be read or is invalid."""


class BaselineTool(TypedDict):
    name: str
    sha256: str


class BaselineFile(TypedDict):
    format_version: int
    tools: list[BaselineTool]


def canonical_tool_json(tool: ToolInfo) -> str:
    """Serialize tool identity metadata in the pinning canonical form."""
    payload = [tool.name, tool.description, tool.input_schema]
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )


def compute_tool_hash(tool: ToolInfo) -> str:
    """Return the SHA-256 hash of canonical tool metadata."""
    return hashlib.sha256(canonical_tool_json(tool).encode("utf-8")).hexdigest()


def create_baseline(tools: list[ToolInfo]) -> BaselineFile:
    """Create a baseline containing only tool names and metadata hashes."""
    pins: list[BaselineTool] = [
        {"name": tool.name, "sha256": compute_tool_hash(tool)}
        for tool in sorted(tools, key=lambda item: item.name)
    ]
    return {"format_version": BASELINE_FORMAT_VERSION, "tools": pins}


def save_baseline(path: Path, tools: list[ToolInfo]) -> None:
    """Write a baseline file atomically enough for normal CLI use."""
    path.write_text(
        json.dumps(create_baseline(tools), sort_keys=True, separators=(",", ":")),
        encoding="utf-8",
    )


def load_baseline(path: Path) -> dict[str, str]:
    """Load and validate a baseline, returning tool-name-to-hash mappings."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise BaselineError(f"Baseline file not found: {path}") from exc
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise BaselineError(f"Invalid baseline file '{path}': {exc}") from exc

    if not isinstance(data, dict):
        raise BaselineError(f"Invalid baseline file '{path}': top level must be an object")
    if data.get("format_version") != BASELINE_FORMAT_VERSION:
        raise BaselineError(
            f"Invalid baseline file '{path}': unsupported format_version"
        )
    tools = data.get("tools")
    if not isinstance(tools, list):
        raise BaselineError(f"Invalid baseline file '{path}': tools must be a list")

    pins: dict[str, str] = {}
    for entry in tools:
        if not isinstance(entry, dict):
            raise BaselineError(f"Invalid baseline file '{path}': tool entry must be an object")
        name = entry.get("name")
        sha256 = entry.get("sha256")
        if not isinstance(name, str) or not name:
            raise BaselineError(f"Invalid baseline file '{path}': tool name is missing")
        if not isinstance(sha256, str) or len(sha256) != 64:
            raise BaselineError(
                f"Invalid baseline file '{path}': invalid SHA-256 hash for tool '{name}'"
            )
        if any(char not in "0123456789abcdef" for char in sha256):
            raise BaselineError(
                f"Invalid baseline file '{path}': invalid SHA-256 hash for tool '{name}'"
            )
        if name in pins:
            raise BaselineError(
                f"Invalid baseline file '{path}': duplicate tool name '{name}'"
            )
        pins[name] = sha256
    return pins


def hash_prefix(sha256: str) -> str:
    """Return a short, non-sensitive hash prefix for evidence."""
    return sha256[:12]


def compare_pins(tools: list[ToolInfo], pinned: dict[str, str]) -> list[Finding]:
    """Compare live tools against pinned hashes and produce rug-pull findings."""
    live_by_name = {tool.name: tool for tool in tools}
    findings: list[Finding] = []

    for tool in sorted(tools, key=lambda item: item.name):
        old_hash = pinned.get(tool.name)
        if old_hash is None:
            findings.append(
                Finding(
                    rule_id="PIN-002",
                    severity=Severity.MEDIUM,
                    confidence=1.0,
                    tool_name=tool.name,
                    evidence=f"New tool '{tool.name}' appeared and is not in the baseline.",
                    fix="Review the new tool and update the baseline only if it is approved.",
                )
            )
            continue

        new_hash = compute_tool_hash(tool)
        if old_hash != new_hash:
            findings.append(
                Finding(
                    rule_id="PIN-001",
                    severity=Severity.HIGH,
                    confidence=1.0,
                    tool_name=tool.name,
                    evidence=(
                        f"Tool '{tool.name}' hash changed: "
                        f"old={hash_prefix(old_hash)}, new={hash_prefix(new_hash)}"
                    ),
                    fix=(
                        "Review the tool metadata change and re-authorize "
                        "or restore the pinned tool."
                    ),
                )
            )

    for name in sorted(set(pinned) - set(live_by_name)):
        findings.append(
            Finding(
                rule_id="PIN-003",
                severity=Severity.INFO,
                confidence=1.0,
                tool_name=name,
                evidence=f"Pinned tool '{name}' is missing from the live tool list.",
                fix="Verify that the tool was intentionally removed.",
            )
        )
    return findings
