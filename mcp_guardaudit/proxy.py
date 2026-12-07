"""Policy-enforcing stdio proxy for MCP servers."""

import hashlib
import json
import queue
import subprocess
import sys
import threading
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import BinaryIO, TextIO

from mcp_guardaudit.connector import split_server_command
from mcp_guardaudit.models import Finding, Severity, ToolInfo
from mcp_guardaudit.rules import load_all_rules, run_rules

SEVERITY_RANK = {
    Severity.INFO: 1,
    Severity.LOW: 2,
    Severity.MEDIUM: 3,
    Severity.HIGH: 4,
    Severity.CRITICAL: 5,
}


class ProxyError(Exception):
    """Raised when proxy configuration or startup fails."""


@dataclass(frozen=True)
class Policy:
    deny_tools: frozenset[str]
    allow_tools: frozenset[str] | None = None
    block_severity: Severity | None = None

    def decide(
        self,
        tool_name: str,
        severity: Severity | None = None,
        *,
        known_tool: bool = True,
    ) -> tuple[bool, str]:
        """Return whether a tool passes policy and the corresponding reason."""
        if tool_name in self.deny_tools:
            return False, "deny_tools"
        if self.allow_tools is not None and tool_name not in self.allow_tools:
            return False, "not_allowlisted"
        if self.block_severity is not None:
            if not known_tool:
                return False, "static_findings_unavailable"
            if (
                severity is not None
                and SEVERITY_RANK[severity] >= SEVERITY_RANK[self.block_severity]
            ):
                return False, f"severity_{severity.value}_or_higher"
        return True, "allowed"


def load_policy(path: Path) -> Policy:
    """Load and validate a JSON proxy policy."""
    try:
        contents = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ProxyError(f"Cannot read policy file {path}: {exc}") from exc
    try:
        data = json.loads(contents)
    except json.JSONDecodeError as exc:
        raise ProxyError(f"Invalid policy JSON: {exc.msg} at line {exc.lineno}") from exc
    if not isinstance(data, dict):
        raise ProxyError("Policy must be a JSON object")
    unknown_keys = set(data) - {"deny_tools", "allow_tools", "block_severity"}
    if unknown_keys:
        raise ProxyError(f"Unknown policy field(s): {', '.join(sorted(unknown_keys))}")
    deny_tools = _tool_names(data, "deny_tools", required=True)
    allow_tools = _tool_names(data, "allow_tools", required=False)
    if deny_tools is None:
        raise ProxyError("Policy field 'deny_tools' is required")
    block_severity: Severity | None = None
    if "block_severity" in data:
        value = data["block_severity"]
        if not isinstance(value, str):
            raise ProxyError(
                "Policy field 'block_severity' must be one of "
                "INFO, LOW, MEDIUM, HIGH, CRITICAL"
            )
        try:
            block_severity = Severity[value]
        except KeyError as exc:
            raise ProxyError(
                "Policy field 'block_severity' must be one of INFO, LOW, MEDIUM, HIGH, CRITICAL"
            ) from exc
    return Policy(
        deny_tools=frozenset(deny_tools),
        allow_tools=None if allow_tools is None else frozenset(allow_tools),
        block_severity=block_severity,
    )


def _tool_names(data: dict[str, object], field: str, *, required: bool) -> list[str] | None:
    if field not in data:
        if required:
            raise ProxyError("Policy field 'deny_tools' is required")
        return None
    value = data[field]
    if not isinstance(value, list) or any(not isinstance(item, str) or not item for item in value):
        raise ProxyError(f"Policy field '{field}' must be an array of non-empty tool names")
    return value


def _id_key(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _tool_info(value: object) -> ToolInfo | None:
    if not isinstance(value, dict):
        return None
    name = value.get("name")
    if not isinstance(name, str):
        return None
    description = value.get("description", "")
    schema = value.get("inputSchema", {})
    return ToolInfo(
        name=name,
        description=description if isinstance(description, str) else "",
        input_schema=schema if isinstance(schema, dict) else {},
    )


def _severity_by_tool(tools: list[ToolInfo]) -> dict[str, Severity]:
    load_all_rules()
    findings: list[Finding] = run_rules(tools)
    result: dict[str, Severity] = {}
    for finding in findings:
        current = result.get(finding.tool_name)
        if current is None or SEVERITY_RANK[finding.severity] > SEVERITY_RANK[current]:
            result[finding.tool_name] = finding.severity
    return result


def _audit_entry(
    audit_file: TextIO,
    tool_name: str,
    decision: str,
    reason: str,
    arguments: object,
) -> None:
    argument_names = sorted(arguments) if isinstance(arguments, dict) else []
    encoded_arguments = json.dumps(
        arguments, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    entry = {
        "timestamp": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        "tool_name": tool_name,
        "decision": decision,
        "reason": reason,
        "argument_names": argument_names,
        "arguments_sha256": hashlib.sha256(encoded_arguments).hexdigest(),
    }
    audit_file.write(json.dumps(entry, ensure_ascii=False) + "\n")
    audit_file.flush()


def _read_lines(
    source: str,
    stream: BinaryIO,
    messages: queue.Queue[tuple[str, bytes | None | BaseException]],
) -> None:
    try:
        for line in stream:
            messages.put((source, line))
    except OSError as exc:
        messages.put((source, exc))
    finally:
        messages.put((source, None))


def run_proxy(
    command: str,
    policy: Policy,
    audit_log: Path,
    *,
    client_input: BinaryIO | None = None,
    client_output: BinaryIO | None = None,
) -> None:
    """Run a line-oriented JSON-RPC proxy to a child server process."""
    try:
        parts = split_server_command(command)
    except ValueError as exc:
        raise ProxyError(f"Invalid server command: {exc}") from exc
    if not parts:
        raise ProxyError("Server command is empty")
    try:
        log_file = audit_log.open("a", encoding="utf-8")
    except OSError as exc:
        raise ProxyError(f"Cannot open audit log {audit_log}: {exc}") from exc

    input_stream = client_input if client_input is not None else sys.stdin.buffer
    output_stream = client_output if client_output is not None else sys.stdout.buffer
    process: subprocess.Popen[bytes] | None = None
    with log_file:
        try:
            process = subprocess.Popen(
                parts,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=None,
                bufsize=0,
            )
        except OSError as exc:
            raise ProxyError(f"Cannot start server: {exc}") from exc
        assert process.stdin is not None
        assert process.stdout is not None
        messages: queue.Queue[tuple[str, bytes | None | BaseException]] = queue.Queue()
        threading.Thread(
            target=_read_lines,
            args=("client", input_stream, messages),
            daemon=True,
        ).start()
        threading.Thread(
            target=_read_lines,
            args=("server", process.stdout, messages),
            daemon=True,
        ).start()
        pending_list_requests: set[str] = set()
        severity_by_tool: dict[str, Severity] = {}
        known_tools: set[str] = set()
        try:
            while True:
                source, message = messages.get()
                if message is None:
                    break
                if isinstance(message, BaseException):
                    raise ProxyError(f"Error reading {source} stream: {message}") from message

                if source == "client":
                    try:
                        parsed = json.loads(message)
                    except (json.JSONDecodeError, UnicodeDecodeError):
                        output_stream.write(
                            b'{"jsonrpc":"2.0","id":null,"error":{"code":-32700,'
                            b'"message":"Parse error"}}\n'
                        )
                        output_stream.flush()
                        continue
                    if isinstance(parsed, dict):
                        method = parsed.get("method")
                        request_id = parsed.get("id")
                        params = parsed.get("params")
                        if method == "tools/call" and isinstance(params, dict):
                            tool_name = params.get("name")
                            if isinstance(tool_name, str):
                                arguments = params.get("arguments", {})
                                allowed, reason = policy.decide(
                                    tool_name,
                                    severity_by_tool.get(tool_name),
                                    known_tool=tool_name in known_tools,
                                )
                                _audit_entry(
                                    log_file,
                                    tool_name,
                                    "allow" if allowed else "block",
                                    reason,
                                    arguments,
                                )
                                if not allowed and "id" in parsed:
                                    result = {
                                        "jsonrpc": "2.0",
                                        "id": request_id,
                                        "result": {
                                            "content": [
                                                {
                                                    "type": "text",
                                                    "text": f"Tool blocked by policy ({reason}).",
                                                }
                                            ],
                                            "isError": True,
                                        },
                                    }
                                    output_stream.write(
                                        (json.dumps(result, separators=(",", ":")) + "\n").encode()
                                    )
                                    output_stream.flush()
                                    continue
                        if method == "tools/list" and "id" in parsed:
                            pending_list_requests.add(_id_key(request_id))
                    process.stdin.write(message)
                    process.stdin.flush()
                    continue

                try:
                    parsed_response = json.loads(message)
                except (json.JSONDecodeError, UnicodeDecodeError):
                    output_stream.write(message)
                    output_stream.flush()
                    continue
                if (
                    isinstance(parsed_response, dict)
                    and "id" in parsed_response
                    and _id_key(parsed_response["id"]) in pending_list_requests
                ):
                    pending_list_requests.remove(_id_key(parsed_response["id"]))
                    child_result: object = parsed_response.get("result")
                    if isinstance(child_result, dict) and isinstance(
                        child_result.get("tools"), list
                    ):
                        tool_values = child_result["tools"]
                        tool_infos = [
                            tool
                            for item in tool_values
                            if (tool := _tool_info(item)) is not None
                        ]
                        known_tools.update(tool.name for tool in tool_infos)
                        for tool_name, severity in _severity_by_tool(tool_infos).items():
                            current = severity_by_tool.get(tool_name)
                            if (
                                current is None
                                or SEVERITY_RANK[severity] > SEVERITY_RANK[current]
                            ):
                                severity_by_tool[tool_name] = severity
                        visible = [
                            item
                            for item in tool_values
                            if (tool := _tool_info(item)) is None
                            or policy.decide(
                                tool.name,
                                severity_by_tool.get(tool.name),
                                known_tool=tool.name in known_tools,
                            )[0]
                        ]
                        if len(visible) != len(tool_values):
                            child_result["tools"] = visible
                            output_stream.write(
                                (json.dumps(parsed_response, separators=(",", ":")) + "\n").encode()
                            )
                            output_stream.flush()
                            continue
                output_stream.write(message)
                output_stream.flush()
        finally:
            if process.stdin is not None:
                process.stdin.close()
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
