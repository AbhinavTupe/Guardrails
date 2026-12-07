"""MCP server connection support for mcp-guardaudit."""

import asyncio
import os
import shlex
from collections.abc import AsyncIterator, Mapping
from contextlib import asynccontextmanager
from pathlib import Path

from mcp import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client
from mcp.shared.exceptions import MCPError

from mcp_guardaudit.models import ServerInfo, ToolInfo


class ConnectorError(Exception):
    """Raised when an MCP server cannot be enumerated."""


def split_server_command(command: str) -> list[str]:
    """Split a server command for the current operating system."""
    posix = os.name != "nt"
    parts = shlex.split(command, posix=posix)
    return [
        (
            part[1:-1]
            if len(part) >= 2 and part[0] == part[-1] and part[0] in {"'", '"'}
            else part
        )
        for part in parts
    ]


@asynccontextmanager
async def open_server_session(
    command: str,
    *,
    env: Mapping[str, str] | None = None,
    cwd: str | Path | None = None,
) -> AsyncIterator[ClientSession]:
    """Launch a server command over stdio and yield its initialized session."""
    try:
        parts = split_server_command(command)
    except ValueError as exc:
        raise ConnectorError(f"Invalid server command: {exc}") from exc
    if not parts:
        raise ConnectorError("Server command is empty")

    try:
        parameters = StdioServerParameters(
            command=parts[0],
            args=parts[1:],
            env=dict(env) if env is not None else dict(os.environ),
            cwd=cwd,
        )
        async with stdio_client(parameters) as (read_stream, write_stream):
            async with ClientSession(read_stream, write_stream) as session:
                await session.initialize()
                yield session
    except ConnectorError:
        raise
    except Exception as exc:
        raise ConnectorError(f"MCP server launch or protocol error: {exc}") from exc


async def enumerate_server(
    command: str,
    timeout: float = 30.0,
    *,
    env: Mapping[str, str] | None = None,
    cwd: str | Path | None = None,
) -> ServerInfo:
    """Launch a server command over stdio and enumerate its MCP capabilities."""

    async def enumerate_session() -> ServerInfo:
        session_context = (
            open_server_session(command, env=env, cwd=cwd)
            if env is not None or cwd is not None
            else open_server_session(command)
        )
        async with session_context as session:
            tool_result = await session.list_tools()
            tools = [
                ToolInfo(
                    name=tool.name,
                    description=tool.description or "",
                    input_schema=tool.input_schema,
                )
                for tool in tool_result.tools
            ]
            try:
                resource_result = await session.list_resources()
                resources = [resource.uri for resource in resource_result.resources]
            except MCPError as exc:
                if exc.code != -32601:
                    raise
                resources = []
            try:
                prompt_result = await session.list_prompts()
                prompts = [prompt.name for prompt in prompt_result.prompts]
            except MCPError as exc:
                if exc.code != -32601:
                    raise
                prompts = []
            return ServerInfo(tools=tools, resources=resources, prompts=prompts)

    try:
        async with asyncio.timeout(timeout):
            return await enumerate_session()
    except TimeoutError as exc:
        raise ConnectorError(f"MCP server operation timed out after {timeout} seconds") from exc
