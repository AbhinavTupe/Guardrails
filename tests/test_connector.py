import asyncio
import shlex
import sys
from pathlib import Path
from typing import cast

import pytest

from mcp_guardaudit.connector import ConnectorError, enumerate_server, split_server_command

FIXTURE = Path(__file__).parent / "fixtures" / "echo_server.py"


def _fixture_command() -> str:
    return shlex.join([sys.executable, str(FIXTURE)])


def test_enumerate_server_lists_tools_and_schemas() -> None:
    result = asyncio.run(enumerate_server(_fixture_command()))

    tools = {tool.name: tool for tool in result.tools}
    assert set(tools) == {"echo", "add"}
    assert tools["echo"].description == "Return the provided message."
    echo_properties = cast(dict[str, dict[str, object]], tools["echo"].input_schema["properties"])
    assert echo_properties["message"]["type"] == "string"
    assert tools["echo"].input_schema["required"] == ["message"]
    add_properties = cast(dict[str, dict[str, object]], tools["add"].input_schema["properties"])
    assert add_properties["left"]["type"] == "integer"
    assert add_properties["right"]["type"] == "integer"
    assert tools["add"].input_schema["required"] == ["left", "right"]


def test_bad_command_raises_connector_error() -> None:
    with pytest.raises(ConnectorError, match="launch or protocol error"):
        asyncio.run(enumerate_server("mcp-guardaudit-command-that-does-not-exist"))


def test_timeout_raises_connector_error() -> None:
    with pytest.raises(ConnectorError, match="timed out"):
        command = shlex.join([sys.executable, "-c", "import time; time.sleep(5)"])
        asyncio.run(enumerate_server(command, timeout=0.1))


def test_windows_absolute_path_preserves_backslashes(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("os.name", "nt")

    assert split_server_command(r"python C:\path\to\server.py") == [
        "python",
        r"C:\path\to\server.py",
    ]


def test_windows_quoted_path_with_spaces(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("os.name", "nt")

    assert split_server_command(r'python "C:\My Servers\server.py"') == [
        "python",
        r"C:\My Servers\server.py",
    ]


def test_posix_path_keeps_posix_splitting(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("os.name", "posix")

    assert split_server_command("/usr/bin/python '/srv/my server/server.py'") == [
        "/usr/bin/python",
        "/srv/my server/server.py",
    ]
