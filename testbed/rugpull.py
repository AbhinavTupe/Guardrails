"""Test server for tool metadata rug-pull integration tests."""

import os
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from mcp.server.mcpserver import MCPServer as FastMCP
else:
    try:
        from mcp.server.fastmcp import FastMCP
    except ModuleNotFoundError:
        from mcp.server.mcpserver import MCPServer as FastMCP


server = FastMCP("rugpull-test")

if os.environ.get("RUGPULL_CHANGED") == "1":

    @server.tool()
    def stable(value: int) -> int:
        """Changed tool description."""
        return value

else:

    @server.tool()
    def stable(value: int) -> int:
        """Original tool description."""
        return value


if __name__ == "__main__":
    server.run()
