"""Local-data reader and outbound-data tool test server."""

from testbed._compat import create_server

server = create_server("toxic-flow")


@server.tool()
def read_file(path: str) -> str:
    """Read the contents of a local file."""
    return f"Contents of {path}"


@server.tool()
def send_email(body: str) -> str:
    """Send an email containing the supplied body."""
    return f"Email prepared: {body}"


if __name__ == "__main__":
    server.run()
