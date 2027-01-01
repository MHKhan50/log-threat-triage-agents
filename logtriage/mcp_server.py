"""logtriage as an MCP server, so other agents and MCP clients can use its tools.

    python -m logtriage.mcp_server

Tools are read from logtriage's own commands (logtriage.__main__); commands that serve,
send, publish or delete are not offered. See agent_mcp.py.
"""

from __future__ import annotations

from .agent_mcp import serve, tools_for

ENTRIES = ["logtriage.__main__:main"]
NAME = "logtriage"
VERSION = "0.2.0"


def main() -> None:
    serve(NAME, VERSION, ENTRIES[0], tools_for(ENTRIES))


if __name__ == "__main__":
    main()
