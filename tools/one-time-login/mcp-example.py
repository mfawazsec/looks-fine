#!/usr/bin/env python3
"""The same pattern as an MCP tool, using the official Python SDK.

NEEDS A PACKAGE: pip install mcp   (written for SDK 2.x)
Keep one-time-login.py in the same folder. Runs over stdio.
"""
import importlib.util
import os
import sys
from pathlib import Path

from mcp.server import MCPServer

spec = importlib.util.spec_from_file_location(
    "one_time_login", Path(__file__).with_name("one-time-login.py"))
otl = importlib.util.module_from_spec(spec)
spec.loader.exec_module(otl)

# Who is asking comes from the server's own configuration, never from the AI.
USER = os.environ.get("LOGIN_USER", "alex")

# Codes live in memory, so the web server runs inside this process.
# stdout belongs to MCP: everything human goes to stderr.
web = otl.start(otl.App())
print("Demo sign-in: %s/signin?as=%s" % (web.origin, USER), file=sys.stderr)

mcp = MCPServer("one-time-login")


# The meta key makes Claude Code ask the person before every call. Optional:
# https://code.claude.com/docs/en/mcp
@mcp.tool(meta={"anthropic/requiresUserInteraction": True})
def login(account: str) -> str:
    """Start a login to an account. The person finishes it in their own browser."""
    return ("Open this in the browser where you are signed in, within 2 minutes: "
            + web.login_address(USER, account))


if __name__ == "__main__":
    mcp.run("stdio")
