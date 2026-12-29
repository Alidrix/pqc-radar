#!/usr/bin/env python3
"""Vérifie le serveur MCP avec le client officiel (pip install mcp).

usage : python3 tests/mcp_client.py <binaire pqc-radar> <dossier contenant sshd_config>
"""
import asyncio
import json
import sys

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


def field(value, *names):
    """Le SDK a renommé ses champs selon les versions."""
    return next(getattr(value, n) for n in names if hasattr(value, n))


async def main(binary: str, data_dir: str) -> None:
    server = StdioServerParameters(command=binary, args=["mcp", "--data-dir", data_dir])
    async with stdio_client(server) as (read, write), ClientSession(read, write) as session:
        info = await session.initialize()
        server_info = field(info, "server_info", "serverInfo")
        print("serveur", server_info.name, server_info.version, "protocole", field(info, "protocol_version", "protocolVersion"))
        tools = (await session.list_tools()).tools
        print("outils", ", ".join(t.name for t in tools))
        assert len(tools) >= 6

        async def call(name: str, arguments: dict):
            result = await session.call_tool(name, arguments)
            return field(result, "is_error", "isError"), result.content[0].text

        error, text = await call("explain_algorithm", {"name": "X25519MLKEM768"})
        assert not error and json.loads(text)["verdict"] == "hybride", text
        error, text = await call("audit_config", {"path": "sshd_config"})
        assert not error and json.loads(text)["kind"] == "sshd", text
        error, text = await call("audit_config", {"path": "../../etc/passwd"})
        assert error, "un fichier hors du dossier doit être refusé"
        error, text = await call("probe_tls", {"host": "example.com"})
        assert error and ("autorisée" in text or "résolution" in text), text
        print("OK : initialisation, liste, appels et refus")


asyncio.run(main(*sys.argv[1:3]))
