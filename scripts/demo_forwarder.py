"""Local demo (DEMO-01): the agent's only reachable endpoint.

A single-target TCP forwarder: it listens on one port of the agent's private network and copies
bytes to exactly one fixed target (the TEST-ONLY host's broker port), chosen at start-up by the
launcher. It parses nothing, adds no route, holds no credential and cannot be pointed elsewhere at
run time, so it is not a generic proxy. The agent's container is attached only to the agent network,
where this forwarder is its sole peer; everything else (PostgreSQL, control, supervisor, provider,
console) is on a different private network the agent is not attached to.

Usage: python demo_forwarder.py <listen-port> <target-host> <target-port>
"""

from __future__ import annotations

import asyncio
import sys


async def pipe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        while data := await reader.read(65536):
            writer.write(data)
            await writer.drain()
    except (ConnectionError, asyncio.IncompleteReadError):
        pass
    finally:
        writer.close()


async def main(listen_port: int, target_host: str, target_port: int) -> None:
    async def handle(client_r: asyncio.StreamReader, client_w: asyncio.StreamWriter) -> None:
        try:
            target_r, target_w = await asyncio.open_connection(target_host, target_port)
        except OSError:
            client_w.close()
            return
        await asyncio.gather(pipe(client_r, target_w), pipe(target_r, client_w))

    server = await asyncio.start_server(handle, "0.0.0.0", listen_port)  # noqa: S104 - private network
    print(f"demo-forwarder: :{listen_port} -> fixed broker target", flush=True)
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    if len(sys.argv) != 4:
        raise SystemExit("usage: demo_forwarder.py <listen-port> <target-host> <target-port>")
    asyncio.run(main(int(sys.argv[1]), sys.argv[2], int(sys.argv[3])))
