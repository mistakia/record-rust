"""TCP proxy capping each direction at a fixed rate and delaying it, to stand in for a slow relay leg.

    python3 -I throttle-proxy.py <listen port> <target port> <bytes per second> [<one-way delay ms>]

run-interop-node.sh --relay-delay-ms puts it between the relayed target and its relay: the high-RTT
link on which rust-yamux would grow a stream window past its 1 MiB frame limit.
"""
import asyncio
import sys
import time

listen_port, target_port, rate = int(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3])
delay = int(sys.argv[4]) / 1000 if len(sys.argv) > 4 else 0
CHUNK = 4096
BURST = 16 * 1024


async def pump(reader, writer):
    queue = asyncio.Queue()

    async def read():
        # Token bucket holding at most BURST bytes, so idle time banks no credit.
        tokens, last = BURST, time.monotonic()
        try:
            while data := await reader.read(CHUNK):
                now = time.monotonic()
                tokens = min(BURST, tokens + (now - last) * rate) - len(data)
                last = now
                if tokens < 0:
                    await asyncio.sleep(-tokens / rate)
                await queue.put((time.monotonic() + delay, data))
        except (ConnectionError, OSError):
            pass
        await queue.put((time.monotonic() + delay, None))

    async def write():
        try:
            while True:
                due, data = await queue.get()
                if due > time.monotonic():
                    await asyncio.sleep(due - time.monotonic())
                if data is None:
                    break
                writer.write(data)
                await writer.drain()
        except (ConnectionError, OSError):
            pass
        finally:
            writer.close()

    await asyncio.gather(read(), write())


async def handle(client_reader, client_writer):
    upstream_reader, upstream_writer = await asyncio.open_connection("127.0.0.1", target_port)
    await asyncio.gather(pump(client_reader, upstream_writer), pump(upstream_reader, client_writer))


async def main():
    server = await asyncio.start_server(handle, "127.0.0.1", listen_port)
    async with server:
        await server.serve_forever()


asyncio.run(main())
