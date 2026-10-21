"""clamd gateway for the isolated LOCAL environment (D16-C decision 4).

ClamAV runs on an internal Docker network with no route off the host (no egress, no
published port). This forwarder is the only path to it: it listens inside its container
(published on the host's 127.0.0.1 only) and forwards each connection to ``clamav:3310``,
nowhere else. Standard library only; bounded concurrency, bytes and idle time.

Not a production component: in a VPC the ingestion workload reaches clamd over a private
subnet restricted by security groups (D16C2 F-C2-3).
"""

import asyncio
import os
from typing import Final

LISTEN: Final = ("0.0.0.0", 3310)  # noqa: S104 - published on 127.0.0.1 by compose
UPSTREAM: Final = ("clamav", 3310)
MAX_CONNECTIONS: Final = int(os.environ.get("GATEWAY_MAX_CONNECTIONS", "32"))
MAX_BYTES: Final = int(os.environ.get("GATEWAY_MAX_BYTES", str(4 * 1024 * 1024)))
IDLE_SECONDS: Final = float(os.environ.get("GATEWAY_IDLE_SECONDS", "60"))

_slots = asyncio.Semaphore(MAX_CONNECTIONS)


async def _pipe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, limit: int) -> None:
    moved = 0
    try:
        while True:
            chunk = await asyncio.wait_for(reader.read(65536), IDLE_SECONDS)
            if not chunk:
                break
            moved += len(chunk)
            if moved > limit:
                break  # upstream answers its own size limit; never stream unbounded
            writer.write(chunk)
            await writer.drain()
    except (TimeoutError, ConnectionError):
        pass
    finally:
        writer.close()


async def _handle(client_r: asyncio.StreamReader, client_w: asyncio.StreamWriter) -> None:
    if _slots.locked():
        client_w.close()
        return
    async with _slots:
        try:
            up_r, up_w = await asyncio.wait_for(asyncio.open_connection(*UPSTREAM), 5)
        except (OSError, TimeoutError):
            client_w.close()
            return
        await asyncio.gather(
            _pipe(client_r, up_w, MAX_BYTES), _pipe(up_r, client_w, 64 * 1024)
        )


async def main() -> None:
    server = await asyncio.start_server(_handle, *LISTEN)
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())
