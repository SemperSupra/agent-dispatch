"""Raw RFB TCP transport over WebSocket binary frames, WinBot #110 P1.

EXPERIMENT ONLY. A caller must independently authenticate and hold a
WinBot-issued principal/session/lease before a desktop actuator or RFB stream
can be admitted. This helper does not implement that authorization.
"""
import asyncio


class UnsupportedVNCFrame(Exception):
    """Client sent something other than a bounded binary RFB frame."""


async def relay(websocket, reader, writer, frame_limit=1048576, revoked=None):
    """Relay raw RFB for an already authorized connection.

    revoked must be a controller-owned asyncio.Event in the actual product.
    This helper is not an issuer and does not admit WebSocket access.
    """
    async def client_to_rfb():
        while True:
            message = await websocket.receive()
            if message.get("type") == "websocket.disconnect":
                return
            if message.get("type") != "websocket.receive":
                raise UnsupportedVNCFrame("unexpected WebSocket event")
            data = message.get("bytes")
            if not isinstance(data, bytes) or len(data) > frame_limit:
                raise UnsupportedVNCFrame("RFB requires bounded binary frames")
            # Check both before the write and after backpressure. A native
            # revocation fence is still needed for atomic actuator checks.
            if revoked is not None and revoked.is_set():
                return
            writer.write(data)
            await writer.drain()
            if revoked is not None and revoked.is_set():
                return

    async def rfb_to_client():
        while True:
            chunk = await reader.read(65536)
            if not chunk:
                return
            if revoked is not None and revoked.is_set():
                return
            await websocket.send_bytes(chunk)

    tasks = [asyncio.create_task(client_to_rfb()), asyncio.create_task(rfb_to_client())]
    if revoked is not None:
        tasks.append(asyncio.create_task(revoked.wait()))
    try:
        done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for task in pending:
            task.cancel()
        await asyncio.gather(*pending, return_exceptions=True)
        for task in done:
            error = task.exception()
            if error is not None:
                raise error
    finally:
        for task in tasks:
            if not task.done():
                task.cancel()
        writer.close()
        try:
            await asyncio.wait_for(writer.wait_closed(), timeout=2)
        except (OSError, asyncio.TimeoutError):
            # A stuck or half-closed native socket cannot hang request teardown.
            pass
