import struct


HEADER = struct.Struct("!cI")
MAX_PAYLOAD = 32 * 1024 * 1024


async def read_frame(reader, *, encrypted=False):
    kind, size = HEADER.unpack(await reader.readexactly(HEADER.size))
    if kind not in (b"T", b"P", b"A", b"B", b"D", b"E") or size > MAX_PAYLOAD + (16 if encrypted else 0):
        raise ValueError("Geçersiz çerçeve.")
    if kind == b"A" and size != (16 if encrypted else 0):
        raise ValueError("ACK gövdesi boş olmalı.")
    return kind, await reader.readexactly(size)


async def write_frame(writer, kind, payload=b"", *, encrypted=False):
    if len(payload) > MAX_PAYLOAD + (16 if encrypted else 0):
        raise ValueError("İleti en fazla 32 MiB olabilir.")
    writer.write(HEADER.pack(kind, len(payload)))
    writer.write(payload)
    await writer.drain()


async def close(writer):
    writer.close()
    await writer.wait_closed()
