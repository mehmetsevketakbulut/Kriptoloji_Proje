import argparse
import asyncio
import struct
from pathlib import Path
from tempfile import NamedTemporaryFile


HEADER = struct.Struct("!cI")
MAX_PAYLOAD = 32 * 1024 * 1024


async def read_frame(reader):
    kind, size = HEADER.unpack(await reader.readexactly(HEADER.size))
    if kind not in (b"T", b"P", b"A") or size > MAX_PAYLOAD:
        raise ValueError("Geçersiz çerçeve.")
    if kind == b"A" and size != 0:
        raise ValueError("ACK gövdesi boş olmalı.")
    return kind, await reader.readexactly(size)


async def write_frame(writer, kind, payload=b""):
    if len(payload) > MAX_PAYLOAD:
        raise ValueError("İleti en fazla 32 MiB olabilir.")
    writer.write(HEADER.pack(kind, len(payload)))
    writer.write(payload)
    await writer.drain()


async def close(writer):
    writer.close()
    await writer.wait_closed()


async def relay(reader, destination):
    while True:
        kind, payload = await read_frame(reader)
        if kind == b"T":
            print("Metin:", payload.decode("utf-8"), flush=True)
        elif kind == b"P":
            with NamedTemporaryFile(dir=".", prefix="sunucu-", suffix=".pdf", delete=False) as output:
                output.write(payload)
            print(f"PDF kaydedildi: {output.name} ({len(payload)} bayt).", flush=True)
        await write_frame(destination, kind, payload)


async def serve(host, port):
    pending = asyncio.Queue(maxsize=2)

    def accept(reader, writer):
        if pending.full():
            writer.close()
            return
        pending.put_nowait((reader, writer))

    server = await asyncio.start_server(accept, host, port)
    async with server:
        print(f"Dinleniyor: {server.sockets[0].getsockname()}", flush=True)
        while True:
            first_reader, first_writer = await pending.get()
            second_reader, second_writer = await pending.get()
            tasks = [
                asyncio.create_task(relay(first_reader, second_writer)),
                asyncio.create_task(relay(second_reader, first_writer)),
            ]
            try:
                await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            finally:
                for task in tasks:
                    task.cancel()
                for result in await asyncio.gather(*tasks, return_exceptions=True):
                    if isinstance(result, Exception) and not isinstance(result, asyncio.IncompleteReadError):
                        print(f"Oturum hatası: {result}", flush=True)
                await asyncio.gather(close(first_writer), close(second_writer), return_exceptions=True)


async def client(args):
    reader, writer = await asyncio.open_connection(args.host, args.port)
    try:
        if args.command == "receive":
            kind, payload = await read_frame(reader)
            if kind == b"T":
                print(payload.decode("utf-8"))
            elif kind == b"P":
                with args.output.open("xb") as output:
                    output.write(payload)
                print(f"PDF kaydedildi: {args.output}")
            else:
                raise ValueError("Metin veya PDF bekleniyordu.")
            await write_frame(writer, b"A")
        else:
            if args.pdf:
                if args.pdf.suffix.lower() != ".pdf" or args.pdf.stat().st_size > MAX_PAYLOAD:
                    raise ValueError("En fazla 32 MiB boyutunda bir PDF seçin.")
                await write_frame(writer, b"P", args.pdf.read_bytes())
            else:
                await write_frame(writer, b"T", args.text.encode("utf-8"))
            if (await read_frame(reader))[0] != b"A":
                raise ValueError("ACK bekleniyordu.")
            print("Alıcı onayladı.")
    finally:
        await close(writer)


def main():
    parser = argparse.ArgumentParser(description="Kriptoloji projesi güvensiz mod demosu")
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("server", "send", "receive"):
        command = commands.add_parser(name)
        command.add_argument("--host", default="127.0.0.1")
        command.add_argument("--port", type=int, default=8765)
        if name == "send":
            payload = command.add_mutually_exclusive_group(required=True)
            payload.add_argument("--text")
            payload.add_argument("--pdf", type=Path)
        if name == "receive":
            command.add_argument("--output", type=Path, default=Path("alinan.pdf"))

    args = parser.parse_args()
    try:
        if args.command == "server":
            asyncio.run(serve(args.host, args.port))
        else:
            asyncio.run(client(args))
    except (OSError, EOFError, ValueError) as error:
        parser.exit(1, f"Hata: {error}\n")
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
