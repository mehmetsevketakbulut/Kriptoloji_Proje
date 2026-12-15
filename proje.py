import argparse
import asyncio
from pathlib import Path
from protokol import MAX_PAYLOAD, close, read_frame, write_frame
from sunucu import serve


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
        if name == "server":
            command.add_argument("--secure", action="store_true", help="Oturum anahtarıyla AES-GCM kullan")
        if name == "send":
            payload = command.add_mutually_exclusive_group(required=True)
            payload.add_argument("--text")
            payload.add_argument("--pdf", type=Path)
        if name == "receive":
            command.add_argument("--output", type=Path, default=Path("alinan.pdf"))

    args = parser.parse_args()
    try:
        if args.command == "server":
            establish_key = None
            if args.secure:
                try:
                    from anahtar_dagitimi import server_handshake as establish_key
                except ImportError as error:
                    parser.exit(1, f"Anahtar dağıtım modülü yüklenemedi: {error}\n")
            asyncio.run(serve(args.host, args.port, establish_key))
        else:
            asyncio.run(client(args))
    except (OSError, EOFError, ValueError) as error:
        parser.exit(1, f"Hata: {error}\n")
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
