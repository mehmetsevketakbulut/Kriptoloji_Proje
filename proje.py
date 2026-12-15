import argparse
import asyncio
from pathlib import Path
from istemci import client
from sunucu import serve


def main():
    parser = argparse.ArgumentParser(description="Güvenli haberleşme projesi")
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("server", "send", "receive"):
        command = commands.add_parser(name)
        command.add_argument("--host", default="127.0.0.1")
        command.add_argument("--port", type=int, default=8765)
        command.add_argument("--secure", action="store_true", help="Oturum anahtarıyla AES-GCM kullan")
        if name == "send":
            payload = command.add_mutually_exclusive_group(required=True)
            payload.add_argument("--text")
            payload.add_argument("--pdf", type=Path)
        if name == "receive":
            command.add_argument("--output", type=Path, default=Path("alinan.pdf"))

    args = parser.parse_args()
    try:
        establish_key = None
        if args.secure:
            try:
                if args.command == "server":
                    from anahtar_dagitimi import server_handshake as establish_key
                else:
                    from anahtar_dagitimi import client_handshake as establish_key
            except ImportError as error:
                parser.exit(1, f"Anahtar dağıtım modülü yüklenemedi: {error}\n")
        if args.command == "server":
            asyncio.run(serve(args.host, args.port, establish_key))
        else:
            asyncio.run(client(args, establish_key))
    except (OSError, EOFError, ValueError, ImportError) as error:
        parser.exit(1, f"Hata: {error}\n")
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
