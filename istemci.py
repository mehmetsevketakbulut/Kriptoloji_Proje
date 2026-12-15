import asyncio

from protokol import MAX_PAYLOAD, SecureChannel, close, read_frame, write_frame


async def client(args, establish_key=None):
    reader, writer = await asyncio.open_connection(args.host, args.port)
    channel = None

    async def send(kind, data=b""):
        if channel:
            data = channel.encrypt(kind, data)
        await write_frame(writer, kind, data, encrypted=channel is not None)

    async def receive():
        kind, data = await read_frame(reader, encrypted=channel is not None)
        if channel:
            from cryptography.exceptions import InvalidTag

            try:
                data = channel.decrypt(kind, data)
            except InvalidTag as error:
                raise ValueError("Gelen ileti dogrulanamadi.") from error
        return kind, data

    try:
        if establish_key:
            key = await establish_key(reader, writer)
            channel = SecureChannel(key, client=True)

        if args.command == "receive":
            kind, data = await receive()
            if kind == b"T":
                print(data.decode("utf-8"), flush=True)
            elif kind == b"P":
                with args.output.open("xb") as output:
                    output.write(data)
                print(f"PDF kaydedildi: {args.output}")
            else:
                raise ValueError("Metin veya PDF bekleniyordu.")
            await send(b"A")
        else:
            if args.pdf:
                if args.pdf.suffix.lower() != ".pdf" or args.pdf.stat().st_size > MAX_PAYLOAD:
                    raise ValueError("En fazla 32 MiB boyutunda bir PDF seçin.")
                await send(b"P", args.pdf.read_bytes())
            else:
                await send(b"T", args.text.encode("utf-8"))
            if await receive() != (b"A", b""):
                raise ValueError("ACK bekleniyordu.")
            print("Alıcı onayladı.")
    finally:
        await close(writer)
