import asyncio
import os
from tempfile import NamedTemporaryFile

from protokol import MAX_PAYLOAD, SecureChannel, close, read_frame, write_frame

CHUNK_SIZE = 64 * 1024


async def send_pdf(path, send):
    if path.suffix.lower() != ".pdf":
        raise ValueError("En fazla 32 MiB boyutunda bir PDF seçin.")
    with path.open("rb") as source:
        remaining = os.fstat(source.fileno()).st_size
        if remaining > MAX_PAYLOAD:
            raise ValueError("PDF boyutu 32 MiB sinirini asti.")
        await send(b"B")
        while remaining:
            chunk = source.read(min(CHUNK_SIZE, remaining))
            if not chunk:
                raise EOFError("PDF aktarim sirasinda kisaldi.")
            await send(b"D", chunk)
            remaining -= len(chunk)
        await send(b"E")


async def receive_pdf(path, receive):
    total = 0
    temporary = NamedTemporaryFile(dir=path.parent, delete=False)
    try:
        with temporary as output:
            while True:
                kind, data = await receive()
                if kind == b"E" and not data:
                    break
                total += len(data)
                if kind != b"D" or total > MAX_PAYLOAD:
                    raise ValueError("Gecersiz PDF parcasi.")
                output.write(data)
        # Tamamlanan dosyayi mevcut bir PDF'nin uzerine yazmadan kaydet.
        os.link(temporary.name, path)
    finally:
        os.unlink(temporary.name)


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
            elif kind == b"B" and not data:
                await receive_pdf(args.output, receive)
                print(f"PDF kaydedildi: {args.output}")
            elif kind == b"P":
                with args.output.open("xb") as output:
                    output.write(data)
                print(f"PDF kaydedildi: {args.output}")
            else:
                raise ValueError("Metin veya PDF bekleniyordu.")
            await send(b"A")
        else:
            if args.pdf:
                await send_pdf(args.pdf, send)
            else:
                await send(b"T", args.text.encode("utf-8"))
            try:
                ack = await receive()
            except (asyncio.IncompleteReadError, ConnectionError) as error:
                raise EOFError("Teslim onayı (ACK) alınmadan bağlantı kapandı.") from error
            if ack != (b"A", b""):
                raise ValueError("ACK bekleniyordu.")
            print("Alıcı onayladı.")
    except FileExistsError as error:
        raise ValueError(f"{error.filename!r} zaten var. --output ile farklı bir dosya adı seçin.") from error
    except asyncio.IncompleteReadError as error:
        raise EOFError("Aktarım tamamlanmadan bağlantı kapandı.") from error
    finally:
        await close(writer)
