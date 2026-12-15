"""Sunucu tarafında aktarım ve bağlantıya özgü şifreli kayıtlar."""
import asyncio
import os
from pathlib import Path
from tempfile import NamedTemporaryFile

from protokol import MAX_PAYLOAD, read_frame, write_frame, close


class SecureChannel:
    def __init__(self, key):
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        if len(key) != 16:
            raise ValueError("Oturum anahtarı 16 bayt olmalı.")
        self.cipher = AESGCM(key)
        self.received = 0
        self.sent = 0

    def decrypt(self, kind, data):
        nonce = b"CLNT" + self.received.to_bytes(8, "big")
        plain = self.cipher.decrypt(nonce, data, kind)
        self.received += 1
        return plain

    def encrypt(self, kind, data):
        nonce = b"SRVR" + self.sent.to_bytes(8, "big")
        encrypted = self.cipher.encrypt(nonce, data, kind)
        self.sent += 1
        return encrypted


async def relay(reader, destination, incoming=None, outgoing=None):
    partial = None
    total = 0
    try:
        while True:
            kind, data = await read_frame(reader, encrypted=incoming is not None)
            if incoming:
                data = incoming.decrypt(kind, data)
            if kind in (b"A", b"B", b"E") and data:
                raise ValueError("Kontrol iletisinin gövdesi boş olmalı.")
            if partial and kind not in (b"D", b"E"):
                raise ValueError("PDF aktarımı yarıda kesildi.")
            if kind == b"T":
                print("Metin:", data.decode("utf-8"), flush=True)
            elif kind == b"P":
                with NamedTemporaryFile(dir=".", suffix=".pdf", prefix="sunucu-", delete=False) as output:
                    output.write(data)
                print("PDF kaydedildi:", output.name, flush=True)
            elif kind == b"B":
                partial = NamedTemporaryFile(dir=".", suffix=".part", prefix="sunucu-", delete=False)
                total = 0
            elif kind == b"D":
                total += len(data)
                if partial is None or total > MAX_PAYLOAD:
                    raise ValueError("Geçersiz PDF parçası.")
                partial.write(data)
            elif kind == b"E":
                if partial is None:
                    raise ValueError("PDF başlangıcı eksik.")
                partial.close()
                target = Path(partial.name).with_suffix(".pdf")
                os.replace(partial.name, target)
                partial = None
                print("PDF kaydedildi:", target.name, flush=True)
            if outgoing:
                data = outgoing.encrypt(kind, data)
            await write_frame(destination, kind, data, encrypted=outgoing is not None)
    finally:
        if partial is not None:
            partial.close()
            Path(partial.name).unlink(missing_ok=True)


async def serve(host, port, establish_key=None):
    pending = asyncio.Queue(maxsize=2)

    def accept(reader, writer):
        if pending.full():
            writer.close()
        else:
            pending.put_nowait((reader, writer))

    async def channel(reader, writer):
        if establish_key:
            key = await asyncio.wait_for(establish_key(reader, writer), timeout=30)
            return SecureChannel(key)

    server = await asyncio.start_server(accept, host, port)
    async with server:
        print(f"Dinleniyor: {server.sockets[0].getsockname()}", flush=True)
        while True:
            first = await pending.get()
            second = await pending.get()
            tasks = []
            try:
                async with asyncio.TaskGroup() as group:
                    left = group.create_task(channel(*first))
                    right = group.create_task(channel(*second))
                tasks = [
                    asyncio.create_task(relay(first[0], second[1], left.result(), right.result())),
                    asyncio.create_task(relay(second[0], first[1], right.result(), left.result())),
                ]
                done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
                for task in done:
                    task.result()
            except asyncio.IncompleteReadError:
                pass
            except Exception as error:
                print(f"Oturum sonlandırıldı: {type(error).__name__} {error}", flush=True)
            finally:
                for task in tasks:
                    task.cancel()
                await asyncio.gather(*tasks, return_exceptions=True)
                await asyncio.gather(close(first[1]), close(second[1]), return_exceptions=True)
