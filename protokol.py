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


class SecureChannel:
    def __init__(self, key, *, client=False):
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        if len(key) != 16:
            raise ValueError("Oturum anahtarı 16 bayt olmalı.")
        self.cipher = AESGCM(key)
        self.incoming = b"SRVR" if client else b"CLNT"
        self.outgoing = b"CLNT" if client else b"SRVR"
        self.received = 0
        self.sent = 0

    def decrypt(self, kind, data):
        nonce = self.incoming + self.received.to_bytes(8, "big")
        plain = self.cipher.decrypt(nonce, data, kind)
        self.received += 1
        return plain

    def encrypt(self, kind, data):
        nonce = self.outgoing + self.sent.to_bytes(8, "big")
        encrypted = self.cipher.encrypt(nonce, data, kind)
        self.sent += 1
        return encrypted
