import asyncio
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from manuel_aes import encrypt_block, decrypt_block
from protokol import read_frame, write_frame

ROOT = Path(__file__).resolve().parent


class AESComparison(unittest.TestCase):
    def test_manual_aes(self):
        key = bytes(range(16))
        plain = bytes.fromhex("00112233445566778899aabbccddeeff")
        expected = bytes.fromhex("69c4e0d86a7b0430d8cdb78070b4c55a")
        self.assertEqual(encrypt_block(plain, key), expected)
        for _ in range(32):
            library = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
            cipher = library.update(plain) + library.finalize()
            self.assertEqual(encrypt_block(plain, key), cipher)
            self.assertEqual(decrypt_block(cipher, key), plain)
            key, plain = os.urandom(16), os.urandom(16)


class ServerTest(unittest.IsolatedAsyncioTestCase):
    async def test_two_secure_connections(self):
        # Teste özel anahtarlar. Üretim bağlantılarında anahtarı el sıkışması verir.
        keys = [os.urandom(16), os.urandom(16)]
        launcher = ("import asyncio, sys; from sunucu import serve\n"
                    "async def handshake(reader, writer):\n"
                    "    return keys[(await reader.readexactly(1))[0]]\n"
                    "keys = [bytes.fromhex(k) for k in sys.argv[1:]]\n"
                    "asyncio.run(serve('127.0.0.1', 0, handshake))")
        with tempfile.TemporaryDirectory() as directory:
            server = subprocess.Popen([sys.executable, "-c", launcher, *(k.hex() for k in keys)],
                                      cwd=directory, env={**os.environ, "PYTHONPATH": str(ROOT)},
                                      stdout=subprocess.PIPE, text=True)
            writers = []
            try:
                import ast
                address = ast.literal_eval(server.stdout.readline().split(": ", 1)[1])
                left, sender = await asyncio.open_connection(*address)
                right, receiver = await asyncio.open_connection(*address)
                writers.extend((sender, receiver))
                sender.write(bytes([0]))
                receiver.write(bytes([1]))
                a, b = map(AESGCM, keys)
                frames = [(b"T", b"merhaba"), (b"B", b""), (b"D", b"%PDF-"),
                          (b"D", b"demo"), (b"E", b"")]
                for sequence, (kind, payload) in enumerate(frames):
                    counter = sequence.to_bytes(8, "big")
                    sent = a.encrypt(b"CLNT" + counter, payload, kind)
                    await write_frame(sender, kind, sent, encrypted=True)
                    tag, received = await asyncio.wait_for(read_frame(right, encrypted=True), 3)
                    self.assertEqual(tag, kind)
                    self.assertEqual(b.decrypt(b"SRVR" + counter, received, tag), payload)
                self.assertEqual(next(Path(directory).glob("*.pdf")).read_bytes(), b"%PDF-demo")
                ack = b.encrypt(b"CLNT" + bytes(8), b"", b"A")
                await write_frame(receiver, b"A", ack, encrypted=True)
                tag, received = await asyncio.wait_for(read_frame(left, encrypted=True), 3)
                self.assertEqual((tag, a.decrypt(b"SRVR" + bytes(8), received, tag)), (b"A", b""))
                await write_frame(sender, b"T", bytes(16), encrypted=True)
                self.assertEqual(await asyncio.wait_for(right.read(1), 3), b"")
            finally:
                for writer in writers:
                    writer.close()
                    await writer.wait_closed()
                server.terminate()
                server.wait(timeout=5)
                server.stdout.close()
