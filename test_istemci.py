import ast
import asyncio
import sys
import tempfile
import unittest
from pathlib import Path

from anahtar_dagitimi import YONTEMLER
from istemci import CHUNK_SIZE

PROGRAM = Path(__file__).with_name("proje.py").resolve()


class IstemciTesti(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.folder = Path(directory.name)

    async def start(self, *args, stderr=asyncio.subprocess.STDOUT):
        process = await asyncio.create_subprocess_exec(
            sys.executable, "-B", "-X", "utf8", str(PROGRAM), *args, cwd=self.folder,
            stdout=asyncio.subprocess.PIPE, stderr=stderr,
        )
        self.addAsyncCleanup(self.stop, process)
        return process

    async def stop(self, process):
        if process.returncode is None:
            process.kill()
            await process.wait()

    async def start_server(self, *options):
        # Kütüphane uyarıları sunucunun adres satırına karışmasın.
        server = await self.start("server", "--port", "0", *options, stderr=None)
        line = await asyncio.wait_for(server.stdout.readline(), timeout=10)
        self.assertTrue(line.startswith(b"Dinleniyor:"), line)
        address = ast.literal_eval(line.decode().split(": ", 1)[1])
        return server, ["--port", str(address[1])]

    async def transfer(self, receiver_options, sender_options, *payload):
        receiver = await self.start("receive", *receiver_options)
        sender = await self.start("send", *sender_options, *payload)
        results = await asyncio.wait_for(
            asyncio.gather(receiver.communicate(), sender.communicate()), timeout=15
        )
        return [(process.returncode, result[0].decode())
                for process, result in zip((receiver, sender), results)]

    async def test_metin_pdf_ve_ack(self):
        # Tam iki parca ve son kisa parca.
        data = b"%PDF-1.4\n" + bytes(range(256)) * (2 * CHUNK_SIZE // 256) + b"%%EOF"
        (self.folder / "ornek.pdf").write_bytes(data)
        for method in [None, *YONTEMLER]:
            with self.subTest(method=method):
                options = ["--secure", "--yontem", method] if method else []
                server, port = await self.start_server(*options)
                # Alici sunucudan ogrenir, gonderici bekledigi yontemi belirtir.
                receiver = port + (["--secure"] if method else [])
                sender = port + options
                for payload in [("--text", "Merhaba Şevket"), ("--pdf", "ornek.pdf")]:
                    received, sent = await self.transfer(receiver, sender, *payload)
                    self.assertEqual(received[0], 0, received[1])
                    self.assertEqual(sent[0], 0, sent[1])
                    self.assertIn("Alıcı onayladı.", sent[1])
                    if payload[0] == "--text":
                        self.assertIn(payload[1], received[1].splitlines())
                saved, = self.folder.glob("sunucu-*.pdf")
                output = self.folder / "alinan.pdf"
                for path in (saved, output):
                    self.assertEqual(path.read_bytes(), data)
                    path.unlink()
                await self.stop(server)

    async def test_mevcut_pdf_korunur_ve_ack_gitmez(self):
        _, port = await self.start_server()
        output = self.folder / "alinan.pdf"
        output.write_bytes(b"eski dosya")
        (self.folder / "ornek.pdf").write_bytes(b"%PDF-1.4\nyeni dosya")
        received, sent = await self.transfer(port, port, "--pdf", "ornek.pdf")
        self.assertNotEqual(received[0], 0)
        self.assertIn("--output", received[1])
        self.assertEqual(output.read_bytes(), b"eski dosya")
        self.assertNotEqual(sent[0], 0)
        self.assertIn("Teslim onayı (ACK) alınmadan", sent[1])
        self.assertNotIn("Alıcı onayladı.", sent[1])

    async def test_yontem_uyusmazliginda_teslim_onaylanmaz(self):
        _, port = await self.start_server("--secure", "--yontem", "DH-2048")
        receiver = port + ["--secure"]
        sender = port + ["--secure", "--yontem", "RSA-2048"]
        received, sent = await self.transfer(receiver, sender, "--text", "Merhaba")
        self.assertNotEqual(sent[0], 0)
        self.assertIn("uyuşmuyor", sent[1])
        self.assertNotIn("Alıcı onayladı.", sent[1])
        self.assertNotEqual(received[0], 0)
        self.assertNotIn("Merhaba", received[1])
