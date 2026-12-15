import asyncio
import unittest

from anahtar_dagitimi import client_handshake, server_handshake


class RSAHandshake(unittest.IsolatedAsyncioTestCase):
    async def _baglantilar(self, adet):
        """Yerel bir sunucuya adet kadar istemci bağlar; (istemci, sunucu) anahtar ve ölçümlerini döndürür."""
        sunucu_sonuclari = asyncio.Queue()

        async def handle(reader, writer):
            olcum = {}
            anahtar = await server_handshake(reader, writer, olcum)
            await sunucu_sonuclari.put((writer.get_extra_info("peername"), anahtar, olcum))
            writer.close()

        server = await asyncio.start_server(handle, "127.0.0.1", 0)
        sonuclar = []
        async with server:
            for _ in range(adet):
                reader, writer = await asyncio.open_connection(*server.sockets[0].getsockname()[:2])
                olcum = {}
                istemci = await asyncio.wait_for(client_handshake(reader, writer, olcum), 10)
                adres, sunucu, sunucu_olcum = await asyncio.wait_for(sunucu_sonuclari.get(), 10)
                self.assertEqual(adres, writer.get_extra_info("sockname"))
                sonuclar.append((istemci, sunucu, olcum, sunucu_olcum))
                writer.close()
                await writer.wait_closed()
        return sonuclar

    async def test_ayni_anahtar_ve_olcum(self):
        (istemci, sunucu, istemci_olcum, sunucu_olcum), = await self._baglantilar(1)
        self.assertEqual(len(istemci), 16)
        self.assertEqual(istemci, sunucu)
        for olcum in (sunucu_olcum, istemci_olcum):
            self.assertEqual(olcum["yontem"], "RSA-2048")
            self.assertGreater(olcum["anahtar_paylasim_ms"], 0)
        # İki tarafın saydığı trafik birbirini tutmalı.
        self.assertEqual(sunucu_olcum["gonderilen_bayt"], istemci_olcum["alinan_bayt"])
        self.assertEqual(sunucu_olcum["alinan_bayt"], istemci_olcum["gonderilen_bayt"])

    async def test_iki_baglanti_ayri_anahtar(self):
        birinci, ikinci = await self._baglantilar(2)
        for istemci, sunucu, _, _ in (birinci, ikinci):
            self.assertEqual(istemci, sunucu)
        self.assertNotEqual(birinci[0], ikinci[0])


if __name__ == "__main__":
    unittest.main()
