import asyncio
import random
import unittest
from unittest import mock

import anahtar_dagitimi
from anahtar_dagitimi import YONTEMLER, client_handshake, server_handshake


def _olasi_asal(n, tur=40):
    """Miller–Rabin asallık sınaması."""
    if n % 2 == 0:
        return n == 2
    d, s = n - 1, 0
    while d % 2 == 0:
        d, s = d // 2, s + 1
    rastgele = random.Random(2048)
    for _ in range(tur):
        x = pow(rastgele.randrange(2, n - 1), d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


class _Baglanti(unittest.IsolatedAsyncioTestCase):
    async def _baglantilar(self, adet, sunucu_yontemi, istemci_yontemi=None):
        """Yerel sunucuya adet kadar istemci bağlar; (istemci, sunucu, istemci ölçümü, sunucu ölçümü) döndürür."""
        sunucu_sonuclari = asyncio.Queue()

        async def handle(reader, writer):
            olcum = {}
            try:
                anahtar = await server_handshake(reader, writer, olcum, yontem=sunucu_yontemi)
                await sunucu_sonuclari.put((writer.get_extra_info("peername"), anahtar, olcum))
            except (ValueError, asyncio.IncompleteReadError) as hata:
                await sunucu_sonuclari.put(hata)
            finally:
                writer.close()

        server = await asyncio.start_server(handle, "127.0.0.1", 0)
        sonuclar = []
        async with server:
            for _ in range(adet):
                reader, writer = await asyncio.open_connection(*server.sockets[0].getsockname()[:2])
                try:
                    olcum = {}
                    istemci = await asyncio.wait_for(
                        client_handshake(reader, writer, olcum, yontem=istemci_yontemi), 10)
                    adres, sunucu, sunucu_olcum = await asyncio.wait_for(sunucu_sonuclari.get(), 10)
                    self.assertEqual(adres, writer.get_extra_info("sockname"))
                    sonuclar.append((istemci, sunucu, olcum, sunucu_olcum))
                finally:
                    writer.close()
                    await writer.wait_closed()
        return sonuclar


class Yontemler(_Baglanti):
    async def test_ayni_anahtar_ve_olcum(self):
        for yontem in YONTEMLER:
            with self.subTest(yontem=yontem):
                (istemci, sunucu, istemci_olcum, sunucu_olcum), = await self._baglantilar(1, yontem)
                self.assertEqual(len(istemci), 16)
                self.assertEqual(istemci, sunucu)
                for olcum in (sunucu_olcum, istemci_olcum):
                    self.assertEqual(olcum["yontem"], yontem)
                    self.assertGreater(olcum["anahtar_paylasim_ms"], 0)
                # İki tarafın saydığı trafik birbirini tutmalı.
                self.assertEqual(sunucu_olcum["gonderilen_bayt"], istemci_olcum["alinan_bayt"])
                self.assertEqual(sunucu_olcum["alinan_bayt"], istemci_olcum["gonderilen_bayt"])

    async def test_iki_baglanti_ayri_anahtar(self):
        for yontem in YONTEMLER:
            with self.subTest(yontem=yontem):
                birinci, ikinci = await self._baglantilar(2, yontem)
                for istemci, sunucu, _, _ in (birinci, ikinci):
                    self.assertEqual(istemci, sunucu)
                self.assertNotEqual(birinci[0], ikinci[0])

    async def test_istemci_yontemi_secerse(self):
        (istemci, sunucu, olcum, _), = await self._baglantilar(1, "DH-2048", "DH-2048")
        self.assertEqual(istemci, sunucu)
        self.assertEqual(olcum["yontem"], "DH-2048")

    async def test_yontem_uyusmazligi(self):
        with self.assertRaisesRegex(ValueError, "uyuşmuyor"):
            await self._baglantilar(1, "DH-2048", "RSA-2048")

    async def test_el_sikisma_boylari(self):
        # Gövde + 5 baytlık başlık; sunucunun ve istemcinin gönderdiği.
        beklenen = {"DH-2048": (261, 261), "ECDH": (70, 70), "ML-KEM-768": (1189, 1093)}
        for yontem, boylar in beklenen.items():
            if yontem not in YONTEMLER:
                continue
            with self.subTest(yontem=yontem):
                (_, _, olcum, _), = await self._baglantilar(1, yontem)
                self.assertEqual((olcum["alinan_bayt"], olcum["gonderilen_bayt"]), boylar)

    async def test_varsayilan_rsa(self):
        # Sunucu kodu yöntem vermeden çağırıyor; varsayılan RSA-2048 olmalı.
        self.assertEqual(anahtar_dagitimi.VARSAYILAN_YONTEM, "RSA-2048")
        (_, _, olcum, _), = await self._baglantilar(1, anahtar_dagitimi.VARSAYILAN_YONTEM)
        self.assertEqual(olcum["yontem"], "RSA-2048")


class DH2048(unittest.TestCase):
    def test_grup_parametreleri(self):
        p = anahtar_dagitimi._DH_P
        self.assertEqual(p.bit_length(), 2048)
        self.assertEqual(anahtar_dagitimi._DH_G, 2)
        # RFC 3526: p = 2^2048 - 2^1984 - 1 + 2^64 * (floor(2^1918 * pi) + 124476)
        self.assertEqual(p >> 1984, (1 << 64) - 1)
        self.assertEqual(p & ((1 << 64) - 1), (1 << 64) - 1)
        self.assertTrue(_olasi_asal(p))
        self.assertTrue(_olasi_asal((p - 1) // 2))

    def test_gecersiz_acik_deger(self):
        p = anahtar_dagitimi._DH_P
        for y in (0, 1, p - 1, p, p + 1):
            with self.subTest(y=y):
                govde = (y % (1 << 2048)).to_bytes(256, "big")
                with self.assertRaises(ValueError):
                    anahtar_dagitimi._dh_karsi_anahtar(govde)
        with self.assertRaises(ValueError):
            anahtar_dagitimi._dh_karsi_anahtar(b"\x02" * 255)


class ECDH(unittest.TestCase):
    def test_gecersiz_acik_deger(self):
        gecerli = anahtar_dagitimi._ecdh_acik_deger(
            anahtar_dagitimi.ec.generate_private_key(anahtar_dagitimi._EGRI))
        anahtar_dagitimi._ecdh_karsi_anahtar(gecerli)
        egri_disi = gecerli[:-1] + bytes([gecerli[-1] ^ 1])
        for govde in (b"", b"\x00", gecerli[:-1], gecerli + b"\x00", b"\x04" + bytes(64), egri_disi):
            with self.subTest(boy=len(govde)):
                with self.assertRaises(ValueError):
                    anahtar_dagitimi._ecdh_karsi_anahtar(govde)


class _SahteBaglanti:
    """El sıkışmaya hazır bir ileti verir, gönderilenleri biriktirir."""

    def __init__(self, yontem, gelen):
        self.yontem = yontem
        self.gelen = gelen
        self.giden = []

    async def al(self):
        return self.gelen

    async def gonder(self, govde):
        self.giden.append(govde)


@unittest.skipIf(anahtar_dagitimi.mlkem is None, "cryptography sürümü ML-KEM desteklemiyor")
class MLKEM768(unittest.IsolatedAsyncioTestCase):
    async def test_gecersiz_boylar(self):
        for boy in (0, 1183, 1185):
            with self.subTest(acik=boy), self.assertRaises(ValueError):
                await anahtar_dagitimi._mlkem_istemci(_SahteBaglanti("ML-KEM-768", b""), bytes(boy))
        for boy in (0, 1087, 1089):
            with self.subTest(kapsul=boy), self.assertRaises(ValueError):
                await anahtar_dagitimi._mlkem_sunucu(_SahteBaglanti("ML-KEM-768", bytes(boy)))


class MLKEMDestegiYok(unittest.IsolatedAsyncioTestCase):
    async def test_istemci_guncelleme_ister(self):
        reader = asyncio.StreamReader()
        reader.feed_data(anahtar_dagitimi._BASLIK.pack(4, 1184) + bytes(1184))
        with mock.patch.object(anahtar_dagitimi, "mlkem", None):
            with self.assertRaisesRegex(ValueError, "upgrade cryptography"):
                await client_handshake(reader, None)


if __name__ == "__main__":
    unittest.main()
