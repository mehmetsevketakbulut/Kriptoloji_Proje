"""İstemci ile sunucu arasında bağlantıya özgü AES-128 oturum anahtarı dağıtımı.

Şu an desteklenen yöntem: RSA-2048 (RSA-OAEP, SHA-256).

Akış (her TCP bağlantısında, şifreli kayıtlar başlamadan önce bir kez):
  1. Sunucu bu bağlantı için yeni bir RSA-2048 anahtar çifti üretir ve açık anahtarını gönderir.
  2. İstemci rastgele 16 baytlık AES-128 anahtarı üretir, sunucunun açık anahtarıyla
     RSA-OAEP ile şifreleyip gönderir.
  3. Sunucu özel anahtarıyla çözer. İki taraf da aynı 16 baytlık anahtarı döndürür.

El sıkışma iletileri uygulamanın metin, PDF ve ACK çerçevelerinden ayrıdır:
  1 bayt yöntem kimliği + 4 bayt big-endian gövde uzunluğu + gövde.

Not: Sunucunun açık anahtarı doğrulanmaz (sertifika yok). Ağdaki etkin bir saldırgan
araya girebilir. Bu proje pasif dinlemeye (Wireshark) karşı korumayı inceler.
"""
import hashlib
import os
import struct
import time

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

ANAHTAR_BOYU = 16
YONTEM_RSA = 1
YONTEM_ADLARI = {YONTEM_RSA: "RSA-2048"}

_BASLIK = struct.Struct("!BI")
_EN_BUYUK_GOVDE = 64 * 1024
_OAEP = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)


class _Sayac:
    """El sıkışma sırasında ağdan geçen baytları sayar."""

    def __init__(self, reader, writer):
        self.reader = reader
        self.writer = writer
        self.gonderilen = 0
        self.alinan = 0

    async def gonder(self, yontem, govde):
        veri = _BASLIK.pack(yontem, len(govde)) + govde
        self.writer.write(veri)
        await self.writer.drain()
        self.gonderilen += len(veri)

    async def al(self, beklenen_yontem):
        yontem, boy = _BASLIK.unpack(await self.reader.readexactly(_BASLIK.size))
        if yontem != beklenen_yontem:
            raise ValueError(
                f"Anahtar dağıtım yöntemi uyuşmuyor: beklenen "
                f"{YONTEM_ADLARI.get(beklenen_yontem, beklenen_yontem)}, "
                f"gelen {YONTEM_ADLARI.get(yontem, yontem)}."
            )
        if boy > _EN_BUYUK_GOVDE:
            raise ValueError("El sıkışma iletisi çok büyük.")
        govde = await self.reader.readexactly(boy)
        self.alinan += _BASLIK.size + boy
        return govde


def parmak_izi(anahtar):
    """Anahtarı açığa çıkarmadan karşılaştırmak için kısa özet (SHA-256'nın ilk 8 hanesi)."""
    return hashlib.sha256(anahtar).hexdigest()[:8]


def _olcumu_yaz(olcum, taraf, uretim_s, toplam_s, sayac):
    if olcum is None:
        return
    olcum.update(
        yontem=YONTEM_ADLARI[YONTEM_RSA],
        taraf=taraf,
        anahtar_uretim_ms=uretim_s * 1000,
        anahtar_paylasim_ms=toplam_s * 1000,
        gonderilen_bayt=sayac.gonderilen,
        alinan_bayt=sayac.alinan,
    )


async def server_handshake(reader, writer, olcum=None):
    """Sunucu tarafı. Bu bağlantıya özgü 16 baytlık AES-128 anahtarını döndürür.

    olcum bir sözlük verilirse süre (ms) ve bayt ölçümleri içine yazılır.
    """
    sayac = _Sayac(reader, writer)
    baslangic = time.perf_counter()
    ozel = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    uretim = time.perf_counter() - baslangic
    acik = ozel.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    await sayac.gonder(YONTEM_RSA, acik)
    sifreli = await sayac.al(YONTEM_RSA)
    anahtar = ozel.decrypt(sifreli, _OAEP)
    if len(anahtar) != ANAHTAR_BOYU:
        raise ValueError("Oturum anahtarı 16 bayt olmalı.")
    _olcumu_yaz(olcum, "sunucu", uretim, time.perf_counter() - baslangic, sayac)
    adres = writer.get_extra_info("peername")
    print(f"Oturum anahtarı kuruldu (RSA-2048) {adres}: parmak izi {parmak_izi(anahtar)}", flush=True)
    return anahtar


async def client_handshake(reader, writer, olcum=None):
    """İstemci tarafı. Bağlantı açıldıktan hemen sonra çağrılır.

    Sunucuyla paylaşılan 16 baytlık AES-128 anahtarını döndürür.
    olcum bir sözlük verilirse süre (ms) ve bayt ölçümleri içine yazılır.
    """
    sayac = _Sayac(reader, writer)
    acik_der = await sayac.al(YONTEM_RSA)
    baslangic = time.perf_counter()
    acik = serialization.load_der_public_key(acik_der)
    if not isinstance(acik, rsa.RSAPublicKey) or acik.key_size != 2048:
        raise ValueError("Sunucu RSA-2048 açık anahtarı göndermedi.")
    anahtar = os.urandom(ANAHTAR_BOYU)
    uretim = time.perf_counter() - baslangic
    await sayac.gonder(YONTEM_RSA, acik.encrypt(anahtar, _OAEP))
    _olcumu_yaz(olcum, "istemci", uretim, time.perf_counter() - baslangic, sayac)
    print(f"Oturum anahtarı kuruldu (RSA-2048): parmak izi {parmak_izi(anahtar)}", flush=True)
    return anahtar
