"""İstemci ile sunucu arasında bağlantıya özgü AES-128 oturum anahtarı dağıtımı.

Desteklenen yöntemler:
  RSA-2048  Sunucu her bağlantı için yeni bir RSA-2048 anahtar çifti üretir ve açık anahtarını
            gönderir. İstemci rastgele 16 baytlık AES-128 anahtarını RSA-OAEP (SHA-256) ile
            şifreleyip yollar. Sunucu özel anahtarıyla çözer.
  DH-2048   Diffie–Hellman, RFC 3526'daki 2048 bitlik MODP grubu (grup 14, g = 2). İki taraf da
            her bağlantıda yeni bir geçici anahtar çifti üretir ve açık değerini (256 bayt)
            gönderir. Ortak sır HKDF-SHA256 ile 16 baytlık AES-128 anahtarına indirgenir.

Yöntemi sunucu seçer ve ilk iletiyle bildirir. İstemci yöntem verirse sunucununkiyle aynı
olmalıdır, vermezse sunucunun yöntemini kullanır.

El sıkışma, şifreli kayıtlardan önce aynı TCP bağlantısında bir kez yapılır. İletileri uygulamanın
metin, PDF ve ACK çerçevelerinden ayrıdır: 1 bayt yöntem kimliği + 4 bayt big-endian gövde
uzunluğu + gövde.

Not: Sunucunun kimliği doğrulanmaz (sertifika ya da imza yok). Ağdaki etkin bir saldırgan araya
girebilir. Bu proje pasif dinlemeye (Wireshark) karşı korumayı inceler.
"""
import hashlib
import os
import struct
import time

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import dh, padding, rsa
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

ANAHTAR_BOYU = 16
YONTEMLER = {"RSA-2048": 1, "DH-2048": 2}
VARSAYILAN_YONTEM = "RSA-2048"
_YONTEM_ADI = {kimlik: ad for ad, kimlik in YONTEMLER.items()}

_BASLIK = struct.Struct("!BI")
_EN_BUYUK_GOVDE = 64 * 1024
_OAEP = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)

# RFC 3526, bölüm 3: 2048 bitlik MODP grubu (grup 14). p güvenli asaldır, üreteç 2.
_DH_P = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
    "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AACAA68FFFFFFFFFFFFFFFF",
    16,
)
_DH_G = 2
_DH_BOY = 256
_DH_SAYILARI = dh.DHParameterNumbers(_DH_P, _DH_G)
_DH_PARAMETRELERI = _DH_SAYILARI.parameters()


class _Sayac:
    """El sıkışma iletilerini gönderir/alır ve ağdan geçen baytları sayar."""

    def __init__(self, reader, writer, yontem=None):
        self.reader = reader
        self.writer = writer
        self.yontem = yontem
        self.gonderilen = 0
        self.alinan = 0

    async def gonder(self, govde):
        veri = _BASLIK.pack(YONTEMLER[self.yontem], len(govde)) + govde
        self.writer.write(veri)
        await self.writer.drain()
        self.gonderilen += len(veri)

    async def al(self):
        kimlik, boy = _BASLIK.unpack(await self.reader.readexactly(_BASLIK.size))
        gelen = _YONTEM_ADI.get(kimlik, f"bilinmeyen ({kimlik})")
        if self.yontem is None:
            if kimlik not in _YONTEM_ADI:
                raise ValueError(f"Sunucu desteklenmeyen bir yöntem istedi: {gelen}.")
            self.yontem = gelen
        elif gelen != self.yontem:
            raise ValueError(f"Anahtar dağıtım yöntemi uyuşmuyor: beklenen {self.yontem}, gelen {gelen}.")
        if boy > _EN_BUYUK_GOVDE:
            raise ValueError("El sıkışma iletisi çok büyük.")
        govde = await self.reader.readexactly(boy)
        self.alinan += _BASLIK.size + boy
        return govde


def parmak_izi(anahtar):
    """Anahtarı açığa çıkarmadan karşılaştırmak için kısa özet (SHA-256'nın ilk 8 hanesi)."""
    return hashlib.sha256(anahtar).hexdigest()[:8]


def _yontemi_dogrula(yontem):
    if yontem not in YONTEMLER:
        raise ValueError(f"Bilinmeyen yöntem: {yontem}. Seçenekler: {', '.join(YONTEMLER)}.")


# --- RSA-2048 -------------------------------------------------------------------------------

async def _rsa_sunucu(sayac):
    baslangic = time.perf_counter()
    ozel = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    uretim = time.perf_counter() - baslangic
    await sayac.gonder(ozel.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo))
    anahtar = ozel.decrypt(await sayac.al(), _OAEP)
    if len(anahtar) != ANAHTAR_BOYU:
        raise ValueError("Oturum anahtarı 16 bayt olmalı.")
    return anahtar, uretim


async def _rsa_istemci(sayac, sunucu_iletisi):
    baslangic = time.perf_counter()
    acik = serialization.load_der_public_key(sunucu_iletisi)
    if not isinstance(acik, rsa.RSAPublicKey) or acik.key_size != 2048:
        raise ValueError("Sunucu RSA-2048 açık anahtarı göndermedi.")
    anahtar = os.urandom(ANAHTAR_BOYU)
    uretim = time.perf_counter() - baslangic
    await sayac.gonder(acik.encrypt(anahtar, _OAEP))
    return anahtar, uretim


# --- DH-2048 --------------------------------------------------------------------------------

def _dh_acik_deger(ozel):
    return ozel.public_key().public_numbers().y.to_bytes(_DH_BOY, "big")


def _dh_karsi_anahtar(govde):
    if len(govde) != _DH_BOY:
        raise ValueError("DH açık değeri 256 bayt olmalı.")
    y = int.from_bytes(govde, "big")
    # 1, p-1 ve aralık dışı değerler ortak sırrı tahmin edilebilir kılar.
    if not 2 <= y <= _DH_P - 2:
        raise ValueError("Geçersiz DH açık değeri.")
    return dh.DHPublicNumbers(y, _DH_SAYILARI).public_key()


def _dh_anahtar_turet(ozel, karsi, sunucu_degeri, istemci_degeri):
    ortak_sir = ozel.exchange(karsi)
    # İki açık değer de bilgiye katılır; anahtar bu bağlantının iletilerine bağlanır.
    return HKDF(algorithm=hashes.SHA256(), length=ANAHTAR_BOYU, salt=None,
                info=b"kriptoloji DH-2048 AES-128" + sunucu_degeri + istemci_degeri).derive(ortak_sir)


async def _dh_sunucu(sayac):
    baslangic = time.perf_counter()
    ozel = _DH_PARAMETRELERI.generate_private_key()
    sunucu_degeri = _dh_acik_deger(ozel)
    uretim = time.perf_counter() - baslangic
    await sayac.gonder(sunucu_degeri)
    istemci_degeri = await sayac.al()
    karsi = _dh_karsi_anahtar(istemci_degeri)
    return _dh_anahtar_turet(ozel, karsi, sunucu_degeri, istemci_degeri), uretim


async def _dh_istemci(sayac, sunucu_degeri):
    baslangic = time.perf_counter()
    karsi = _dh_karsi_anahtar(sunucu_degeri)
    ozel = _DH_PARAMETRELERI.generate_private_key()
    istemci_degeri = _dh_acik_deger(ozel)
    uretim = time.perf_counter() - baslangic
    await sayac.gonder(istemci_degeri)
    return _dh_anahtar_turet(ozel, karsi, sunucu_degeri, istemci_degeri), uretim


_SUNUCU = {"RSA-2048": _rsa_sunucu, "DH-2048": _dh_sunucu}
_ISTEMCI = {"RSA-2048": _rsa_istemci, "DH-2048": _dh_istemci}


# --- Ortak giriş noktaları ------------------------------------------------------------------

def _sonuc(olcum, sayac, taraf, uretim, baslangic):
    if olcum is not None:
        olcum.update(
            yontem=sayac.yontem,
            taraf=taraf,
            anahtar_uretim_ms=uretim * 1000,
            anahtar_paylasim_ms=(time.perf_counter() - baslangic) * 1000,
            gonderilen_bayt=sayac.gonderilen,
            alinan_bayt=sayac.alinan,
        )


async def server_handshake(reader, writer, olcum=None, yontem=VARSAYILAN_YONTEM):
    """Sunucu tarafı. Bu bağlantıya özgü 16 baytlık AES-128 anahtarını döndürür.

    yontem: "RSA-2048" (varsayılan) veya "DH-2048".
    olcum bir sözlük verilirse süre (ms) ve bayt ölçümleri içine yazılır.
    """
    _yontemi_dogrula(yontem)
    sayac = _Sayac(reader, writer, yontem)
    baslangic = time.perf_counter()
    anahtar, uretim = await _SUNUCU[yontem](sayac)
    _sonuc(olcum, sayac, "sunucu", uretim, baslangic)
    adres = writer.get_extra_info("peername")
    print(f"Oturum anahtarı kuruldu ({yontem}) {adres}: parmak izi {parmak_izi(anahtar)}", flush=True)
    return anahtar


async def client_handshake(reader, writer, olcum=None, yontem=None):
    """İstemci tarafı. Bağlantı açıldıktan hemen sonra, ilk kayıttan önce çağrılır.

    Sunucuyla paylaşılan 16 baytlık AES-128 anahtarını döndürür.
    yontem verilirse sunucunun yöntemiyle aynı olmalıdır; verilmezse sunucunun yöntemi kullanılır.
    olcum bir sözlük verilirse süre (ms) ve bayt ölçümleri içine yazılır.
    """
    if yontem is not None:
        _yontemi_dogrula(yontem)
    sayac = _Sayac(reader, writer, yontem)
    sunucu_iletisi = await sayac.al()
    baslangic = time.perf_counter()
    anahtar, uretim = await _ISTEMCI[sayac.yontem](sayac, sunucu_iletisi)
    _sonuc(olcum, sayac, "istemci", uretim, baslangic)
    print(f"Oturum anahtarı kuruldu ({sayac.yontem}): parmak izi {parmak_izi(anahtar)}", flush=True)
    return anahtar
