"""İstemci ile sunucu arasında bağlantıya özgü AES-128 oturum anahtarı dağıtımı.

Desteklenen yöntemler:
  RSA-2048  Sunucu her bağlantı için yeni bir RSA-2048 anahtar çifti üretir ve açık anahtarını
            gönderir. İstemci rastgele 16 baytlık AES-128 anahtarını RSA-OAEP (SHA-256) ile
            şifreleyip yollar. Sunucu özel anahtarıyla çözer.
  DH-2048   Diffie–Hellman, RFC 3526'daki 2048 bitlik MODP grubu (grup 14, g = 2). İki taraf da
            her bağlantıda yeni bir geçici anahtar çifti üretir ve açık değerini (256 bayt)
            gönderir. Ortak sır HKDF-SHA256 ile 16 baytlık AES-128 anahtarına indirgenir.
  ECDH      Eliptik eğri Diffie–Hellman, NIST P-256 eğrisi. Akış DH-2048 ile aynıdır, açık değer
            65 baytlık sıkıştırılmamış eğri noktasıdır.
  ML-KEM-768  Kuantum sonrası anahtar kapsülleme (Kyber, FIPS 203). Sunucu her bağlantıda yeni bir
            anahtar çifti üretip 1184 baytlık açık anahtarını gönderir. İstemci bununla bir ortak
            sır kapsüller ve 1088 baytlık şifreli metni yollar. Sunucu özel anahtarıyla aynı sırrı
            elde eder. Sır yine HKDF-SHA256 ile AES-128 anahtarına indirgenir. Kurulu
            cryptography sürümü ML-KEM desteklemiyorsa yöntem listede yer almaz.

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

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import dh, ec, padding, rsa
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

try:
    from cryptography.hazmat.primitives.asymmetric import mlkem

    mlkem.MLKEM768PrivateKey.generate()  # Bazı sürümlerde modül var ama algoritma yok.
except (ImportError, UnsupportedAlgorithm):  # Diğer yöntemler çalışmaya devam eder.
    mlkem = None

ANAHTAR_BOYU = 16
_MLKEM_KIMLIK = 4
YONTEMLER = {"RSA-2048": 1, "DH-2048": 2, "ECDH": 3}
if mlkem is not None:
    YONTEMLER["ML-KEM-768"] = _MLKEM_KIMLIK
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
            if kimlik == _MLKEM_KIMLIK and mlkem is None:
                raise ValueError("Sunucu ML-KEM-768 istedi, kurulu cryptography sürümü desteklemiyor. "
                                 "python -m pip install --upgrade cryptography")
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


def _anahtar_turet(yontem, ortak_sir, sunucu_iletisi, istemci_iletisi):
    # İki ileti de bilgiye katılır; anahtar bu bağlantının iletilerine bağlanır.
    return HKDF(algorithm=hashes.SHA256(), length=ANAHTAR_BOYU, salt=None,
                info=f"kriptoloji {yontem} AES-128".encode() + sunucu_iletisi + istemci_iletisi
                ).derive(ortak_sir)


async def _dh_sunucu(sayac):
    baslangic = time.perf_counter()
    ozel = _DH_PARAMETRELERI.generate_private_key()
    sunucu_degeri = _dh_acik_deger(ozel)
    uretim = time.perf_counter() - baslangic
    await sayac.gonder(sunucu_degeri)
    istemci_degeri = await sayac.al()
    karsi = _dh_karsi_anahtar(istemci_degeri)
    return _anahtar_turet("DH-2048", ozel.exchange(karsi), sunucu_degeri, istemci_degeri), uretim


async def _dh_istemci(sayac, sunucu_degeri):
    baslangic = time.perf_counter()
    karsi = _dh_karsi_anahtar(sunucu_degeri)
    ozel = _DH_PARAMETRELERI.generate_private_key()
    istemci_degeri = _dh_acik_deger(ozel)
    uretim = time.perf_counter() - baslangic
    await sayac.gonder(istemci_degeri)
    return _anahtar_turet("DH-2048", ozel.exchange(karsi), sunucu_degeri, istemci_degeri), uretim


# --- ECDH (P-256) ---------------------------------------------------------------------------

_EGRI = ec.SECP256R1()
_NOKTA_BOYU = 65


def _ecdh_acik_deger(ozel):
    return ozel.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)


def _ecdh_karsi_anahtar(govde):
    if len(govde) != _NOKTA_BOYU:
        raise ValueError("ECDH açık değeri 65 bayt olmalı.")
    try:
        # Noktanın eğri üzerinde olduğunu kütüphane denetler.
        return ec.EllipticCurvePublicKey.from_encoded_point(_EGRI, govde)
    except ValueError as hata:
        raise ValueError("Geçersiz ECDH açık değeri.") from hata


async def _ecdh_sunucu(sayac):
    baslangic = time.perf_counter()
    ozel = ec.generate_private_key(_EGRI)
    sunucu_degeri = _ecdh_acik_deger(ozel)
    uretim = time.perf_counter() - baslangic
    await sayac.gonder(sunucu_degeri)
    istemci_degeri = await sayac.al()
    ortak_sir = ozel.exchange(ec.ECDH(), _ecdh_karsi_anahtar(istemci_degeri))
    return _anahtar_turet("ECDH", ortak_sir, sunucu_degeri, istemci_degeri), uretim


async def _ecdh_istemci(sayac, sunucu_degeri):
    baslangic = time.perf_counter()
    karsi = _ecdh_karsi_anahtar(sunucu_degeri)
    ozel = ec.generate_private_key(_EGRI)
    istemci_degeri = _ecdh_acik_deger(ozel)
    uretim = time.perf_counter() - baslangic
    await sayac.gonder(istemci_degeri)
    ortak_sir = ozel.exchange(ec.ECDH(), karsi)
    return _anahtar_turet("ECDH", ortak_sir, sunucu_degeri, istemci_degeri), uretim


# --- ML-KEM-768 (Kyber) ---------------------------------------------------------------------

_MLKEM_ACIK_BOYU = 1184
_MLKEM_KAPSUL_BOYU = 1088


async def _mlkem_sunucu(sayac):
    baslangic = time.perf_counter()
    ozel = mlkem.MLKEM768PrivateKey.generate()
    acik = ozel.public_key().public_bytes_raw()
    uretim = time.perf_counter() - baslangic
    await sayac.gonder(acik)
    kapsul = await sayac.al()
    if len(kapsul) != _MLKEM_KAPSUL_BOYU:
        raise ValueError("ML-KEM-768 şifreli metni 1088 bayt olmalı.")
    # Bozulmuş kapsül hata vermez, farklı bir sır üretir (FIPS 203); ilk AES-GCM kaydı reddedilir.
    return _anahtar_turet("ML-KEM-768", ozel.decapsulate(kapsul), acik, kapsul), uretim


async def _mlkem_istemci(sayac, sunucu_iletisi):
    baslangic = time.perf_counter()
    if len(sunucu_iletisi) != _MLKEM_ACIK_BOYU:
        raise ValueError("ML-KEM-768 açık anahtarı 1184 bayt olmalı.")
    acik = mlkem.MLKEM768PublicKey.from_public_bytes(sunucu_iletisi)
    ortak_sir, kapsul = acik.encapsulate()
    uretim = time.perf_counter() - baslangic
    await sayac.gonder(kapsul)
    return _anahtar_turet("ML-KEM-768", ortak_sir, sunucu_iletisi, kapsul), uretim


_SUNUCU = {"RSA-2048": _rsa_sunucu, "DH-2048": _dh_sunucu, "ECDH": _ecdh_sunucu,
           "ML-KEM-768": _mlkem_sunucu}
_ISTEMCI = {"RSA-2048": _rsa_istemci, "DH-2048": _dh_istemci, "ECDH": _ecdh_istemci,
            "ML-KEM-768": _mlkem_istemci}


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

    yontem: "RSA-2048" (varsayılan), "DH-2048", "ECDH" veya "ML-KEM-768".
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
