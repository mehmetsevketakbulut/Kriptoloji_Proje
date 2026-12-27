# Güvenli Haberleşme Projesi

## İlk görev dağılımımız

| Ekip üyesi | Sorumluluk | İlk çalışma |
| --- | --- | --- |
| Arda | İstemci uygulaması. Metin ve PDF gönderme, gelen metni gösterme, PDF'yi kaydetme ve teslim onayı (ACK) gönderme | İki istemciyi çalıştırıp gönderici ve alıcı rollerini denemek. PDF'yi parçalara ayırıp alıcıda birleştirmek |
| Mehmet Şevket Akbulut | Sunucu uygulaması. İki bağlantıyı yönetme, gelen metni gösterme veya PDF'yi kaydetme, veriyi ve ACK'yi doğru istemciye iletme | İki istemciyle şifresiz aktarımı doğrulamak. Güvenli mod için her bağlantının oturum anahtarını ayrı tutmak |
| İsmail | Anahtar dağıtımı. RSA-2048, DH-2048, ECDH ve ML-KEM-768 yöntemlerinin istemci ve sunucu tarafını geliştirme ve ölçme | RSA-2048 ile başlamak. Her bağlantıda istemci ile sunucunun aynı AES-128 anahtarını elde ettiğini ve iki bağlantının farklı anahtarlar kullandığını doğrulamak |

## Çalışma planımız

1. **Şifresiz aktarım.** İlk buluşmada Mehmet bir bilgisayarda sunucuyu, Arda diğerinde iki istemciyi çalıştıracak. Bir metin ve bir PDF göndereceğiz. Gönderilen dosyayla sunucuya ve alıcıya kaydedilen kopyaları karşılaştırıp ACK'nin göndericiye ulaştığını kontrol edeceğiz. Bu deneme için iki bilgisayarda Wireshark kaydı alacağız.
2. **RSA ile ilk güvenli bağlantı.** İsmail'in geliştirdiği anahtar dağıtımını Arda istemciye, Mehmet sunucuya bağlayacak. Önce tek bir metni aktaracağız. Sunucu mesajı gönderenin anahtarıyla çözecek, alıcının anahtarıyla şifreleyip iletecek. Ardından aynı akışı PDF parçalarıyla deneyeceğiz.
3. **Manuel AES ve diğer yöntemler.** Mehmet manuel AES-128 uygulamasını geliştirecek. Arda ile aynı anahtar ve girdi için kütüphane çıktısıyla karşılaştıracaklar. İsmail diğer üç anahtar dağıtım yöntemini ekleyecek. Arda istemcinin başlangıcında yöntem seçimini sunacak, Mehmet sunucuyu seçilen yöntemle çalıştıracak.
4. **Ölçümler ve rapor.** İsmail her yöntem için on ölçümün ortalamasını tek tabloda toplayacak. Arda istemci tarafındaki, Mehmet sunucu tarafındaki güvenli mod trafiğini kaydedecek. Üçümüz sonuçları şifresiz denemeyle karşılaştırıp rapora kendi bölümümüzü ekleyeceğiz.

Her ekip üyesi geliştirdiği bölümü kendi dalında ve kendi hesabıyla kaydedecek. Ağ ile şifreleme kodunun birleştiği değişiklikleri ekipçe inceleyip iki istemcili demo üzerinden doğrulayacağız.

## Projenin amacı

Bu projede iki istemcinin bir sunucu üzerinden metin ve PDF dosyası paylaşabildiği bir haberleşme sistemi geliştiriyoruz. Uygulamayı Python 3.11 ile yazıyoruz ve bağlantılar için TCP kullanıyoruz. Açık ve şifreli aktarım arasındaki farkı Wireshark kayıtları üzerinden incelemeyi amaçlıyoruz.

## Sistem mimarisi ve mevcut durum

İki istemci de aynı sunucuya bağlanır. Sunucu, aldığı metni terminalde gösterir veya PDF dosyasını kaydeder ve içeriği diğer istemciye iletir. Alıcı, metni gösterdikten veya dosyayı kaydettikten sonra sunucu üzerinden göndericiye bir alındı onayı (ACK) yollar.

Şifresiz aktarım ve AES-128-GCM ile şifreli aktarım desteklenir. Sunucu iki istemci bağlanınca her biriyle ayrı bir oturum anahtarı kurar. Göndericiden aldığı veriyi doğrulayıp çözer, ardından alıcının anahtarıyla yeniden şifreler. Her bağlantı çifti bir metin veya en fazla 32 MiB büyüklüğünde bir PDF aktarır.

## Kurulum ve çalıştırma

Uygulama Python 3.11 ile geliştirilmiştir. Güvenli mod ve testler için her iki bilgisayarda da `python -m pip install cryptography` komutu kullanılır.

### Tek bilgisayarda deneme

Her satır ayrı bir terminalde çalıştırılır. Sunucu yeni aktarımlar için açık kalır. Güvenli modda varsayılan yöntem RSA-2048'dir.

```powershell
python proje.py server --secure
python proje.py receive --secure
python proje.py send --secure --text "Merhaba"
```

PDF aktarımı için alıcı tekrar başlatılır. Çıktı adı henüz var olmayan bir dosyayı göstermelidir.

```powershell
python proje.py receive --secure --output alinan.pdf
python proje.py send --secure --pdf ornek.pdf
```

Şifresiz denemede sunucu ve iki istemci de `--secure` olmadan başlatılır.

### İki bilgisayarda DH-2048 ile deneme

Sunucu bilgisayarında ilk komut, istemci bilgisayarında diğer iki komut ayrı terminallerde çalıştırılır. Örnekteki `192.168.1.20` yerine sunucunun yerel IPv4 adresi kullanılır. Varsayılan TCP portu 8765'tir.

```powershell
python proje.py server --host 0.0.0.0 --secure --yontem DH-2048
python proje.py receive --host 192.168.1.20 --secure
python proje.py send --host 192.168.1.20 --secure --text "Merhaba"
```

Wireshark'ta her iki bilgisayarın etkin ağ arayüzünde bağlantı kurulmadan önce kayıt başlatılır. `tcp.port == 8765` görüntüleme filtresi uygulama trafiğini gösterir. Şifresiz ve güvenli denemelerde aynı metin kullanılır, kayıtlar ayrı saklanır.

## Anahtar dağıtımı

Anahtar dağıtımı `anahtar_dagitimi.py` içindedir. El sıkışma, şifreli kayıtlardan önce aynı TCP bağlantısında bir kez yapılır. İletileri uygulamanın metin, PDF ve ACK çerçevelerinden ayrıdır: bir bayt yöntem kimliği, dört bayt big-endian uzunluk ve gövde.

| Yöntem | Nasıl çalışır |
| --- | --- |
| `RSA-2048` (varsayılan) | Sunucu her bağlantıda yeni bir RSA-2048 anahtar çifti üretir ve açık anahtarını gönderir. İstemci rastgele 16 baytlık AES-128 anahtarını RSA-OAEP (SHA-256) ile şifreleyip yollar. |
| `DH-2048` | RFC 3526'daki 2048 bitlik MODP grubu (grup 14, g = 2). İki taraf da her bağlantıda yeni bir geçici anahtar çifti üretir ve 256 baytlık açık değerini gönderir. Ortak sır HKDF-SHA256 ile 16 baytlık AES-128 anahtarına indirgenir. |
| `ECDH` | NIST P-256 eğrisi üzerinde Diffie–Hellman. Akış DH-2048 ile aynıdır, açık değer 65 baytlık eğri noktasıdır. |
| `ML-KEM-768` | Kuantum sonrası anahtar kapsülleme (Kyber, FIPS 203). Sunucu her bağlantıda yeni bir anahtar çifti üretip 1184 baytlık açık anahtarını gönderir. İstemci bir ortak sır kapsülleyip 1088 baytlık şifreli metni yollar. Ortak sır HKDF-SHA256 ile 16 baytlık AES-128 anahtarına indirgenir. |

ML-KEM-768 için iki tarafta da `cryptography` 48 veya üstü gerekir: `python -m pip install --upgrade cryptography`. Daha eski sürümlerde yöntem listede görünmez, diğer üçü çalışır.

Sunucu yöntemi ilk iletide bildirir. İstemci bu yöntemi otomatik kullanır. İstemcide de `--yontem` belirtilirse yalnızca bu yöntem kabul edilir. `server_handshake` ve `client_handshake` aynı TCP bağlantısı üzerinden çalışır.

İki işlev de 16 baytlık anahtar döndürür ve terminale yöntemi ve anahtarın SHA-256 parmak izinin ilk sekiz hanesini yazar. Aynı bağlantının iki ucunda parmak izi aynı, iki farklı bağlantıda farklı olmalıdır. İsteğe bağlı `olcum={}` sözlüğü verilirse yöntem, anahtar üretim süresi, anahtar paylaşım süresi (ms) ve gönderilen/alınan bayt sayısı bu sözlüğe yazılır.

Sunucunun kimliği doğrulanmaz (sertifika ya da imza yok). Yöntemler pasif dinlemeye karşı korur, araya giren etkin saldırgana karşı korumaz.

## Veri aktarımı

İstemci PDF'yi 64 KiB parçalarla gönderir. Sunucu ve alıcı başlangıç (`B`), veri (`D`) ve bitiş (`E`) iletilerini işler. Alıcı dosyayı kaydettikten sonra ACK gönderir. Sunucu yarım kalan parçalı aktarımların geçici dosyalarını siler.

Arda'nın istemcisi ve sunucu aynı kayıt biçimini kullanır. Başlık, bir bayt ileti türü ve dört bayt big-endian gövde uzunluğudur. Güvenli modda gövde AES-128-GCM şifreli verisi ve 16 baytlık doğrulama etiketidir. Tür baytı ek doğrulanan veridir. Her bağlantı ve yön için sayaç sıfırdan başlar ve her kayıtta bir artar. 12 baytlık nonce, istemciden gönderimde ASCII `CLNT`, sunucudan gönderimde `SRVR` ve ardından sekiz baytlık big-endian sayaçtan oluşur. ACK dahil tüm kayıtlar aynı kurala uyar. Her yeni oturumda yeni anahtar kullanılır.

## Yerel doğrulama

```powershell
python -m unittest discover -v
```

Manuel AES testi, 16 baytlık tek blok üzerinde IV ve padding kullanmadan bilinen AES-128 test vektörünü ve kütüphanenin ECB blok çıktısını karşılaştırır. Ağ aktarımı ise GCM kullanır. Sunucu testi iki ayrı oturum anahtarıyla metin, parçalı PDF, ters yönde ACK ve geçersiz doğrulama etiketi durumunu sınar. Test anahtarları her çalıştırmada yeniden üretilir. Bu test için iki bağlantı aynı bilgisayarda açılır.

## Yerel performans ölçümü

Windows üzerinde Python 3.11 ve cryptography 51.0.1 ile doğrulanan kurulum ve ölçüm komutları aşağıdadır.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install cryptography==51.0.1
.\.venv\Scripts\python.exe -m unittest discover -v
.\.venv\Scripts\python.exe performans.py
```

Her turda dört yöntem sırayla yeni bir yerel TCP bağlantısında çalışır. On turun ham değerleri zaman damgalı bir CSV dosyasına yazılır. Üretim süresi sunucunun anahtar çiftini oluşturma süresidir. El sıkışması sunucunun anahtar üretimine başlamasından oturum anahtarını elde etmesine kadar sürer ve üretim süresini içerir. TCP bağlantı kurulumu ölçümün dışındadır. Bayt toplamı iki yöndeki uygulama verisini, beşer baytlık ileti başlıklarıyla birlikte kapsar. TCP/IP ve bağlantı katmanı başlıkları hariçtir.
