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

İlk sürümde şifresiz metin ve PDF aktarımı çalışmaktadır. Yerel denemede PDF'nin sunucuya ve alıcıya özgün dosyayla aynı bayt dizisiyle ulaştığı ve göndericinin ACK aldığı doğrulanmıştır. Bu sürüm her bağlantı çiftinde tek bir aktarım yapar ve PDF boyutunu 32 MiB ile sınırlar.

## Güvenli mod ve ölçüm planı

Güvenli modda her istemci ile sunucu arasında ayrı bir AES-128 oturum anahtarı kullanılacaktır. Sunucu gelen veriyi gönderen istemcinin oturum anahtarıyla çözecek ve alıcıya kendi oturum anahtarıyla yeniden şifreleyerek iletecektir.

RSA-2048, Diffie–Hellman (2048 bit), ECDH ve ML-KEM-768 yöntemleri anahtar paylaşımı için karşılaştırılacaktır. Her yöntem için on denemede anahtar üretim süresi, anahtar paylaşım süresi ve paylaşım sırasında ağda taşınan bayt miktarı ölçülecektir. Manuel AES-128 uygulamasının çıktısı aynı girdi için kütüphane çıktısıyla karşılaştırılacaktır. Şifresiz ve şifreli aktarım kayıtları sunucu ve istemci tarafında Wireshark ile alınacaktır.

## Çalıştırma

Python 3.11 yeterlidir. Yerel metin denemesinde aşağıdaki komutlar ayrı terminallerde sırasıyla çalıştırılır.

```powershell
python proje.py server
python proje.py receive
python proje.py send --text "Deneme mesajı"
```

PDF aktarımında sunucu çalışırken alıcı yeniden başlatılır. Gönderici komutunda örnek PDF'nin yolu kullanılır.

```powershell
python proje.py receive --output alinan.pdf
python proje.py send --pdf "ornek.pdf"
```

İki bilgisayarlı kurulumda sunucu ilk bilgisayarda `python proje.py server --host 0.0.0.0` komutuyla başlatılır. İkinci bilgisayarda alıcı ve gönderici komutlarının her birine `--host SUNUCU_LAN_IP` eklenir.

## Anahtar dağıtımı

Anahtar dağıtımı `anahtar_dagitimi.py` içindedir. El sıkışma, şifreli kayıtlardan önce aynı TCP bağlantısında bir kez yapılır. İletileri uygulamanın metin, PDF ve ACK çerçevelerinden ayrıdır: bir bayt yöntem kimliği, dört bayt big-endian uzunluk ve gövde.

| Yöntem | Nasıl çalışır |
| --- | --- |
| `RSA-2048` (varsayılan) | Sunucu her bağlantıda yeni bir RSA-2048 anahtar çifti üretir ve açık anahtarını gönderir. İstemci rastgele 16 baytlık AES-128 anahtarını RSA-OAEP (SHA-256) ile şifreleyip yollar. |
| `DH-2048` | RFC 3526'daki 2048 bitlik MODP grubu (grup 14, g = 2). İki taraf da her bağlantıda yeni bir geçici anahtar çifti üretir ve 256 baytlık açık değerini gönderir. Ortak sır HKDF-SHA256 ile 16 baytlık AES-128 anahtarına indirgenir. |

Yöntemi sunucu seçer ve ilk iletiyle bildirir.

- Sunucu: `key = await server_handshake(reader, writer, yontem="DH-2048")`. `yontem` verilmezse RSA-2048 kullanılır.
- İstemci: `key = await client_handshake(reader, writer)`. Bağlantı açılır açılmaz, ilk kayıttan önce çağrılır. `yontem` verilmezse sunucunun yöntemi kullanılır. Verilirse sunucununkiyle aynı olmalıdır, değilse `ValueError` oluşur.
- Seçenekler: `anahtar_dagitimi.YONTEMLER`.

İki işlev de 16 baytlık anahtar döndürür ve terminale yöntemi ve anahtarın SHA-256 parmak izinin ilk sekiz hanesini yazar. Aynı bağlantının iki ucunda parmak izi aynı, iki farklı bağlantıda farklı olmalıdır. İsteğe bağlı `olcum={}` sözlüğü verilirse yöntem, anahtar üretim süresi, anahtar paylaşım süresi (ms) ve gönderilen/alınan bayt sayısı bu sözlüğe yazılır.

Sunucunun kimliği doğrulanmaz (sertifika ya da imza yok). Yöntemler pasif dinlemeye karşı korur, araya giren etkin saldırgana karşı korumaz.

```powershell
python -m unittest -v test_anahtar_dagitimi
```
