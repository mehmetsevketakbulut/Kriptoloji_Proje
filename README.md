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

## Sunucu uygulaması ve entegrasyon

Sunucu kodu `sunucu.py`, ortak TCP çerçevesi `protokol.py`, kütüphanesiz AES-128 blok işlemleri `manuel_aes.py` içindedir. Şifresiz istemcinin tek iletilik PDF aktarımı desteklenir. Sunucu ayrıca PDF başlangıcı (`B`), veri parçası (`D`) ve bitiş (`E`) iletilerini kabul eder. Başlangıç ve bitiş gövdeleri boştur. Sunucu, parçaları geçici dosyaya yazar ve bitişte PDF olarak kaydeder. Yarım kalan parçalı aktarım silinir.

Güvenli sunucu `python proje.py server --secure` ile başlatılır. Bu mod için İsmail'in `anahtar_dagitimi.py` modülündeki `async server_handshake(reader, writer)` işlevi her bağlantıya yeni bir 16 baytlık anahtar döndürmelidir. Sunucu iki istemci bağlandığında iki el sıkışmasını başlatır. İstemci, aynı modülden `async client_handshake(reader, writer)` çağırır ve her bağlantı için 16 baytlık yeni bir anahtar bekler. Bu işlev adı geçicidir. Anahtar dağıtım modülü gelene kadar güvenli mod yalnızca test anahtarlarıyla sınanmıştır.

İki ayrı terminalde önce alıcıyı, sonra göndericiyi başlatın. İki bilgisayarda çalışırken sunucuya `--host 0.0.0.0`, her iki istemciye de `--host SUNUCU_LAN_IP` ekleyin.

```bash
python3 proje.py receive --secure
python3 proje.py send --secure --text "Merhaba"
```

PDF için alıcıyı yeniden başlatın ve yeni bir çıktı adı seçin. İstemci iki modda da PDF’yi 64 KiB parçalarla gönderir. Alıcı bitiş iletisini alıp dosyayı kaydettikten sonra ACK gönderir.

```bash
python3 proje.py receive --secure --output alinan.pdf
python3 proje.py send --secure --pdf ornek.pdf
```

Arda'nın istemcisi ve sunucu aynı kayıt biçimini kullanır. Başlık, bir bayt ileti türü ve dört bayt big-endian gövde uzunluğudur. Güvenli modda gövde AES-128-GCM şifreli verisi ve 16 baytlık doğrulama etiketidir. Tür baytı ek doğrulanan veridir. Her bağlantı ve yön için sayaç sıfırdan başlar ve her kayıtta bir artar. 12 baytlık nonce, istemciden gönderimde ASCII `CLNT`, sunucudan gönderimde `SRVR` ve ardından sekiz baytlık big-endian sayaçtan oluşur. ACK dahil tüm kayıtlar aynı kurala uyar. Her yeni oturumda yeni anahtar kullanılır.

### Yerel doğrulama

```powershell
python -m pip install cryptography
python -m unittest -v test_sunucu
```

Manuel AES testi, 16 baytlık tek blok üzerinde IV ve padding kullanmadan bilinen AES-128 test vektörünü ve kütüphanenin ECB blok çıktısını karşılaştırır. Ağ aktarımı ise GCM kullanır. Sunucu testi iki ayrı oturum anahtarıyla metin, parçalı PDF, ters yönde ACK ve geçersiz doğrulama etiketi durumunu sınar. Test anahtarları her çalıştırmada yeniden üretilir. Bu test için iki bağlantı aynı bilgisayarda açılır.
