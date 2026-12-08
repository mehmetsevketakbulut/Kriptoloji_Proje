# Güvenli Haberleşme Projesi

## Projenin amacı

Bu projede iki istemcinin bir sunucu üzerinden metin ve PDF dosyası paylaşabildiği bir haberleşme sistemi geliştiriyoruz. Uygulamayı Python 3.11 ile yazıyoruz ve bağlantılar için TCP kullanıyoruz. Açık ve şifreli aktarım arasındaki farkı Wireshark kayıtları üzerinden incelemeyi amaçlıyoruz.

## Sistem mimarisi ve mevcut durum

İki istemci de aynı sunucuya bağlanır. Sunucu, aldığı metni terminalde gösterir veya PDF dosyasını kaydeder ve içeriği diğer istemciye iletir. Alıcı, metni gösterdikten veya dosyayı kaydettikten sonra sunucu üzerinden göndericiye bir alındı onayı (ACK) yollar.

İlk sürümde şifresiz metin ve PDF aktarımı çalışmaktadır. Yerel denemede PDF'nin sunucuya ve alıcıya özgün dosyayla aynı bayt dizisiyle ulaştığı ve göndericinin ACK aldığı doğrulanmıştır. Bu sürüm her bağlantı çiftinde tek bir aktarım yapar ve PDF boyutunu 32 MiB ile sınırlar.

## Güvenli mod ve ölçüm planı

Güvenli modda her istemci ile sunucu arasında ayrı bir AES-128 oturum anahtarı kullanılacaktır. Sunucu gelen veriyi gönderen istemcinin oturum anahtarıyla çözecek ve alıcıya kendi oturum anahtarıyla yeniden şifreleyerek iletecektir.

RSA-2048, Diffie–Hellman (2048 bit), ECDH ve ML-KEM-768 yöntemleri anahtar paylaşımı için karşılaştırılacaktır. Her yöntem için on denemede anahtar üretim süresi, anahtar paylaşım süresi ve paylaşım sırasında ağda taşınan bayt miktarı ölçülecektir. Manuel AES-128 uygulamasının çıktısı aynı girdi için kütüphane çıktısıyla karşılaştırılacaktır. Şifresiz ve şifreli aktarım kayıtları sunucu ve istemci tarafında Wireshark ile alınacaktır.

## Görev dağılımı

| Ekip üyesi | Sorumluluk |
| --- | --- |
| Arda | TCP üzerinden sunucu ve istemci iletişimi, PDF parçalama ve birleştirme, iki bilgisayarlı deneme ve Wireshark kayıtları |
| İsmail | Dört anahtar paylaşımı yönteminin uygulanması, süre ve ağ trafiği ölçümleri |
| Mehmet Şevket Akbulut | Manuel AES-128, kütüphane çıktısıyla doğrulama, güvenli mod entegrasyonu ve teknik raporun derlenmesi |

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
