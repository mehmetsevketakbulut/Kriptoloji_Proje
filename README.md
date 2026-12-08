# Güvenli Haberleşme Projesi

Python 3.11 ve TCP ile bir sunucu üzerinden iki istemci arasında metin ve PDF aktarımı. İlk sürüm güvensiz modu, sunucuda kayıt ve alıcı ACK akışını çalıştırıyor.

## İlk demoyu çalıştırma

Üç terminali proje klasöründe açın. Yerel denemede aşağıdaki komutları sırayla çalıştırın.

```powershell
python proje.py server
python proje.py receive
python proje.py send --text "Merhaba Arda ve İsmail"
```

PDF için sunucu çalışırken alıcıyı yeniden başlatın.

```powershell
python proje.py receive --output alinan.pdf
python proje.py send --pdf "ornek.pdf"
```

İki bilgisayarda sunucuyu `python proje.py server --host 0.0.0.0` ile başlatın. Diğer bilgisayarda iki istemci komutuna `--host SUNUCU_LAN_IP` ekleyin. Güvensiz mod demosunda örnek metin ve örnek PDF kullanın. Sunucu her PDF için ayrı bir dosya oluşturur. Alıcının çıktı adı mevcut bir dosyayla çakışırsa yeni bir ad kullanın.

İlk prototip her oturumda bir metin veya PDF gönderir ve 32 MiB sınırı uygular. Çerçeve, bir bayt tür (`T`, `P` veya `A`), dört bayt big-endian gövde uzunluğu ve gövdeden oluşur. Alıcı metni gösterdikten veya PDF'yi kaydettikten sonra `A` gönderir.

## Görev dağılımı

| Üye | İlk iş | Teslim sorumluluğu |
| --- | --- | --- |
| Arda | PDF aktarımını parçalara böl, alıcıda birleştir ve son parça sonrası ACK gönder | Sunucu ve istemci oturumları, iki bilgisayarda çalıştırma, Wireshark kayıtları |
| İsmail | RSA-2048 ve ardından DH-2048, ECDH ve ML-KEM-768 için ortak el sıkışma arayüzünü geliştir | Dört anahtar yöntemi, yöntem başına 10 ölçüm ve karşılaştırma tablosu |
| Mehmet Şevket Akbulut | Manuel AES-128 blok şifrelemesini bilinen test vektörü ve kütüphane çıktısıyla doğrula | Güvenli mod entegrasyonu, AES karşılaştırması ve raporun birleştirilmesi |

İlk dal adları `arda/ag`, `ismail/anahtar-degisimi` ve `mehmet/aes`. Her üye kendi değişikliklerini kendi hesabıyla commit eder. Ağ ve kripto birleştirme noktasında her istemci bağlantısının ayrı AES-128 anahtarı olacak. Sunucu gelen gövdeyi çözecek ve diğer istemcinin anahtarıyla yeniden şifreleyecek. İlk ortak demo hedefi RSA ile güvenli metin aktarımı ve ACK.

## Ödev teslimi

- Grup formu için Arda ve İsmail'in tam adları ile üç öğrenci numarasını ekip içinde doğrulayın. Formda depo bağlantısı da yer alacak.
- Dört yöntemin her biri için 10 tekrar yapın. Anahtar üretimi ve el sıkışma sürelerini milisaniye olarak, el sıkışma ağ trafiğini bayt olarak kaydedip ortalamaları tek tabloda verin. Bayt hesabına dahil edilen katmanı ve yeniden iletim yaklaşımını raporda belirtin.
- Sunucu ve istemci bilgisayarında Wireshark kaydı alın. Her çalışma modu için en az bir `.pcapng` teslim edin.
- 6–10 sayfalık rapor sırası PDF yönergesindeki gibi olacak. Kapak, giriş, sistem mimarisi, güvenli mod akışı, anahtar dağıtım yöntemleri, manuel AES, Wireshark analizi, karşılaşılan sorunlar ve çözümler, sonuç, görev dağılımı, ekler. Manuel AES karşılaştırmasında padding, mod ve IV etkilerini açıklayın.
- Kod, README, rapor, paket kayıtları ve sunum hazırlığı ekipçe gözden geçirilecek. Sunum ve soru-cevap final haftasından iki hafta önce.
