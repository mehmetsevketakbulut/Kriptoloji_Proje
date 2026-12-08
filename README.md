# Güvenli Haberleşme Projesi

## İlk görev dağılımımız

| Ekip üyesi | Sorumluluk | İlk çalışma |
| --- | --- | --- |
| Arda | Sunucu ve istemci iletişimi, PDF aktarımı ve Wireshark kayıtları | Mevcut metin ve ACK akışını iki bilgisayarda denemek, PDF parçalarının sırasını ve aktarım sonu onayını tanımlamak |
| İsmail | Anahtar paylaşımı ve performans ölçümleri | RSA-2048 ile istemci başına AES-128 anahtarı oluşturma ve paylaşma akışını geliştirmek |
| Mehmet Şevket Akbulut | Manuel AES-128, güvenli mod entegrasyonu ve teknik rapor | Manuel AES-128 blok şifrelemesini uygulamak ve sabit bir test vektörüyle kütüphane çıktısını karşılaştırmak |

## Çalışma planımız

| Aşama | Ekip çalışması | Beklenen çıktı |
| --- | --- | --- |
| İlk ekip oturumu | Üçümüz mevcut şifresiz demoyu çalıştıracağız. Sunucu ve istemci rollerini, ileti türlerini ve ACK akışını birlikte gözden geçireceğiz. | İki bilgisayarda metin ve PDF aktarımının ilk denemesi ve şifresiz trafiğin ilk kaydı |
| İlk geliştirme turu | Arda PDF parçalamayı, İsmail RSA anahtar paylaşımını, Mehmet manuel AES doğrulamasını paralel yürütecek. | PDF'nin alıcıda bayt düzeyinde doğrulanması, iki ayrı oturum anahtarı ve AES test vektörü sonucu |
| İlk bütünleştirme | RSA anahtar paylaşımını ağ akışına ekleyip şifreli metin aktarımını ve ACK'yi birlikte deneyeceğiz. Ardından şifreli PDF aktarımını sınayacağız. | Sunucunun ilk istemciden aldığı veriyi çözmesi ve diğer istemcinin anahtarıyla yeniden şifreleyip iletmesi |
| Karşılaştırma ve rapor | DH-2048, ECDH ve ML-KEM-768 aynı akışa eklenecek. Dört yöntem için onar ölçüm yapılacak ve iki bilgisayarda Wireshark kayıtları alınacak. | Anahtar üretim süresi, paylaşım süresi ve ağ baytı tablosu, iki moda ait paket kayıtları ve teknik rapor |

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
