# AuthShield AI – 2. Etap

## Çalışan kapsam

- Flask uygulama fabrikası ve kimlik doğrulama ile panel için ayrı Blueprint’ler.
- Şirket ve ilk yönetici hesabının tek işlemde oluşturulması, hashlenmiş parola, Flask-Login oturumu ve CSRF korumalı POST çıkışı.
- Şirket yöneticisi rolüyle korunan panel ve JSON sorguları. Olay sorguları ve uygulama işlemleri oturumdaki şirkete göre sınırlandırılır.
- Uygulama oluşturma, ilk olay öncesi bağlantı bekleme durumu, anahtar oluşturma, yenileme ve iptal. Düz anahtar yalnızca oluşturma ve yenileme POST yanıtında gösterilir. SQLite’ta SHA-256 özeti saklanır.
- Uygulama anahtarıyla olay alımı, 16 KiB gövde sınırı, zaman doğrulaması ve isteğe bağlı `event_id` ile yinelenen olayların denetimi.
- Kaynak IP ve kimlik bazlı giriş denemesi sınırı. Uygulama bazlı olay API sınırı. Süreli sayaçlar SQLite’ta, en çok 10.000 etkin kayıtla tutulur.
- Mevcut SOC görünümünde güncellenen grafikler, son olaylar, sayaçlar ve filtrelenebilir olay listesi. Saatlik veriler UTC’de gruplanıp Türkiye saatiyle etiketlenir.
- Veritabanı göstergesi panel sorgusunun sonucunu yansıtır. Olay alımı göstergesi şirketin etkin uygulamalarından en az birine olay ulaşıp ulaşmadığını gösterir.

## Şema geçişi ve testler

`migrate_v3.py`, önceki 2. etap SQLite şemasının doğrulanmış yedeğini alır. Mevcut olaylara boş bırakılabilen `event_id` alanı ve uygulama başına benzersizlik kısıtı eklenir. Önceden kaydedilmiş olaylar eski kimlikleriyle görünmeye devam eder. Uygulama bağlantılarında SQLite yabancı anahtar kontrolleri etkindir.

`python -m pytest -q` komutu aktif testleri çalıştırır. Bunlar kayıt, oturum açma, dosya tabanlı kalıcılık, şema geçişi, şirket izolasyonu, yönetici yetkisi, CSRF, anahtar yaşam döngüsü, hız ve gövde sınırları ile yinelenen olayları kapsar.

## Sonraki etap

Yapay zekâ modeli, brute force analiz motoru, risk puanlama, alarm üretimi ve otomatik IP engelleme üçüncü etap kapsamındadır. İlgili menüler yer tutucu ekranlara açılır. Giriş sınırı, AuthShield panelinin oturum açma uç noktasını korur.
