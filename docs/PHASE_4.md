# AuthShield AI — 4. Etap

## Tespit kuralları

Mevcut üç kural korunur. Yeni aynı IP kuralları, varsayılan değerler ve önem düzeyleri:

| Kural | Pencere | Eşik | Önem |
|---|---:|---:|---|
| Erken başarısız giriş uyarısı | 60 sn | 5 | En fazla orta |
| Temel başarısız giriş alarmı | 60 sn | 10 | Yüksek/puanlamaya göre |
| Yoğun otomatik saldırı | 60 sn | 25 | Kritik |
| Yavaş saldırı | 15 dk | 25 | Orta |
| Yavaş saldırı | 60 dk | 40 | Orta |
| Başarısız denemeden sonra başarılı giriş | 10 dk | 10 | Kritik |

5 = insan davranışının üstü, düşük ciddiyet; 10 = temel alarm; 25 = insan eliyle imkânsız, otomatik saldırı. Şirket yöneticileri `/rules` sayfasından kural eşiklerini değiştirebilir. Güvenilir IP kayıtları önem seviyesini bir basamak düşürür; tespiti devre dışı bırakmaz.

Olay alma sırası içinde kural ve model tespiti çalışır. Bildirimler olay transaction'ı commit edildikten sonra kuyrukta işlenir. Webhook imzası `X-AuthShield-Signature` başlığında HMAC-SHA256 biçimindedir. E-posta için `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASSWORD` ve `SMTP_FROM` ayarlanmalıdır. Webhook hedefleri HTTPS olmalı ve özel/yerel IP'lere çözümlenmemelidir.

Bildirim kanalları `/settings` sayfasından eklenip kapatılabilir veya silinebilir; test bildirimi de aynı ekrandan gönderilir. Webhook imza anahtarı oluşturulurken bir defa gösterilir ve uygulamanın `SECRET_KEY` değeriyle şifrelenmiş olarak saklanır. Gönderim en çok üç kez denenir; kısa hata türü ve HTTP durumu kayıt edilir. Aynı alarm/kanal için dakikada en fazla bir kayıt oluşturulur.

`GET /api/v1/blocklist` uygulama Bearer anahtarıyla şirketin etkin engel listesi kayıtlarını ve son saatteki kritik alarm IP'lerini öneri olarak döndürür. AuthShield engellemeyi kendisi uygulamaz, öneri sunar.

## Yapay zekâ değerlendirmesi

Eğitim ve değerlendirme sentetik örnekler kullanır; canlı `login_events` eğitimde kullanılmaz. Accuracy, precision, recall, F1, başarısız giriş eşiği 10 baseline'ı ve 5 katlı doğrulama çıktısında kaynak etiketi bulunur. `--scenario hard`, zor sentetik örnekleri değerlendirir. Bütün metrikler için: **veri kaynağı: sentetik, gerçek veriyle doğrulanmadı**.

`scripts/threshold_analysis.py` eşik 3, 5, 8, 10, 15, 20 ve 25 için sentetik yanlış alarm, kaçırma ve gecikme ölçülerini üretir. `scripts/benchmark_ingestion.py` geçici SQLite ile yerel olay/saniye ve p95 gecikmeyi ölçer. Sonuçlar yerel ölçümdür, üretim garantisi değildir.

## Veritabanı geçişi

Mevcut v5 veritabanını yedekli ve eklemeli olarak yükseltmek için:

```bash
python migrate_v6.py
```

Yeni veritabanlarında şema `create_all` ile oluşturulur. Migration işlem içinde çalışır; zaman damgalı SQLite yedeği alır ve yabancı anahtar ile bütünlük kontrollerini yapar.

## Bilinen sınırlılıklar

- Model gerçek veriyle doğrulanmadı; sentetik metrikler gerçek başarıyı göstermez.
- Tespit olay alımıyla aynı süreçte senkron çalışır.
- Veritabanı SQLite'tır; yüksek hacimde PostgreSQL gerekir.
- IP engelleme AuthShield tarafından uygulanmaz.
- Kötü IP listesi örnek niteliğindedir; gerçek tehdit istihbaratı değildir.
- Parola sıfırlama, iki faktörlü doğrulama ve çoklu rol bu projenin kapsamı dışındadır.
- Ülke veya ASN bilgisi kullanılmaz.
