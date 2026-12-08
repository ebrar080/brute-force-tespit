# AuthShield AI — 3. Etap

## Giriş olayı alımı

`POST /api/v1/events/login` etkin uygulamanın Bearer anahtarını doğrular, JSON gövdesini denetler, IP ve zaman damgasını normalleştirir ve olayı ilgili uygulamaya kaydeder. `(application_id, event_id)` benzersizdir. Aynı gövdeyle tekrar gönderim `200 duplicate`, farklı gövdeyle aynı kimlik `409` yanıtı verir. Olay kaydı ve tespit aynı SQLAlchemy transaction'ında yürütülür. API anahtarları SHA-256 özetiyle saklanır; açık değer yalnızca oluşturma veya yenileme yanıtında görünür.

## Kural tabanlı tespit

Eşikler `app/detection/brute_force.py` içindeki `RULES` sözlüğünde yer alır ve `/rules` sayfasında listelenir.

| Kural | Pencere | Eşik | Kapsam |
|---|---:|---:|---|
| Aynı IP başarısız giriş yoğunluğu | 60 saniye | 10 başarısız giriş | Şirket, uygulama, IP |
| Kullanıcı adı püskürtme | 60 saniye | 10 başarısız giriş, 5 kullanıcı adı | Şirket, uygulama, IP |
| Aynı kullanıcı adına yoğun deneme | 60 saniye | 10 başarısız giriş | Şirket, uygulama, kullanıcı adı; farklı IP'ler |

Başarılı girişler başarısız giriş sayısına katılmaz. Aynı kural grubundaki açık alarm güncellenir. Olay alımı uygulama satırını önce günceller; bu SQLite yazıcılarını sıraya koyar. SQLite yazma çekişmesinde işlem geri alınabilir.

## Random Forest ve hibrit puanlama

- `app/ai/features.py` giriş olaylarından özellik çıkarır; model isteğe bağlıdır.
- `app/ai/synthetic_data.py` etiketli sentetik normal ve brute-force örnekleri üretir. Canlı `login_events` modeli eğitmek için kullanılmaz.
- `app/ai/train.py` Random Forest modelini `instance/models/brute_force_rf.joblib` konumuna kaydeder. Eksik veya uyumsuz model, kural tabanlı tespiti durdurmaz.
- `app/ai/evaluate.py` ayrı etiketli sentetik veri kümesinde accuracy, precision, recall, F1 ve confusion matrix üretir. Bu ölçüler sentetik veriyi anlatır; üretim performansı değildir.
- `/ai-model`, mevcut modeli ayrı sentetik değerlendirme kümesinde ölçer ve varsa SHAP genel özeti ile şirkete ait son olayın açıklamasını gösterir. SHAP katkıları model olasılığına aittir; 0–100 risk puanı değildir.
- CIC-IDS2017 canlı giriş modeli değildir. Dosyalar projeye eklenmez ve otomatik indirme yapılmaz. Ağ akışı alanları uygulama giriş olayı özellikleriyle doğrudan eşleşmez.
- ML sınıflandırması kural puanından ayrı tutulur. Model olasılığı, mevcut alarm puanını sınırlı ölçüde etkileyebilir; kendi başına risk puanı değildir.

Modeli yalnızca sentetik verilerle eğitip değerlendirmek için:

```bash
python -m app.ai.train
python -m app.ai.evaluate
```

## SOC araçları

- `/alerts` yalnızca oturumdaki şirketin alarmlarını listeler. Durum değişiklikleri şirket yöneticisi oturumu ve CSRF koruması gerektirir.
- `/reports` seçili en çok 90 günlük dönem için şirket kapsamlı olay özeti ve en çok 50.000 satırlık CSV sunar.
- `/ip-management` şirket kapsamlı izleme ve engel listesi kayıtları tutar. Bu kayıtlar ağ trafiğini veya güvenlik duvarını değiştirmez.
- `/rules` tespit eşiklerini, `/ai-model` isteğe bağlı model durumunu gösterir.
- `/settings` şirket yöneticisinin hesap bilgilerini ve uygulama durumlarını gösterir.
- Ana sayfadaki gerçek olaylar UTC saat diliminde gruplanıp Türkiye saatine göre etiketlenir. Grafikler harici grafik CDN'sine bağlı değildir.

## Veritabanı yükseltmesi

v4 veritabanları, risk puanı ve IP yönetimi sütunlarını eklemek için önce şu geçişi çalıştırmalıdır:

```bash
python migrate_v5.py
```

Migration zaman damgalı SQLite yedeği alır, alarm puanı alanlarını ve şirket kapsamlı `managed_ips` tablosunu ekler, yabancı anahtar ve bütünlük kontrollerini yapar. Yeni veritabanları açılışta güncel şemayla oluşturulur.

## Yerel demo

`demo_app`, yalnızca loopback arabirimine bağlanır ve AuthShield'a sahte kimlik bilgileriyle gerçek HTTP giriş olayları gönderir. Anahtar `AUTHSHIELD_API_KEY` ortam değişkeninde tutulur. Ayrıntılar için [demo kılavuzuna](../demo_app/README.md) bakın.
