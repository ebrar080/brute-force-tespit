# AuthShield AI

AuthShield AI, şirketlerin web uygulamalarındaki başarılı ve başarısız giriş olaylarını toplayan Flask tabanlı bir SOC izleme panelidir. Kimlik doğrulama, panel ve olay alımı Flask Blueprint’leriyle düzenlenir. Veriler varsayılan olarak `instance/authshield.db` içinde saklanır.

## Kurulum

Python 3.10 veya üzeri ve SQLite 3.35 veya üzeri gerekir. Python ortamında `Europe/Istanbul` IANA saat dilimi verisi bulunmalıdır.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
cp -n .env.example .env
python -c 'import secrets; print(secrets.token_urlsafe(48))'
```

Üretilen değeri `.env` içinde `SECRET_KEY` olarak kaydedin. Uygulama en az 32 karakterlik anahtar ister. Aynı kurulumun tüm süreçlerinde aynı anahtarı kullanın. `.env` dosyasını veya anahtarları Git’e eklemeyin.

## Veritabanı ve çalıştırma

Yeni veritabanında tablolar ilk açılışta oluşturulur. Mevcut 2. etap veritabanı için, uygulama süreçleri durdurulduktan sonra şu komutu çalıştırın.

```bash
python migrate_v3.py
```

Varsayılan yol `instance/authshield.db`. Başka bir SQLite dosyası kullanıyorsanız yolunu komuta argüman olarak verin. Geçiş, SQLite yedekleme API’siyle aynı dizine zaman damgalı bir kopya alır ve doğrular. Şema güncellemesi bir işlem içinde uygulanır ve kullanıcılar, şirketler, uygulamalar ve olaylar korunur. Önceki prototip şeması için önce kendi yedekleme prosedürüyle `migrate_v2.py` gerekir.

Yerel geliştirme için `python run.py` çalıştırın ve `http://127.0.0.1:5000` adresini açın. Üretimde `APP_ENV=production` ve `FLASK_DEBUG=0` ayarlayın, `run:app` nesnesini bir üretim WSGI sunucusunda HTTPS arkasında çalıştırın. Üretim modu güvenli oturum çerezini etkinleştirir. Ters vekil varsa istemci IP’sinin güvenilir biçimde WSGI sunucusuna ulaşmasını sağlayın. Uygulama doğrudan `X-Forwarded-For` kullanmaz. Vekil, WSGI ve izleme araçlarında istek gövdelerini, yanıt gövdelerini ve `Authorization` başlıklarını kaydetmeyin.

## Kullanım

1. `/register` üzerinden şirketi ve ilk şirket yöneticisini kaydedin.
2. `/login` üzerinden kullanıcı adı veya e-posta ile giriş yapın.
3. Entegrasyonlar ekranında uygulamayı ekleyin. Anahtarı işlem yanıtından alıp şirket uygulamasının sunucu tarafında saklayın.
4. Şirket uygulamasından olay gönderilince Genel Bakış ve Canlı Olaylar ekranlarını kontrol edin.

Giriş sınırı dakikada kaynak IP ve oturum açma kimliği başına 10 denemedir. Geçerli API anahtarıyla olay alımı dakikada uygulama başına 60 istek ile sınırlıdır. İki sınır da sabit zaman penceresi kullanır ve aynı SQLite dosyasına bağlı süreçlerce paylaşılır. Ayrı SQLite dosyaları arasında sayaç paylaşımı yoktur.

Entegrasyon sözleşmesi ve Python örneği [Entegrasyon Kılavuzu](docs/INTEGRATION.md) içinde yer alır.

## Harici entegrasyon adresi

AuthShield ortamında `AUTHSHIELD_PUBLIC_API_URL` ile Entegrasyonlar sayfasında gösterilen adresi belirleyin. Varsayılan değer `http://127.0.0.1:5000`. Cloudflare Tunnel ile test ederken değişkeni tünelin HTTPS adresine ayarlayın ve AuthShield’ı yeniden başlatın. Entegrasyon kartındaki tam endpoint’i Vercel uygulamasının backend ortamına girin.

## 3. etap: brute-force ve SOC

Mevcut proje; 60 saniyede en az 10 başarısız giriş için IP yoğunluğu, user-spraying ve aynı kullanıcı adının farklı IP'lerden hedeflenmesi kurallarını, isteğe bağlı Random Forest analizini ve hibrit alarm puanlamasını içerir. SOC sayfaları `/alerts`, `/reports`, `/ip-management`, `/rules`, `/ai-model` ve `/settings` adreslerindedir. IP yönetimi gerçek firewall engellemesi uygulamaz. Ayrıntılar ve v4 veritabanından güvenli v5 geçişi için [Stage 3 kılavuzunu](docs/PHASE_3.md) okuyun.

Var olan v4 veritabanı için uygulamayı durdurup bir kez `python migrate_v5.py` çalıştırın. Migration değişiklikten önce yedek oluşturur; yeni veritabanında migration gerekmez. Modeli `python -m app.ai.train` ile eğitip `python -m app.ai.evaluate` ile sentetik test verisi üzerinde değerlendirin.

## Testler

```bash
python -m pytest -q
```

Aktif testler bellek içi ve geçici dosya tabanlı SQLite kullanır. Testler mevcut `instance/authshield.db` dosyasına dokunmaz.

## 4. etap

Etap 4; kademeli ve yavaş brute-force kurallarını, şirket başına eşik ayarlarını, çevrimdışı örnek IP listesini, imzalı webhook/e-posta bildirim kanallarını ve öneri amaçlı blocklist API'sini ekler. Kurulumdaki mevcut v5 veritabanını uygulamayı durdurduktan sonra `python migrate_v6.py` ile yükseltin. Ayrıntılar ve sınırlılıklar [Etap 4 kılavuzunda](docs/PHASE_4.md) yer alır.

Model değerlendirmeleri yalnızca sentetik veridir: gerçek veriyle doğrulanmadı. Ingestion benchmark sonuçları yerel ölçümdür, üretim garantisi değildir.
