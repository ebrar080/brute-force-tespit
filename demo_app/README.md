# Yerel AuthShield giriş demosu ve veri toplama

Bu Flask demo `127.0.0.1:5001` üzerinde çalışır. Uygulama ayrıca her istekte istemci IP'sinin ve Host başlığının loopback olduğunu doğrular. Giriş denemeleri yerel SQLite veritabanına zaman, IP, uygulama, kullanıcı adı, başarılı/başarısız sonucu, senaryo etiketi ve SOC iletim durumu ile kaydedilir. Parola veritabanına yazılmaz ve AuthShield API isteğine dahil edilmez.

## Başlatma

Önce AuthShield'u `python run.py` ile başlatın. SOC Integrations sayfasından demo uygulaması için API anahtarı alın. İkinci PowerShell terminalinde proje kökünde:

```powershell
$env:DEMO_USERNAME = "demo-user"
$env:DEMO_PASSWORD = "Choose-a-local-demo-password"
$env:AUTHSHIELD_API_KEY = "demo-application-api-key"
$env:AUTHSHIELD_ENDPOINT = "http://127.0.0.1:5000/api/v1/events/login"
python -m demo_app
```

Ardından `http://127.0.0.1:5001` adresini açın. Doğru ve yanlış girişler `normal` etiketli kayıt üretir. API kapalı veya anahtar eksik olsa da olay yerel veritabanına yazılır; SOC iletim durumu başarısız görünür.

## Kontrollü denemeler ve CSV

- `/tools/brute-force` sayfasında kullanıcı adı ve 1–20 arasında deneme sayısı belirleyin. Araç yalnızca demo hesabına başarısız `brute_force` etiketli olaylar üretir; hedef URL veya parola listesi kabul etmez.
- `/events` son 200 olayı gösterir. CSV bağlantısı tüm kayıtları `authshield_demo_events.csv` olarak indirir.
- Varsayılan SQLite dosyası proje kökünün `instance/demo_login_events.sqlite3` yolundadır. Başka konum için `DEMO_EVENTS_DB` ayarlanabilir.
- `DEMO_APPLICATION_NAME` yerel CSV'de gösterilecek uygulama adını belirler. SOC tarafında uygulama, kullanılan API anahtarıyla eşleştirilir.

`DEMO_USERNAME`, `DEMO_PASSWORD`, `AUTHSHIELD_API_KEY` ve istenirse `DEMO_SECRET_KEY` yalnızca ortam değişkenlerinde tutulmalıdır. Gerçek hesap bilgisi kullanmayın. Demo API gönderiminde yalnızca kullanıcı adı, IP, UTC zaman damgası, başarı sonucu ve olay kimliği yer alır. Endpoint yalnızca loopback/localhost kabul eder ve yönlendirmeler izlenmez.
