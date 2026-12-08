# AuthShield AI giriş olayı entegrasyonu

Şirket uygulamanız kendi giriş işlemini tamamladıktan sonra sonucu kendi backend sunucusundan AuthShield AI’a gönderir. Entegrasyonlar ekranında şirketinize ait uygulamayı oluşturun ve gösterilen anahtarı sunucunuzun gizli yapılandırmasına kaydedin. Her uygulama için ayrı anahtar kullanın.

## HTTP isteği

```http
POST /api/v1/events/login
Authorization: Bearer <UYGULAMA_API_ANAHTARI>
Content-Type: application/json
```

Yerel AuthShield sunucusu için tam adres `http://127.0.0.1:5000/api/v1/events/login`. Şirket uygulaması farklı bir sunucudaysa, o sunucudan erişilebilen **AuthShield HTTPS adresini** kullanın. `127.0.0.1` her zaman çağrıyı yapan makineyi gösterir.

```json
{
  "username": "musteri-kullanici",
  "ip_address": "192.0.2.10",
  "timestamp": "2026-11-26T12:00:00Z",
  "success": true,
  "event_id": "09fe46f7-25d9-4069-972e-feb71a7d78b9"
}
```

| Alan | Kural |
|---|---|
| `username` | Zorunlu. Boşlukları alındıktan sonra 1–80 karakterlik metin. |
| `ip_address` | Zorunlu. Geçerli IPv4 veya IPv6 adresi. Şirket sunucusu, adresi kendi güvenilir bağlantı bilgilerine göre belirler. |
| `timestamp` | Zorunlu. Tarih ve saniye içeren ISO 8601 metni. Tercih edilen biçim `YYYY-MM-DDTHH:MM:SSZ`. UTC ofseti desteklenir. Saat dilimi belirtilmemiş eski istemci değerleri UTC kabul edilir. İzin verilen ileri saat farkı en çok beş dakikadır. |
| `success` | Zorunlu. JSON boolean. Başarılı giriş için `true`, başarısız giriş için `false`. |
| `event_id` | İsteğe bağlı. Her yeni giriş denemesi için ayrı bir kimlik, örneğin UUID. 1–128 ASCII karakter, ilk karakter harf veya rakam, kalan karakterler harf, rakam, `.`, `_`, `:` veya `-` olabilir. Aynı isteği yeniden gönderirken aynı kimliği ve olay alanlarını kullanın. |

İstek gövdesi en çok 16 KiB olabilir. Diğer JSON alanları reddedilir. Parola, parola özeti, oturum belirteci veya API anahtarını olay gövdesine koymayın. Anahtarı yalnızca `Authorization` başlığında taşıyın. Anahtar yenileme eskisini geçersiz kılar. İptal edilen uygulamadan olay alımı durur.

## Cloudflare Tunnel ve Vercel

AuthShield sunucusunda `AUTHSHIELD_PUBLIC_API_URL` değerine tünelin HTTPS adresini girin. Değere `/api/v1/events/login` eklenmemişse panel bu yolu ekler. AuthShield’ı yeniden başlattıktan sonra Entegrasyonlar ekranındaki endpoint’i kopyalayın.

Vercel projesinde **Settings → Environment Variables** altında ilgili Preview veya Production ortamına `AUTHSHIELD_API_KEY` ve `AUTHSHIELD_ENDPOINT` ekleyin. Anahtarı sunucu tarafında tutun ve değişiklikten sonra yeniden dağıtın. Aşağıdaki örnek tam adres yerine `AUTHSHIELD_BASE_URL` da kabul eder. [Vercel ortam değişkenleri](https://vercel.com/docs/environment-variables/managing-environment-variables)

Şirket sitesi giriş olayını gönderdikten sonra karttaki **Bağlantıyı Kontrol Et** düğmesini kullanın. Kart, kaydedilen olayları sayar ve AuthShield’ın son olayı aldığı zamanı Türkiye saatiyle gösterir. Son olayın üzerinden 24 saat geçtiğinde durum **Uzun süredir veri alınmadı** olur.

## Python örneği

`python -m pip install requests` ile istemci paketini kurun. Sunucu ortamına `AUTHSHIELD_API_KEY` ve tam `AUTHSHIELD_ENDPOINT` adresini verin. İsterseniz tam adres yerine `AUTHSHIELD_BASE_URL` kullanın. Bu örnekteki gönderme fonksiyonu bir iş kuyruğu çalışanından çağrılabilir.

```python
import logging
import os
from datetime import datetime, timezone
from uuid import uuid4

import requests

logger = logging.getLogger(__name__)
endpoint = os.getenv("AUTHSHIELD_ENDPOINT")
if not endpoint:
    endpoint = os.environ["AUTHSHIELD_BASE_URL"].rstrip("/") + "/api/v1/events/login"


def make_event(username, ip_address, success):
    return {
        "username": username,
        "ip_address": ip_address,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "success": success,
        "event_id": str(uuid4()),
    }


def send_event(payload):
    try:
        response = requests.post(
            endpoint,
            headers={"Authorization": "Bearer " + os.environ["AUTHSHIELD_API_KEY"]},
            json=payload,
            timeout=(2, 4),
            allow_redirects=False,
        )
    except (requests.ConnectionError, requests.Timeout):
        return "retry", None
    except requests.RequestException:
        logger.error("AuthShield istek yapılandırması hatalı")
        return "failed", None

    if response.status_code in (200, 201):
        return "delivered", None
    if response.status_code == 429 or 500 <= response.status_code < 600:
        return "retry", response.headers.get("Retry-After")

    logger.warning("AuthShield olayı reddetti. HTTP %s", response.status_code)
    return "failed", None


payload = make_event("musteri-kullanici", "192.0.2.10", False)
result, retry_after = send_event(payload)
```

`retry` sonucunda aynı gövdeyi kuyrukta tutun. Sunucu `Retry-After` verirse belirtilen saniye kadar bekleyin. Ağ veya sunucu sorunlarında gecikmeyi artırarak sınırlı sayıda yeniden deneyin. Entegrasyon hatasının şirket uygulamasının giriş sonucunu etkilememesi için gönderimi giriş işleminden ayrı yürütün.

## Yanıtlar

## Önerilen engel listesi

AuthShield engellemeyi kendisi uygulamaz, öneri sunar. Şirket sitesi uygulama API anahtarıyla `GET /api/v1/blocklist` çağırarak etkin IP kayıtlarını ve son bir saatte kritik alarm üreten kaynak IP'leri alabilir. Listeyi kendi güvenlik politikanıza göre doğrulayıp uygulayın.

```python
import os
import requests

response = requests.get(
    os.environ["AUTHSHIELD_BASE_URL"].rstrip("/") + "/api/v1/blocklist",
    headers={"Authorization": "Bearer " + os.environ["AUTHSHIELD_API_KEY"]},
    timeout=(2, 4),
)
response.raise_for_status()
for item in response.json()["items"]:
    print(item["ip_address"], item["reason"], item["timestamp"])
```

Bu API yalnızca öneri döndürür; engelleme şirket sitesinin sorumluluğundadır.

| HTTP | Anlamı |
|---|---|
| `201` | Olay kaydedildi. Gövde `{"id": 123, "status": "recorded"}`. |
| `200` | Aynı uygulamada aynı `event_id` ve olay alanları zaten kayıtlı. Gövde ilk kaydın `id` değerini ve `"status": "duplicate"` döndürür. |
| `400` | JSON, alanlar veya zaman damgası geçersiz. Gövdeyi düzeltin. |
| `401` | Anahtar eksik, geçersiz veya iptal edilmiş. Anahtar yapılandırmasını kontrol edin. |
| `409` | Aynı uygulama ve `event_id` ile farklı olay alanları gönderilmiş. Gönderen taraftaki kimlik eşlemesini inceleyin. |
| `413` | Gövde 16 KiB sınırını aşıyor. |
| `429` | İstek sınırı aşılmış. `Retry-After` başlığını kullanın. |
| `5xx` | Sunucu hatası. Aynı `event_id` ile sınırlı yeniden deneme yapın. |

`event_id` göndermeyen eski istemciler dört alanı kullanmaya devam edebilir. Kimlik olmadan başarıyla kabul edilen her istek ayrı bir kayıt oluşturur.
