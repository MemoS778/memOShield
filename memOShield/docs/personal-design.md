# Mimari ve geliştirme planı

## Çalışan yapı

```text
Root-owned SSH journal ─┐
                       ├─ doğrulama → tekrar önleme → SQLite
Suricata EVE alerts ────┤
Yerel envanter/farklar ─┘                               │
                                                       ↓
                                            özel Unix socket API
                                               ↙             ↘
                                  GTK4/libadwaita pencere   GNOME hızlı erişim

Taze SSH eşiği / kullanıcı kararı
               ↓
       kalıcı engel talebi
               ↓
    ayrı yetkili firewall yardımcısı
               ↓
    nftables INPUT setleri + kernel timeout
```

Go servisi, GTK uygulaması ve GNOME eklentisi normal kullanıcıyla çalışır. Yalnızca ayrı firewall yardımcısı yetkilidir. Web paneli, WebView veya TCP dinleyicisi yoktur. JSON protokolü Unix socket üzerinden taşınır; oturum, Host, Origin ve gövde doğrulaması yerel API'de yapılır.

GTK uygulaması ayrıntılı arayüzdür. GNOME eklentisi kısa durum, son üç olay ve uygulama başlatmayı sunar. Pencereyi veya eklentiyi kapatmak servisi durdurmaz. Kullanıcı servisi oturumla çalışır; oturum dışı çalışma ayrıca yapılandırılmalıdır.

## Uygulandı: Bilgisayarımda ne değişti?

Kalıcı envanter; dinleme noktaları, systemd/autostart girdileri, seçili kritik dosyalar, bu kullanıcıya ait programlar/uzak bağlantılar ve erişilebilen nftables kuralları için referans tutar. Farklar ve yeni referans tek SQLite transaction'ında kaydedilir. Yerel bulgular, SSH otomatik engelleme yoluna girmez.

Arayüzde ayrı değişiklik geçmişi ve sayfalanan envanter bulunur. Salt okunur `GET /api/inventory` ve `GET /api/changes` aynı yerel kimlik doğrulamasını kullanır. [Sensör kaynakları, yapılandırma, API ve sınırlar](endpoint-monitoring.md).

SSH Include/Match kurallarının etkin anlamını çözümleme hâlâ sonraki aşamadır; mevcut dosya sensörü içerik özeti değişimini gösterir.

### Kabul ilkeleri

- İlk görülen durum güvenli kabul edilmez; başlangıç referansıdır.
- İlk taramadaki nesneler yeni oluşmuş gibi bildirilmez.
- Okuma/yetki hatası, nesnelerin kaldırılması olarak yorumlanmaz.
- Yeniden başlatma aynı değişikliği tekrar tekrar üretmez.
- Gözlem zamanı ile değişikliğin kesin gerçekleşme zamanı ayrılır.
- Yeni servis veya port tek başına saldırı olarak etiketlenmez.
- Bir olayı okumak, onu beklenen değişiklik olarak onaylamak değildir.
- İlk aşamada değişiklik sensörleri otomatik sistem müdahalesi başlatmaz.

## Sonraki uyumluluk aşamaları

İlk ortam CachyOS/Arch + GNOME 51. GTK pencere GNOME Shell'e bağımlı değildir; Hyprland uyumluluğu ayrıca test edilecek. Diğer dağıtımlar bu doğrulamadan sonra ele alınacak. Hyprland üzerinde GNOME eklentisi kullanılmaz.

## Mevcut teknik sınırlar

- SSH dışı günlük adaptörleri ve uygulama bazlı dış bağlantı engelleme yoktur. Dosya bütünlüğü seçili okunabilir yollarla, süreçler mevcut kullanıcıyla, ağ soketleri mevcut ağ namespace’iyle sınırlıdır. Periyodik tarama kısa ömürlü davranışları kaçırabilir.
- Suricata'nın paket yakalaması ve kural yönetimi harici kurulumun sorumluluğudur. EVE dosyasını okumak gerçek sensör canlılığını kanıtlamaz.
- Journal vacuum sonrası geçersiz cursor otomatik sıfırlanmaz; sensör hata verir.
- Değiştirilemez audit izi ve çok kullanıcılı yetkilendirme yoktur.
- `applied` son başarılı nft transaction'ıdır; bağımsız sürekli ruleset/trafik doğrulaması değildir.

## Doğrulama

Go testleri gerçek SQLite, SSH kaynak doğrulaması, zaman pencereleri, tekrar önleme, EVE partial-write/rotation ve firewall hata durumlarını kapsar. Yerel istemci testi gerçek Unix socket ve GJS/libsoup kullanır. İsteğe bağlı GTK smoke testi dört sayfayı açar. HTTP protokol birim testleri yalnızca test sunucusunda auth/Origin/Host/SSE davranışını sınar; üretim servisi TCP açmaz.

Kurulum: [deployment.md](deployment.md). Güven sınırları: [SECURITY.md](../SECURITY.md).
