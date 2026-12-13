# memOShield Personal

**SSH kapalıyken de çalışan Linux güvenlik kontrol merkezi.** Bilgisayarındaki portları, başlangıç girdilerini, seçili dosyaları ve kullanıcı programlarını gözlemle; neyin değiştiğini kanıtlarıyla incele.

Go + SQLite arka plan servisi, sistem temasını izleyen sade bir **GTK4/libadwaita masaüstü uygulaması** ve GNOME üst panelinden hızlı erişim. Proje **v4 masaüstü ön sürümü** aşamasındadır.

**Tarayıcı paneli, WebView ve TCP dinleyicisi yoktur.** Arayüzler kullanıcıya özel Unix socket üzerinden servise bağlanır. Yerel anahtar otomatik okunur; elle giriş gerekmez.

[Kurulum](memOShield/docs/deployment.md) · [Sensör kapsamları](memOShield/docs/endpoint-monitoring.md) · [Masaüstü rehberi](memOShield/desktop/README.md) · [Güvenlik modeli](memOShield/SECURITY.md)

## Arayüz

![memOShield genel bakış (koyu tema)](memOShield/docs/images/overview.png)

<details>
<summary>Koruma sayfasını göster (açık tema)</summary>

![Süreli engeller ve güvenilir adresler](memOShield/docs/images/protection.png)

</details>

Görüntüler izole test verileriyle alınmıştır; gösterilen sensör durumları örnektir.

## Mevcut özellikler

- SSH ve internetten bağımsız kalıcı envanter ve önce/sonra değişiklik olayları.
- IPv4/IPv6 dinleme noktaları, systemd/autostart girdileri ve seçili kritik dosyalar.
- Mevcut kullanıcının programları ve süreçlerle ilişkilendirilebilen uzak bağlantılar.
- Mevcut yetkiler izin verdiğinde salt okunur nftables değişiklik gözlemi.
- Root-owned `sshd` / `sshd-session` journal kayıtlarından belirli başarılı ve başarısız SSH girişleri.
- İki dakikada en az 10 başarısız SSH parola girişinin ilişkilendirilmesi.
- İsteğe bağlı harici Suricata EVE `alert` kayıtları.
- SQLite olay geçmişi, tekrar önleme ve kalıcı sensör checkpoint'leri.
- Yerel pencerede sensör durumu, olay arama, JSON dışa aktarımı ve koruma yönetimi.
- Kalıcı güvenilir IP/CIDR listesi.
- Ayrı firewall yardımcısıyla süreli nftables INPUT kaynak IP engelleri.
- GNOME panelinde kısa durum, son üç olay ve uygulamayı açma.

## Yol haritası

| Aşama | Kapsam | Durum |
|---|---|---|
| Yerel masaüstü | GTK pencere, Unix socket, GNOME hızlı erişim | Uygulandı |
| Envanter | İlk/son gözlem, kalıcı referans ve atomik karşılaştırma | Uygulandı |
| Ağ değişiklikleri | IPv4/IPv6 dinleme noktaları ve mevcut kullanıcının uzak uçları | Uygulandı |
| Başlangıç değişiklikleri | Systemd/autostart dosyaları ve sembolik bağlantılar | Uygulandı |
| Dosya bütünlüğü | Seçili kritik dosyalarda hash, izin ve sahiplik değişiklikleri | Uygulandı |
| Süreç görünürlüğü | Kullanıcı programları ve açıklanabilir yerel sinyaller | Uygulandı |
| Firewall görünürlüğü | Mevcut yetkilerle nftables kural özeti karşılaştırması | Uygulandı; yetkiye bağlı |
| Etkin SSH ayarları | Include/Match kurallarının anlamsal çözümlemesi | Planlandı |
| Uyumluluk | Hyprland doğrulaması, ardından diğer dağıtımlar | Planlandı |

Yerel olaylar eski/yeni gözlemler ve gerekçeleriyle açıklanır. İlk envanter güvenli sistem onayı sayılmaz; okunamayan kaynaklar silinmiş olarak yorumlanmaz. **Değişiklikler** sayfasında gerçek olay geçmişi ve sayfalanabilen envanter bulunur. Sensörlerin kapsamı ve yetki sınırları: [Uç nokta izleme](memOShield/docs/endpoint-monitoring.md).

## Başlangıç

İlk hedef: CachyOS/Arch ve GNOME 51. Go 1.26+, GJS, GTK **4.10+**, libadwaita **1.6+** ve libsoup 3 gerekir. Hyprland'da yerel pencere uyumluluğu sonraki doğrulama hedefidir; GNOME panel eklentisi Hyprland'da çalışmaz.

Arch/CachyOS üzerinde masaüstü bağımlılıkları:

```sh
sudo pacman -S --needed gjs gtk4 libadwaita libsoup3
```

```sh
git clone https://github.com/MemoS778/memOShield.git
cd memOShield/memOShield
go build -o memoshield-personal .
sh desktop/install.sh
./memoshield-personal
```

Başka bir terminalde `~/.local/bin/memoshield-desktop` veya uygulamalar menüsünden memOShield. Kalıcı servis ve eklenti kurulumu: **[Masaüstü rehberi](memOShield/desktop/README.md)**.

## Çalışma modları

| Mod | Davranış |
|---|---|
| `monitor` | Varsayılan; olay toplar, engelleme yapmaz. |
| `manual` | Kullanıcı kararıyla 1–60 dakikalık engeller; helper gerekir. |
| `auto` | Manuel işlemlere ek olarak taze yerel SSH parola hataları eşik aştığında 10 dakikalık engel. |

Yerel uç nokta bulguları ve Suricata uyarıları otomatik engel üretmez. Tarihsel SSH kayıtları otomatik engel oluşturmaz. `applied` son başarılı firewall transaction'ını gösterir; sürekli bağımsız trafik doğrulaması değildir. Başarısız işlemler `unconfirmed` görünür.

## Yapılandırma

| Değişken | Varsayılan |
|---|---|
| `MEMOSHIELD_SOCKET` | `$XDG_RUNTIME_DIR/memoshield/control.sock`; fallback için masaüstü rehberi |
| `MEMOSHIELD_DATA_DIR` | `$XDG_STATE_HOME/memoshield` veya `~/.local/state/memoshield` |
| `MEMOSHIELD_MODE` | `monitor` |
| `MEMOSHIELD_ENDPOINT` | `1`; yerel sensörleri kapatmak için `0` |
| `MEMOSHIELD_ENDPOINT_INTERVAL` | `30s`; 5 saniye–1 saat |
| `MEMOSHIELD_JOURNAL` | `1`; kapatmak için `0` |
| `MEMOSHIELD_EVE_PATH` | Boş; ör. `/var/log/suricata/eve.json` |
| `MEMOSHIELD_FIREWALL_SOCKET` | `/run/memoshield/firewall.sock` |

Olaylar 30 gün / yaklaşık 100.000 kayıt sınırıyla saklanır. Görünüm ve JSON dışa aktarımı en yeni 200 kayıtla sınırlıdır; tam veritabanı yedeği değildir.

## Kaynak yapısı

```text
memOShield/
├── main.go                 Go servisinin giriş noktası
├── internal/personal/      Olay motoru, sensörler, SQLite ve yerel API
├── internal/firewallctl/   Sınırlı firewall protokolü
├── cmd/memoshield-fw/      Yetkili nftables yardımcı süreci
├── desktop/app/            GTK4/libadwaita uygulaması
├── desktop/gnome/          GNOME hızlı erişimi ve ortak yerel istemci
├── deploy/                systemd servisleri ve örnek Suricata kuralı
└── docs/                  Kurulum ve mimari
```

## Sınırlar

Antivirüs, genel DDoS koruması, WAF veya tüm Wi-Fi ağını izleyen bir ürün değildir. Varsayılan kurulum paket yakalamaz; Suricata ayrıca kurulmalıdır. IP adresi kişi kimliği veya başarılı saldırı kanıtı değildir. Aynı kullanıcı hesabını ele geçiren süreçler yerel anahtara ve verilere erişebilir.

- [Güvenlik modeli](memOShield/SECURITY.md)
- [Mimari ve geliştirme planı](memOShield/docs/personal-design.md)
- [SSH, Suricata ve firewall kurulumu](memOShield/docs/deployment.md)

## Test

```sh
cd memOShield  # depo kökünden
go test -race ./...
go vet ./...
MEMOSHIELD_UI_TEST=1 go test -count=1 -run TestNativeUnixSocketClient ./internal/personal
```

GTK testi grafik oturumu veya Xvfb gerektirir. Geçici veritabanı ve Unix socket kullanır; host firewall'u değiştirmez. CI ayrıca Go bağımlılık zafiyet taramasını çalıştırır.
