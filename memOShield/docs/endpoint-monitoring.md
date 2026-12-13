# SSH'den bağımsız uç nokta izleme

Uç nokta sensörleri varsayılan olarak açıktır. SSH, Suricata veya internet bağlantısı gerektirmez. `MEMOSHIELD_ENDPOINT=0` tüm yerel sensörleri kapatır. `MEMOSHIELD_ENDPOINT_INTERVAL=30s` tamamlanan taramadan sonraki bekleme süresidir; 5 saniye–1 saat aralığı kabul edilir. Pencerenin açık olması gerekmez.

## Neler gözlenir?

| Sensör | Kaynak ve kapsam | Sınır |
|---|---|---|
| `listeners` | `/proc/net/tcp{,6}` TCP dinleyicileri, `/proc/net/udp{,6}` bağlı olmayan UDP soketleri; adres, port, protokol ve UID | Yalnız servisin ağ namespace'i. Gürültü üreten geçici soketler sayılmaz: multicast üyelikleri (ör. mDNS), DHCP/DHCPv6 istemcileri (UDP 68/546), geçici port aralığındaki (`ip_local_port_range`) UDP istemci soketleri ve loopback'te geçici porttan dinleyen TCP soketleri. Dışa açık adreslerde geçici porttan dinleyen TCP soketleri yine bildirilir. |
| `startup` | `/etc/systemd/{system,user}`, `/usr/lib/systemd/{system,user}`, `$XDG_CONFIG_HOME/systemd/user`, `$XDG_DATA_HOME/systemd/user`, `$XDG_CONFIG_HOME/autostart`, `$XDG_CONFIG_DIRS` altındaki `autostart` dizinleri | Girdi dosyaları/drop-in ve sembolik bağlar izlenir. Servisin çalışması veya efektif systemd yapılandırması yorumlanmaz. Dizin sembolik bağları takip edilmez. |
| `files` | `/etc/passwd`, `/etc/group`, `/etc/hosts`, `/etc/sudoers`, `/etc/sudoers.d`, `/etc/pam.d`, `/etc/ssh/sshd_config`, `/etc/ssh/sshd_config.d` | Okunabilen dosyalarda SHA-256, izin, sahiplik ve bağlantı hedefi. Dosya içeriği saklanmaz. Root yetkisi gerektiren yollar (ör. `/etc/sudoers`) hata sayılmaz; sensör "Yetki sınırlı" durumunda kalır ve bu yolların önceki gözlemleri korunur. SSH Include/Match semantiği çözümlenmez. |
| `processes` | `/proc/<pid>/exe`, `stat`, `fd`; yalnız servisin UID'sine ait görülebilen süreçler | Aynı yürütülebilir yolundaki süreçler gruplanır; PID değişimi tek başına olay üretmez. `/tmp`, `/var/tmp`, `/dev/shm` ve silinmiş yürütülebilirler gerekçeli orta önem sinyalidir; malware hükmü değildir. İncelemeye kapalı (non-dumpable) kendi süreçleri sayılır ama hata kabul edilmez. |
| `connections` | Aynı UID'nin kurulu TCP ve uzak ucu olan UDP soketleri; mümkünse `/proc/<pid>/fd` ile yürütülebilir eşlemesi | Program bazında gruplanır: olay yalnız bir program ilk kez ağ kullanırken üretilir. Uzak uç sayısı ve örnek adres etikette gösterilir ama karşılaştırılmaz; CDN adres değişimleri olay üretmez. Bağlantıyı kimin başlattığı, programın güvenilirliği veya tüm internet trafiği belirlenemez. Okunamayan süreç adı açıkça belirtilir. |
| `firewall_rules` | `nft -j list ruleset` çıktısının normalize edilmiş özeti | Mevcut yetkilerle okunabiliyorsa çalışır. Normal kullanıcı servisinde "Yetki sınırlı" durumunda pasif kalır; otomatik sudo/helper yetkisi eklenmez. Legacy iptables ve başka namespace'ler izlenmez. |

XDG varsayılanları `~/.config`, `~/.local/share`, `/etc/xdg` şeklindedir. Dizinlerdeki dosyalar özyinelemeli taranır; sembolik dizinler izlenmez. Systemd'nin `/dev/null` ile maskelenmiş birimleri bağlantı olarak kaydedilir. Bir dosya en fazla 2 MiB, bir kapsam en fazla 10.000 nesne, `/proc/net` ve nft çıktısı en fazla 8 MiB olabilir. Aşımlarda kapsam uyarı verir ve önceki referans korunur. nft komutu 5 saniyeyle sınırlıdır.

Firewall karşılaştırmasında sayaç değerleri, handle/index, değişken sona erme süreleri ve `inet memoshield_personal` tablosu dışlanır. Bu yüzden memOShield'in kendi engelleme döngüsü sürekli değişiklik bildirimi üretmez. Diğer kuralların sırası korunur. Olayda ruleset özeti ve nesne sayısı bulunur; tüm kural metni tutulmaz.

## Referans ve olaylar

- Her sensör/kapsamın ilk başarılı taraması başlangıç referansıdır, olay oluşturmaz ve güvenli kabul edilmez.
- Sonraki eklenme, değişme ve artık gözlenmeme bulguları `endpoint_added`, `endpoint_changed`, `endpoint_removed` olarak kaydedilir. `endpoint_removed` yalnız `startup`, `files` ve `firewall_rules` için üretilir. Zaman, gözlem zamanıdır; değişikliğin kesin gerçekleşme zamanı değildir.
- Referans ve ilgili olaylar aynı SQLite transaction'ında yazılır. Yeniden başlatma aynı farkı tekrar bildirmez; A → B → A → B geçişleri ayrı olaylardır.
- Değişken sensörler (`listeners`, `processes`, `connections`) kaybolan nesneleri olay üretmeden saklar. Nesne saklama süresi içinde tekrar görünürse olay oluşmaz; süre dolunca sessizce düşer (açık portlar 7 gün, programlar ve ağ kullanan programlar 30 gün). Böylece Steam gibi açılıp kapanan uygulamalar sürekli ekle/kaldır olayı üretmez.
- Dosya/dizin veya ağ tablosu tam okunamazsa ilgili kapsam güncellenmez. Okunamayan yolların eski nesneleri kaldırılmaz; onların `last_seen` değeri yenilenmez.
- Değişiklik bulunmayan taramalar yalnız kapsamın gözlem zamanını günceller; nesne başına `last_seen` en fazla 10 dakikada bir yazılır. Bu, her 30 saniyede tüm referansın yeniden yazılmasını önler.
- `first_seen`, mevcut kesintisiz gözlem döneminin başlangıcıdır. Tam taramada kaldırılmış bir nesne tekrar görünürse yeni dönem başlar. Önceki dönemler olay geçmişinde kalır.
- Her nesnenin son gözlem zamanı ayrı gösterilir. Kapalı veya hatalı sensörlerin eski envanteri hâlâ saklanır; güncel sistemin garantisi değildir.
- Yerel sensörler hiçbir modda otomatik IP engelleme, süreç sonlandırma, dosya geri alma veya servis kapatma yapmaz. SSH otomatik engellemesinin mevcut şartları değişmez.

Periyodik taramalar kısa ömürlü süreç/bağlantıları ve iki tarama arasında geri alınan değişiklikleri kaçırabilir. Dosya ve `/proc` okumaları atomik bir sistem görüntüsü değildir. Root veya aynı kullanıcı hesabının ele geçirilmesine karşı değiştirilemez kayıt sunulmaz. Paket güncellemeleri, normal program başlatmaları ve meşru yönetim değişiklikleri de olay oluşturabilir.

## Arayüz ve API

**Değişiklikler** sayfası ayrı yerel olay geçmişi ile **Envanter** sekmesini içerir. Envanter sensöre göre süzülebilir ve 200 nesnelik sayfalarla gezilebilir. Olay ayrıntıları eski/yeni özetleri ve gözlem zamanlarını gösterir. İlk taramada olay olmaması, görünürlük veya güvenlik garantisi değildir; sensör durumlarını kontrol edin.

Mevcut kimlik doğrulamalı Unix socket API'sine salt okunur uçlar eklenmiştir:

- `GET /api/changes`: en yeni 200 yerel değişiklik, `events` dizisi; SSH yoğunluğu bu listenin kapsamını değiştirmez.
- `GET /api/inventory?sensor=files&offset=0`: tüm kapsamların `scopes` özeti, seçilen sensörün en fazla 200 `items` kaydı ve `truncated` göstergesi. Sensör boş bırakılırsa tümü listelenir. Offset 0–1.000.000 aralığındadır. Canlı taramalarda sayfalar arası içerik değişebilir.
- Mevcut olay nesnesine isteğe bağlı `change` eklenmiştir: `scope`, `action`, `before`, `after`. Eski istemciler ve SSH olaylarıyla uyumludur. Yerel olaylarda `source_ip` boştur; arayüz IP engelleme düğmesi sunmaz.

Envanter `personal_inventory` tablosunda tutulur; eski veritabanları açılışta tablo oluşturularak uyarlanır. Mevcut olay saklama sınırı 30 gün / yaklaşık 100.000 kayıttır. Envanter son referansı tutar; tüm dosya sürümlerinin yedeği değildir.
