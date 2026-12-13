# memOShield masaüstü

Standart GTK4/libadwaita bileşenleriyle yazılmış yerel uygulama; sistemin açık/koyu tema tercihini izler. WebView, tarayıcı paneli veya TCP dinleyicisi yoktur. GNOME eklentisi yalnızca kısa durum, son üç olay ve uygulamayı açma işlevi sunar. Pencereyi kapatmak arka plan servisini durdurmaz.

## Gereksinimler

İlk doğrulama hedefi CachyOS/Arch + GNOME 51: Go 1.26+, GJS, GTK 4.10+, libadwaita 1.6+, libsoup 3. Native pencere GNOME Shell'e bağımlı değildir; Hyprland üzerinde ayrı doğrulama henüz yapılmadı. Diğer dağıtımlar sonraki aşamadır.

## Kurulum

`memOShield/go.mod` dosyasının bulunduğu dizinde:

```sh
go build -o memoshield-personal .
sh desktop/install.sh
```

Mevcut kullanıcı servisinin ExecStart yolu yeni binary'yi göstermelidir. Servis çalışırken binary'yi üzerine yazmak yerine yeni bir dosyaya derleyip atomik olarak değiştirin. Ardından:

```sh
systemctl --user restart memoshield-personal.service
~/.local/bin/memoshield-desktop
```

Uygulamalar menüsünden de **memOShield** açılabilir. Tek uygulama kimliği aynı kullanıcı oturumunda ikinci pencere yerine mevcut pencereye odaklanır.

Varsayılan socket `$XDG_RUNTIME_DIR/memoshield/control.sock`. Runtime dizini yoksa `~/.local/state/memoshield/memoshield/control.sock` kullanılır (`XDG_STATE_HOME` desteklenir). Servis ve uygulama için `MEMOSHIELD_SOCKET` aynı mutlak yolu göstermelidir. Anahtar standart state dizinindeki `memoshield/access-token` dosyasından otomatik okunur. Özel `MEMOSHIELD_DATA_DIR` kullanıyorsanız masaüstü uygulamasını da aynı ortam değişkeniyle başlatın; GNOME eklentisinde anahtar dosyasının tam yolunu seçin.

## GNOME hızlı erişim

```sh
mkdir -p build
gnome-extensions pack desktop/gnome --extra-source=client.js --out-dir=build --force
gnome-extensions install --force build/memoshield@MemoS778.shell-extension.zip
gnome-extensions enable memoshield@MemoS778
```

Gerekirse oturumu kapatıp açın. Eklenti ayarlarında özel socket ve anahtar yolu seçilebilir. Yeni ayarlar eklenti yeniden etkinleştirildiğinde uygulanır.

## Görünüm ve kullanım

Arayüz GNOME tasarım kılavuzunu izler: başlıkta sayfa seçici, gruplanmış listeler, bağlantı koptuğunda üstte bir uyarı şeridi ve işlem sonuçları için kısa bildirimler. Özel stil yalnızca durum etiketleridir; durum her zaman metinle de yazılır. 640 pikselden dar pencerelerde sayfa seçici alta iner. `F5` veya `Ctrl+R` yeniler.

Olay satırları kanıtları ve IP işlemlerini görmek için açılabilir. Periyodik yenileme arama metnini, adres girdisini, aynı olayın açık ayrıntısını ve sayfa gezinmesini korur. Bağlantı kesildiğinde son alınan veriler güncel olmadığı belirtilerek ekranda tutulur. Arama ve dışa aktarım en yeni 200 olayla sınırlıdır.

## Mevcut ekranlar

- Genel bakış: tek satırlık durum özeti, son olaylar, sensör durumları ve servis bilgisi (mod, socket yolu).
- Değişiklikler: en yeni 200 yerel değişiklik (önce/sonra değerleriyle) ve sensöre göre süzülebilen, 200 nesnelik sayfalı envanter.
- Olaylar: en yeni 200 olayda arama, JSON dışa aktarma, güvenilir listeye ekleme ve süreli engel.
- Koruma: çalışma modu, süreli engeller ve güvenilir IP/CIDR yönetimi; servis modu buradan değiştirilemez. İlk referans taraması olay üretmez; [sensör kapsamları](../docs/endpoint-monitoring.md).

`monitor` modunda engelleme kapalıdır. Gerçek engelleme ayrı firewall yardımcısı gerektirir. `applied` son başarılı nft işlemini gösterir, kesintisiz bağımsız trafik doğrulaması değildir. SSH/Suricata/helper kurulumu için [deployment.md](../docs/deployment.md).

## Doğrulama

```sh
go test -race ./...
go vet ./...
glib-compile-schemas --strict --dry-run desktop/gnome/schemas
MEMOSHIELD_UI_TEST=1 go test -count=1 -run TestNativeUnixSocketClient ./internal/personal
```

Son komut grafik oturumu veya Xvfb gerektirir. Geçici SQLite, özel Unix socket, gerçek GJS/libsoup istemcisi ve GTK sayfalarını kullanır; kişisel verileri veya host firewall'u değiştirmez. GTK testi arama ve açık olay ayrıntısının korunmasını, adres girdisini, geç yanıt sırasında sayfa değişimini ve bağlantı kesilip yeniden kurulmasını da kontrol eder. Görsel/erişilebilirlik denetiminin yerine geçmez. İsteğe bağlı `MEMOSHIELD_UI_CAPTURE_DIR` mevcut bir dizini gösterirse smoke testi dört sayfanın 420 ve 960 piksel genişliklerde PNG görüntülerini kaydeder (`MEMOSHIELD_UI_SCHEME=light|dark` temayı seçer); yalnızca geçici test verileriyle kullanın.

Kaldırma: `~/.local/bin/memoshield-desktop`, `$XDG_DATA_HOME/memoshield` ve `$XDG_DATA_HOME/applications/io.github.MemoS778.memOShield.desktop` dosyalarını kaldırın (`XDG_DATA_HOME` varsayılanı `~/.local/share`). Bu işlem servis veya olay veritabanını silmez.
