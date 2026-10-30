#!/usr/bin/gjs -m
import Adw from 'gi://Adw?version=1';
import Gtk from 'gi://Gtk?version=4.0';
import Gio from 'gi://Gio';
import GLib from 'gi://GLib';
import Gdk from 'gi://Gdk?version=4.0';
import Pango from 'gi://Pango';
import System from 'system';
import {Client} from '../gnome/client.js';

const smoke = GLib.getenv('MEMOSHIELD_UI_SMOKE') === '1';
const app = new Adw.Application({application_id: smoke ? 'io.github.MemoS778.memOShield.SmokeTest' : 'io.github.MemoS778.memOShield'});
const names = {overview: 'Genel bakış', changes: 'Değişiklikler', events: 'Olay geçmişi', protection: 'Koruma', settings: 'Ayarlar'};
const icons = {overview: 'view-grid-symbolic', changes: 'document-edit-symbolic', events: 'document-open-recent-symbolic', protection: 'security-high-symbolic', settings: 'emblem-system-symbolic'};
const subtitles = {overview: 'Bilgisayarının güvenlik gündemi, tek bakışta.', changes: 'Portlar, programlar ve sistem dosyalarında neler değişti?', events: 'Gözlemleri incele, kanıtları keşfet.', protection: 'Adresleri ve süreli engelleri yönet.', settings: 'Yerel bağlantı ve sensör görünürlüğü.'};
const sensorNames = {listeners: 'Dinleyen portlar', startup: 'Başlangıç girdileri', files: 'Kritik dosyalar', processes: 'Çalışan programlar', connections: 'Uzak bağlantılar', firewall_rules: 'Firewall kuralları', journal: 'SSH günlüğü', suricata: 'Suricata ağı', firewall: 'Güvenlik duvarı', database: 'Olay deposu'};
let inventorySensor = '', inventoryOffset = 0;
const states = {starting: 'İlk tarama bekleniyor', disabled: 'Kapalı', watching: 'İzleniyor', receiving: 'Veri alınıyor', error: 'Hata', warning: 'Uyarı', ready: 'Hazır', applied: 'Uygulandı', pending: 'Bekliyor', unconfirmed: 'Doğrulanmadı', removed: 'Kaldırıldı', expired: 'Süresi doldu'};
const modes = {monitor: 'İzleme modu', manual: 'Elle koruma', auto: 'Otomatik koruma'};
const severity = {high: 'Yüksek önem', medium: 'Orta önem', low: 'Düşük önem', info: 'Bilgi'};
const kinds = {endpoint_added: 'İlk kez gözlendi', endpoint_changed: 'Değişiklik gözlendi', endpoint_removed: 'Artık gözlenmiyor', ssh_failed: 'Başarısız SSH girişi', ssh_success: 'Başarılı SSH girişi', ssh_bruteforce: 'Tekrarlanan SSH parola hataları', network_alert: 'Ağ uyarısı'};
let win, client, timer, stack, status, notice, connection, modeBadge, refreshButton;
let snapshot = null, busy = false, queued = false, smokeFailed = false;
const views = new Map(), navButtons = new Map();
const responsiveGrids = [];
const box = (spacing = 12) => new Gtk.Box({orientation: Gtk.Orientation.VERTICAL, spacing});
function label(text, style = '', wrap = true) {
    const w = new Gtk.Label({label: String(text), xalign: 0, wrap, wrap_mode: Pango.WrapMode.WORD_CHAR, selectable: true});
    if (style) w.add_css_class(style);
    return w;
}
function icon(name, size = 20) { return new Gtk.Image({icon_name: name, pixel_size: size}); }
function button(text, action, style = '') {
    const w = new Gtk.Button({label: text});
    if (style) w.add_css_class(style);
    w.connect('clicked', action); return w;
}
function badge(text, tone = 'neutral') {
    const w = label(text, 'badge'); w.add_css_class(tone); w.halign = Gtk.Align.START; return w;
}
function tone(state) {
    return ['error', 'high'].includes(state) ? 'danger' : ['warning', 'unconfirmed', 'pending', 'medium'].includes(state) ? 'warning' : ['ready', 'receiving', 'applied'].includes(state) ? 'success' : 'neutral';
}
function card(parent, title, detail = '', style = '') {
    const w = box(10); w.add_css_class('shield-card'); if (style) w.add_css_class(style);
    w.append(label(title, 'heading')); if (detail) w.append(label(detail, 'muted'));
    parent.append(w); return w;
}
function section(parent, title, detail = '') {
    const w = box(5); w.add_css_class('section-title'); w.append(label(title, 'heading'));
    if (detail) w.append(label(detail, 'muted')); parent.append(w);
}
function empty(parent, title, detail, glyph = 'view-reveal-symbolic') {
    const w = card(parent, title, detail, 'empty-state'); const i = icon(glyph, 36); i.halign = Gtk.Align.START; w.prepend(i); return w;
}
function grid(parent) {
    const w = new Gtk.FlowBox({selection_mode: Gtk.SelectionMode.NONE, homogeneous: true, column_spacing: 12, row_spacing: 12, min_children_per_line: 1, max_children_per_line: 3});
    parent.append(w); responsiveGrids.push(w); return w;
}
// Keep unchanged rows alive: expanded evidence, selection and keyboard focus survive polling.
function keyedList(parent, build, signatureFor = JSON.stringify) {
    const host = box(10); parent.append(host); let rows = new Map();
    return items => {
        const next = new Map(); let previous = null;
        for (const item of items) {
            const key = String(item.key), signature = signatureFor(item);
            let row = rows.get(key);
            if (!row || row.signature !== signature) {
                const expanded = row?.widget instanceof Gtk.Expander && row.widget.expanded;
                if (row) host.remove(row.widget);
                row = {signature, widget: build(item)};
                if (expanded && row.widget instanceof Gtk.Expander) row.widget.expanded = true;
                host.insert_child_after(row.widget, previous);
            } else {
                row.widget.refreshObservation?.(item);
                if (row.widget.get_prev_sibling() !== previous) host.reorder_child_after(row.widget, previous);
            }
            next.set(key, row); previous = row.widget;
        }
        for (const [key, row] of rows) if (!next.has(key)) host.remove(row.widget);
        rows = next;
        return rows;
    };
}
async function mutate(route, body) {
    try { await client.api(route, body); await refresh(); }
    catch (error) { if (win) { notice.label = `İşlem tamamlanamadı: ${error.message}`; notice.visible = true; } }
}
function eventRow({event, mode}) {
    const expander = new Gtk.Expander({hexpand: true}); expander.add_css_class('event-row');
    const summary = box(7);
    summary.append(badge(severity[event.severity] || event.severity || 'Bilgi', tone(event.severity)));
    summary.append(label(kinds[event.kind] || `Olay · ${event.kind}`, 'heading'));
    summary.append(label(`${new Date(event.time).toLocaleString('tr-TR')} · ${sensorNames[event.source] || event.source} · ${event.source_ip || 'Yerel olay'}`, 'metadata'));
    expander.set_label_widget(summary);
    const detail = box(12); detail.add_css_class('event-detail');
    detail.append(label(event.evidence || 'Ek kanıt bulunmuyor.'));
    if (event.change) {
        detail.append(label(`Kapsam: ${event.change.scope}`, 'metadata'));
        for (const [title, object] of [['Önceki gözlem', event.change.before], ['Yeni gözlem', event.change.after]]) {
            if (!object) continue;
            detail.append(label(title, 'heading'));
            detail.append(label(object.label, 'monospace'));
            detail.append(label(Object.entries(object.values).map(([key, value]) => `${key}: ${value}`).join('\n'), 'monospace'));
            detail.append(label(`İlk gözlem: ${new Date(object.first_seen).toLocaleString('tr-TR')} · Son gözlem: ${new Date(object.last_seen).toLocaleString('tr-TR')}`, 'metadata'));
        }
    }
    if (event.source_ip && !event.change) {
        detail.append(button('Güvenilir listeye ekle', () => mutate('allowlist', {prefix: event.source_ip, add: true})));
        const block = button('10 dakika engelle', () => mutate('ban', {ip: event.source_ip, reason: 'Masaüstü uygulamasından kullanıcı kararı', minutes: 10}), 'destructive-action');
        block.sensitive = mode !== 'monitor'; detail.append(block);
        if (mode === 'monitor') detail.append(label('İzleme modunda IP engelleme kapalıdır.', 'muted'));
    }
    expander.set_child(detail); return expander;
}
function sensorList(parent) {
    return keyedList(parent, ({name, sensor}) => {
        const w = box(8); w.add_css_class('sensor-card');
        w.append(badge(states[sensor.state] || sensor.state, tone(sensor.state)));
        w.append(label(sensorNames[name] || name, 'heading'));
        w.append(label(sensor.detail, 'muted')); return w;
    });
}
function sensorItems(data) { return Object.entries(data.status.sensors).map(([name, sensor]) => ({key: name, name, sensor: {state: sensor.state, detail: sensor.detail}})); }
function eventItems(events, mode) { return events.map(event => ({key: event.id, event, mode})); }
function exportEvents(events) {
    const dialog = new Gtk.FileDialog({title: 'Olayları JSON olarak kaydet', initial_name: 'memoshield-events.json'});
    dialog.save(win, null, (source, result) => {
        try {
            const file = source.save_finish(result);
            file.replace_contents(new TextEncoder().encode(JSON.stringify(events, null, 2)), null, false, Gio.FileCreateFlags.PRIVATE, null);
            if (win) status.label = `${events.length} olay kaydedildi. Dosya IP ve günlük kanıtları içerir.`;
        } catch (error) {
            const dismissed = error instanceof GLib.Error && error.matches(Gtk.DialogError, Gtk.DialogError.DISMISSED);
            if (win && !dismissed) status.label = error.message;
        }
    });
}

function createPage(key) {
    const content = box(18); content.add_css_class('content');
    content.append(label('MEMOSHIELD / YEREL GÜVENLİK', 'eyebrow'));
    content.append(label(names[key], 'page-title'));
    content.append(label(subtitles[key], 'subtitle'));
    let update = () => {};
    const controls = {};
    if (key === 'overview') {
        const hero = card(content, 'Görünürlük, kontrol, iç rahatlığı.', 'Yerel sensörlerin gözlemleri burada. Bağlantı kurulması, bilgisayarın güvenli olduğunu kanıtlamaz.', 'hero');
        const stripe = new Gtk.Box(); stripe.add_css_class('rgb-line'); hero.prepend(stripe);
        const mode = badge('Bağlantı bekleniyor'); hero.prepend(mode);
        const metrics = grid(content);
        const values = ['Görünür olay', 'Yüksek önem', 'Uygulanmış aktif engel'].map((title, index) => {
            const c = card(metrics, title, index === 2 ? 'Son başarılı firewall işlemine göre' : 'En yeni 200 kayıt içinde', 'metric');
            const value = label('—', 'metric-value'); value.add_css_class(['cyan', 'pink', 'violet'][index]); c.prepend(value); return value;
        });
        section(content, 'Sensör görünürlüğü', 'Her kaynağın durumu ayrı değerlendirilir.'); const sensors = sensorList(content);
        section(content, 'Son olaylar', 'Kanıtları görmek için bir olayı aç.');
        const blank = empty(content, 'Henüz olay yok', 'Yapılandırılmış sensörlerden gelen olaylar burada görünecek.');
        const events = keyedList(content, eventRow);
        update = data => {
            mode.label = modes[data.status.mode] || data.status.mode;
            values[0].label = String(data.events.length);
            values[1].label = String(data.events.filter(e => e.severity === 'high').length);
            values[2].label = String(data.bans.filter(b => b.state === 'applied' && b.desired && new Date(b.expires) > new Date()).length);
            sensors(sensorItems(data)); blank.visible = !data.events.length; events(eventItems(data.events.slice(0, 5), data.status.mode));
        };
    } else if (key === 'events') {
        const search = new Gtk.SearchEntry({placeholder_text: 'IP, kullanıcı, kaynak veya kanıt ara…', hexpand: true});
        const toolbar = box(8); toolbar.append(search);
        let matches = [], latest = null, rows;
        const save = button('JSON olarak kaydet', () => exportEvents(matches)); save.halign = Gtk.Align.END; toolbar.append(save); content.append(toolbar);
        const count = label('', 'metadata'); content.append(count);
        const blank = empty(content, 'Henüz olay yok', 'Gerçek sensör olayları burada listelenecek.', 'document-open-recent-symbolic');
        const noMatch = empty(content, 'Sonuç bulunamadı', 'Başka bir IP, kaynak veya kelime dene.', 'system-search-symbolic');
        controls.search = search;
        const events = keyedList(content, eventRow);
        const filter = () => {
            if (!latest) return;
            const query = search.text.toLocaleLowerCase('tr-TR'); matches = [];
            for (const event of latest.events) {
                const visible = JSON.stringify(event).toLocaleLowerCase('tr-TR').includes(query);
                rows.get(String(event.id)).widget.visible = visible; if (visible) matches.push(event);
            }
            count.label = `${matches.length} sonuç · En yeni ${latest.events.length} kayıt içinde`;
            blank.visible = !latest.events.length; noMatch.visible = !!latest.events.length && !matches.length;
        };
        search.connect('search-changed', filter);
        update = data => { latest = data; rows = events(eventItems(data.events, data.status.mode)); controls.rows = rows; filter(); };
    } else if (key === 'changes') {
        const intro = card(content, 'Bilgisayarında ne değişti?', 'İlk tarama başlangıç referansıdır, güvenli durum onayı değildir. Bu sensörler otomatik müdahale başlatmaz. Tarama aralarında başlayan ve biten davranışlar kaçırılabilir.', 'hero');
        const summary = label('İlk yerel tarama bekleniyor…', 'metadata'); intro.append(summary);
        const health = label('', 'muted'); intro.append(health);
        const tabs = new Gtk.Stack({transition_type: Gtk.StackTransitionType.CROSSFADE, transition_duration: 120, vhomogeneous: false});
        const switcher = new Gtk.StackSwitcher({stack: tabs, halign: Gtk.Align.CENTER}); content.append(switcher); content.append(tabs);
        const history = box(12), inventory = box(12);
        controls.tabs = tabs;
        tabs.add_titled(history, 'history', 'Değişiklik geçmişi'); tabs.add_titled(inventory, 'inventory', 'Envanter');
        section(history, 'Son 200 yerel değişiklik', 'Yeni görülen nesne, yeni oluşturulmuş veya zararlı nesne demek değildir.');
        const blank = empty(history, 'Henüz değişiklik olayı yok', 'Başlangıç taraması olay üretmez. Sonraki başarılı gözlemler arasındaki farklar burada gösterilir.');
        const events = keyedList(history, eventRow);
        const sources = ['', 'listeners', 'startup', 'files', 'processes', 'connections', 'firewall_rules'];
        const select = Gtk.DropDown.new_from_strings(sources.map(source => sensorNames[source] || 'Tüm sensörler'));
        controls.sensor = select;
        inventory.append(label('Envanter kaynağı', 'heading')); inventory.append(select);
        const range = label('', 'metadata'); inventory.append(range);
        const paging = new Gtk.Box({spacing: 10});
        const previous = button('Önceki 200', () => { inventoryOffset = Math.max(0, inventoryOffset - 200); refresh(); });
        const next = button('Sonraki 200', () => { inventoryOffset += 200; refresh(); });
        paging.append(previous); paging.append(next); inventory.append(paging);
        const scopeSummary = label('', 'metadata'); inventory.append(scopeSummary);
        const noInventory = empty(inventory, 'Gözlem bulunmuyor', 'Sensör kapalı olabilir, ilk tarama sürüyor olabilir veya bu kapsamda nesne olmayabilir. Sensör durumunu kontrol edin.');
        const objects = keyedList(inventory, ({item}) => {
            const row = new Gtk.Expander(); row.add_css_class('event-row');
            const title = box(6); title.append(badge(sensorNames[item.sensor] || item.sensor)); if (item.severity === 'medium' || item.severity === 'high') title.append(badge(severity[item.severity], tone(item.severity))); title.append(label(item.label, 'heading')); row.set_label_widget(title);
            const details = box(10); details.add_css_class('event-detail');
            details.append(label(item.reason, 'muted'));
            details.append(label(Object.entries(item.values).map(([name, value]) => `${name}: ${value}`).join('\n'), 'monospace'));
            const observed = label('', 'metadata'); details.append(observed);
            row.refreshObservation = ({item: current}) => { observed.label = `Kapsam: ${current.scope}\nİlk gözlem: ${new Date(current.first_seen).toLocaleString('tr-TR')}\nSon gözlem: ${new Date(current.last_seen).toLocaleString('tr-TR')}`; };
            row.refreshObservation({item}); row.set_child(details); return row;
        }, ({key, item}) => JSON.stringify({key, item: {...item, last_seen: undefined}}));
        select.connect('notify::selected', () => { inventorySensor = sources[select.selected] || ''; inventoryOffset = 0; range.label = 'Envanter yükleniyor…'; refresh(); });
        update = data => {
            const scopes = data.inventory.scopes;
            summary.label = `${scopes.length} başlangıç referansı · ${scopes.reduce((sum, scope) => sum + scope.count, 0)} son gözlenen nesne`;
            health.label = sources.slice(1).map(source => `${sensorNames[source]}: ${states[data.status.sensors[source]?.state] || 'Durum bilinmiyor'}`).join(' · ');
            blank.visible = !data.changes.length; events(eventItems(data.changes, data.status.mode));
            if (data.inventorySensor !== inventorySensor || data.inventoryOffset !== inventoryOffset) return;
            const items = data.inventory.items;
            range.label = `${items.length ? inventoryOffset + 1 : 0}–${inventoryOffset + items.length} gösteriliyor${data.inventory.truncated ? ' · Devamı var' : ''}. Son gözlem zamanı her nesnede ayrıdır; erişim hatalarında eski gözlemler korunur.`;
            scopeSummary.label = scopes.filter(scope => !inventorySensor || scope.sensor === inventorySensor).map(scope => `${scope.scope}: ${scope.count} nesne · ${new Date(scope.observed).toLocaleString('tr-TR')}`).join('\n');
            previous.sensitive = inventoryOffset > 0; next.sensitive = data.inventory.truncated;
            noInventory.visible = !items.length;
            controls.rows = objects(items.map(item => ({key: `${item.sensor}:${item.scope}:${item.id}`, item})));
        };
    } else if (key === 'protection') {
        const c = card(content, 'Kontrol sende', 'Engeller yalnızca bu bilgisayara gelen kaynak IP trafiğine uygulanır. Uygulandı durumu, son başarılı işlemi gösterir.');
        const mode = badge(''); c.prepend(mode);
        const hint = label('İzleme modunda engelleme ve engel kaldırma kapalıdır.', 'muted'); c.append(hint);
        section(content, 'Süreli engeller');
        const blank = empty(content, 'Engel kaydı yok', 'Süreli IP engelleri ve işlem durumları burada görünecek.', 'security-high-symbolic');
        const bans = keyedList(content, ({ban, mode}) => {
            const w = box(10); w.add_css_class('shield-card'); w.append(badge(states[ban.state] || ban.state, tone(ban.state)));
            w.append(label(ban.ip, 'heading')); w.append(label(ban.reason));
            w.append(label(`Bitiş: ${new Date(ban.expires).toLocaleString('tr-TR')}`, 'metadata'));
            if (ban.error) w.append(label(ban.error, 'error-text'));
            const remove = button('Kaldır / iptal et', () => mutate('unban', {ip: ban.ip})); remove.sensitive = mode !== 'monitor'; w.append(remove); return w;
        });
        const add = card(content, 'Güvenilir adresler', 'Eşleşen engellerin kaldırılması talep edilir. IP veya CIDR ekleyebilirsin.');
        const entry = new Gtk.Entry({placeholder_text: '192.0.2.44 veya 192.0.2.0/24'}); add.append(entry); controls.entry = entry;
        add.append(button('Güvenilir listeye ekle', () => mutate('allowlist', {prefix: entry.text.trim(), add: true}), 'suggested-action'));
        const prefixes = keyedList(content, ({prefix}) => {
            const w = box(8); w.add_css_class('sensor-card'); w.append(label(prefix, 'heading'));
            w.append(button('Listeden çıkar', () => mutate('allowlist', {prefix, add: false}))); return w;
        });
        update = data => { mode.label = modes[data.status.mode] || data.status.mode; hint.visible = data.status.mode === 'monitor'; blank.visible = !data.bans.length; bans(data.bans.map(ban => ({key: ban.ip, ban, mode: data.status.mode}))); prefixes(data.prefixes.map(prefix => ({key: prefix, prefix}))); };
    } else {
        const c = card(content, 'Bu bilgisayara özel bağlantı', 'Unix socket üzerinden yerel iletişim. Tarayıcı veya TCP portu kullanılmaz.');
        c.prepend(badge('YEREL / UNIX SOCKET'));
        c.append(label(client.socketPath, 'monospace'));
        c.append(button('Socket yolunu kopyala', () => Gdk.Display.get_default().get_clipboard().set(client.socketPath)));
        section(content, 'Sensör tanılamaları'); const sensors = sensorList(content);
        card(content, 'Arka planda çalışır', 'Pencereyi kapatmak izlemeyi durdurmaz. Sensörler ve çalışma modu servis yapılandırmasından yönetilir. Erişim anahtarı yerel dosyadan otomatik okunur.');
        update = data => sensors(sensorItems(data));
    }
    const scroll = new Gtk.ScrolledWindow({hexpand: true, vexpand: true, hscrollbar_policy: Gtk.PolicyType.NEVER}); scroll.set_child(content);
    stack.add_named(scroll, key); views.set(key, {update, scroll, controls}); return views.get(key);
}
function navigate(key) {
    const view = views.get(key) || createPage(key);
    stack.visible_child_name = key;
    for (const [name, w] of navButtons) name === key ? w.add_css_class('selected') : w.remove_css_class('selected');
    if (snapshot) view.update(snapshot);
}
async function refresh() {
    if (!win) return;
    if (busy) { queued = true; return; }
    busy = true; refreshButton.sensitive = false;
    try {
        const requestedSensor = inventorySensor, requestedOffset = inventoryOffset;
        const data = await client.snapshot();
        const [inventory, changes] = await Promise.all([client.api(`inventory?sensor=${encodeURIComponent(requestedSensor)}&offset=${requestedOffset}`), client.api('changes')]);
        data.inventory = inventory; data.changes = changes.events;
        data.inventorySensor = requestedSensor; data.inventoryOffset = requestedOffset;
        const allowlist = await client.api('allowlist');
        if (!win) return;
        data.prefixes = allowlist.prefixes; snapshot = data;
        for (const view of views.values()) view.update(data);
        connection.label = '● Yerel servis bağlı'; modeBadge.label = modes[data.status.mode] || data.status.mode;
        status.label = `Son güncelleme ${new Date().toLocaleTimeString('tr-TR')} · Veriler bu bilgisayarda saklanır`;
        notice.visible = false;
    } catch (error) {
        smokeFailed = true;
        if (win) {
            connection.label = '○ Bağlantı kesildi';
            notice.label = `${snapshot ? 'Gösterilen veriler güncel değil.' : 'Servise bağlanılamadı.'} ${error.message}\nServisi kontrol et: systemctl --user status memoshield-personal.service`;
            notice.visible = true;
            status.label = snapshot ? 'Son başarılı gözlemler gösteriliyor · Yenile ile tekrar dene' : 'Veri bekleniyor · Yenile ile tekrar dene';
        }
    } finally {
        busy = false;
        if (win) refreshButton.sensitive = true;
        if (queued && win) { queued = false; await refresh(); }
    }
}
app.connect('activate', () => {
    if (win) { win.present(); return; }
    Adw.StyleManager.get_default().color_scheme = Adw.ColorScheme.FORCE_DARK;
    const css = new Gtk.CssProvider();
    css.connect('parsing-error', (_p, _section, error) => { smokeFailed = true; printerr(`CSS: ${error.message}`); });
    css.load_from_path(GLib.build_filenamev([GLib.path_get_dirname(Gio.File.new_for_uri(import.meta.url).get_path()), 'style.css']));
    Gtk.StyleContext.add_provider_for_display(Gdk.Display.get_default(), css, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION);
    client = new Client(GLib.getenv('MEMOSHIELD_SOCKET') || '');
    win = new Adw.ApplicationWindow({application: app, title: 'memOShield', default_width: 1080, default_height: 760});
    const root = box(0), header = new Adw.HeaderBar();
    header.set_title_widget(label('memOShield', 'brand', false));
    refreshButton = button('Yenile', refresh); header.pack_end(refreshButton);
    const menu = new Gtk.MenuButton({icon_name: 'open-menu-symbolic', tooltip_text: 'Sayfalar'});
    const popover = new Gtk.Popover(), menuBox = box(6); popover.set_child(menuBox); menu.set_popover(popover); header.pack_start(menu);
    root.append(header);
    const line = new Gtk.Box(); line.add_css_class('rgb-line'); root.append(line);
    const body = new Gtk.Box({vexpand: true});
    const nav = box(8); nav.add_css_class('sidebar');
    nav.append(icon('security-high-symbolic', 38)); nav.append(label('KENDİ ALANIN.\nKENDİ KONTROLÜN.', 'eyebrow'));
    for (const [key, name] of Object.entries(names)) {
        const b = new Gtk.Button(); const row = new Gtk.Box({spacing: 12}); row.append(icon(icons[key])); const title = label(name, '', false); title.selectable = false; row.append(title); b.set_child(row);
        b.connect('clicked', () => navigate(key)); nav.append(b); navButtons.set(key, b);
        menuBox.append(button(name, () => { navigate(key); popover.popdown(); }));
    }
    const spacer = box(); spacer.vexpand = true; nav.append(spacer);
    nav.append(label('YEREL ÖNCELİKLİ', 'eyebrow')); nav.append(label('Verilerin senin cihazında.', 'muted'));
    const sidebarScroll = new Gtk.ScrolledWindow({width_request: 224, vexpand: true, hscrollbar_policy: Gtk.PolicyType.NEVER});
    sidebarScroll.set_child(nav); body.append(sidebarScroll);
    const main = box(0); main.hexpand = true;
    const bar = new Gtk.Box({spacing: 16}); bar.add_css_class('connection-bar');
    connection = label('◌ Bağlanılıyor…', 'metadata'); connection.hexpand = true;
    modeBadge = badge('Servis bekleniyor'); bar.append(connection); bar.append(modeBadge); main.append(bar);
    notice = label('Sensör verileri yükleniyor…', 'notice'); main.append(notice);
    stack = new Gtk.Stack({vexpand: true, hexpand: true, transition_type: Gtk.StackTransitionType.CROSSFADE, transition_duration: 120}); main.append(stack);
    body.append(main); root.append(body);
    status = label('Yerel servis bağlantısı kuruluyor…', 'status-line'); root.append(status); win.set_content(root);
    let narrow;
    win.add_tick_callback(() => {
        const next = win.get_width() < 940;
        if (next !== narrow) {
            narrow = next; sidebarScroll.visible = !narrow; menu.visible = narrow;
            for (const grid of responsiveGrids) grid.max_children_per_line = narrow ? 1 : 3;
        }
        return GLib.SOURCE_CONTINUE;
    });
    win.connect('close-request', () => {
        if (timer) GLib.Source.remove(timer); timer = null;
        client.close(); views.clear(); navButtons.clear(); responsiveGrids.length = 0; snapshot = null; win = null; return false;
    });
    navigate('overview');
    timer = GLib.timeout_add_seconds(GLib.PRIORITY_DEFAULT, 15, () => { refresh(); return GLib.SOURCE_CONTINUE; });
    win.present();
    if (smoke) {
        (async () => {
            try {
                await refresh();
                if (!snapshot) throw new Error('No service snapshot');
                for (const key of Object.keys(names)) { navigate(key); await refresh(); }
                navigate('events');
                const eventsView = views.get('events');
                eventsView.controls.search.text = 'kept-search';
                eventsView.controls.search.grab_focus();
                const searchFocus = win.get_focus();
                const first = eventsView.controls.rows.values().next().value;
                if (first) first.widget.expanded = true;
                await refresh();
                if (win.get_focus() !== searchFocus) throw new Error('Keyboard focus lost on refresh');
                if (eventsView.controls.search.text !== 'kept-search') throw new Error('Search lost on refresh');
                if (first && (!first.widget.expanded || !first.widget.get_parent())) throw new Error('Event detail lost on refresh');
                navigate('protection');
                views.get('protection').controls.entry.text = '192.0.2.123';
                const pending = refresh(); navigate('settings'); await pending;
                if (stack.visible_child_name !== 'settings') throw new Error('Late response changed page');
                if (views.get('protection').controls.entry.text !== '192.0.2.123') throw new Error('Address input lost');
                const realSnapshot = client.snapshot.bind(client);
                client.snapshot = async () => { throw new Error('Test connection interruption'); };
                const previousFailure = smokeFailed;
                await refresh();
                if (!notice.visible || !notice.label.includes('güncel değil')) throw new Error('Missing stale-data warning');
                smokeFailed = previousFailure; client.snapshot = realSnapshot;
                await refresh();
                if (notice.visible) throw new Error('Reconnect did not clear warning');
                eventsView.controls.search.text = '';
                navigate('changes');
                const changesView = views.get('changes');
                changesView.controls.tabs.visible_child_name = 'inventory';
                const inventoryRow = changesView.controls.rows.values().next().value;
                if (inventoryRow) inventoryRow.widget.expanded = true;
                await refresh();
                if (inventoryRow && (!inventoryRow.widget.expanded || !inventoryRow.widget.get_parent())) throw new Error('Inventory detail lost');
                changesView.controls.sensor.selected = 3;
                while (busy) await new Promise(resolve => GLib.timeout_add(GLib.PRIORITY_DEFAULT, 20, () => { resolve(); return GLib.SOURCE_REMOVE; }));
                if (snapshot.inventorySensor !== 'files' || snapshot.inventory.items.some(item => item.sensor !== 'files')) throw new Error('Inventory filter failed');
                changesView.controls.tabs.visible_child_name = 'history';
                // Render optional QA captures from test data supplied by the isolated test service.
                const captureDir = GLib.getenv('MEMOSHIELD_UI_CAPTURE_DIR');
                if (captureDir) {
                    for (const [width, height] of [[760, 600], [1080, 760], [1440, 900]]) {
                        win.set_default_size(width, height);
                        for (const key of Object.keys(names)) {
                            navigate(key);
                            await new Promise(resolve => GLib.timeout_add(GLib.PRIORITY_DEFAULT, 250, () => { resolve(); return GLib.SOURCE_REMOVE; }));
                            const paintable = new Gtk.WidgetPaintable({widget: win});
                            const shot = new Gtk.Snapshot(); paintable.snapshot(shot, win.get_width(), win.get_height());
                            const node = shot.to_node();
                            if (!node) throw new Error('Empty GTK snapshot');
                            win.get_renderer().render_texture(node, null).save_to_png(`${captureDir}/${key}-${width}.png`);
                            if (key === 'changes') {
                                changesView.controls.tabs.visible_child_name = 'inventory';
                                await new Promise(resolve => GLib.timeout_add(GLib.PRIORITY_DEFAULT, 250, () => { resolve(); return GLib.SOURCE_REMOVE; }));
                                const inventoryShot = new Gtk.Snapshot(); paintable.snapshot(inventoryShot, win.get_width(), win.get_height());
                                win.get_renderer().render_texture(inventoryShot.to_node(), null).save_to_png(`${captureDir}/inventory-${width}.png`);
                                changesView.controls.tabs.visible_child_name = 'history';
                            }
                        }
                    }
                }
                if (smokeFailed) throw new Error('Native window failed to load service data or CSS');
                print('Native GTK pages: PASS');
            } catch (error) { smokeFailed = true; printerr(error.message); }
            if (timer) GLib.Source.remove(timer); timer = null; client.close(); app.quit();
        })();
    } else refresh();
});
app.run([System.programInvocationName, ...ARGV]);
if (smoke && smokeFailed) System.exit(1);
