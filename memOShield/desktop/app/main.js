#!/usr/bin/gjs -m
// memOShield desktop window: a plain libadwaita app over the private Unix socket.
// Layout follows the GNOME HIG (view switcher, boxed lists, banners, toasts) and
// the system light/dark preference; custom CSS is limited to status tags.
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

const pages = [
    {key: 'overview', title: 'Genel bakış', icon: 'view-grid-symbolic'},
    {key: 'changes', title: 'Değişiklikler', icon: 'document-edit-symbolic'},
    {key: 'events', title: 'Olaylar', icon: 'view-list-symbolic'},
    {key: 'protection', title: 'Koruma', icon: 'security-high-symbolic'},
];
const sensorOrder = ['listeners', 'connections', 'processes', 'startup', 'files', 'firewall_rules', 'journal', 'suricata', 'firewall', 'database'];
const sensorNames = {listeners: 'Açık portlar', startup: 'Başlangıç girdileri', files: 'Kritik dosyalar', processes: 'Programlar', connections: 'Ağ kullanan programlar', firewall_rules: 'Firewall kuralları', journal: 'SSH günlüğü', suricata: 'Suricata', firewall: 'IP engelleme', database: 'Olay deposu'};
const states = {starting: 'Başlıyor', disabled: 'Kapalı', watching: 'Çalışıyor', receiving: 'Veri alıyor', error: 'Hata', warning: 'Uyarı', limited: 'Yetki sınırlı', ready: 'Hazır', applied: 'Uygulandı', pending: 'Bekliyor', unconfirmed: 'Doğrulanmadı', removed: 'Kaldırıldı', expired: 'Süresi doldu'};
const modes = {monitor: 'İzleme', manual: 'Elle engelleme', auto: 'Otomatik engelleme'};
const severity = {high: 'Yüksek', medium: 'Orta', low: 'Düşük', info: 'Bilgi'};
const kinds = {endpoint_added: 'Yeni', endpoint_changed: 'Değişti', endpoint_removed: 'Kaldırıldı', ssh_failed: 'Başarısız SSH girişi', ssh_success: 'Başarılı SSH girişi', ssh_bruteforce: 'Tekrarlanan SSH parola hataları', network_alert: 'Ağ uyarısı'};

let win, client, timer, viewStack, banner, toasts, refreshButton;
let snapshot = null, busy = false, queued = false, smokeFailed = false;
let inventorySensor = '', inventoryOffset = 0;
const views = new Map();

// ---------- small widget helpers ----------
function label(text, ...classes) {
    const w = new Gtk.Label({label: String(text ?? ''), xalign: 0, wrap: true, wrap_mode: Pango.WrapMode.WORD_CHAR});
    for (const c of classes) w.add_css_class(c);
    return w;
}
function vbox(spacing = 12) { return new Gtk.Box({orientation: Gtk.Orientation.VERTICAL, spacing}); }
function toneOf(state) {
    if (['error', 'high'].includes(state)) return 'error';
    if (['warning', 'unconfirmed', 'pending', 'medium'].includes(state)) return 'warning';
    if (['ready', 'receiving', 'applied', 'watching'].includes(state)) return 'success';
    return 'neutral';
}
function tag(text, tone = 'neutral') {
    const w = new Gtk.Label({label: text, valign: Gtk.Align.CENTER});
    w.add_css_class('tag'); w.add_css_class(tone); return w;
}
function iconButton(iconName, tooltip, action) {
    const b = new Gtk.Button({icon_name: iconName, tooltip_text: tooltip, valign: Gtk.Align.CENTER});
    b.add_css_class('flat'); b.connect('clicked', action); return b;
}
function group(parent, title, description = '') {
    const g = new Adw.PreferencesGroup({title, description});
    parent.append(g); return g;
}
function boxedList(placeholder) {
    const list = new Gtk.ListBox({selection_mode: Gtk.SelectionMode.NONE});
    list.add_css_class('boxed-list');
    const empty = label(placeholder, 'dim-label');
    empty.xalign = 0.5; empty.margin_top = empty.margin_bottom = 18; empty.margin_start = empty.margin_end = 12;
    list.set_placeholder(empty);
    list.placeholderLabel = empty;
    return list;
}
const when = iso => new Date(iso).toLocaleString('tr-TR', {dateStyle: 'short', timeStyle: 'short'});
function toast(text) { if (toasts) toasts.add_toast(new Adw.Toast({title: text, timeout: 4})); }

// Keep unchanged rows alive so expanded details, focus and scroll position
// survive the 15 s polling refresh.
function keyedList(list, build, signatureFor = JSON.stringify) {
    let rows = new Map();
    return items => {
        const next = new Map();
        items.forEach((item, index) => {
            const key = String(item.key), signature = signatureFor(item);
            let row = rows.get(key);
            if (!row || row.signature !== signature) {
                const expanded = !!row?.widget.expanded;
                if (row) list.remove(row.widget);
                row = {signature, widget: build(item)};
                if (expanded && 'expanded' in row.widget) row.widget.expanded = true;
                list.insert(row.widget, index);
            } else {
                row.widget.refreshObservation?.(item);
                if (row.widget.get_index() !== index) { list.remove(row.widget); list.insert(row.widget, index); }
            }
            next.set(key, row);
        });
        for (const [key, row] of rows) if (!next.has(key)) list.remove(row.widget);
        rows = next;
        return rows;
    };
}
function detailRow(child) {
    const row = new Gtk.ListBoxRow({activatable: false, selectable: false});
    child.margin_top = child.margin_bottom = 12; child.margin_start = child.margin_end = 14;
    row.set_child(child); return row;
}
function valuesText(values) { return Object.entries(values || {}).map(([k, v]) => `${k}: ${v}`).join('\n'); }

async function mutate(route, body, done) {
    try { await client.api(route, body); if (done) toast(done); await refresh(); }
    catch (error) { toast(`İşlem başarısız: ${error.message}`); }
}

// ---------- rows ----------
function eventTitle(event) {
    const object = event.change?.after || event.change?.before;
    return object ? object.label : (kinds[event.kind] || event.kind);
}
function eventRow({event, mode}) {
    const object = event.change?.after || event.change?.before;
    const parts = [object ? kinds[event.kind] : null, sensorNames[event.source] || event.source, event.source_ip || null, when(event.time)].filter(Boolean);
    const row = new Adw.ExpanderRow({title: eventTitle(event), subtitle: parts.join(' · '), use_markup: false});
    if (event.severity === 'high' || event.severity === 'medium') row.add_suffix(tag(severity[event.severity], toneOf(event.severity)));
    const detail = vbox(10);
    detail.append(label(event.evidence || 'Ek bilgi yok.'));
    if (event.change) {
        for (const [title, obs] of [['Önce', event.change.before], ['Sonra', event.change.after]]) {
            if (!obs) continue;
            detail.append(label(title, 'heading'));
            detail.append(label(valuesText(obs.values), 'monospace', 'dim-label'));
        }
    }
    if (event.source_ip && !event.change) {
        const actions = new Gtk.Box({spacing: 8});
        const allow = new Gtk.Button({label: 'Güvenilir listeye ekle'});
        allow.connect('clicked', () => mutate('allowlist', {prefix: event.source_ip, add: true}, `${event.source_ip} güvenilir listeye eklendi`));
        const block = new Gtk.Button({label: '10 dakika engelle', sensitive: mode !== 'monitor', tooltip_text: mode === 'monitor' ? 'İzleme modunda engelleme kapalı' : ''});
        block.add_css_class('destructive-action');
        block.connect('clicked', () => mutate('ban', {ip: event.source_ip, reason: 'Masaüstü uygulamasından kullanıcı kararı', minutes: 10}, `${event.source_ip} engellendi`));
        actions.append(allow); actions.append(block); detail.append(actions);
    }
    row.add_row(detailRow(detail));
    return row;
}
function sensorRow({name, sensor}) {
    const row = new Adw.ActionRow({title: sensorNames[name] || name, subtitle: sensor.detail, use_markup: false});
    row.add_suffix(tag(states[sensor.state] || sensor.state, toneOf(sensor.state)));
    return row;
}
function sensorItems(data) {
    const all = data.status.sensors;
    return sensorOrder.filter(n => all[n]).concat(Object.keys(all).filter(n => !sensorOrder.includes(n)))
        .map(name => ({key: name, name, sensor: {state: all[name].state, detail: all[name].detail}}));
}
const eventItems = (events, mode) => events.map(event => ({key: event.id, event, mode}));

function exportEvents(events) {
    const dialog = new Gtk.FileDialog({title: 'Olayları dışa aktar', initial_name: 'memoshield-events.json'});
    dialog.save(win, null, (source, result) => {
        try {
            const file = source.save_finish(result);
            file.replace_contents(new TextEncoder().encode(JSON.stringify(events, null, 2)), null, false, Gio.FileCreateFlags.PRIVATE, null);
            toast(`${events.length} olay kaydedildi`);
        } catch (error) {
            const dismissed = error instanceof GLib.Error && error.matches(Gtk.DialogError, Gtk.DialogError.DISMISSED);
            if (!dismissed) toast(error.message);
        }
    });
}

// ---------- pages ----------
function pageShell() {
    const content = vbox(24);
    content.margin_top = content.margin_bottom = 24; content.margin_start = content.margin_end = 12;
    const clamp = new Adw.Clamp({maximum_size: 860, tightening_threshold: 600, child: content});
    const scroll = new Gtk.ScrolledWindow({hexpand: true, vexpand: true, hscrollbar_policy: Gtk.PolicyType.NEVER, child: clamp});
    return {content, scroll};
}

function overviewPage(content) {
    const head = new Gtk.Box({spacing: 18, margin_bottom: 6});
    const shield = new Gtk.Image({icon_name: 'security-high-symbolic', pixel_size: 56, valign: Gtk.Align.CENTER});
    const text = vbox(4); text.valign = Gtk.Align.CENTER;
    const title = label('Bağlanılıyor…', 'title-1'), subtitle = label('', 'dim-label');
    text.append(title); text.append(subtitle); head.append(shield); head.append(text); content.append(head);

    const recent = group(content, 'Son olaylar');
    const all = new Gtk.Button({label: 'Tümü', valign: Gtk.Align.CENTER}); all.add_css_class('flat');
    all.connect('clicked', () => { viewStack.visible_child_name = 'events'; });
    recent.set_header_suffix(all);
    const recentList = boxedList('Henüz olay yok'); recent.add(recentList);
    const events = keyedList(recentList, eventRow);

    const sensorGroup = group(content, 'Sensörler');
    const sensorListBox = boxedList('Sensör bilgisi bekleniyor'); sensorGroup.add(sensorListBox);
    const sensors = keyedList(sensorListBox, sensorRow);

    const service = group(content, 'Servis');
    const serviceList = boxedList(''); service.add(serviceList);
    const modeRow = new Adw.ActionRow({title: 'Çalışma modu', subtitle: 'Servis yapılandırmasından değiştirilir (MEMOSHIELD_MODE)'});
    const modeTag = tag('—'); modeRow.add_suffix(modeTag); serviceList.append(modeRow);
    const socketRow = new Adw.ActionRow({title: 'Yerel bağlantı', subtitle: client.socketPath, use_markup: false, subtitle_selectable: true});
    socketRow.add_suffix(iconButton('edit-copy-symbolic', 'Yolu kopyala', () => { Gdk.Display.get_default().get_clipboard().set(client.socketPath); toast('Kopyalandı'); }));
    serviceList.append(socketRow);
    const updatedRow = new Adw.ActionRow({title: 'Son güncelleme', subtitle: '—'}); serviceList.append(updatedRow);

    return data => {
        const sensorStates = Object.values(data.status.sensors);
        const failing = sensorStates.filter(s => s.state === 'error' || s.state === 'warning').length;
        const dayAgo = Date.now() - 86400000;
        const today = data.events.filter(e => new Date(e.time).getTime() > dayAgo);
        const high = today.filter(e => e.severity === 'high').length;
        const activeBans = data.bans.filter(b => b.state === 'applied' && b.desired && new Date(b.expires) > new Date()).length;
        for (const c of ['success', 'warning', 'error']) shield.remove_css_class(c);
        if (high) { title.label = `${high} yüksek önemli olay`; shield.icon_name = 'dialog-warning-symbolic'; shield.add_css_class('error'); }
        else if (failing) { title.label = `${failing} sensör dikkat istiyor`; shield.icon_name = 'dialog-warning-symbolic'; shield.add_css_class('warning'); }
        else { title.label = 'İzleme sürüyor'; shield.icon_name = 'security-high-symbolic'; shield.add_css_class('success'); }
        const bits = [`Son 24 saatte ${today.length} olay`];
        if (activeBans) bits.push(`${activeBans} aktif engel`);
        bits.push(`${modes[data.status.mode] || data.status.mode} modu`);
        subtitle.label = bits.join(' · ');
        modeTag.label = modes[data.status.mode] || data.status.mode;
        updatedRow.subtitle = new Date().toLocaleTimeString('tr-TR');
        events(eventItems(data.events.slice(0, 5), data.status.mode));
        sensors(sensorItems(data));
    };
}

function eventsPage(content, controls) {
    const toolbar = new Gtk.Box({spacing: 8});
    const search = new Gtk.SearchEntry({placeholder_text: 'IP, kullanıcı, kaynak veya metin ara', hexpand: true});
    const save = new Gtk.Button({label: 'Dışa aktar…', tooltip_text: 'Görünen olayları JSON olarak kaydet'});
    toolbar.append(search); toolbar.append(save); content.append(toolbar);
    const g = group(content, 'Olay geçmişi', '');
    const list = boxedList('Henüz olay yok'); g.add(list);
    const events = keyedList(list, eventRow);
    controls.search = search;
    let matches = [], latest = null, rows = new Map();
    save.connect('clicked', () => exportEvents(matches));
    const filter = () => {
        if (!latest) return;
        const query = search.text.toLocaleLowerCase('tr-TR'); matches = [];
        for (const event of latest.events) {
            const visible = !query || JSON.stringify(event).toLocaleLowerCase('tr-TR').includes(query);
            rows.get(String(event.id)).widget.visible = visible; if (visible) matches.push(event);
        }
        g.description = query ? `${matches.length} sonuç` : `En yeni ${latest.events.length} olay`;
        list.placeholderLabel.label = latest.events.length ? 'Sonuç bulunamadı' : 'Henüz olay yok';
    };
    search.connect('search-changed', filter);
    return data => { latest = data; rows = events(eventItems(data.events, data.status.mode)); controls.rows = rows; filter(); };
}

function changesPage(content, controls) {
    const tabs = new Gtk.Stack({transition_type: Gtk.StackTransitionType.CROSSFADE, transition_duration: 120, vhomogeneous: false});
    const switcher = new Gtk.StackSwitcher({stack: tabs, halign: Gtk.Align.CENTER});
    content.append(switcher); content.append(tabs); controls.tabs = tabs;
    const history = vbox(24), inventory = vbox(24);
    tabs.add_titled(history, 'history', 'Geçmiş'); tabs.add_titled(inventory, 'inventory', 'Envanter');

    const h = group(history, 'Son değişiklikler', 'İlk tarama referans alınır; sonraki farklar burada görünür.');
    const historyList = boxedList('Henüz değişiklik yok'); h.add(historyList);
    const changes = keyedList(historyList, eventRow);

    const sources = ['', 'listeners', 'connections', 'processes', 'startup', 'files', 'firewall_rules'];
    const select = Gtk.DropDown.new_from_strings(sources.map(s => sensorNames[s] || 'Tümü'));
    select.valign = Gtk.Align.CENTER; controls.sensor = select;
    const inv = group(inventory, 'Gözlenen nesneler', '');
    inv.set_header_suffix(select);
    const invList = boxedList('Bu kaynakta nesne yok'); inv.add(invList);
    const paging = new Gtk.Box({spacing: 8, halign: Gtk.Align.CENTER});
    const previous = new Gtk.Button({label: 'Önceki', sensitive: false}), next = new Gtk.Button({label: 'Sonraki', sensitive: false});
    previous.connect('clicked', () => { inventoryOffset = Math.max(0, inventoryOffset - 200); refresh(); });
    next.connect('clicked', () => { inventoryOffset += 200; refresh(); });
    paging.append(previous); paging.append(next); inventory.append(paging);
    const objects = keyedList(invList, ({item}) => {
        const row = new Adw.ExpanderRow({title: item.label, use_markup: false});
        if (item.severity === 'medium' || item.severity === 'high') row.add_suffix(tag(severity[item.severity], toneOf(item.severity)));
        const detail = vbox(8);
        detail.append(label(item.reason, 'dim-label'));
        detail.append(label(valuesText(item.values), 'monospace'));
        row.add_row(detailRow(detail));
        row.refreshObservation = ({item: current}) => {
            row.subtitle = `${sensorNames[current.sensor] || current.sensor} · ilk ${when(current.first_seen)} · son ${when(current.last_seen)}`;
        };
        row.refreshObservation({item}); return row;
    }, ({key, item}) => JSON.stringify({key, item: {...item, last_seen: undefined, label: undefined}}));
    select.connect('notify::selected', () => { inventorySensor = sources[select.selected] || ''; inventoryOffset = 0; refresh(); });

    return data => {
        changes(eventItems(data.changes, data.status.mode));
        if (data.inventorySensor !== inventorySensor || data.inventoryOffset !== inventoryOffset) return;
        const items = data.inventory.items;
        const total = data.inventory.scopes.filter(s => !inventorySensor || s.sensor === inventorySensor).reduce((sum, s) => sum + s.count, 0);
        inv.description = items.length ? `${inventoryOffset + 1}–${inventoryOffset + items.length} / ${total}` : '';
        previous.sensitive = inventoryOffset > 0; next.sensitive = data.inventory.truncated;
        paging.visible = previous.sensitive || next.sensitive;
        controls.rows = objects(items.map(item => ({key: `${item.sensor}:${item.scope}:${item.id}`, item})));
    };
}

function protectionPage(content, controls) {
    const status = group(content, 'Durum');
    const statusList = boxedList(''); status.add(statusList);
    const modeRow = new Adw.ActionRow({title: 'Çalışma modu'});
    const modeTag = tag('—'); modeRow.add_suffix(modeTag); statusList.append(modeRow);

    const bansGroup = group(content, 'Süreli engeller', 'Yalnızca bu bilgisayara gelen trafiğe uygulanır ve en fazla 60 dakika sürer.');
    const banList = boxedList('Aktif engel yok'); bansGroup.add(banList);
    const bans = keyedList(banList, ({ban, mode}) => {
        const row = new Adw.ActionRow({title: ban.ip, subtitle: `${ban.reason} · bitiş ${when(ban.expires)}${ban.error ? `\n${ban.error}` : ''}`, use_markup: false});
        row.add_suffix(tag(states[ban.state] || ban.state, toneOf(ban.state)));
        const remove = iconButton('edit-delete-symbolic', 'Engeli kaldır', () => mutate('unban', {ip: ban.ip}, `${ban.ip} engeli kaldırıldı`));
        remove.sensitive = mode !== 'monitor'; row.add_suffix(remove);
        return row;
    });

    const allowGroup = group(content, 'Güvenilir adresler', 'Bu adresler hiçbir zaman engellenmez.');
    const entryList = boxedList(''); allowGroup.add(entryList);
    const entry = new Adw.EntryRow({title: 'IP veya CIDR ekle (ör. 192.168.1.0/24)', show_apply_button: true});
    entry.connect('apply', () => { const prefix = entry.text.trim(); if (prefix) mutate('allowlist', {prefix, add: true}, `${prefix} eklendi`).then(() => { entry.text = ''; }); });
    entryList.append(entry); controls.entry = entry;
    const prefixList = boxedList('Liste boş'); prefixList.margin_top = 12; allowGroup.add(prefixList);
    const prefixes = keyedList(prefixList, ({prefix}) => {
        const row = new Adw.ActionRow({title: prefix, use_markup: false});
        row.add_suffix(iconButton('edit-delete-symbolic', 'Listeden çıkar', () => mutate('allowlist', {prefix, add: false}, `${prefix} çıkarıldı`)));
        return row;
    });

    return data => {
        const mode = data.status.mode;
        modeTag.label = modes[mode] || mode;
        modeRow.subtitle = mode === 'monitor' ? 'Olaylar kaydedilir, engelleme yapılmaz. Engellemek için servisi manual modda başlat.' : mode === 'auto' ? 'Tekrarlanan SSH parola hatalarında kaynak 10 dakika engellenir.' : 'Engelleri sen başlatırsın.';
        bans(data.bans.map(ban => ({key: ban.ip, ban, mode})));
        prefixes(data.prefixes.map(prefix => ({key: prefix, prefix})));
    };
}

function buildPages() {
    for (const {key, title, icon} of pages) {
        const {content, scroll} = pageShell();
        const controls = {};
        const update = {overview: overviewPage, events: eventsPage, changes: changesPage, protection: protectionPage}[key](content, controls);
        viewStack.add_titled_with_icon(scroll, key, title, icon);
        views.set(key, {update, scroll, controls});
    }
}
function navigate(key) {
    viewStack.visible_child_name = key;
    if (snapshot) views.get(key).update(snapshot);
}

async function refresh() {
    if (!win) return;
    if (busy) { queued = true; return; }
    busy = true; refreshButton.sensitive = false;
    try {
        const requestedSensor = inventorySensor, requestedOffset = inventoryOffset;
        const data = await client.snapshot();
        const [inventory, changes, allowlist] = await Promise.all([
            client.api(`inventory?sensor=${encodeURIComponent(requestedSensor)}&offset=${requestedOffset}`),
            client.api('changes'), client.api('allowlist')]);
        if (!win) return;
        Object.assign(data, {inventory, changes: changes.events, prefixes: allowlist.prefixes, inventorySensor: requestedSensor, inventoryOffset: requestedOffset});
        snapshot = data;
        for (const view of views.values()) view.update(data);
        banner.revealed = false;
    } catch (error) {
        smokeFailed = true;
        if (win) {
            banner.title = `${snapshot ? 'Gösterilen veriler güncel değil' : 'Servise bağlanılamadı'}: ${error.message}`;
            banner.revealed = true;
        }
    } finally {
        busy = false;
        if (win) refreshButton.sensitive = true;
        if (queued && win) { queued = false; await refresh(); }
    }
}

app.connect('activate', () => {
    if (win) { win.present(); return; }
    const css = new Gtk.CssProvider();
    css.connect('parsing-error', (_p, _section, error) => { smokeFailed = true; printerr(`CSS: ${error.message}`); });
    css.load_from_path(GLib.build_filenamev([GLib.path_get_dirname(Gio.File.new_for_uri(import.meta.url).get_path()), 'style.css']));
    Gtk.StyleContext.add_provider_for_display(Gdk.Display.get_default(), css, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION);
    client = new Client(GLib.getenv('MEMOSHIELD_SOCKET') || '');

    win = new Adw.ApplicationWindow({application: app, title: 'memOShield', default_width: 960, default_height: 720, width_request: 360, height_request: 400});
    viewStack = new Adw.ViewStack({vexpand: true});
    buildPages();

    const header = new Adw.HeaderBar();
    const switcher = new Adw.ViewSwitcher({stack: viewStack, policy: Adw.ViewSwitcherPolicy.WIDE});
    header.set_title_widget(switcher);
    refreshButton = iconButton('view-refresh-symbolic', 'Yenile (F5)', refresh);
    header.pack_start(refreshButton);

    banner = new Adw.Banner({button_label: 'Tekrar dene'});
    banner.connect('button-clicked', refresh);
    toasts = new Adw.ToastOverlay({child: viewStack});
    const switcherBar = new Adw.ViewSwitcherBar({stack: viewStack});

    const toolbar = new Adw.ToolbarView({content: toasts});
    toolbar.add_top_bar(header); toolbar.add_top_bar(banner); toolbar.add_bottom_bar(switcherBar);
    win.set_content(toolbar);

    const narrow = new Adw.Breakpoint({condition: Adw.BreakpointCondition.parse('max-width: 640sp')});
    narrow.add_setter(switcher, 'visible', false);
    narrow.add_setter(switcherBar, 'reveal', true);
    win.add_breakpoint(narrow);

    const keys = new Gtk.EventControllerKey();
    keys.connect('key-pressed', (_c, keyval, _code, state) => {
        if (keyval === Gdk.KEY_F5 || (keyval === Gdk.KEY_r && (state & Gdk.ModifierType.CONTROL_MASK))) { refresh(); return true; }
        return false;
    });
    win.add_controller(keys);

    viewStack.connect('notify::visible-child-name', () => { if (snapshot) views.get(viewStack.visible_child_name)?.update(snapshot); });
    win.connect('close-request', () => {
        if (timer) GLib.Source.remove(timer); timer = null;
        client.close(); views.clear(); snapshot = null; win = null; return false;
    });
    timer = GLib.timeout_add_seconds(GLib.PRIORITY_DEFAULT, 15, () => { refresh(); return GLib.SOURCE_CONTINUE; });
    win.present();
    if (smoke) runSmoke();
    else refresh();
});

const sleep = ms => new Promise(resolve => GLib.timeout_add(GLib.PRIORITY_DEFAULT, ms, () => { resolve(); return GLib.SOURCE_REMOVE; }));
async function runSmoke() {
    try {
        await refresh();
        if (!snapshot) throw new Error('No service snapshot');
        for (const {key} of pages) { navigate(key); await refresh(); }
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
        const pending = refresh(); navigate('overview'); await pending;
        if (viewStack.visible_child_name !== 'overview') throw new Error('Late response changed page');
        if (views.get('protection').controls.entry.text !== '192.0.2.123') throw new Error('Address input lost');
        const realSnapshot = client.snapshot.bind(client);
        client.snapshot = async () => { throw new Error('Test connection interruption'); };
        const previousFailure = smokeFailed;
        await refresh();
        if (!banner.revealed || !banner.title.includes('güncel değil')) throw new Error('Missing stale-data warning');
        smokeFailed = previousFailure; client.snapshot = realSnapshot;
        await refresh();
        if (banner.revealed) throw new Error('Reconnect did not clear warning');
        eventsView.controls.search.text = '';
        navigate('changes');
        const changesView = views.get('changes');
        changesView.controls.tabs.visible_child_name = 'inventory';
        const inventoryRow = changesView.controls.rows?.values().next().value;
        if (inventoryRow) inventoryRow.widget.expanded = true;
        await refresh();
        if (inventoryRow && (!inventoryRow.widget.expanded || !inventoryRow.widget.get_parent())) throw new Error('Inventory detail lost');
        changesView.controls.sensor.selected = 5; // files
        while (busy) await sleep(20);
        if (snapshot.inventorySensor !== 'files' || snapshot.inventory.items.some(item => item.sensor !== 'files')) throw new Error('Inventory filter failed');
        changesView.controls.sensor.selected = 0;
        while (busy) await sleep(20);
        changesView.controls.tabs.visible_child_name = 'history';
        // Optional QA captures, rendered from the isolated test service's data.
        const captureDir = GLib.getenv('MEMOSHIELD_UI_CAPTURE_DIR');
        if (captureDir) {
            const scheme = GLib.getenv('MEMOSHIELD_UI_SCHEME');
            if (scheme) Adw.StyleManager.get_default().color_scheme = scheme === 'dark' ? Adw.ColorScheme.FORCE_DARK : Adw.ColorScheme.FORCE_LIGHT;
            for (const [width, height] of [[420, 760], [960, 720]]) {
                win.set_default_size(width, height);
                for (const {key} of pages) {
                    navigate(key);
                    await sleep(300);
                    const capture = name => {
                        const shot = new Gtk.Snapshot();
                        new Gtk.WidgetPaintable({widget: win}).snapshot(shot, win.get_width(), win.get_height());
                        const node = shot.to_node();
                        if (!node) throw new Error('Empty GTK snapshot');
                        win.get_renderer().render_texture(node, null).save_to_png(`${captureDir}/${name}-${width}.png`);
                    };
                    capture(key);
                    if (key === 'changes') {
                        changesView.controls.tabs.visible_child_name = 'inventory'; await sleep(300);
                        capture('inventory');
                        changesView.controls.tabs.visible_child_name = 'history';
                    }
                }
            }
        }
        if (smokeFailed) throw new Error('Native window failed to load service data or CSS');
        print('Native GTK pages: PASS');
    } catch (error) { smokeFailed = true; printerr(error.stack || error.message); }
    if (timer) GLib.Source.remove(timer); timer = null; client.close(); app.quit();
}

app.run([System.programInvocationName, ...ARGV]);
if (smoke && smokeFailed) System.exit(1);
