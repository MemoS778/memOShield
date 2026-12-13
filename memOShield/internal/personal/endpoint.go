package personal

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

type limitedOutput struct{ bytes.Buffer }

func (b *limitedOutput) Write(data []byte) (int, error) {
	if b.Len()+len(data) > 8<<20 {
		return 0, fmt.Errorf("sensor output exceeds 8 MiB")
	}
	return b.Buffer.Write(data)
}

func firewallObservation(raw []byte) ([]Observation, error) {
	var document struct {
		NFTables []map[string]json.RawMessage `json:"nftables"`
	}
	if err := json.Unmarshal(raw, &document); err != nil {
		return nil, err
	}
	if document.NFTables == nil {
		return nil, fmt.Errorf("missing nftables ruleset")
	}
	stable := []any{}
	for _, entry := range document.NFTables {
		if len(entry) != 1 {
			return nil, fmt.Errorf("invalid nftables entry")
		}
		if _, ok := entry["metainfo"]; ok {
			continue
		}
		for kind, raw := range entry {
			var value map[string]any
			decoder := json.NewDecoder(bytes.NewReader(raw))
			decoder.UseNumber()
			if err := decoder.Decode(&value); err != nil {
				return nil, err
			}
			// Ignore only our own ephemeral bans; preserve all other rule ordering.
			if value["family"] == "inet" && (value["table"] == "memoshield_personal" || (kind == "table" && value["name"] == "memoshield_personal")) {
				continue
			}
			normalizeNFT(value)
			stable = append(stable, map[string]any{kind: value})
		}
	}
	payload, err := json.Marshal(stable)
	if err != nil {
		return nil, err
	}
	return []Observation{{ID: "ruleset", Label: "nftables kural kümesi", Values: map[string]string{"sha256": fmt.Sprintf("%x", sha256.Sum256(payload)), "objects": fmt.Sprint(len(stable))}, Reason: "nftables yapılandırma özeti değişti. Sayaçlar ve memOShield'in kendi süreli engel tablosu karşılaştırmaya dahil değildir. Değişikliği yapan kişi belirlenemez.", Severity: "medium"}}, nil
}
func normalizeNFT(value any) {
	switch v := value.(type) {
	case map[string]any:
		delete(v, "handle")
		delete(v, "index")
		delete(v, "expires")
		if counter, ok := v["counter"].(map[string]any); ok {
			delete(counter, "packets")
			delete(counter, "bytes")
		}
		for _, child := range v {
			normalizeNFT(child)
		}
	case []any:
		for _, child := range v {
			normalizeNFT(child)
		}
	}
}
func scanFirewall(ctx context.Context) ([]Observation, error) {
	timeout, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(timeout, "nft", "-j", "list", "ruleset")
	var output, errors limitedOutput
	cmd.Stdout = &output
	cmd.Stderr = &errors
	if err := cmd.Run(); err != nil {
		if strings.Contains(errors.String(), "Operation not permitted") {
			return nil, errFirewallPrivilege
		}
		return nil, fmt.Errorf("nftables okunamadı: %w", err)
	}
	return firewallObservation(output.Bytes())
}

var errFirewallPrivilege = fmt.Errorf("nftables kurallarını okumak root (CAP_NET_ADMIN) gerektirir")

// Retention for volatile sensors. Objects that disappear are kept silently and
// dropped after this long without being seen; reappearing within the window
// produces no event. "Removed" events are reserved for startup entries and files.
const (
	listenerRetention = 7 * 24 * time.Hour
	programRetention  = 30 * 24 * time.Hour
)

// connectionScope replaced the per-remote-address "current-network-namespace"
// scope (see migrations in store.go).
const connectionScope = "programs"

// Endpoint sensors only observe. They do not call Ingest's SSH decision path or
// a privileged helper, even when the existing SSH mode is auto.
func (e *Engine) Endpoint(ctx context.Context) {
	interval := e.config.EndpointInterval
	if interval <= 0 {
		interval = 30 * time.Second
	}
	for ctx.Err() == nil {
		e.scanEndpoint(ctx)
		if !pause(ctx, interval) {
			return
		}
	}
}
func (e *Engine) scanEndpoint(ctx context.Context) {
	startup, files := endpointPaths()
	for _, group := range []struct {
		name  string
		paths []string
	}{{"startup", startup}, {"files", files}} {
		failures, changes := 0, 0
		detail := ""
		denied := []string{}
		for _, path := range group.paths {
			if ctx.Err() != nil {
				return
			}
			items, unreadable, err := scanPath(path)
			if err == nil && len(unreadable) > 0 {
				denied = append(denied, unreadable...)
			}
			// A scope that is entirely unreadable is skipped: an empty reference
			// would turn every object into "added" once access becomes possible.
			if err == nil && !(len(items) == 0 && len(unreadable) > 0) {
				var n int
				n, err = e.store.applyInventory(ctx, group.name, path, items, time.Now().UTC(), len(unreadable) == 0)
				changes += n
			}
			if err != nil {
				failures++
				if detail == "" {
					detail = fmt.Sprintf("%s: %v", path, err)
				}
			}
		}
		switch {
		case failures > 0:
			e.Status(group.name, "warning", fmt.Sprintf("%d/%d kapsam okunamadı; bu kapsamlarda önceki gözlemler korundu. %s", failures, len(group.paths), detail))
		case len(denied) > 0:
			e.Status(group.name, "limited", fmt.Sprintf("%d kapsam izleniyor; %d değişiklik. Root yetkisi gerektiren %d yol kapsam dışı: %s", len(group.paths), changes, len(denied), summarizePaths(denied)))
		default:
			e.Status(group.name, "watching", fmt.Sprintf("%d kapsam tarandı; %d değişiklik. İlk tarama başlangıç referansıdır, güvenli durum onayı değildir.", len(group.paths), changes))
		}
	}
	if ctx.Err() != nil {
		return
	}
	proc, procErr := scanProcesses("/proc", os.Getuid())
	if procErr != nil {
		e.Status("processes", "error", procErr.Error())
	} else {
		_, err := e.store.applyInventoryPolicy(ctx, "processes", "current-user", proc.Items, time.Now().UTC(), inventoryPolicy{expire: programRetention})
		detail := fmt.Sprintf("Bu kullanıcıya ait %d yürütülebilir dosya çalışıyor. Yalnız ilk kez görülen programlar olay üretir; 30 gün görülmeyenler envanterden düşer.", len(proc.Items))
		if proc.Restricted > 0 {
			detail += fmt.Sprintf(" %d süreç incelemeye kapalı (ör. anahtarlık); bu normaldir.", proc.Restricted)
		}
		switch {
		case err != nil:
			e.Status("processes", "error", err.Error())
		case proc.Incomplete:
			e.Status("processes", "warning", "Bazı süreçler beklenmeyen bir hatayla okunamadı. "+detail)
		default:
			e.Status("processes", "watching", detail)
		}
	}
	listeners, connections, netErr := scanNetwork("/proc", proc, os.Getuid())
	if netErr == nil {
		_, netErr = e.store.applyInventoryPolicy(ctx, "listeners", "current-network-namespace", listeners, time.Now().UTC(), inventoryPolicy{expire: listenerRetention})
	}
	if netErr != nil {
		e.Status("listeners", "warning", "Tarama tamamlanamadı; önceki gözlemler korundu: "+netErr.Error())
	} else {
		e.Status("listeners", "watching", fmt.Sprintf("%d dinleme noktası açık. Geçici istemci soketleri ve loopback'teki rastgele portlar sayılmaz; kapanan portlar 7 gün sessizce tutulur.", len(listeners)))
	}
	connErr := netErr
	if connErr == nil && procErr != nil {
		connErr = procErr
	}
	if connErr == nil {
		_, connErr = e.store.applyInventoryPolicy(ctx, "connections", connectionScope, connections, time.Now().UTC(), inventoryPolicy{expire: programRetention})
	}
	if connErr != nil {
		e.Status("connections", "warning", "Tarama tamamlanamadı; önceki gözlemler korundu: "+connErr.Error())
	} else {
		e.Status("connections", "watching", fmt.Sprintf("Şu an %d program ağ kullanıyor. Yalnız ilk kez internete çıkan programlar olay üretir; kısa ömürlü bağlantılar görülmeyebilir.", len(connections)))
	}
	if ctx.Err() != nil {
		return
	}
	rules, err := scanFirewall(ctx)
	if err == nil {
		_, err = e.store.ApplyInventory(ctx, "firewall_rules", "nftables", rules, time.Now().UTC())
	}
	switch {
	case err == errFirewallPrivilege:
		e.Status("firewall_rules", "limited", err.Error()+"; kullanıcı servisinde bu sensör pasif. Yetki otomatik yükseltilmez.")
	case err != nil:
		e.Status("firewall_rules", "warning", err.Error()+"; eski gözlemler korunur.")
	default:
		e.Status("firewall_rules", "watching", "nftables kuralları salt okunur izleniyor; legacy iptables ve diğer namespace'ler kapsam dışıdır.")
	}
}

func summarizePaths(paths []string) string {
	if len(paths) <= 3 {
		return strings.Join(paths, ", ")
	}
	return fmt.Sprintf("%s ve %d yol daha", strings.Join(paths[:3], ", "), len(paths)-3)
}
