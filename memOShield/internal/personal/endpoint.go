package personal

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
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
		return nil, fmt.Errorf("nftables okunamadı (mevcut kullanıcıda CAP_NET_ADMIN yetkisi olmayabilir): %w", err)
	}
	return firewallObservation(output.Bytes())
}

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
		for _, path := range group.paths {
			if ctx.Err() != nil {
				return
			}
			items, err := scanPath(path)
			if err == nil {
				var n int
				n, err = e.store.ApplyInventory(ctx, group.name, path, items, time.Now().UTC())
				changes += n
			}
			if err != nil {
				failures++
				if detail == "" {
					detail = fmt.Sprintf("%s: %v", path, err)
				}
			}
		}
		if failures > 0 {
			e.Status(group.name, "warning", fmt.Sprintf("%d/%d kapsam okunamadı; bu kapsamlarda önceki gözlemler korundu. %s", failures, len(group.paths), detail))
		} else {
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
		_, err := e.store.applyInventory(ctx, "processes", "current-user", proc.Items, time.Now().UTC(), !proc.Incomplete)
		if err != nil {
			e.Status("processes", "error", err.Error())
		} else if proc.Incomplete {
			e.Status("processes", "warning", "Bazı süreçler okunamadı. Görülebilen bu kullanıcıya ait programlar kaydedildi; görünmeyen önceki kayıtlar kaldırılmadı.")
		} else {
			e.Status("processes", "watching", fmt.Sprintf("Bu kullanıcıya ait %d yürütülebilir dosya gözlendi. Diğer kullanıcılar ve taramalar arasında biten süreçler kapsam dışıdır.", len(proc.Items)))
		}
	}
	listeners, connections, netErr := scanNetwork("/proc", proc, os.Getuid())
	for _, group := range []struct {
		name  string
		items []Observation
	}{{"listeners", listeners}, {"connections", connections}} {
		err := netErr
		if err == nil && group.name == "connections" && procErr != nil {
			err = procErr
		}
		if err == nil {
			_, err = e.store.applyInventory(ctx, group.name, "current-network-namespace", group.items, time.Now().UTC(), group.name == "listeners" || !proc.Incomplete)
		}
		if err != nil {
			e.Status(group.name, "warning", "Tarama tamamlanamadı; önceki gözlemler korundu: "+err.Error())
		} else if group.name == "connections" {
			e.Status(group.name, "watching", "Bu kullanıcının görünür TCP/UDP uzak uçları. Bağlantı yönü kesin değil; kısa ömürlü bağlantılar ve diğer ağ namespace'leri görülmeyebilir.")
			if proc.Incomplete {
				e.Status(group.name, "warning", "Süreç eşlemesi kısmi; önceki görünmeyen bağlantılar kaldırılmadı. Yalnız bu kullanıcı ve mevcut ağ namespace'i izlenir.")
			}
		} else {
			e.Status(group.name, "watching", fmt.Sprintf("%d TCP dinleyicisi / bağlı olmayan UDP soketi; mevcut ağ namespace'i. Açık port tek başına saldırı değildir.", len(group.items)))
		}
	}
	if ctx.Err() != nil {
		return
	}
	rules, err := scanFirewall(ctx)
	if err == nil {
		_, err = e.store.ApplyInventory(ctx, "firewall_rules", "nftables", rules, time.Now().UTC())
	}
	if err != nil {
		e.Status("firewall_rules", "warning", err.Error()+"; eski gözlemler korunur. Yetki otomatik yükseltilmez.")
	} else {
		e.Status("firewall_rules", "watching", "nftables kuralları salt okunur izleniyor; legacy iptables ve diğer namespace'ler kapsam dışıdır.")
	}
}
