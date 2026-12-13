package personal

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"fmt"
	"sort"
	"time"
)

// Observation is a bounded, content-free description: files contain hashes, never contents.
type Observation struct {
	ID        string            `json:"id"`
	Label     string            `json:"label"`
	Values    map[string]string `json:"values"`
	Reason    string            `json:"reason"`
	Severity  string            `json:"severity"`
	FirstSeen time.Time         `json:"first_seen"`
	LastSeen  time.Time         `json:"last_seen"`
}
type Change struct {
	Scope  string       `json:"scope"`
	Action string       `json:"action"`
	Before *Observation `json:"before,omitempty"`
	After  *Observation `json:"after,omitempty"`
}
type InventoryScope struct {
	Sensor   string    `json:"sensor"`
	Scope    string    `json:"scope"`
	Observed time.Time `json:"observed"`
	Count    int       `json:"count"`
}
type InventoryItem struct {
	Sensor string `json:"sensor"`
	Scope  string `json:"scope"`
	Observation
}
type InventoryView struct {
	Scopes    []InventoryScope `json:"scopes"`
	Items     []InventoryItem  `json:"items"`
	Truncated bool             `json:"truncated"`
}

var endpointSensors = []string{"listeners", "startup", "files", "processes", "connections", "firewall_rules"}

func validSensor(sensor string) bool {
	for _, name := range endpointSensors {
		if name == sensor {
			return true
		}
	}
	return false
}

// inventoryPolicy describes how objects missing from a scan are treated.
//
//   - expire == 0, complete: missing objects are removed and reported.
//   - expire == 0, !complete: missing objects are kept (visibility was partial).
//   - expire > 0: missing objects are kept silently until they have not been
//     seen for expire, then dropped without an event. Used for volatile sensors
//     (ports, programs, connections) where "disappeared" is normal behaviour and
//     reporting it only produces noise.
type inventoryPolicy struct {
	complete bool
	expire   time.Duration
}

// inventoryRefresh bounds how stale per-object LastSeen may become when a scan
// finds no change. Unchanged scans only touch the scope's observed time instead
// of rewriting the whole reference every interval.
const inventoryRefresh = 10 * time.Minute

// ApplyInventory commits the reference and its events together. An unsuccessful
// collector must never call this method: missing visibility is not deletion.
func (s *Store) ApplyInventory(ctx context.Context, sensor, scope string, items []Observation, now time.Time) (int, error) {
	return s.applyInventoryPolicy(ctx, sensor, scope, items, now, inventoryPolicy{complete: true})
}
func (s *Store) applyInventory(ctx context.Context, sensor, scope string, items []Observation, now time.Time, complete bool) (int, error) {
	return s.applyInventoryPolicy(ctx, sensor, scope, items, now, inventoryPolicy{complete: complete})
}
func (s *Store) applyInventoryPolicy(ctx context.Context, sensor, scope string, items []Observation, now time.Time, policy inventoryPolicy) (int, error) {
	if !validSensor(sensor) || scope == "" || len(items) > 10000 {
		return 0, fmt.Errorf("invalid inventory scope or size")
	}
	next := make(map[string]Observation, len(items))
	for _, item := range items {
		if item.ID == "" {
			return 0, fmt.Errorf("empty object identity")
		}
		if _, exists := next[item.ID]; exists {
			return 0, fmt.Errorf("duplicate object identity")
		}
		next[item.ID] = item
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	old := map[string]Observation{}
	var raw string
	var revision int64
	err = tx.QueryRowContext(ctx, `SELECT revision,payload FROM personal_inventory WHERE sensor=? AND scope=?`, sensor, scope).Scan(&revision, &raw)
	baseline := err == sql.ErrNoRows
	if err != nil && !baseline {
		return 0, err
	}
	if !baseline {
		if err := json.Unmarshal([]byte(raw), &old); err != nil {
			return 0, err
		}
	}
	revision++
	changes := []Change{}
	for id, item := range next {
		previous, exists := old[id]
		item.FirstSeen = now
		item.LastSeen = now
		if exists {
			item.FirstSeen = previous.FirstSeen
		}
		next[id] = item
		if baseline {
			continue
		}
		if !exists {
			current := item
			changes = append(changes, Change{Scope: scope, Action: "added", After: &current})
			continue
		}
		before, _ := json.Marshal(previous.Values)
		after, _ := json.Marshal(item.Values)
		if string(before) != string(after) || previous.Reason != item.Reason {
			current := item
			prev := previous
			changes = append(changes, Change{Scope: scope, Action: "changed", Before: &prev, After: &current})
		}
	}
	switch {
	case policy.expire > 0:
		for id, item := range old {
			if _, exists := next[id]; !exists && now.Sub(item.LastSeen) < policy.expire {
				next[id] = item
			}
		}
	case !policy.complete:
		for id, item := range old {
			if _, exists := next[id]; !exists {
				next[id] = item
			}
		}
	}
	if len(next) > 10000 {
		return 0, fmt.Errorf("retained inventory exceeds limit")
	}
	if !baseline && policy.complete && policy.expire == 0 {
		for id, item := range old {
			if _, exists := next[id]; !exists {
				prev := item
				changes = append(changes, Change{Scope: scope, Action: "removed", Before: &prev})
			}
		}
	}
	if !baseline && len(changes) == 0 && sameObjects(old, next) && now.Sub(lastWrite(old)) < inventoryRefresh {
		if _, err := tx.ExecContext(ctx, `UPDATE personal_inventory SET observed=? WHERE sensor=? AND scope=?`, now.UnixMilli(), sensor, scope); err != nil {
			return 0, err
		}
		return 0, tx.Commit()
	}
	sort.Slice(changes, func(i, j int) bool { return changeObject(changes[i]).ID < changeObject(changes[j]).ID })
	for _, change := range changes {
		item := changeObject(change)
		level := item.Severity
		if level == "" || change.Action == "removed" {
			level = "info"
		}
		evidence := fmt.Sprintf("%s: %s. %s Gözlem zamanı kaydedildi; değişikliğin kesin zamanı bilinmiyor. Bu bulgu tek başına saldırı kanıtı değildir.", map[string]string{"added": "İlk kez gözlendi", "changed": "Değişiklik gözlendi", "removed": "Artık gözlenmiyor"}[change.Action], item.Label, item.Reason)
		event := Event{Time: now, Source: sensor, Kind: "endpoint_" + change.Action, Severity: level, Evidence: evidence, Change: &change}
		event.Key = fmt.Sprintf("inventory:%x:%d:%x", sha256.Sum256([]byte(sensor+"\x00"+scope)), revision, sha256.Sum256([]byte(item.ID)))
		payload, err := json.Marshal(event)
		if err != nil {
			return 0, err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO personal_events(event_key,time,source,kind,source_ip,payload) VALUES(?,?,?,?,?,?)`, event.Key, now.UnixMilli(), sensor, event.Kind, "", string(payload)); err != nil {
			return 0, err
		}
	}
	payload, err := json.Marshal(next)
	if err != nil {
		return 0, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO personal_inventory(sensor,scope,revision,observed,payload) VALUES(?,?,?,?,?) ON CONFLICT(sensor,scope) DO UPDATE SET revision=excluded.revision,observed=excluded.observed,payload=excluded.payload`, sensor, scope, revision, now.UnixMilli(), string(payload))
	if err != nil {
		return 0, err
	}
	return len(changes), tx.Commit()
}
func sameObjects(a, b map[string]Observation) bool {
	if len(a) != len(b) {
		return false
	}
	for id := range a {
		if _, ok := b[id]; !ok {
			return false
		}
	}
	return true
}
func lastWrite(items map[string]Observation) time.Time {
	var latest time.Time
	for _, item := range items {
		if item.LastSeen.After(latest) {
			latest = item.LastSeen
		}
	}
	return latest
}
func changeObject(change Change) *Observation {
	if change.After != nil {
		return change.After
	}
	return change.Before
}

func (s *Store) Inventory(sensor string, offset int) (InventoryView, error) {
	view := InventoryView{Scopes: []InventoryScope{}, Items: []InventoryItem{}}
	rows, err := s.db.Query(`SELECT sensor,scope,observed,payload FROM personal_inventory ORDER BY sensor,scope`)
	if err != nil {
		return view, err
	}
	defer rows.Close()
	seen := 0
	for rows.Next() {
		var scope InventoryScope
		var observed int64
		var raw string
		if err := rows.Scan(&scope.Sensor, &scope.Scope, &observed, &raw); err != nil {
			return view, err
		}
		items := map[string]Observation{}
		if err := json.Unmarshal([]byte(raw), &items); err != nil {
			return view, err
		}
		scope.Observed = time.UnixMilli(observed).UTC()
		scope.Count = len(items)
		view.Scopes = append(view.Scopes, scope)
		if sensor != "" && sensor != scope.Sensor {
			continue
		}
		keys := make([]string, 0, len(items))
		for id := range items {
			keys = append(keys, id)
		}
		sort.Strings(keys)
		for _, id := range keys {
			seen++
			if seen <= offset {
				continue
			}
			if len(view.Items) == 200 {
				view.Truncated = true
				continue
			}
			view.Items = append(view.Items, InventoryItem{Sensor: scope.Sensor, Scope: scope.Scope, Observation: items[id]})
		}
	}
	return view, rows.Err()
}

func (s *Store) EndpointEvents() ([]Event, error) {
	rows, err := s.db.Query(`SELECT id,payload FROM personal_events WHERE kind IN ('endpoint_added','endpoint_changed','endpoint_removed') ORDER BY id DESC LIMIT 200`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Event{}
	for rows.Next() {
		var event Event
		var id int64
		var raw string
		if err := rows.Scan(&id, &raw); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(raw), &event); err != nil {
			return nil, err
		}
		event.ID = id
		out = append(out, event)
	}
	return out, rows.Err()
}
