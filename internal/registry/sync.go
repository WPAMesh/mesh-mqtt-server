package registry

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
)

// Syncer keeps radios' names, positions and last-heard times current from
// CoreScope, and confirms claims it has now heard the code for.
type Syncer struct {
	Store   *Store
	BaseURL string
	// Regions are the CoreScope region tags whose repeaters are added
	// automatically. Radios already known are updated whatever their region.
	Regions []string

	client http.Client
	mu     sync.Mutex
	last   time.Time
	warned bool
}

// Run syncs now and then every interval, until ctx ends.
func (s *Syncer) Run(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		if err := s.Sync(ctx, interval/2); err != nil && ctx.Err() == nil {
			slog.Error("registry sync failed", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Sync reads CoreScope unless the last read was less than maxAge ago.
func (s *Syncer) Sync(ctx context.Context, maxAge time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if time.Since(s.last) < maxAge {
		return nil
	}
	s.last = time.Now() // failures count too, so a broken CoreScope isn't hammered
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()

	var heard []Heard
	const page = 500
	for off := 0; ; off += page {
		nodes, more, err := s.fetch(ctx, page, off)
		if err != nil {
			return err
		}
		for _, n := range nodes {
			if h, ok := n.heard(s.Regions); ok {
				heard = append(heard, h)
			}
		}
		if !more || len(nodes) == 0 {
			break
		}
	}
	if err := s.Store.UpsertHeard(ctx, heard); err != nil {
		return err
	}
	if err := s.Store.ImportObserverClaims(ctx); err != nil {
		return err
	}
	ready, err := s.Store.SyncBridgeNodes(ctx)
	if err != nil {
		return err
	}
	if !ready && !s.warned {
		slog.Warn("MQTT bridge members aren't filled in: the MQTT server needs updating, or this account needs SELECT on mc_bridge_nodes")
	}
	s.warned = !ready
	n, err := s.Store.ConfirmHeardClaims(ctx)
	if n > 0 {
		slog.Info("claims confirmed by code", "count", n)
	}
	return err
}

type scopeNode struct {
	PublicKey string   `json:"public_key"`
	Name      string   `json:"name"`
	Role      string   `json:"role"`
	Lat       *float64 `json:"lat"`
	Lon       *float64 `json:"lon"`
	LastHeard string   `json:"last_heard"`
	Placement *struct {
		Regions []string `json:"regions"`
	} `json:"region_placement"`
}

func (n scopeNode) heard(regions []string) (Heard, bool) {
	key, ok := NormalizeKey(n.PublicKey)
	if !ok || (n.Role != "repeater" && n.Role != "room") {
		return Heard{}, false
	}
	h := Heard{Key: key, Name: strings.TrimSpace(n.Name), Role: n.Role, Lat: n.Lat, Lon: n.Lon}
	if t, err := time.Parse(time.RFC3339, n.LastHeard); err == nil {
		h.LastHeard = &t
	}
	if n.Placement != nil {
		h.Add = slices.ContainsFunc(n.Placement.Regions, func(r string) bool { return slices.Contains(regions, r) })
	}
	return h, true
}

func (s *Syncer) fetch(ctx context.Context, limit, offset int) ([]scopeNode, bool, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", fmt.Sprintf("%s/api/nodes?limit=%d&offset=%d", strings.TrimRight(s.BaseURL, "/"), limit, offset), nil)
	if err != nil {
		return nil, false, err
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, false, fmt.Errorf("CoreScope answered %s", resp.Status)
	}
	var body struct {
		Nodes   []scopeNode `json:"nodes"`
		HasMore bool        `json:"has_more"`
	}
	err = json.NewDecoder(io.LimitReader(resp.Body, 32<<20)).Decode(&body)
	return body.Nodes, body.HasMore, err
}

// ImportRoster adds the radios in the weekly report's core_roster.csv. It
// only needs the public_key column, and uses display_name and role if present.
func ImportRoster(ctx context.Context, s *Store, r io.Reader) (int, error) {
	rows, err := csv.NewReader(r).ReadAll()
	if err != nil {
		return 0, err
	}
	if len(rows) == 0 {
		return 0, fmt.Errorf("the file is empty")
	}
	col := map[string]int{}
	for i, name := range rows[0] {
		col[strings.TrimPrefix(strings.TrimSpace(name), "\ufeff")] = i
	}
	if _, ok := col["public_key"]; !ok {
		return 0, fmt.Errorf("the file has no public_key column")
	}
	field := func(row []string, name string) string {
		if i, ok := col[name]; ok {
			return strings.TrimSpace(row[i])
		}
		return ""
	}
	var hs []Heard
	for i, row := range rows[1:] {
		key, ok := NormalizeKey(field(row, "public_key"))
		if !ok {
			return 0, fmt.Errorf("line %d: not a public key", i+2)
		}
		hs = append(hs, Heard{Key: key, Name: field(row, "display_name"), Role: field(row, "role"), Add: true})
	}
	return len(hs), s.UpsertHeard(ctx, hs)
}
