package registry

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/jmoiron/sqlx"
	"github.com/kabili207/mesh-mqtt-server/pkg/models"
	mqttstore "github.com/kabili207/mesh-mqtt-server/pkg/store"
)

var keyD = strings.Repeat("d", 64)

func pathSet(t *testing.T, s *Store) map[string]*Path {
	t.Helper()
	ps, err := s.Paths(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]*Path{}
	for _, p := range ps {
		out[p.FromKey[:1]+">"+p.ToKey[:1]] = p
	}
	return out
}

func TestBridgePaths(t *testing.T) {
	s, ctx := newTestStore(t), context.Background()
	s.UpsertHeard(ctx, []Heard{{Key: keyC, Name: "Charlie", Role: "repeater", Add: true}, {Key: keyD, Name: "Delta", Role: "repeater", Add: true}})
	a, b, c, d := own(t, s, keyA, owner), own(t, s, keyB, other), own(t, s, keyC, other), own(t, s, keyD, admin)
	id, err := s.CreateBridge(ctx, "Test bridge", a.ID, owner)
	if err != nil {
		t.Fatal(err)
	}
	put := func(m Member) {
		t.Helper()
		m.BridgeID = id
		if err := s.SaveMember(ctx, m, owner); err != nil {
			t.Fatal(err)
		}
	}
	put(Member{RadioID: b.ID, Sends: true})                                                          // only sends
	put(Member{RadioID: c.ID, Sends: true, Since: day("2026-12-10")})                                // only sends
	put(Member{RadioID: d.ID, Sends: true, Receives: true, Until: day("2026-12-05"), Publish: true}) // gone before Charlie came
	ps := pathSet(t, s)
	want := []string{"b>a", "c>a", "a>d", "d>a", "b>d"}
	for _, w := range want {
		if ps[w] == nil {
			t.Errorf("missing path %s", w)
		}
	}
	if len(ps) != len(want) {
		t.Errorf("%d paths, want %d: %v", len(ps), len(want), ps)
	}
	if p := ps["c>a"]; p != nil && (p.Since == nil || p.Since.Format("2006-01-02") != "2026-12-10" || p.Until != nil) {
		t.Errorf("Charlie's path = %+v", p)
	}
}

func TestBridgeMatesAreNotSuspicious(t *testing.T) {
	s, ctx := newTestStore(t), context.Background()
	a, b := own(t, s, keyA, owner), own(t, s, keyB, other)
	s.Suspect(ctx, [][2]string{{keyA, keyB}})
	if ls, _ := s.Unexplained(ctx); len(ls) != 1 {
		t.Fatalf("%d unexplained links, want 1", len(ls))
	}
	id, _ := s.CreateBridge(ctx, "Test bridge", a.ID, owner)
	s.SaveMember(ctx, Member{BridgeID: id, RadioID: b.ID, Sends: true, Receives: true}, other)
	q, err := s.Questions(ctx, owner)
	ls, _ := s.Unexplained(ctx)
	if err != nil || len(q) != 0 || len(ls) != 0 {
		t.Errorf("still asking about a pair on one bridge: %d questions, %d unexplained (%v)", len(q), len(ls), err)
	}
}

func TestMQTTBridgeFillsItselfIn(t *testing.T) {
	s, ctx := newTestStore(t), context.Background()
	root := sqlx.MustConnect("postgres", os.Getenv("REGISTRY_TEST_DB"))
	defer root.Close()
	a, b := own(t, s, keyA, owner), own(t, s, keyB, other)
	mqtt := mqttstore.NewBridgeNodeStore(root)
	seen := func(nodes ...models.BridgeNode) {
		t.Helper()
		if err := mqtt.Seen(nodes); err != nil {
			t.Fatal(err)
		}
		if ready, err := s.SyncBridgeNodes(ctx); err != nil || !ready {
			t.Fatalf("SyncBridgeNodes = %v, %v", ready, err)
		}
	}
	seen(models.BridgeNode{PubKey: keyA, Topic: "t", Certain: true, Receives: true}, models.BridgeNode{PubKey: keyB, Topic: "t", Receives: true},
		models.BridgeNode{PubKey: keyC, Topic: "other", Certain: true, Receives: true})
	if len(pathSet(t, s)) != 0 {
		t.Error("an unsure node, or one on another topic, was linked")
	}
	q, err := s.BridgeQuestions(ctx, other)
	if err != nil || len(q) != 1 || q[0].RadioID != b.ID {
		t.Fatalf("questions = %v, %v", q, err)
	}
	bridge := q[0].BridgeID
	if err := s.ConfirmMember(ctx, bridge, b.ID, other); err != nil {
		t.Fatal(err)
	}
	seen(models.BridgeNode{PubKey: keyB, Topic: "t", Receives: true}) // still unsure, but it was answered
	if ps := pathSet(t, s); ps["a>b"] == nil || ps["b>a"] == nil {
		t.Errorf("paths after a yes = %v", ps)
	}

	// A node silent for a week has left, and comes back when it's heard again
	root.MustExec(`UPDATE mc_bridge_nodes SET first_seen = NOW() - INTERVAL '30 days', last_seen = NOW() - INTERVAL '10 days' WHERE pub_key = $1`, keyA)
	s.SyncBridgeNodes(ctx)
	if m, _ := s.MembershipsOf(ctx, a.ID); len(m) != 1 || m[0].Until == nil {
		t.Errorf("silent node = %+v", m)
	}
	seen(models.BridgeNode{PubKey: keyA, Topic: "t", Certain: true, Receives: true})
	if m, _ := s.MembershipsOf(ctx, a.ID); len(m) != 1 || m[0].Until != nil {
		t.Errorf("returned node = %+v", m)
	}

	// Once a person says otherwise, the server doesn't put it back
	s.RemoveMember(ctx, bridge, a.ID, owner)
	seen(models.BridgeNode{PubKey: keyA, Topic: "t", Certain: true, Receives: true})
	if m, _ := s.MembershipsOf(ctx, a.ID); len(m) != 0 {
		t.Error("a removed node was added back")
	}
}

func TestSyncWithoutTheMQTTServersTable(t *testing.T) {
	s := newTestStore(t)
	root := sqlx.MustConnect("postgres", os.Getenv("REGISTRY_TEST_DB"))
	defer root.Close()
	root.MustExec(`REVOKE SELECT ON mc_bridge_nodes FROM node_registry`)
	if ready, err := s.SyncBridgeNodes(context.Background()); ready || err != nil {
		t.Errorf("without access = %v, %v", ready, err)
	}
	root.MustExec(`DROP TABLE mc_bridge_nodes`)
	if ready, err := s.SyncBridgeNodes(context.Background()); ready || err != nil {
		t.Errorf("without the table = %v, %v", ready, err)
	}
}

func TestBridgePagesAreMembersOnly(t *testing.T) {
	s, ctx := newTestStore(t), context.Background()
	a, bravo := own(t, s, keyA, owner), own(t, s, keyB, other)
	b := newBrowser(t, s)
	b.app.Public = true

	rec := b.do(owner, "POST", "/bridges", url.Values{"name": {"SECRET-BRIDGE"}, "node": {keyA}})
	page := rec.Header().Get("Location")
	if rec.Code != http.StatusSeeOther || !strings.HasPrefix(page, "/bridges/") {
		t.Fatalf("creating = %d to %q", rec.Code, page)
	}
	bs, _ := s.BridgesFor(ctx, owner)
	join := "/join/" + *bs[0].JoinToken
	if !strings.Contains(b.do(owner, "GET", page, nil).Body.String(), "https://nodes.example"+join) {
		t.Error("the bridge's page doesn't show its join link")
	}
	if rec := b.do(other, "GET", page, nil); rec.Code != http.StatusNotFound {
		t.Errorf("a stranger opening the bridge = %d", rec.Code)
	}
	if strings.Contains(b.do(other, "GET", "/bridges", nil).Body.String(), "SECRET-BRIDGE") {
		t.Error("a stranger can list the bridge")
	}
	if rec := b.do(other, "POST", page, url.Values{"action": {"add"}, "node": {keyB}}); rec.Code != http.StatusNotFound {
		t.Errorf("a stranger adding themselves without the link = %d", rec.Code)
	}
	// Members can't sign other people's nodes up, and can't join with a node that isn't theirs
	if rec := b.do(owner, "POST", page, url.Values{"action": {"add"}, "node": {keyB}}); rec.Code != http.StatusForbidden {
		t.Errorf("adding someone else's node = %d", rec.Code)
	}
	if rec := b.do(other, "POST", join, url.Values{"node": {keyA}, "direction": {"both"}}); rec.Code != http.StatusForbidden {
		t.Errorf("joining with someone else's node = %d", rec.Code)
	}

	// The join link survives logging in
	rec = b.do(0, "GET", join, nil)
	req := httptest.NewRequest("GET", "https://nodes.example/", nil)
	session, _ := b.app.Login.Session(req)
	session.Values["user_id"] = other
	req.AddCookie(rec.Result().Cookies()[0])
	back := httptest.NewRecorder()
	b.h.ServeHTTP(back, req)
	if back.Header().Get("Location") != join {
		t.Errorf("after logging in, sent to %q", back.Header().Get("Location"))
	}

	if rec := b.do(other, "POST", join, url.Values{"node": {keyB}, "direction": {"both"}, "publish": {"1"}}); rec.Code != http.StatusSeeOther {
		t.Fatalf("joining = %d: %s", rec.Code, rec.Body)
	}
	if !strings.Contains(b.do(other, "GET", page, nil).Body.String(), "Alpha") {
		t.Error("a new member can't see the bridge")
	}
	// Bravo's operator agreed to show it, Alpha's hasn't
	public := func() string { return b.do(0, "GET", "/nodes/"+keyB, nil).Body.String() }
	if strings.Contains(public(), "Alpha") {
		t.Error("published with only one operator's agreement")
	}
	if rec := b.do(other, "POST", page, url.Values{"action": {"save"}, "node": {keyA}, "publish": {"1"}}); rec.Code != http.StatusForbidden {
		t.Errorf("changing another member's node = %d", rec.Code)
	}
	b.do(admin, "POST", page, url.Values{"action": {"save"}, "node": {keyA}, "publish": {"1"}})
	if strings.Contains(public(), "Alpha") {
		t.Error("an admin agreed to publish on an operator's behalf")
	}
	b.do(owner, "POST", page, url.Values{"action": {"save"}, "node": {keyA}, "publish": {"1"}})
	if body := public(); !strings.Contains(body, "Alpha") || strings.Contains(body, "SECRET-BRIDGE") {
		t.Error("both agreed: the page should name Alpha and never the bridge")
	}

	// Only the creator and admins manage it, and an old link stops working
	if rec := b.do(other, "POST", page, url.Values{"action": {"new-link"}}); rec.Code != http.StatusForbidden {
		t.Errorf("a member replacing the link = %d", rec.Code)
	}
	b.do(owner, "POST", page, url.Values{"action": {"new-link"}})
	if rec := b.do(other, "GET", join, nil); rec.Code != http.StatusNotFound {
		t.Errorf("the replaced link = %d", rec.Code)
	}

	req = httptest.NewRequest("GET", "https://nodes.example/api/export", nil)
	req.Header.Set("Authorization", "Bearer report-token")
	rec = httptest.NewRecorder()
	b.h.ServeHTTP(rec, req)
	var out struct {
		Paths []exportPath `json:"bridge_paths"`
	}
	json.Unmarshal(rec.Body.Bytes(), &out)
	if len(out.Paths) != 2 || !out.Paths[0].Public || strings.Contains(rec.Body.String(), "SECRET-BRIDGE") {
		t.Errorf("export = %s", rec.Body)
	}

	// Leaving takes away access
	b.do(other, "POST", page, url.Values{"action": {"remove"}, "node": {keyB}})
	if rec := b.do(other, "GET", page, nil); rec.Code != http.StatusNotFound {
		t.Errorf("a former member opening the bridge = %d", rec.Code)
	}
	_, _ = a, bravo
}

func TestExistingLinksSurviveTheUpgrade(t *testing.T) {
	s, ctx := newTestStore(t), context.Background()
	root := sqlx.MustConnect("postgres", os.Getenv("REGISTRY_TEST_DB"))
	defer root.Close()
	down, err := os.ReadFile("migrations/0002_bridges.down.sql")
	if err != nil {
		t.Fatal(err)
	}
	root.MustExec(string(down) + `UPDATE registry.schema_migrations SET version = 1`)
	root.MustExec(`INSERT INTO registry.links (radio_a, radio_b) SELECT MIN(id), MAX(id) FROM registry.radios;
		INSERT INTO registry.link_answers (link_id, radio_id, non_rf, radio, how) SELECT l.id, l.radio_a, TRUE, 'never', 'kept' FROM registry.links l`)
	if err := s.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	ls, err := s.AllLinks(ctx)
	if err != nil || len(ls) != 1 || ls[0].MineHow != "kept" || !isTrue(ls[0].MineNonRF) {
		t.Errorf("links after upgrading = %+v, %v", ls, err)
	}
}
