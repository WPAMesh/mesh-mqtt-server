package registry

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jmoiron/sqlx"
	"github.com/kabili207/mesh-mqtt-server/pkg/login"
	mqttstore "github.com/kabili207/mesh-mqtt-server/pkg/store"
	_ "github.com/lib/pq"
)

const (
	owner = 1 // user IDs, in the order newTestStore adds them
	other = 2
	admin = 3
)

var (
	keyA = strings.Repeat("a", 64)
	keyB = strings.Repeat("b", 64)
	keyC = strings.Repeat("c", 64)
)

// newTestStore sets up an empty database named by REGISTRY_TEST_DB, an
// address such as postgres://postgres@localhost/registry_test. It wipes that
// database. The store connects as an account with only the README's grants.
func newTestStore(t *testing.T) *Store {
	t.Helper()
	dsn := os.Getenv("REGISTRY_TEST_DB")
	if dsn == "" {
		t.Skip("REGISTRY_TEST_DB is not set")
	}
	root := sqlx.MustConnect("postgres", dsn)
	t.Cleanup(func() { root.Close() })
	root.MustExec(`DROP SCHEMA IF EXISTS registry CASCADE; DROP SCHEMA public CASCADE; CREATE SCHEMA public;`)
	mqtt, err := mqttstore.New(root)
	if err != nil {
		t.Fatal(err)
	}
	if err := mqtt.RunMigrations(); err != nil {
		t.Fatal(err)
	}
	readme, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	_, grants, _ := strings.Cut(string(readme), "```sql\nCREATE ROLE node_registry LOGIN PASSWORD '...';\n")
	grants, _, _ = strings.Cut(grants, "```")
	root.MustExec(`DO $$ BEGIN CREATE ROLE node_registry LOGIN PASSWORD 'test'; EXCEPTION WHEN duplicate_object THEN NULL; END $$;` + grants)
	root.MustExec(`INSERT INTO users (display_name, discord_id, mqtt_user, password_hash, salt, is_admin) VALUES
		('Owner', 1, 'owner', 'x', 'x', FALSE), ('Other', 2, 'other', 'x', 'x', FALSE), ('Admin', 3, 'admin', 'x', 'x', TRUE)`)

	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	u.User = url.UserPassword("node_registry", "test")
	q := u.Query()
	q.Set("binary_parameters", "yes")
	u.RawQuery = q.Encode()
	db := sqlx.MustConnect("postgres", u.String())
	t.Cleanup(func() { db.Close() })
	s := NewStore(db)
	for range 2 { // the second run must find nothing to do
		if err := s.Migrate(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	// The MQTT server must still start afterwards
	if err := mqtt.RunMigrations(); err != nil {
		t.Fatalf("MQTT server's migrations after the registry's: %v", err)
	}
	if err := s.UpsertHeard(context.Background(), []Heard{
		{Key: keyA, Name: "Alpha", Role: "repeater", Lat: ptr(40.44), Lon: ptr(-79.99), Add: true},
		{Key: keyB, Name: "Bravo", Role: "repeater", Add: true},
		{Key: keyC, Name: "Unknown to us", Role: "repeater"},
	}); err != nil {
		t.Fatal(err)
	}
	return s
}

func ptr[T any](v T) *T { return &v }

func own(t *testing.T, s *Store, key string, user int) *Radio {
	t.Helper()
	c, err := s.StartClaim(context.Background(), key, user)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Approve(context.Background(), c.ID); err != nil {
		t.Fatal(err)
	}
	return find(t, s, key)
}

func find(t *testing.T, s *Store, key string) *Radio {
	t.Helper()
	r, err := s.ByKey(context.Background(), key)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func day(s string) *time.Time {
	d, err := time.Parse(time.DateOnly, s)
	if err != nil {
		panic(err)
	}
	return &d
}

func TestOnlyWantedRadiosAreAdded(t *testing.T) {
	s := newTestStore(t)
	if _, err := s.ByKey(context.Background(), keyC); !errors.Is(err, ErrNotFound) {
		t.Errorf("a radio outside our regions was added: %v", err)
	}
}

func TestMembersNeverSeePasswords(t *testing.T) {
	s := newTestStore(t)
	if _, err := s.db.Exec(`SELECT password_hash FROM users`); err == nil {
		t.Error("the registry's account can read password hashes")
	}
	if _, err := s.db.Exec(`SELECT 1 FROM oauth_tokens`); err == nil {
		t.Error("the registry's account can read Discord tokens")
	}
	m := NewMembers(s.db)
	u, err := m.GetByID(admin)
	if err != nil || !u.IsAdminOrAbove() || u.PasswordHash != "" {
		t.Errorf("GetByID = %+v, %v", u, err)
	}
	// A new member whose Discord name is taken as an MQTT username still gets in
	n := *u
	n.DiscordID, n.UserName = ptr(int64(99)), "owner"
	if err := m.AddUser(&n); err != nil {
		t.Fatal(err)
	}
	if u, err = m.GetByDiscordID(99); err != nil || u == nil || u.UserName != "owner-99" {
		t.Errorf("new member = %+v, %v", u, err)
	}
	if err := m.SetAdminStatus(owner, true); err != nil {
		t.Error(err)
	}
}

func TestClaimByCode(t *testing.T) {
	s, ctx := newTestStore(t), context.Background()
	mine, err := s.StartClaim(ctx, keyA, owner)
	if err != nil {
		t.Fatal(err)
	}
	theirs, err := s.StartClaim(ctx, keyA, other)
	if err != nil {
		t.Fatal(err)
	}
	if again, _ := s.StartClaim(ctx, keyA, owner); again.Code != mine.Code || len(mine.Code) != 5 || mine.Code == theirs.Code {
		t.Fatalf("codes: %q, again %q, other member %q", mine.Code, again.Code, theirs.Code)
	}
	if n, err := s.ConfirmHeardClaims(ctx); n != 0 || err != nil {
		t.Fatalf("confirmed %d claims before the code was heard (%v)", n, err)
	}
	s.UpsertHeard(ctx, []Heard{{Key: keyA, Name: claimName("Alpha", mine.Code)}})
	if n, err := s.ConfirmHeardClaims(ctx); n != 1 || err != nil {
		t.Fatalf("confirmed %d claims, want 1 (%v)", n, err)
	}
	if r := find(t, s, keyA); r.OwnerID == nil || *r.OwnerID != owner {
		t.Errorf("owner = %v", r.OwnerID)
	}
	// Once owned, a late code or an admin can't move it
	s.UpsertHeard(ctx, []Heard{{Key: keyA, Name: "Alpha " + theirs.Code}})
	if n, _ := s.ConfirmHeardClaims(ctx); n != 0 {
		t.Error("a second owner was confirmed")
	}
	if err := s.Approve(ctx, theirs.ID); !errors.Is(err, ErrAlreadyClaimed) {
		t.Errorf("Approve = %v", err)
	}
	if _, err := s.StartClaim(ctx, keyA, admin); !errors.Is(err, ErrAlreadyClaimed) {
		t.Errorf("StartClaim on an owned node = %v", err)
	}
}

func TestObserverClaimsCarryOver(t *testing.T) {
	s, ctx := newTestStore(t), context.Background()
	root := sqlx.MustConnect("postgres", os.Getenv("REGISTRY_TEST_DB"))
	defer root.Close()
	root.MustExec(`INSERT INTO observer_claims (user_id, pub_key, confirmed_at) VALUES (1, $1, NOW())`, strings.ToUpper(keyA))
	root.MustExec(`INSERT INTO observer_claims (user_id, pub_key) VALUES (2, $1)`, strings.ToUpper(keyB))
	for range 2 {
		if err := s.ImportObserverClaims(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if r := find(t, s, keyA); r.OwnerID == nil || *r.OwnerID != owner {
		t.Error("a confirmed observer claim wasn't carried over")
	}
	if r := find(t, s, keyB); r.OwnerID != nil {
		t.Error("an unconfirmed observer claim was carried over")
	}
}

func TestCorrectionsAndChanges(t *testing.T) {
	s, ctx := newTestStore(t), context.Background()
	id := find(t, s, keyA).ID
	save := func(b Build, on *time.Time) error { return s.SaveBuild(ctx, id, owner, b, on, "no", "county") }
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(save(Build{Status: "active", Antenna: "Stock"}, nil))
	must(save(Build{Status: "active", Antenna: "Stock antenna"}, nil)) // a typo fix
	must(save(Build{Status: "active", Antenna: "Yagi", Note: "Swapped it"}, day("2026-12-10")))
	must(save(Build{Status: "active", Antenna: "Yagi", GainDBi: ptr(9.0)}, nil)) // correcting the new one
	if err := save(Build{Status: "active", Note: "Earlier"}, day("2026-12-01")); !errors.Is(err, ErrBeforeLast) {
		t.Errorf("a change before the last one = %v", err)
	}
	h, err := s.History(ctx, id)
	must(err)
	if len(h) != 2 {
		t.Fatalf("%d builds, want 2", len(h))
	}
	if h[0].Antenna != "Yagi" || *h[0].GainDBi != 9 || h[0].Note != "Swapped it" || h[0].EffectiveFrom.Format(time.DateOnly) != "2026-12-10" {
		t.Errorf("latest = %+v", h[0])
	}
	if h[1].Antenna != "Stock antenna" || h[1].EffectiveFrom != nil {
		t.Errorf("first = %+v", h[1])
	}
	if b := find(t, s, keyA).Build; b == nil || b.Antenna != "Yagi" {
		t.Errorf("current build = %+v", b)
	}
}

func TestLinksArePublicOnlyWhenBothAgree(t *testing.T) {
	s, ctx := newTestStore(t), context.Background()
	a, b := own(t, s, keyA, owner), own(t, s, keyB, other)
	if unknown, err := s.Suspect(ctx, [][2]string{{keyB, keyA}, {keyA, keyC}}); err != nil || len(unknown) != 1 {
		t.Fatalf("Suspect = %v, %v", unknown, err)
	}
	ask := func(user int) int {
		q, err := s.Questions(ctx, user)
		if err != nil {
			t.Fatal(err)
		}
		return len(q)
	}
	if ask(owner) != 1 || ask(other) != 1 {
		t.Error("both operators should be asked about a suspected link")
	}
	yes := Answer{NonRF: ptr(true), Radio: "never", How: "secret", Publish: true}
	if err := s.AnswerLink(ctx, a.ID, b.ID, owner, yes); err != nil {
		t.Fatal(err)
	}
	link := func() *Link {
		ls, err := s.LinksOf(ctx, a.ID)
		if err != nil || len(ls) != 1 {
			t.Fatalf("links = %v, %v", ls, err)
		}
		return ls[0]
	}
	if link().Public() || ask(owner) != 0 || ask(other) != 1 {
		t.Error("one answer should not publish the link or silence the other operator's question")
	}
	yes.Publish = false
	s.AnswerLink(ctx, b.ID, a.ID, other, yes)
	if link().Public() {
		t.Error("published although one operator said no")
	}
	yes.Publish = true
	s.AnswerLink(ctx, b.ID, a.ID, other, yes)
	if !link().Public() {
		t.Error("both agreed, but it isn't public")
	}
	s.AnswerLink(ctx, b.ID, a.ID, other, Answer{NonRF: ptr(false), Radio: "usually", Publish: true})
	if link().Public() {
		t.Error("still public after one operator denied it")
	}
}

func TestOwningBothEndsAnswersOnce(t *testing.T) {
	s, ctx := newTestStore(t), context.Background()
	a, b := own(t, s, keyA, owner), own(t, s, keyB, owner)
	if err := s.AnswerLink(ctx, a.ID, b.ID, owner, Answer{NonRF: ptr(true), Radio: "usually"}); err != nil {
		t.Fatal(err)
	}
	ls, _ := s.LinksOf(ctx, b.ID)
	if len(ls) != 1 || !ls[0].MineAnswered || !ls[0].OtherAnswered {
		t.Errorf("links = %+v", ls)
	}
}

func TestSyncReadsCoreScope(t *testing.T) {
	s := newTestStore(t)
	c, err := s.StartClaim(context.Background(), keyB, other)
	if err != nil {
		t.Fatal(err)
	}
	scope := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("offset") == "0" {
			json.NewEncoder(w).Encode(map[string]any{"has_more": true, "nodes": []any{
				map[string]any{"public_key": keyB, "name": "Bravo " + c.Code, "role": "repeater", "last_heard": "2026-12-29T19:50:33Z"}}})
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"has_more": false, "nodes": []any{
			map[string]any{"public_key": keyC, "name": "New", "role": "repeater", "region_placement": map[string]any{"regions": []string{"PIT"}}},
			map[string]any{"public_key": strings.Repeat("d", 64), "name": "Far away", "role": "repeater"},
			map[string]any{"public_key": strings.Repeat("e", 64), "name": "Someone's phone", "role": "companion", "region_placement": map[string]any{"regions": []string{"PIT"}}}}})
	}))
	defer scope.Close()
	y := &Syncer{Store: s, BaseURL: scope.URL, Regions: []string{"PIT"}}
	if err := y.Sync(context.Background(), 0); err != nil {
		t.Fatal(err)
	}
	if r := find(t, s, keyB); r.OwnerID == nil || r.LastHeard == nil {
		t.Errorf("Bravo = %+v", r)
	}
	all, _ := s.All(context.Background())
	if len(all) != 3 {
		t.Errorf("%d radios, want Alpha, Bravo and New", len(all))
	}
}

// ---------- pages ----------

type browser struct {
	t   *testing.T
	app *Server
	h   http.Handler
}

func newBrowser(t *testing.T, s *Store) *browser {
	app := &Server{Store: s, BaseURL: "https://nodes.example", ReportToken: "report-token", Login: login.New(login.Options{
		BaseURL: "https://nodes.example", SessionName: "n", SessionSecret: "test", Users: NewMembers(s.db), Tokens: NoTokens{}})}
	return &browser{t, app, app.Handler()}
}

// do sends a request as a user (0 for a visitor) and returns the response.
func (b *browser) do(user int, method, path string, form url.Values) *httptest.ResponseRecorder {
	b.t.Helper()
	req := httptest.NewRequest(method, "https://nodes.example"+path, strings.NewReader(form.Encode()))
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if user != 0 {
		session, _ := b.app.Login.Session(req)
		session.Values["user_id"] = user
		rec := httptest.NewRecorder()
		if err := session.Save(req, rec); err != nil {
			b.t.Fatal(err)
		}
		c := rec.Result().Cookies()[0]
		if !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteLaxMode {
			b.t.Errorf("session cookie = %+v", c)
		}
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	b.h.ServeHTTP(rec, req)
	return rec
}

func TestWhoCanSeeWhat(t *testing.T) {
	s, ctx := newTestStore(t), context.Background()
	a, c := own(t, s, keyA, owner), own(t, s, keyB, other)
	if err := s.SaveBuild(ctx, a.ID, owner, Build{Status: "active", Hardware: "RAK4631", Lat: ptr(40.44123), Lon: ptr(-79.99123), TXPower: "SECRET-POWER"}, nil, "yes", "county"); err != nil {
		t.Fatal(err)
	}
	s.AnswerLink(ctx, a.ID, c.ID, owner, Answer{NonRF: ptr(true), Radio: "never", How: "SECRET-HOW", Publish: true})
	b := newBrowser(t, s)
	page := "/nodes/" + keyA

	if rec := b.do(0, "GET", page, nil); rec.Code != http.StatusSeeOther {
		t.Errorf("visitors got %d while public pages are off", rec.Code)
	}
	b.app.Public = true
	private := []string{"40.44123", "SECRET-POWER", "SECRET-HOW", "Bravo"}
	for name, c := range map[string]struct {
		user    int
		path    string
		private bool
	}{
		"visitor": {0, page, false}, "other member": {other, page, false}, "owner's public preview": {owner, page + "?as=public", false},
		"owner": {owner, page, true}, "admin": {admin, page, true},
	} {
		rec := b.do(c.user, "GET", c.path, nil)
		body := rec.Body.String()
		if rec.Code != 200 || !strings.Contains(body, "RAK4631") || !strings.Contains(body, "Allegheny") {
			t.Errorf("%s: %d, or the public details are missing", name, rec.Code)
		}
		for _, p := range private {
			if strings.Contains(body, p) != c.private {
				t.Errorf("%s: shows %q = %v", name, p, !c.private)
			}
		}
	}
	if strings.Contains(b.do(0, "GET", page, nil).Body.String(), "run by") || strings.Contains(b.do(0, "GET", "/nodes?q=owner", nil).Body.String(), "Alpha") {
		t.Error("a visitor can find out who owns a node")
	}
	// The other operator can see the link from their end, but not how it's made
	body := b.do(other, "GET", "/nodes/"+keyB, nil).Body.String()
	if !strings.Contains(body, "Alpha") || strings.Contains(body, "SECRET-HOW") {
		t.Error("the other operator should see the link without how it's made")
	}
	// Nothing that changes a node works for anyone but its owner and admins
	for _, path := range []string{page + "/edit", page + "/links"} {
		if rec := b.do(other, "POST", path, url.Values{"status": {"retired"}}); rec.Code != http.StatusForbidden {
			t.Errorf("POST %s by another member = %d", path, rec.Code)
		}
	}
	if rec := b.do(other, "POST", "/admin/claims/1", url.Values{"decision": {"reject"}}); rec.Code != http.StatusForbidden {
		t.Errorf("a member deciding claims = %d", rec.Code)
	}
}

func TestEditForm(t *testing.T) {
	s := newTestStore(t)
	own(t, s, keyA, owner)
	b := newBrowser(t, s)
	path := "/nodes/" + keyA + "/edit"
	good := url.Values{"status": {"active"}, "hardware": {"<b>RAK</b>"}, "antenna": {"Yagi"}, "gain": {"9"}, "height": {"30"}, "placement": {"outdoors"},
		"power": {"solar"}, "panel": {"6"}, "battery": {"10,000"}, "tilt": {"45"}, "facing": {"S"}, "shade": {"some"}, "position": {"rounded"}, "has_links": {"no"}, "why": {"correct"}}
	if rec := b.do(owner, "POST", path, good); rec.Code != http.StatusSeeOther {
		t.Fatalf("saving = %d: %s", rec.Code, rec.Body)
	}
	r := find(t, s, keyA)
	if m := r.Build.Missing(); len(m) != 0 || *r.Build.BatteryMAh != 10000 || r.PositionVisibility != "rounded" {
		t.Errorf("missing %v, build %+v", m, r.Build)
	}
	if body := b.do(owner, "GET", "/nodes/"+keyA, nil).Body.String(); strings.Contains(body, "<b>RAK") {
		t.Error("typed HTML isn't escaped")
	}
	for name, change := range map[string]url.Values{
		"text for a number": {"height": {"tall"}}, "NaN": {"height": {"NaN"}}, "too steep": {"tilt": {"120"}}, "half a position": {"lat": {"40"}},
		"unknown choice": {"power": {"nuclear"}}, "change without a date": {"why": {"changed"}, "note": {"x"}},
		"change in the future": {"why": {"changed"}, "note": {"x"}, "changed_on": {"2999-01-01"}},
	} {
		v := url.Values{}
		for k, x := range good {
			v[k] = x
		}
		for k, x := range change {
			v[k] = x
		}
		v.Set("cable", "typed before the mistake")
		rec := b.do(owner, "POST", path, v)
		if rec.Code != http.StatusUnprocessableEntity || !strings.Contains(rec.Body.String(), "typed before the mistake") {
			t.Errorf("%s: %d, or the form lost what was typed", name, rec.Code)
		}
	}
}

func TestCrossSitePostsAreRefused(t *testing.T) {
	s := newTestStore(t)
	b := newBrowser(t, s)
	req := httptest.NewRequest("POST", "https://nodes.example/claim", strings.NewReader("key="+keyA))
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	rec := httptest.NewRecorder()
	b.h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Errorf("cross-site post = %d", rec.Code)
	}
}

func TestReportAPI(t *testing.T) {
	s, ctx := newTestStore(t), context.Background()
	a, c := own(t, s, keyA, owner), own(t, s, keyB, other)
	s.SaveBuild(ctx, a.ID, owner, Build{Status: "active", Power: "solar", TXPower: "SECRET-POWER"}, nil, "yes", "county")
	s.AnswerLink(ctx, a.ID, c.ID, owner, Answer{NonRF: ptr(true), Radio: "never", How: "SECRET-HOW", Publish: true})
	b := newBrowser(t, s)
	call := func(method, path, token, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "https://nodes.example"+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		b.h.ServeHTTP(rec, req)
		return rec
	}
	if rec := call("GET", "/api/export", "wrong", ""); rec.Code != http.StatusUnauthorized {
		t.Errorf("wrong token = %d", rec.Code)
	}
	rec := call("GET", "/api/export", "report-token", "")
	var out struct {
		Nodes []struct {
			Key    string
			Builds []struct{ Power string }
		}
		Links []struct {
			AnswerA *struct {
				NonRF *bool `json:"non_rf"`
			} `json:"answer_a"`
			AnswerB *struct{} `json:"answer_b"`
			Public  bool      `json:"answers_public"`
		}
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Nodes) != 2 || out.Nodes[0].Builds[0].Power != "solar" || len(out.Links) != 1 || out.Links[0].AnswerA == nil || out.Links[0].AnswerB != nil || out.Links[0].Public {
		t.Errorf("export = %s", rec.Body)
	}
	if strings.Contains(rec.Body.String(), "SECRET") {
		t.Error("the export says how a link is made, or a transmit power")
	}
	if rec := call("POST", "/api/suspected-links", "report-token", `[{"a":"`+keyA+`","b":"`+keyC+`"}]`); rec.Code != 200 || !strings.Contains(rec.Body.String(), keyC) {
		t.Errorf("suspected links = %d %s", rec.Code, rec.Body)
	}
	b.app.ReportToken = ""
	if rec := call("GET", "/api/export", "", ""); rec.Code != http.StatusNotFound {
		t.Errorf("export with no token configured = %d", rec.Code)
	}
}
