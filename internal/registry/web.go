package registry

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/a-h/templ"
	"github.com/gorilla/mux"
	"github.com/kabili207/mesh-mqtt-server/internal/web"
	"github.com/kabili207/mesh-mqtt-server/pkg/login"
	"github.com/kabili207/mesh-mqtt-server/pkg/models"
)

// Server is the registry's web UI and the weekly report's API.
type Server struct {
	Store  *Store
	Login  *login.Service
	Syncer *Syncer
	// BaseURL is the public address, used in join links.
	BaseURL string
	// Public lets people read node pages without logging in.
	Public bool
	// ReportToken guards the API. The API is off while it's empty.
	ReportToken string
	// Zone decides what day it is. Defaults to UTC.
	Zone *time.Location
}

type handler func(w http.ResponseWriter, r *http.Request, u *models.User) error

// Handler builds the routes. Cross-origin form posts are refused.
func (s *Server) Handler() http.Handler {
	r := mux.NewRouter()
	r.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok")) })
	static, _ := fs.Sub(web.ContentFS, "static")
	r.PathPrefix("/static/").Handler(http.StripPrefix("/static/", http.FileServerFS(static)))
	s.Login.Register(r)
	r.HandleFunc("/login", s.loginPage)

	const node = "/nodes/{key:[0-9a-f]{64}}"
	get := func(path string, h http.HandlerFunc) { r.HandleFunc(path, h).Methods("GET") }
	post := func(path string, h http.HandlerFunc) { r.HandleFunc(path, h).Methods("POST") }
	get("/", s.member(s.myNodes))
	get("/nodes", s.reader(s.allNodes))
	get(node, s.reader(s.nodePage))
	get(node+"/edit", s.member(s.editPage))
	post(node+"/edit", s.member(s.saveDetails))
	post(node+"/links", s.member(s.saveLink))
	get("/bridges", s.member(s.bridgeList))
	post("/bridges", s.member(s.bridgeCreate))
	get("/bridges/{id:[0-9]+}", s.member(s.bridgePage))
	post("/bridges/{id:[0-9]+}", s.member(s.bridgeAction))
	post("/bridges/{id:[0-9]+}/answer", s.member(s.bridgeAnswer))
	get("/join/{token:"+tokenChars+"}", s.member(s.joinPage))
	post("/join/{token:"+tokenChars+"}", s.member(s.join))
	get("/claim", s.member(s.claimSearch))
	post("/claim", s.member(s.claimStart))
	get("/claim/{key:[0-9a-f]{64}}", s.member(s.claimPage))
	post("/claim/{key:[0-9a-f]{64}}/check", s.member(s.claimCheck))
	post("/claim/{key:[0-9a-f]{64}}/ask", s.member(s.claimAsk))
	post("/admin/claims/{id:[0-9]+}", s.member(s.claimDecide))
	get("/api/export", s.report(s.export))
	post("/api/suspected-links", s.report(s.suspectedLinks))
	return http.NewCrossOriginProtection().Handler(r)
}

func (s *Server) user(r *http.Request) *models.User {
	session, _ := s.Login.Session(r)
	if session == nil {
		return nil
	}
	u, err := s.Login.User(session)
	if err != nil {
		return nil
	}
	return u
}

// member wraps pages that need a login.
func (s *Server) member(h handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		u := s.user(r)
		if u == nil {
			if r.Method == http.MethodGet && joinPath.MatchString(r.URL.Path) {
				s.rememberJoin(w, r.URL.Path, 900)
			}
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		s.finish(w, r, h(w, r, u))
	}
}

// reader wraps pages that visitors may see too, if Public is on.
func (s *Server) reader(h handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		u := s.user(r)
		if u == nil && !s.Public {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		s.finish(w, r, h(w, r, u))
	}
}

var errForbidden = errors.New("forbidden")

func (s *Server) finish(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case err == nil:
	case errors.Is(err, ErrNotFound):
		s.message(w, r, http.StatusNotFound, "We don’t know that node", "Check the link, or look for the node in the list.")
	case errors.Is(err, errForbidden):
		s.message(w, r, http.StatusForbidden, "That’s not your node", "Only its owner and WPAmesh admins can change it.")
	default:
		slog.Error("registry request failed", "method", r.Method, "path", r.URL.Path, "error", err)
		s.message(w, r, http.StatusInternalServerError, "Something went wrong", "It’s been logged. Please try again in a minute.")
	}
}

func (s *Server) message(w http.ResponseWriter, r *http.Request, status int, title, text string) {
	w.WriteHeader(status)
	_ = messagePage(nav{User: s.user(r)}, title, text).Render(r.Context(), w)
}

func render(w http.ResponseWriter, r *http.Request, c templ.Component) error {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	return c.Render(r.Context(), w)
}

func isAdmin(u *models.User) bool { return u != nil && u.IsAdminOrAbove() }

func canEdit(u *models.User, radio *Radio) bool {
	return isAdmin(u) || (u != nil && radio.OwnerID != nil && *radio.OwnerID == u.ID)
}

func (s *Server) today() time.Time {
	if s.Zone == nil {
		return time.Now().UTC()
	}
	return time.Now().In(s.Zone)
}

func (s *Server) loginPage(w http.ResponseWriter, r *http.Request) {
	if s.user(r) != nil {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	_ = render(w, r, loginPage(r.URL.Query().Get("error"), s.Public))
}

func (s *Server) myNodes(w http.ResponseWriter, r *http.Request, u *models.User) error {
	if c, err := r.Cookie(nextCookie); err == nil {
		s.rememberJoin(w, "", -1)
		if joinPath.MatchString(c.Value) {
			http.Redirect(w, r, c.Value, http.StatusSeeOther)
			return nil
		}
	}
	mine, err := s.Store.OwnedBy(r.Context(), u.ID)
	if err != nil {
		return err
	}
	questions, err := s.Store.Questions(r.Context(), u.ID)
	if err != nil {
		return err
	}
	onBridge, err := s.Store.BridgeQuestions(r.Context(), u.ID)
	if err != nil {
		return err
	}
	return render(w, r, myNodesPage(nav{User: u, Active: "mine"}, mine, questions, onBridge))
}

type nodeRow struct {
	*Radio
	Kind    string // for the filter pills
	Tone    string
	Icon    string
	Needs   string
	ClaimID int64
}

func (s *Server) allNodes(w http.ResponseWriter, r *http.Request, u *models.User) error {
	rs, err := s.Store.All(r.Context())
	if err != nil {
		return err
	}
	claims, linked := map[int64]*Claim{}, map[int64]bool{}
	if isAdmin(u) {
		cs, err := s.Store.ClaimsForAdmins(r.Context())
		if err != nil {
			return err
		}
		for _, c := range cs {
			if claims[c.RadioID] == nil {
				claims[c.RadioID] = c
			}
		}
	}
	show, q := r.URL.Query().Get("show"), strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	if isAdmin(u) {
		ls, err := s.Store.Unexplained(r.Context())
		if err != nil {
			return err
		}
		byKey := map[string]int64{}
		for _, x := range rs {
			byKey[x.NodeKey] = x.ID
		}
		for _, l := range ls {
			linked[l.MineID], linked[byKey[l.OtherKey]] = true, true
		}
	}
	var rows []nodeRow
	for _, x := range rs {
		row := nodeRow{Radio: x}
		missing := len(x.Build.Missing())
		switch c := claims[x.ID]; {
		case c != nil:
			row.Kind, row.Tone, row.Icon, row.ClaimID = "claims", "warn", "▲", c.ID
			row.Needs = "Claimed by " + c.UserName
		case linked[x.ID]:
			row.Kind, row.Tone, row.Icon, row.Needs = "links", "warn", "▲", "Suspected non-RF link"
		case x.OwnerID == nil && x.Build == nil:
			row.Kind, row.Tone, row.Icon, row.Needs = "unclaimed", "off", "○", "Unclaimed"
		case x.Build == nil:
			row.Kind, row.Tone, row.Icon, row.Needs = "missing", "warn", "▲", "No details yet"
		case missing > 0:
			row.Kind, row.Tone, row.Icon, row.Needs = "missing", "warn", "▲", plural(missing, "detail")+" missing"
		default:
			row.Kind, row.Tone, row.Icon, row.Needs = "done", "ok", "●", "Complete"
		}
		if show != "" && row.Kind != show {
			continue
		}
		owner := ""
		if x.OwnerName != nil && u != nil { // visitors never learn who owns a node
			owner = *x.OwnerName
		}
		if q != "" && !strings.Contains(strings.ToLower(x.Name), q) && !strings.HasPrefix(x.NodeKey, q) && !strings.Contains(strings.ToLower(owner), q) {
			continue
		}
		rows = append(rows, row)
	}
	return render(w, r, allNodesPage(nav{User: u, Active: "all"}, rows, show, r.URL.Query().Get("q")))
}

func (s *Server) nodePage(w http.ResponseWriter, r *http.Request, u *models.User) error {
	radio, err := s.Store.ByKey(r.Context(), mux.Vars(r)["key"])
	if err != nil {
		return err
	}
	history, err := s.Store.History(r.Context(), radio.ID)
	if err != nil {
		return err
	}
	links, err := s.Store.LinksOf(r.Context(), radio.ID)
	if err != nil {
		return err
	}
	partners, err := s.Store.PublicPartners(r.Context(), radio.ID)
	if err != nil {
		return err
	}
	bridges, err := s.Store.MembershipsOf(r.Context(), radio.ID)
	if err != nil {
		return err
	}
	return render(w, r, nodePage(nav{User: u}, nodeView{
		Partners: partners, Bridges: bridges, Radio: radio, History: history, Links: links, CanEdit: canEdit(u, radio), Admin: isAdmin(u),
		Private: canEdit(u, radio) && r.URL.Query().Get("as") != "public", Saved: r.URL.Query().Has("saved"),
	}))
}

// editable loads the node in the URL if this person may change it.
func (s *Server) editable(r *http.Request, u *models.User) (*Radio, error) {
	radio, err := s.Store.ByKey(r.Context(), mux.Vars(r)["key"])
	if err != nil {
		return nil, err
	}
	if !canEdit(u, radio) {
		return nil, errForbidden
	}
	return radio, nil
}

func (s *Server) editPage(w http.ResponseWriter, r *http.Request, u *models.User) error {
	radio, err := s.editable(r, u)
	if err != nil {
		return err
	}
	return s.renderEdit(w, r, u, radio, detailsForm(radio), nil, "")
}

func (s *Server) renderEdit(w http.ResponseWriter, r *http.Request, u *models.User, radio *Radio, v url.Values, problems []string, linkProblem string) error {
	links, err := s.Store.LinksOf(r.Context(), radio.ID)
	if err != nil {
		return err
	}
	bridges, err := s.Store.MembershipsOf(r.Context(), radio.ID)
	if err != nil {
		return err
	}
	if problems != nil || linkProblem != "" {
		w.WriteHeader(http.StatusUnprocessableEntity)
	}
	return render(w, r, editPage(nav{User: u}, editView{
		Radio: radio, Form: v, Problems: problems, Links: links, Bridges: bridges, LinkProblem: linkProblem,
		Admin: isAdmin(u), Today: s.today().Format(time.DateOnly),
	}))
}

const maxForm = 64 << 10

func (s *Server) saveDetails(w http.ResponseWriter, r *http.Request, u *models.User) error {
	radio, err := s.editable(r, u)
	if err != nil {
		return err
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxForm)
	if err := r.ParseForm(); err != nil {
		return s.renderEdit(w, r, u, radio, detailsForm(radio), []string{"That form couldn’t be read. Please try again."}, "")
	}
	d, problems := parseDetails(r.PostForm, s.today())
	if problems == nil {
		err = s.Store.SaveBuild(r.Context(), radio.ID, u.ID, d.build, d.changedOn, d.hasLinks, d.position)
		if errors.Is(err, ErrBeforeLast) {
			problems = []string{"The last change was on " + formatDay(radio.Build.EffectiveFrom) + ", so this one can’t be earlier."}
		} else if err != nil {
			return err
		}
	}
	if problems != nil {
		return s.renderEdit(w, r, u, radio, r.PostForm, problems, "")
	}
	http.Redirect(w, r, "/nodes/"+radio.NodeKey+"?saved", http.StatusSeeOther)
	return nil
}

func parseAnswer(v url.Values) (Answer, bool) {
	yes, no := true, false
	a := Answer{How: strings.TrimSpace(v.Get("how")), Publish: v.Get("publish") != ""}
	if len([]rune(a.How)) > 200 {
		return a, false
	}
	switch v.Get("answer") { // the one-tap question on My nodes
	case "nonrf":
		a.NonRF, a.Radio = &yes, "never"
	case "both":
		a.NonRF, a.Radio = &yes, "sometimes"
	case "radio":
		a.NonRF, a.Radio = &no, "usually"
	case "unsure":
		a.Radio = "unsure"
	case "link": // the longer form on the edit page
		a.NonRF, a.Radio = &yes, v.Get("radio")
		if a.Radio == "" {
			a.Radio = "unsure"
		}
		var ok bool
		a.Dated = true
		a.Since, a.Until, ok = parseDates(v)
		return a, ok && label(radioChoices, a.Radio) != ""
	default:
		return a, false
	}
	return a, true
}

func (s *Server) saveLink(w http.ResponseWriter, r *http.Request, u *models.User) error {
	radio, err := s.editable(r, u)
	if err != nil {
		return err
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxForm)
	fail := func(problem string) error { return s.renderEdit(w, r, u, radio, detailsForm(radio), nil, problem) }
	if err := r.ParseForm(); err != nil {
		return fail("That form couldn’t be read. Please try again.")
	}
	a, ok := parseAnswer(r.PostForm)
	if !ok {
		return fail("Check the choices and dates, and keep the description under 200 characters.")
	}
	other, err := s.Store.ByNameOrKey(r.Context(), r.PostForm.Get("other"))
	if errors.Is(err, ErrNotFound) {
		return fail("We couldn’t find exactly one node by that name. Try its public key instead.")
	} else if err != nil {
		return err
	}
	if err := s.Store.AnswerLink(r.Context(), radio.ID, other.ID, u.ID, a); errors.Is(err, ErrSameNode) {
		return fail("That’s this node. Enter the node at the other end.")
	} else if err != nil {
		return err
	}
	if r.PostForm.Get("from") == "home" {
		http.Redirect(w, r, "/", http.StatusSeeOther)
	} else {
		http.Redirect(w, r, "/nodes/"+radio.NodeKey+"/edit#links", http.StatusSeeOther)
	}
	return nil
}

// ---------- claiming ----------

func (s *Server) claimSearch(w http.ResponseWriter, r *http.Request, u *models.User) error {
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	var found []*Radio
	if q != "" {
		var err error
		if found, err = s.Store.Search(r.Context(), q); err != nil {
			return err
		}
	}
	return render(w, r, claimSearchPage(nav{User: u}, q, found, ""))
}

func (s *Server) claimStart(w http.ResponseWriter, r *http.Request, u *models.User) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxForm)
	key, ok := NormalizeKey(r.FormValue("key"))
	if !ok {
		w.WriteHeader(http.StatusUnprocessableEntity)
		return render(w, r, claimSearchPage(nav{User: u}, "", nil, "A public key is 64 characters, using only 0–9 and a–f."))
	}
	_, err := s.Store.StartClaim(r.Context(), key, u.ID)
	if errors.Is(err, ErrAlreadyClaimed) {
		w.WriteHeader(http.StatusConflict)
		return render(w, r, claimSearchPage(nav{User: u}, "", nil, "Someone already owns that node. If that’s wrong, ask an admin on Discord."))
	} else if err != nil {
		return err
	}
	http.Redirect(w, r, "/claim/"+key, http.StatusSeeOther)
	return nil
}

func (s *Server) claimPage(w http.ResponseWriter, r *http.Request, u *models.User) error {
	key := mux.Vars(r)["key"]
	c, err := s.Store.ClaimFor(r.Context(), key, u.ID)
	if err != nil {
		return err
	}
	if c.Confirmed == nil {
		radio, err := s.Store.ByKey(r.Context(), key)
		if err != nil {
			return err
		}
		if radio.OwnerID != nil {
			s.message(w, r, http.StatusConflict, "Someone else owns this node", "If that’s wrong, ask an admin on Discord.")
			return nil
		}
	}
	return render(w, r, claimPage(nav{User: u}, c, r.URL.Query().Has("checked")))
}

func (s *Server) claimCheck(w http.ResponseWriter, r *http.Request, u *models.User) error {
	if s.Syncer != nil {
		if err := s.Syncer.Sync(r.Context(), 20*time.Second); err != nil {
			slog.Warn("claim check couldn't reach CoreScope", "error", err)
		}
	}
	http.Redirect(w, r, "/claim/"+mux.Vars(r)["key"]+"?checked", http.StatusSeeOther)
	return nil
}

func (s *Server) claimAsk(w http.ResponseWriter, r *http.Request, u *models.User) error {
	key := mux.Vars(r)["key"]
	c, err := s.Store.ClaimFor(r.Context(), key, u.ID)
	if err != nil {
		return err
	}
	if err := s.Store.AskAdmin(r.Context(), c.ID); err != nil {
		return err
	}
	http.Redirect(w, r, "/claim/"+key, http.StatusSeeOther)
	return nil
}

func (s *Server) claimDecide(w http.ResponseWriter, r *http.Request, u *models.User) error {
	if !isAdmin(u) {
		return errForbidden
	}
	id, err := strconv.ParseInt(mux.Vars(r)["id"], 10, 64)
	if err != nil {
		return ErrNotFound
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxForm)
	switch r.FormValue("decision") {
	case "approve":
		err = s.Store.Approve(r.Context(), id)
	case "reject":
		err = s.Store.Reject(r.Context(), id)
	default:
		return ErrNotFound
	}
	if err != nil && !errors.Is(err, ErrAlreadyClaimed) { // someone else got to it first
		return err
	}
	slog.Info("claim decided", "claim_id", id, "decision", r.FormValue("decision"), "admin_id", u.ID)
	http.Redirect(w, r, "/nodes?show=claims", http.StatusSeeOther)
	return nil
}

// ---------- the weekly report's API ----------

func (s *Server) report(h func(ctx context.Context, w http.ResponseWriter, r *http.Request) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.ReportToken == "" {
			http.NotFound(w, r)
			return
		}
		token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || subtle.ConstantTimeCompare([]byte(token), []byte(s.ReportToken)) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if err := h(r.Context(), w, r); err != nil {
			slog.Error("report API failed", "path", r.URL.Path, "error", err)
			http.Error(w, "internal error", http.StatusInternalServerError)
		}
	}
}

type exportPosition struct {
	Lat float64 `json:"lat"`
	Lon float64 `json:"lon"`
}

type exportNode struct {
	Key                string          `json:"key"`
	Name               string          `json:"name"`
	Protocol           string          `json:"protocol"`
	Claimed            bool            `json:"claimed"`
	County             string          `json:"county,omitempty"`
	Position           *exportPosition `json:"position_private"`
	PositionVisibility string          `json:"position_visibility"`
	HasNonRFLinks      string          `json:"has_non_rf_links,omitempty"`
	Missing            []string        `json:"missing"`
	Builds             []*Build        `json:"builds"` // newest first
}

type exportAnswer struct {
	NonRF *bool  `json:"non_rf"`
	Radio string `json:"radio"`
}

type exportLink struct {
	A         string        `json:"a"`
	B         string        `json:"b"`
	Suspected bool          `json:"suspected"`
	AnswerA   *exportAnswer `json:"answer_a"`
	AnswerB   *exportAnswer `json:"answer_b"`
	// Public is whether operators' answers may be published. Links seen in
	// mesh traffic are the report's own finding and don't depend on it.
	Public bool    `json:"answers_public"`
	Since  *string `json:"since"`
	Until  *string `json:"until"`
}

// exportPath says packets can get from one node to another over a bridge both
// are on. It never says which bridge, or how it works.
type exportPath struct {
	From   string  `json:"from"`
	To     string  `json:"to"`
	Since  *string `json:"since"`
	Until  *string `json:"until"`
	Public bool    `json:"public"`
}

func exportDay(t *time.Time) *string {
	if t == nil {
		return nil
	}
	d := t.Format(time.DateOnly)
	return &d
}

// export gives the report everything it can use. How links are made and
// transmit power are left out: the report must never say either.
func (s *Server) export(ctx context.Context, w http.ResponseWriter, _ *http.Request) error {
	rs, err := s.Store.All(ctx)
	if err != nil {
		return err
	}
	out := struct {
		Generated time.Time    `json:"generated"`
		Nodes     []exportNode `json:"nodes"`
		Links     []exportLink `json:"links"`
		Paths     []exportPath `json:"bridge_paths"`
	}{Generated: time.Now().UTC(), Nodes: []exportNode{}, Links: []exportLink{}, Paths: []exportPath{}}
	for _, r := range rs {
		if r.Build == nil && r.OwnerID == nil && r.HasLinks == "" {
			continue // nothing the report doesn't already know
		}
		n := exportNode{Key: r.NodeKey, Name: r.Name, Protocol: r.Protocol, Claimed: r.OwnerID != nil, County: r.County(),
			PositionVisibility: r.PositionVisibility, HasNonRFLinks: r.HasLinks, Missing: r.Build.Missing(), Builds: []*Build{}}
		if lat, lon, ok := r.Position(); ok {
			n.Position = &exportPosition{lat, lon}
		}
		if n.Missing == nil {
			n.Missing = []string{}
		}
		if r.Build != nil {
			if n.Builds, err = s.Store.History(ctx, r.ID); err != nil {
				return err
			}
		}
		out.Nodes = append(out.Nodes, n)
	}
	ls, err := s.Store.AllLinks(ctx)
	if err != nil {
		return err
	}
	for _, l := range ls {
		e := exportLink{A: l.MineKey, B: l.OtherKey, Suspected: l.Suspected != nil, Public: l.Public(), Since: exportDay(l.Since), Until: exportDay(l.Until)}
		if l.MineAnswered {
			e.AnswerA = &exportAnswer{l.MineNonRF, l.MineRadio}
		}
		if l.OtherAnswered {
			e.AnswerB = &exportAnswer{l.OtherNonRF, l.OtherRadio}
		}
		out.Links = append(out.Links, e)
	}
	ps, err := s.Store.Paths(ctx)
	if err != nil {
		return err
	}
	for _, p := range ps {
		out.Paths = append(out.Paths, exportPath{p.FromKey, p.ToKey, exportDay(p.Since), exportDay(p.Until), p.Public})
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	return json.NewEncoder(w).Encode(out)
}

// suspectedLinks takes [{"a": key, "b": key}] from the report.
func (s *Server) suspectedLinks(ctx context.Context, w http.ResponseWriter, r *http.Request) error {
	var in []struct{ A, B string }
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&in); err != nil {
		http.Error(w, "expected a list of {a, b} public keys", http.StatusBadRequest)
		return nil
	}
	pairs := make([][2]string, 0, len(in))
	for _, p := range in {
		a, okA := NormalizeKey(p.A)
		b, okB := NormalizeKey(p.B)
		if !okA || !okB || a == b {
			http.Error(w, "each pair needs two different public keys", http.StatusBadRequest)
			return nil
		}
		pairs = append(pairs, [2]string{a, b})
	}
	unknown, err := s.Store.Suspect(ctx, pairs)
	if err != nil {
		return err
	}
	if unknown == nil {
		unknown = []string{}
	}
	w.Header().Set("Content-Type", "application/json")
	return json.NewEncoder(w).Encode(map[string]any{"unknown": unknown})
}
