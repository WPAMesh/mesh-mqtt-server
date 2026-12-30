package registry

import (
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/gorilla/mux"
	"github.com/kabili207/mesh-mqtt-server/pkg/models"
)

type bridgeView struct {
	*Bridge
	Members []*Member
	Mine    []*Radio // the viewer's nodes that aren't on it
	Manage  bool     // rename, remove others, replace the join link
	Admin   bool
	UserID  int
	JoinURL string
	Problem string
}

func (v bridgeView) canChange(m *Member) bool {
	return v.Manage || (m.OwnerID != nil && *m.OwnerID == v.UserID)
}

// bridgeFor loads the bridge in the URL if this person may see it: they made
// it, have a node on it, or are an admin. To anyone else it doesn't exist.
func (s *Server) bridgeFor(r *http.Request, u *models.User) (*bridgeView, error) {
	id, err := strconv.ParseInt(mux.Vars(r)["id"], 10, 64)
	if err != nil {
		return nil, ErrNotFound
	}
	b, err := s.Store.BridgeByID(r.Context(), id)
	if err != nil {
		return nil, err
	}
	v := &bridgeView{Bridge: b, Admin: isAdmin(u), UserID: u.ID}
	v.Manage = v.Admin || (b.CreatedBy != nil && *b.CreatedBy == u.ID)
	if v.Members, err = s.Store.MembersOf(r.Context(), id); err != nil {
		return nil, err
	}
	on := slices.ContainsFunc(v.Members, func(m *Member) bool {
		return m.State == "in" && m.OwnerID != nil && *m.OwnerID == u.ID
	})
	if !v.Manage && !on {
		return nil, ErrNotFound
	}
	if v.Mine, err = s.notOn(r, u, v.Members); err != nil {
		return nil, err
	}
	if b.JoinToken != nil {
		v.JoinURL = strings.TrimRight(s.BaseURL, "/") + "/join/" + *b.JoinToken
	}
	return v, nil
}

func (s *Server) notOn(r *http.Request, u *models.User, members []*Member) ([]*Radio, error) {
	mine, err := s.Store.OwnedBy(r.Context(), u.ID)
	return slices.DeleteFunc(mine, func(x *Radio) bool {
		return slices.ContainsFunc(members, func(m *Member) bool { return m.RadioID == x.ID && m.State == "in" })
	}), err
}

func (s *Server) bridgeList(w http.ResponseWriter, r *http.Request, u *models.User) error {
	return s.renderBridges(w, r, u, "")
}

func (s *Server) renderBridges(w http.ResponseWriter, r *http.Request, u *models.User, problem string) error {
	list := func() ([]*Bridge, error) { return s.Store.BridgesFor(r.Context(), u.ID) }
	if isAdmin(u) {
		list = func() ([]*Bridge, error) { return s.Store.AllBridges(r.Context()) }
	}
	bs, err := list()
	if err != nil {
		return err
	}
	mine, err := s.Store.OwnedBy(r.Context(), u.ID)
	if err != nil {
		return err
	}
	if problem != "" {
		w.WriteHeader(http.StatusUnprocessableEntity)
	}
	return render(w, r, bridgesPage(nav{User: u, Active: "bridges"}, bs, mine, problem))
}

func bridgeName(v url.Values) (string, bool) {
	name := strings.TrimSpace(v.Get("name"))
	return name, name != "" && len([]rune(name)) <= 80
}

func (s *Server) bridgeCreate(w http.ResponseWriter, r *http.Request, u *models.User) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxForm)
	_ = r.ParseForm()
	name, ok := bridgeName(r.PostForm)
	if !ok {
		return s.renderBridges(w, r, u, "Give the bridge a name of up to 80 characters.")
	}
	radio, err := s.owned(r, u, r.PostForm.Get("node"))
	if errors.Is(err, ErrNotFound) || errors.Is(err, errForbidden) {
		return s.renderBridges(w, r, u, "Pick one of your nodes to put on it.")
	} else if err != nil {
		return err
	}
	id, err := s.Store.CreateBridge(r.Context(), name, radio.ID, u.ID)
	if err != nil {
		return err
	}
	redirectToBridge(w, r, id)
	return nil
}

func redirectToBridge(w http.ResponseWriter, r *http.Request, id int64) {
	http.Redirect(w, r, "/bridges/"+strconv.FormatInt(id, 10), http.StatusSeeOther)
}

// owned finds a node by key if it belongs to this person. Being an admin
// isn't enough: this is for acting as a node's operator.
func (s *Server) owned(r *http.Request, u *models.User, key string) (*Radio, error) {
	radio, err := s.Store.ByKey(r.Context(), key)
	if err != nil {
		return nil, err
	}
	if radio.OwnerID == nil || *radio.OwnerID != u.ID {
		return nil, errForbidden
	}
	return radio, nil
}

func (s *Server) bridgePage(w http.ResponseWriter, r *http.Request, u *models.User) error {
	v, err := s.bridgeFor(r, u)
	if err != nil {
		return err
	}
	return render(w, r, bridgePage(nav{User: u, Active: "bridges"}, *v))
}

func parseMember(v url.Values) (m Member, problem string) {
	switch v.Get("direction") {
	case "both", "":
		m.Sends, m.Receives = true, true
	case "sends":
		m.Sends = true
	case "receives":
		m.Receives = true
	default:
		return m, "Pick one of the choices for which way traffic goes."
	}
	var ok bool
	if m.Since, m.Until, ok = parseDates(v); !ok {
		return m, "Check the dates. The end can’t be before the start."
	}
	m.Publish = v.Get("publish") != ""
	return m, ""
}

// bridgeAction handles every form on a bridge's page.
func (s *Server) bridgeAction(w http.ResponseWriter, r *http.Request, u *models.User) error {
	v, err := s.bridgeFor(r, u)
	if err != nil {
		return err
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxForm)
	_ = r.ParseForm()
	fail := func(problem string) error {
		v.Problem = problem
		w.WriteHeader(http.StatusUnprocessableEntity)
		return render(w, r, bridgePage(nav{User: u, Active: "bridges"}, *v))
	}
	action := r.PostForm.Get("action")
	switch action {
	case "rename", "new-link":
		if !v.Manage {
			return errForbidden
		}
		if action == "new-link" {
			err = s.Store.ReplaceToken(r.Context(), v.ID)
			break
		}
		name, ok := bridgeName(r.PostForm)
		if !ok {
			return fail("Give the bridge a name of up to 80 characters.")
		}
		err = s.Store.RenameBridge(r.Context(), v.ID, name)
	case "add":
		radio, err := s.Store.ByNameOrKey(r.Context(), r.PostForm.Get("node"))
		if errors.Is(err, ErrNotFound) {
			return fail("We couldn’t find exactly one node by that name. Try its public key instead.")
		} else if err != nil {
			return err
		}
		// Others join with the link, so nobody is signed up without knowing
		if !v.Admin && (radio.OwnerID == nil || *radio.OwnerID != u.ID) {
			return errForbidden
		}
		if slices.ContainsFunc(v.Members, func(m *Member) bool { return m.RadioID == radio.ID && m.State == "in" }) {
			return fail(radio.DisplayName() + " is already on this bridge.")
		}
		m, problem := parseMember(r.PostForm)
		if problem != "" {
			return fail(problem)
		}
		m.BridgeID, m.RadioID = v.ID, radio.ID
		if err := s.Store.SaveMember(r.Context(), m, u.ID); err != nil {
			return err
		}
	case "save", "remove":
		i := slices.IndexFunc(v.Members, func(m *Member) bool { return m.NodeKey == r.PostForm.Get("node") })
		if i < 0 {
			return ErrNotFound
		}
		old := v.Members[i]
		if !v.canChange(old) {
			return errForbidden
		}
		if action == "remove" {
			err = s.Store.RemoveMember(r.Context(), v.ID, old.RadioID, u.ID)
			break
		}
		m, problem := parseMember(r.PostForm)
		if problem != "" {
			return fail(problem)
		}
		m.BridgeID, m.RadioID = v.ID, old.RadioID
		if old.OwnerID == nil || *old.OwnerID != u.ID {
			m.Publish = old.Publish // only its operator can agree to that
		}
		err = s.Store.SaveMember(r.Context(), m, u.ID)
	default:
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if action == "remove" {
		// They may have just removed their own last node, and with it their access
		if _, err := s.bridgeFor(r, u); errors.Is(err, ErrNotFound) {
			http.Redirect(w, r, "/bridges", http.StatusSeeOther)
			return nil
		}
	}
	redirectToBridge(w, r, v.ID)
	return nil
}

// bridgeAnswer handles the "is your node on this bridge?" question.
func (s *Server) bridgeAnswer(w http.ResponseWriter, r *http.Request, u *models.User) error {
	id, err := strconv.ParseInt(mux.Vars(r)["id"], 10, 64)
	if err != nil {
		return ErrNotFound
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxForm)
	radio, err := s.Store.ByKey(r.Context(), r.FormValue("node"))
	if err != nil {
		return err
	}
	if !canEdit(u, radio) {
		return errForbidden
	}
	switch r.FormValue("answer") {
	case "yes":
		err = s.Store.ConfirmMember(r.Context(), id, radio.ID, u.ID)
	case "no":
		err = s.Store.RemoveMember(r.Context(), id, radio.ID, u.ID)
	default:
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if r.FormValue("from") == "bridge" {
		redirectToBridge(w, r, id)
	} else {
		http.Redirect(w, r, "/", http.StatusSeeOther)
	}
	return nil
}

// ---------- join links ----------

func (s *Server) joinPage(w http.ResponseWriter, r *http.Request, u *models.User) error {
	return s.renderJoin(w, r, u, "")
}

func (s *Server) renderJoin(w http.ResponseWriter, r *http.Request, u *models.User, problem string) error {
	b, err := s.Store.BridgeByToken(r.Context(), mux.Vars(r)["token"])
	if errors.Is(err, ErrNotFound) {
		s.message(w, r, http.StatusNotFound, "That join link doesn’t work", "It may have been replaced. Ask whoever sent it for the new one.")
		return nil
	} else if err != nil {
		return err
	}
	members, err := s.Store.MembersOf(r.Context(), b.ID)
	if err != nil {
		return err
	}
	mine, err := s.notOn(r, u, members)
	if err != nil {
		return err
	}
	w.Header().Set("Referrer-Policy", "no-referrer")
	if problem != "" {
		w.WriteHeader(http.StatusUnprocessableEntity)
	}
	return render(w, r, joinPage(nav{User: u, Active: "bridges"}, b, mine, problem))
}

func (s *Server) join(w http.ResponseWriter, r *http.Request, u *models.User) error {
	b, err := s.Store.BridgeByToken(r.Context(), mux.Vars(r)["token"])
	if errors.Is(err, ErrNotFound) {
		return s.renderJoin(w, r, u, "")
	} else if err != nil {
		return err
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxForm)
	_ = r.ParseForm()
	m, problem := parseMember(r.PostForm)
	if problem != "" {
		return s.renderJoin(w, r, u, problem)
	}
	keys := r.PostForm["node"]
	if len(keys) == 0 {
		return s.renderJoin(w, r, u, "Pick at least one node.")
	}
	var radios []*Radio
	for _, key := range keys {
		radio, err := s.owned(r, u, key)
		if err != nil {
			return err
		}
		radios = append(radios, radio)
	}
	for _, radio := range radios {
		m.BridgeID, m.RadioID = b.ID, radio.ID
		if err := s.Store.SaveMember(r.Context(), m, u.ID); err != nil {
			return err
		}
	}
	redirectToBridge(w, r, b.ID)
	return nil
}

// Login always returns to the front page, so a join link is remembered in a
// cookie while someone logs in.
const (
	nextCookie = "wpamesh_nodes_next"
	tokenChars = `[A-Z2-7]{26,}`
)

var joinPath = regexp.MustCompile(`^/join/` + tokenChars + `$`)

func (s *Server) rememberJoin(w http.ResponseWriter, path string, seconds int) {
	http.SetCookie(w, &http.Cookie{Name: nextCookie, Value: path, Path: "/", MaxAge: seconds, HttpOnly: true,
		Secure: strings.HasPrefix(s.BaseURL, "https://"), SameSite: http.SameSiteLaxMode})
}
