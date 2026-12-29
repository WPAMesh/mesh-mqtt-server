package login

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/gorilla/mux"
	"github.com/kabili207/mesh-mqtt-server/pkg/config"
	"github.com/kabili207/mesh-mqtt-server/pkg/models"
	"github.com/kabili207/mesh-mqtt-server/pkg/store"
	"golang.org/x/oauth2"
)

func TestDiscordCallbackRejectsBadState(t *testing.T) {
	s := New(Options{SessionName: "test", SessionSecret: "test-secret"})

	// The login step sets the state cookie that the callback must match.
	login := httptest.NewRecorder()
	state, err := s.generateStateOauthCookie(login)
	if err != nil {
		t.Fatal(err)
	}
	cookie := login.Result().Cookies()[0]
	if !cookie.HttpOnly || cookie.SameSite != http.SameSiteLaxMode || cookie.Value != state {
		t.Fatalf("state cookie = %+v", cookie)
	}

	cases := map[string]*http.Request{
		"no cookie":     httptest.NewRequest("GET", "/auth/discord/callback?code=x&state="+state, nil),
		"wrong state":   withCookie(httptest.NewRequest("GET", "/auth/discord/callback?code=x&state=forged", nil), cookie),
		"missing state": withCookie(httptest.NewRequest("GET", "/auth/discord/callback?code=x", nil), cookie),
	}
	for name, req := range cases {
		rec := httptest.NewRecorder()
		s.callbackHandler(rec, req)
		if loc := rec.Header().Get("Location"); !strings.HasPrefix(loc, "/login?error=") {
			t.Errorf("%s: redirected to %q, want the login error page", name, loc)
		}
	}

	ok := httptest.NewRecorder()
	if !s.checkOAuthState(ok, withCookie(httptest.NewRequest("GET", "/auth/discord/callback?state="+state, nil), cookie)) {
		t.Error("matching state was rejected")
	}
	if c := ok.Result().Cookies(); len(c) != 1 || c[0].MaxAge >= 0 {
		t.Errorf("state cookie not cleared after use: %+v", c)
	}
}

func withCookie(r *http.Request, c *http.Cookie) *http.Request {
	r.AddCookie(c)
	return r
}

// fakeUsers and fakeTokens hold one member each. Methods the login doesn't
// use are left to the nil embedded interface, so calling one panics.
type fakeUsers struct {
	store.UserStore
	user *models.User
}

func (f *fakeUsers) GetByID(id int) (*models.User, error) {
	if f.user == nil || f.user.ID != id {
		return nil, nil
	}
	return f.user, nil
}

func (f *fakeUsers) GetByDiscordID(int64) (*models.User, error) { return f.user, nil }

func (f *fakeUsers) AddUser(u *models.User) error {
	u.ID = 7
	f.user = u
	return nil
}

func (f *fakeUsers) SetAdminStatus(_ int, isAdmin bool) error {
	f.user.IsAdmin = isAdmin
	return nil
}

type fakeTokens struct {
	store.OAuthTokenStore
	saved *models.OAuthToken
}

func (f *fakeTokens) GetTokenForDiscordID(int64) (models.OAuthToken, error) {
	if f.saved == nil {
		return models.OAuthToken{}, sql.ErrNoRows
	}
	return *f.saved, nil
}

func (f *fakeTokens) SaveToken(t models.OAuthToken) error {
	f.saved = &t
	return nil
}

// logIn runs the whole login against a fake Discord whose guild member
// endpoint answers with member, and returns the callback's response.
func logIn(t *testing.T, member map[string]any) (*Service, *fakeUsers, *http.Response) {
	t.Helper()
	discord := http.NewServeMux()
	reply := func(v any) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(v)
		}
	}
	discord.HandleFunc("/token", reply(map[string]any{"access_token": "a", "token_type": "Bearer", "refresh_token": "r", "expires_in": 3600}))
	discord.HandleFunc("/users/@me", reply(map[string]any{"id": "42", "username": "some member!"}))
	discord.HandleFunc("/users/@me/guilds/guild/member", reply(member))
	srv := httptest.NewServer(discord)
	t.Cleanup(srv.Close)

	users := &fakeUsers{}
	s := New(Options{
		BaseURL: "https://nodes.example", SessionName: "test", SessionSecret: "test-secret",
		Discord: config.DiscordSettings{GuildID: "guild", AdminRoleID: "admins"},
		Users:   users, Tokens: &fakeTokens{},
	})
	s.apiBase = srv.URL
	s.opts.OAuth.Endpoint = oauth2.Endpoint{AuthURL: srv.URL + "/authorize", TokenURL: srv.URL + "/token"}
	router := mux.NewRouter()
	s.Register(router)

	start := httptest.NewRecorder()
	router.ServeHTTP(start, httptest.NewRequest("GET", "https://nodes.example/auth/discord/login", nil))
	to, err := url.Parse(start.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if got := to.Query().Get("redirect_uri"); got != "https://nodes.example/auth/discord/callback" {
		t.Errorf("redirect_uri = %q", got)
	}
	back := withCookie(httptest.NewRequest("GET", "https://nodes.example/auth/discord/callback?code=x&state="+url.QueryEscape(to.Query().Get("state")), nil), start.Result().Cookies()[0])
	done := httptest.NewRecorder()
	router.ServeHTTP(done, back)
	return s, users, done.Result()
}

func TestLoginCreatesMemberAndSession(t *testing.T) {
	s, users, resp := logIn(t, map[string]any{"user": map[string]any{"id": "42"}, "roles": []string{"admins"}})
	if loc := resp.Header.Get("Location"); loc != "/" {
		t.Fatalf("redirected to %q, want /", loc)
	}
	if users.user == nil || users.user.UserName != "somemember" || !users.user.IsAdmin || users.user.PasswordHash != "" {
		t.Fatalf("user = %+v", users.user)
	}

	next := httptest.NewRequest("GET", "https://nodes.example/", nil)
	for _, c := range resp.Cookies() {
		if c.Name == "test" {
			next.AddCookie(c)
		}
	}
	session, err := s.Session(next)
	if err != nil {
		t.Fatal(err)
	}
	if u, err := s.User(session); err != nil || u != users.user {
		t.Errorf("User() = %v, %v", u, err)
	}
}

func TestLoginRefusesNonMembers(t *testing.T) {
	for name, member := range map[string]map[string]any{
		"not in guild": {"message": "Unknown Guild", "code": 10004},
		"pending":      {"user": map[string]any{"id": "42"}, "pending": true},
	} {
		_, users, resp := logIn(t, member)
		if loc := resp.Header.Get("Location"); loc != "/login?error=not_member" {
			t.Errorf("%s: redirected to %q", name, loc)
		}
		if users.user != nil {
			t.Errorf("%s: an account was created", name)
		}
	}
}

// A failed connection to Discord used to panic on the nil response.
func TestDiscordUnreachable(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	srv.Close()
	s := New(Options{SessionName: "test", SessionSecret: "test-secret"})
	if _, err := s.getAuthEndpoint(srv.URL, &oauth2.Token{AccessToken: "a"}); err == nil {
		t.Error("want an error when Discord can't be reached")
	}
}
