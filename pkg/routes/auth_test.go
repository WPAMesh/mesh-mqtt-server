package routes

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gorilla/sessions"
)

func TestDiscordCallbackRejectsBadState(t *testing.T) {
	wr := &WebRouter{sessionStore: sessions.NewCookieStore([]byte("test-secret"))}

	// The login step sets the state cookie that the callback must match.
	login := httptest.NewRecorder()
	state, err := wr.generateStateOauthCookie(login)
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
		wr.discordCallbackHandler(rec, req)
		if loc := rec.Header().Get("Location"); !strings.HasPrefix(loc, "/login?error=") {
			t.Errorf("%s: redirected to %q, want the login error page", name, loc)
		}
	}

	ok := httptest.NewRecorder()
	if !wr.checkOAuthState(ok, withCookie(httptest.NewRequest("GET", "/auth/discord/callback?state="+state, nil), cookie)) {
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
