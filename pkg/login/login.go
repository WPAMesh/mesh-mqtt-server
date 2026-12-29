// Package login signs members in through Discord and keeps their web session.
// It knows nothing about MQTT, so any WPAmesh web service can use it.
package login

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/gorilla/mux"
	"github.com/gorilla/sessions"
	"github.com/kabili207/mesh-mqtt-server/internal/web/components"
	"github.com/kabili207/mesh-mqtt-server/pkg/config"
	"github.com/kabili207/mesh-mqtt-server/pkg/models"
	"github.com/kabili207/mesh-mqtt-server/pkg/store"
	"golang.org/x/oauth2"
)

const discordAPIBase = "https://discord.com/api/v10"

// DiscordEndpoint is Discord's OAuth2 endpoint.
var DiscordEndpoint = oauth2.Endpoint{
	AuthURL:  "https://discord.com/oauth2/authorize",
	TokenURL: "https://discord.com/api/oauth2/token",
}

// errNotGuildMember means the Discord account isn't (yet) a full member of
// the configured guild. The login page shows a specific message for it.
var errNotGuildMember = errors.New("discord user is not a member of this guild")

// Options configures a Service.
type Options struct {
	// BaseURL is the service's public address, without a trailing slash.
	BaseURL string
	// SessionName names the session cookie. Give each service its own.
	SessionName   string
	SessionSecret string
	// OAuth needs only the client ID and secret; New fills in the rest.
	OAuth   oauth2.Config
	Discord config.DiscordSettings
	Users   store.UserStore
	Tokens  store.OAuthTokenStore
}

// Service handles Discord login, logout and the session cookie.
type Service struct {
	opts     Options
	sessions *sessions.CookieStore
	apiBase  string
}

// New creates a login service.
func New(opts Options) *Service {
	opts.OAuth.RedirectURL = opts.BaseURL + "/auth/discord/callback"
	opts.OAuth.Scopes = []string{
		"identify",
		"guilds",
		"guilds.members.read",
	}
	opts.OAuth.Endpoint = DiscordEndpoint
	store := sessions.NewCookieStore([]byte(opts.SessionSecret))
	// Pages never read the cookie, and other sites never need to send it
	store.Options.HttpOnly = true
	store.Options.Secure = strings.HasPrefix(opts.BaseURL, "https://")
	store.Options.SameSite = http.SameSiteLaxMode
	return &Service{
		opts:     opts,
		sessions: store,
		apiBase:  discordAPIBase,
	}
}

// Register adds the login, callback and logout routes. The service provides
// its own /login page, which failed logins are sent to with ?error= set.
func (s *Service) Register(r *mux.Router) {
	r.HandleFunc("/auth/logout", s.logoutHandler)
	r.HandleFunc("/auth/discord/login", s.loginHandler)
	r.HandleFunc("/auth/discord/callback", s.callbackHandler)
}

// Session returns the request's session.
func (s *Service) Session(r *http.Request) (*sessions.Session, error) {
	return s.sessions.Get(r, s.opts.SessionName)
}

// User returns the user a session belongs to. The user is nil if their
// account no longer exists.
func (s *Service) User(session *sessions.Session) (*models.User, error) {
	userID, ok := session.Values["user_id"].(int)
	if !ok {
		return nil, errors.New("not logged in")
	}
	return s.opts.Users.GetByID(userID)
}

// oauthStateCookie holds the state sent to Discord, so the callback can prove
// the login started here. Without it, anyone could send a victim to our
// callback with their own code and log them in as the attacker (login CSRF).
const oauthStateCookie = "oauthstate"

func (s *Service) generateStateOauthCookie(w http.ResponseWriter) (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	state := base64.URLEncoding.EncodeToString(b)

	// Lax, not Strict: the callback is a top-level redirect from discord.com.
	http.SetCookie(w, &http.Cookie{
		Name:     oauthStateCookie,
		Value:    state,
		Path:     "/auth/discord",
		MaxAge:   600,
		HttpOnly: true,
		Secure:   strings.HasPrefix(s.opts.BaseURL, "https://"),
		SameSite: http.SameSiteLaxMode,
	})
	return state, nil
}

// checkOAuthState reports whether the callback's state matches the cookie set
// when the login started. The cookie is single-use, so it is cleared either way.
func (s *Service) checkOAuthState(w http.ResponseWriter, r *http.Request) bool {
	cookie, err := r.Cookie(oauthStateCookie)
	http.SetCookie(w, &http.Cookie{
		Name:     oauthStateCookie,
		Path:     "/auth/discord",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   strings.HasPrefix(s.opts.BaseURL, "https://"),
		SameSite: http.SameSiteLaxMode,
	})
	if err != nil || cookie.Value == "" {
		return false
	}
	state := r.FormValue("state")
	return subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(state)) == 1
}

func (s *Service) getDiscordRedirectURI(r *http.Request) string {
	redir, err := url.Parse(s.opts.OAuth.RedirectURL)
	if err == nil {
		redir.Host = r.Host
	}
	return redir.String()
}

func (s *Service) loginHandler(w http.ResponseWriter, r *http.Request) {
	oauthStateString, err := s.generateStateOauthCookie(w)
	if err != nil {
		slog.Error("error generating OAuth state", "error", err)
		http.Redirect(w, r, "/login?error="+components.LoginErrorFailed, http.StatusTemporaryRedirect)
		return
	}
	redir := s.getDiscordRedirectURI(r)
	redirURI := oauth2.SetAuthURLParam("redirect_uri", redir)

	url := s.opts.OAuth.AuthCodeURL(oauthStateString, oauth2.AccessTypeOffline, redirURI /*, oauth2.ApprovalForce*/)
	http.Redirect(w, r, url, http.StatusTemporaryRedirect)
}

func (s *Service) logoutHandler(w http.ResponseWriter, r *http.Request) {
	session, err := s.Session(r)
	if err != nil {
		fmt.Fprint(w, err.Error())
	}
	session.Options.MaxAge = -1
	err = session.Save(r, w)
	if err != nil {
		fmt.Fprint(w, err.Error())
	}
	http.Redirect(w, r, "/", http.StatusTemporaryRedirect)
}

func (s *Service) callbackHandler(w http.ResponseWriter, r *http.Request) {
	if !s.checkOAuthState(w, r) {
		slog.Warn("OAuth callback state mismatch", "remote_addr", r.RemoteAddr)
		http.Redirect(w, r, "/login?error="+components.LoginErrorFailed, http.StatusTemporaryRedirect)
		return
	}
	code := r.FormValue("code")
	session, err := s.Session(r)
	if err != nil {
		fmt.Fprint(w, err.Error())
		slog.Error("error loading user session", "error", err)
		http.Redirect(w, r, "/", http.StatusTemporaryRedirect)
		return
	}
	data, err := s.getUserDataFromDiscord(code, r)
	if err != nil {
		slog.Error("error fetching user data from token", "error", err)
		loginErr := components.LoginErrorFailed
		if errors.Is(err, errNotGuildMember) {
			loginErr = components.LoginErrorNotMember
		}
		http.Redirect(w, r, "/login?error="+loginErr, http.StatusTemporaryRedirect)
		return
	}
	session.Values["user_id"] = data.ID
	err = session.Save(r, w)

	if err != nil {
		fmt.Fprint(w, err.Error())
		slog.Error("saving session", "error", err)
	}

	slog.Info("user authenticated", "user", data.UserName)
	http.Redirect(w, r, "/", http.StatusTemporaryRedirect)
}

func (s *Service) getUserDataFromDiscord(code string, r *http.Request) (*models.User, error) {
	// Use code to get token and get user info from Google.
	redir := s.getDiscordRedirectURI(r)
	redirURI := oauth2.SetAuthURLParam("redirect_uri", redir)
	token, err := s.opts.OAuth.Exchange(context.Background(), code, redirURI)
	if err != nil {
		return nil, fmt.Errorf("code exchange failed with error: %s", err.Error())
	}

	if !token.Valid() {
		return nil, fmt.Errorf("retreived invalid token")
	}

	response, err := s.getAuthEndpoint(s.apiBase+"/users/@me", token)
	if err != nil {
		return nil, fmt.Errorf("failed getting user info: %s", err.Error())
	}

	var gUser models.DiscordUser
	err = json.Unmarshal(response, &gUser)
	if err != nil {
		return nil, err
	}

	isValid, isAdmin, err := s.validateDiscordUser(&gUser, token)
	if err != nil {
		return nil, fmt.Errorf("failed validating discord membership: %w", err)
	}

	if !isValid {
		return nil, errNotGuildMember
	}

	return s.saveToken(gUser, token, isAdmin)
}

func (s *Service) validateDiscordUser(gUser *models.DiscordUser, token *oauth2.Token) (isValid bool, isAdmin bool, err error) {
	dm, err := s.getDiscordGuildMember(token)
	if err != nil {
		return false, false, err
	}
	if dm.Pending != nil && *dm.Pending {
		return false, false, nil
	}

	// Check if user has the admin role
	adminRoleID := s.opts.Discord.AdminRoleID
	if adminRoleID != "" {
		for _, role := range dm.Roles {
			if role == adminRoleID {
				isAdmin = true
				break
			}
		}
	}

	return true, isAdmin, nil
}

func (s *Service) getAuthEndpoint(url string, token *oauth2.Token) ([]byte, error) {
	// Create a new request using http
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return nil, fmt.Errorf("error creating http request: %s", err.Error())
	}

	token.SetAuthHeader(req)

	// Send req using http Client
	client := &http.Client{}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("error calling %s: %w", url, err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	return body, err
}

func (s *Service) getDiscordGuildMember(token *oauth2.Token) (*models.DiscordGuildMember, error) {
	guildID := s.opts.Discord.GuildID
	guildMemberEndpoint := fmt.Sprintf("%s/users/@me/guilds/%s/member", s.apiBase, guildID)

	body, err := s.getAuthEndpoint(guildMemberEndpoint, token)
	if err != nil {
		return nil, err
	}
	dm := models.DiscordGuildMember{}

	err = json.Unmarshal(body, &dm)
	if err != nil {
		return nil, err
	}
	if dm.User == nil {
		return nil, fmt.Errorf("%w: guild %s", errNotGuildMember, guildID)
	}
	return &dm, nil
}

func createMqttUsername(discordUser string) string {

	s := []byte(discordUser)
	j := 0
	for _, b := range s {
		if ('a' <= b && b <= 'z') ||
			('A' <= b && b <= 'Z') ||
			('0' <= b && b <= '9') ||
			b == '-' || b == '_' || b == '.' {
			s[j] = b
			j++
		}
	}
	return string(s[:j])
}

func (s *Service) saveToken(gUser models.DiscordUser, token *oauth2.Token, isAdmin bool) (*models.User, error) {
	discordID, err := strconv.ParseInt(gUser.ID, 10, 64)
	if err != nil {
		return nil, err
	}
	if gUser.Username == "" {
		return nil, errors.New("discord user does not have a username")
	}
	dbToken, err := s.opts.Tokens.GetTokenForDiscordID(discordID)
	switch err {
	case nil:
		dbToken.TokenType = &token.TokenType
		dbToken.AccessToken = &token.AccessToken
		if token.RefreshToken != "" {
			dbToken.RefreshToken = &token.RefreshToken
		}
		dbToken.Expiration = &token.Expiry
	case sql.ErrNoRows:
		// TODO: Create a new user entry and set their MQTT details
		user, err := s.opts.Users.GetByDiscordID(discordID)
		if user == nil {
			user = &models.User{
				DisplayName: &gUser.Username,
				DiscordID:   &discordID,
				UserName:    createMqttUsername(gUser.Username),
				// Force empty to prevent login until user sets it
				PasswordHash: "",
				Salt:         "",
			}
			err = s.opts.Users.AddUser(user)
			if err != nil {
				return nil, err
			}
			user, err = s.opts.Users.GetByDiscordID(discordID)
		}
		if err != nil {
			return nil, err
		}
		dbToken = models.OAuthToken{
			UserID:       user.ID,
			TokenType:    &token.TokenType,
			AccessToken:  &token.AccessToken,
			RefreshToken: &token.RefreshToken,
			Expiration:   &token.Expiry,
		}
	default:
		return nil, err
	}
	err = s.opts.Tokens.SaveToken(dbToken)
	if err != nil {
		return nil, err
	}

	// Update admin status based on Discord role
	if err := s.opts.Users.SetAdminStatus(dbToken.UserID, isAdmin); err != nil {
		slog.Error("error updating admin status", "error", err, "user_id", dbToken.UserID)
	}

	return s.opts.Users.GetByID(dbToken.UserID)
}
