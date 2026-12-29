package registry

import (
	"database/sql"
	"errors"
	"fmt"

	"github.com/jmoiron/sqlx"
	"github.com/kabili207/mesh-mqtt-server/pkg/models"
	"github.com/kabili207/mesh-mqtt-server/pkg/store"
)

// Members is the login's view of the MQTT server's users table. It names the
// columns it reads, so the registry's database account needs no access to
// password hashes. Methods the login doesn't use are left to the nil embedded
// interface.
type Members struct {
	store.UserStore
	db *sqlx.DB
}

func NewMembers(db *sqlx.DB) *Members { return &Members{db: db} }

func (m *Members) get(where string, arg any) (*models.User, error) {
	var u models.User
	err := m.db.Get(&u, `SELECT id, display_name, discord_id, mqtt_user, is_superuser, is_admin FROM public.users WHERE `+where, arg)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return &u, err
}

func (m *Members) GetByID(id int) (*models.User, error)          { return m.get("id = $1", id) }
func (m *Members) GetByDiscordID(id int64) (*models.User, error) { return m.get("discord_id = $1", id) }

// AddUser creates the member. The MQTT server requires a username, so one is
// reserved; without a password it can't connect to the broker.
func (m *Members) AddUser(u *models.User) error {
	name := u.UserName
	var taken bool
	if err := m.db.Get(&taken, `SELECT EXISTS (SELECT 1 FROM public.users WHERE mqtt_user = $1)`, name); err != nil {
		return err
	}
	if (taken || name == "") && u.DiscordID != nil {
		name = fmt.Sprintf("%s-%d", name, *u.DiscordID)
	}
	_, err := m.db.Exec(`INSERT INTO public.users (display_name, discord_id, mqtt_user, password_hash, salt) VALUES ($1, $2, $3, '', '')`,
		u.DisplayName, u.DiscordID, name)
	return err
}

func (m *Members) SetAdminStatus(id int, isAdmin bool) error {
	_, err := m.db.Exec(`UPDATE public.users SET is_admin = $1 WHERE id = $2`, isAdmin, id)
	return err
}

// NoTokens lets people log in without the registry reading or keeping their
// Discord tokens, which it has no use for.
type NoTokens struct{ store.OAuthTokenStore }

func (NoTokens) GetTokenForDiscordID(int64) (models.OAuthToken, error) {
	return models.OAuthToken{}, sql.ErrNoRows
}
func (NoTokens) SaveToken(models.OAuthToken) error { return nil }
