package registry

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"time"

	"github.com/jmoiron/sqlx"
)

// Bridge is a non-RF connection that several nodes share.
type Bridge struct {
	ID        int64     `db:"id"`
	Name      string    `db:"name"`
	JoinToken *string   `db:"join_token"`
	AutoTopic *string   `db:"auto_topic"`
	CreatedBy *int      `db:"created_by"`
	Created   time.Time `db:"created"`
	Count     int       `db:"count"` // current members
}

// Member is one node's place on a bridge.
type Member struct {
	BridgeID   int64      `db:"bridge_id"`
	RadioID    int64      `db:"radio_id"`
	State      string     `db:"state"`
	Sends      bool       `db:"sends"`
	Receives   bool       `db:"receives"`
	Publish    bool       `db:"publish"`
	Since      *time.Time `db:"since"`
	Until      *time.Time `db:"until"`
	Source     string     `db:"source"`
	UpdatedBy  *int       `db:"updated_by"`
	UpdatedAt  time.Time  `db:"updated_at"`
	NodeKey    string     `db:"node_key"`
	NodeName   string     `db:"node_name"`
	OwnerID    *int       `db:"owner_id"`
	OwnerName  *string    `db:"owner_name"`
	BridgeName string     `db:"bridge_name"`
}

// Direction is the member's sending and receiving as one form value.
func (m *Member) Direction() string {
	switch {
	case !m.Receives:
		return "sends"
	case !m.Sends:
		return "receives"
	}
	return "both"
}

const selectBridges = `
SELECT b.*, (SELECT COUNT(*) FROM registry.bridge_members m WHERE m.bridge_id = b.id AND m.state = 'in'
	AND (m.until IS NULL OR m.until > CURRENT_DATE)) AS count
FROM registry.bridges b
`

// BridgesFor lists the bridges a member made or has a node on.
func (s *Store) BridgesFor(ctx context.Context, userID int) ([]*Bridge, error) {
	var bs []*Bridge
	err := s.db.SelectContext(ctx, &bs, selectBridges+`WHERE b.created_by = $1 OR EXISTS (
		SELECT 1 FROM registry.bridge_members m JOIN registry.claims c ON c.radio_id = m.radio_id AND c.confirmed_at IS NOT NULL
		WHERE m.bridge_id = b.id AND m.state = 'in' AND c.user_id = $1) ORDER BY LOWER(b.name), b.id`, userID)
	return bs, err
}

// AllBridges lists every bridge, for admins.
func (s *Store) AllBridges(ctx context.Context) ([]*Bridge, error) {
	var bs []*Bridge
	err := s.db.SelectContext(ctx, &bs, selectBridges+`ORDER BY LOWER(b.name), b.id`)
	return bs, err
}

func (s *Store) bridge(ctx context.Context, where string, arg any) (*Bridge, error) {
	var b Bridge
	err := s.db.GetContext(ctx, &b, selectBridges+where, arg)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &b, err
}

func (s *Store) BridgeByID(ctx context.Context, id int64) (*Bridge, error) {
	return s.bridge(ctx, `WHERE b.id = $1`, id)
}

func (s *Store) BridgeByToken(ctx context.Context, token string) (*Bridge, error) {
	return s.bridge(ctx, `WHERE b.join_token = $1`, token)
}

const selectMembers = `
SELECT m.*, r.node_key, r.name AS node_name, b.name AS bridge_name, c.user_id AS owner_id,
	COALESCE(u.display_name, u.mqtt_user) AS owner_name
FROM registry.bridge_members m
JOIN registry.bridges b ON b.id = m.bridge_id
JOIN registry.radios r ON r.id = m.radio_id
LEFT JOIN registry.claims c ON c.radio_id = r.id AND c.confirmed_at IS NOT NULL
LEFT JOIN public.users u ON u.id = c.user_id
`

func (s *Store) members(ctx context.Context, where string, args ...any) ([]*Member, error) {
	var ms []*Member
	err := s.db.SelectContext(ctx, &ms, selectMembers+where, args...)
	return ms, err
}

// MembersOf lists a bridge's nodes, past ones and unconfirmed ones included.
func (s *Store) MembersOf(ctx context.Context, bridgeID int64) ([]*Member, error) {
	return s.members(ctx, `WHERE m.bridge_id = $1 AND m.state <> 'out' ORDER BY LOWER(r.name), r.id`, bridgeID)
}

// MembershipsOf lists the bridges a node is on.
func (s *Store) MembershipsOf(ctx context.Context, radioID int64) ([]*Member, error) {
	return s.members(ctx, `WHERE m.radio_id = $1 AND m.state = 'in' ORDER BY LOWER(b.name), b.id`, radioID)
}

// BridgeQuestions lists a member's nodes that the MQTT server thinks are on a
// bridge but can't be sure about.
func (s *Store) BridgeQuestions(ctx context.Context, userID int) ([]*Member, error) {
	return s.members(ctx, `WHERE m.state = 'ask' AND c.user_id = $1 ORDER BY b.id, r.id`, userID)
}

func newToken() string { return rand.Text() } // 128 bits or more

// CreateBridge makes a shared bridge with its first node on it.
func (s *Store) CreateBridge(ctx context.Context, name string, radioID int64, userID int) (int64, error) {
	var id int64
	err := s.inTx(ctx, func(tx *sqlx.Tx) error {
		if err := tx.GetContext(ctx, &id, `INSERT INTO registry.bridges (name, join_token, created_by) VALUES ($1, $2, $3) RETURNING id`,
			name, newToken(), userID); err != nil {
			return err
		}
		return saveMember(ctx, tx, Member{BridgeID: id, RadioID: radioID, Sends: true, Receives: true}, userID)
	})
	return id, err
}

func (s *Store) RenameBridge(ctx context.Context, id int64, name string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE registry.bridges SET name = $2 WHERE id = $1`, id, name)
	return err
}

// ReplaceToken makes a new join link; the old one stops working. Automatic
// bridges have none, because joining takes the server's key and not a link.
func (s *Store) ReplaceToken(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, `UPDATE registry.bridges SET join_token = $2 WHERE id = $1 AND auto_topic IS NULL`, id, newToken())
	return err
}

func saveMember(ctx context.Context, tx *sqlx.Tx, m Member, userID int) error {
	m.UpdatedBy = &userID
	if _, err := tx.NamedExecContext(ctx, `INSERT INTO registry.bridge_members
		(bridge_id, radio_id, state, sends, receives, publish, since, until, source, updated_by)
		VALUES (:bridge_id, :radio_id, 'in', :sends, :receives, :publish, :since, :until, 'person', :updated_by)
		ON CONFLICT (bridge_id, radio_id) DO UPDATE SET state = 'in', sends = EXCLUDED.sends, receives = EXCLUDED.receives,
			publish = EXCLUDED.publish, since = EXCLUDED.since, until = EXCLUDED.until, source = 'person',
			updated_by = EXCLUDED.updated_by, updated_at = NOW()`, m); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `UPDATE registry.radios SET has_links = 'yes' WHERE id = $1`, m.RadioID)
	return err
}

// SaveMember puts a node on a bridge, or changes its settings there.
func (s *Store) SaveMember(ctx context.Context, m Member, userID int) error {
	return s.inTx(ctx, func(tx *sqlx.Tx) error { return saveMember(ctx, tx, m, userID) })
}

// ConfirmMember answers a bridge question. A yes keeps the row automatic, so
// the MQTT server goes on noticing when the node comes and goes.
func (s *Store) ConfirmMember(ctx context.Context, bridgeID, radioID int64, userID int) error {
	_, err := s.db.ExecContext(ctx, `UPDATE registry.bridge_members SET state = 'in', updated_by = $3, updated_at = NOW()
		WHERE bridge_id = $1 AND radio_id = $2 AND state = 'ask'`, bridgeID, radioID, userID)
	return err
}

// RemoveMember records that a node was never really on the bridge. A node
// that left should get an end date instead, so older reports stay right.
func (s *Store) RemoveMember(ctx context.Context, bridgeID, radioID int64, userID int) error {
	_, err := s.db.ExecContext(ctx, `UPDATE registry.bridge_members SET state = 'out', source = 'person', updated_by = $3, updated_at = NOW()
		WHERE bridge_id = $1 AND radio_id = $2`, bridgeID, radioID, userID)
	return err
}

// Path is a way packets get from one node to another over a shared bridge.
type Path struct {
	FromKey  string     `db:"from_key"`
	FromName string     `db:"from_name"`
	ToKey    string     `db:"to_key"`
	ToName   string     `db:"to_name"`
	Since    *time.Time `db:"since"`
	Until    *time.Time `db:"until"`
	Public   bool       `db:"public"`
}

// selectPaths pairs each sender with every node that receives, for the time
// both were on the bridge. GREATEST and LEAST skip unknown dates.
const selectPaths = `
SELECT DISTINCT f.node_key AS from_key, f.name AS from_name, t.node_key AS to_key, t.name AS to_name,
	GREATEST(a.since, b.since) AS since, LEAST(a.until, b.until) AS until, a.publish AND b.publish AS public
FROM registry.bridge_members a
JOIN registry.bridge_members b ON b.bridge_id = a.bridge_id AND b.radio_id <> a.radio_id
JOIN registry.radios f ON f.id = a.radio_id
JOIN registry.radios t ON t.id = b.radio_id
WHERE a.state = 'in' AND b.state = 'in' AND a.sends AND b.receives
	AND (GREATEST(a.since, b.since) < LEAST(a.until, b.until)) IS NOT FALSE
`

// Paths lists every path, past ones included.
func (s *Store) Paths(ctx context.Context) ([]*Path, error) {
	var ps []*Path
	err := s.db.SelectContext(ctx, &ps, selectPaths+`ORDER BY from_key, to_key, since`)
	return ps, err
}

// PublicPartners lists nodes sharing a bridge with this one now, where both
// operators agreed to show it.
func (s *Store) PublicPartners(ctx context.Context, radioID int64) ([]*Radio, error) {
	return s.radios(ctx, `WHERE r.id IN (
		SELECT b.radio_id FROM registry.bridge_members a JOIN registry.bridge_members b ON b.bridge_id = a.bridge_id AND b.radio_id <> a.radio_id
		WHERE a.radio_id = $1 AND a.state = 'in' AND b.state = 'in' AND a.publish AND b.publish
			AND ((a.sends AND b.receives) OR (b.sends AND a.receives))
			AND (a.until IS NULL OR a.until > CURRENT_DATE) AND (b.until IS NULL OR b.until > CURRENT_DATE)
	) ORDER BY LOWER(r.name), r.id`, radioID)
}

// SyncBridgeNodes brings automatic bridges up to date with what the MQTT
// server has seen. It reports false if that server, or this account's access
// to its table, isn't set up for it yet.
func (s *Store) SyncBridgeNodes(ctx context.Context) (bool, error) {
	var ready bool
	if err := s.db.GetContext(ctx, &ready, `SELECT COALESCE(has_table_privilege(to_regclass('public.mc_bridge_nodes'), 'SELECT'), FALSE)`); err != nil || !ready {
		return false, err
	}
	return true, s.inTx(ctx, func(tx *sqlx.Tx) error {
		for _, q := range []string{
			`INSERT INTO registry.radios (protocol, node_key) SELECT DISTINCT 'meshcore', pub_key FROM public.mc_bridge_nodes ON CONFLICT DO NOTHING`,
			`INSERT INTO registry.bridges (name, auto_topic) SELECT DISTINCT 'MQTT bridge: ' || topic, topic FROM public.mc_bridge_nodes
				ON CONFLICT (auto_topic) DO NOTHING`,
			// A node seen in the bridge's first week was probably there already,
			// so when it joined isn't known. One silent for a week has left.
			`INSERT INTO registry.bridge_members (bridge_id, radio_id, state, receives, since, until, source)
				SELECT b.id, r.id, CASE WHEN n.certain THEN 'in' ELSE 'ask' END, n.receives,
					CASE WHEN n.first_seen > b.created + INTERVAL '7 days' THEN n.first_seen::date END,
					CASE WHEN n.last_seen < NOW() - INTERVAL '7 days' THEN n.last_seen::date + 1 END, 'auto'
				FROM public.mc_bridge_nodes n
				JOIN registry.bridges b ON b.auto_topic = n.topic
				JOIN registry.radios r ON r.protocol = 'meshcore' AND r.node_key = n.pub_key
				ON CONFLICT (bridge_id, radio_id) DO UPDATE SET receives = EXCLUDED.receives, until = EXCLUDED.until,
					state = CASE WHEN EXCLUDED.state = 'in' THEN 'in' ELSE bridge_members.state END
				WHERE bridge_members.source = 'auto'`,
		} {
			if _, err := tx.ExecContext(ctx, q); err != nil {
				return err
			}
		}
		return nil
	})
}
