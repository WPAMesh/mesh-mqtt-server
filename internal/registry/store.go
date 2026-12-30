package registry

import (
	"context"
	"crypto/rand"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/golang-migrate/migrate/v4"
	"github.com/golang-migrate/migrate/v4/database/postgres"
	"github.com/golang-migrate/migrate/v4/source/iofs"
	"github.com/jmoiron/sqlx"
)

//go:embed migrations/*.sql
var migrationFiles embed.FS

var (
	ErrNotFound       = errors.New("not found")
	ErrAlreadyClaimed = errors.New("this node already has an owner")
	ErrBeforeLast     = errors.New("that date is before the last recorded change")
	ErrSameNode       = errors.New("a node can't be linked to itself")
)

// Store reads and writes the registry's own tables.
type Store struct{ db *sqlx.DB }

func NewStore(db *sqlx.DB) *Store { return &Store{db: db} }

// Migrate brings the registry schema up to date. Its history is kept in the
// registry schema, apart from the MQTT server's: that server refuses to start
// if its own history holds a version it doesn't know.
func (s *Store) Migrate(ctx context.Context) error {
	var exists bool
	if err := s.db.GetContext(ctx, &exists, `SELECT EXISTS (SELECT 1 FROM pg_namespace WHERE nspname = 'registry')`); err != nil {
		return err
	}
	if !exists {
		if _, err := s.db.ExecContext(ctx, `CREATE SCHEMA registry`); err != nil {
			return fmt.Errorf("creating the registry schema: %w", err)
		}
	}
	conn, err := s.db.DB.Conn(ctx)
	if err != nil {
		return err
	}
	driver, err := postgres.WithConnection(ctx, conn, &postgres.Config{SchemaName: "registry", MigrationsTable: "schema_migrations"})
	if err != nil {
		return err
	}
	src, err := iofs.New(migrationFiles, "migrations")
	if err != nil {
		return err
	}
	m, err := migrate.NewWithInstance("iofs", src, "postgres", driver)
	if err != nil {
		return err
	}
	defer m.Close()
	if err := m.Up(); err != nil && !errors.Is(err, migrate.ErrNoChange) {
		return err
	}
	return nil
}

func (s *Store) inTx(ctx context.Context, fn func(*sqlx.Tx) error) error {
	tx, err := s.db.BeginTxx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

const selectRadios = `
SELECT r.*, c.user_id AS owner_id, COALESCE(u.display_name, u.mqtt_user) AS owner_name
FROM registry.radios r
LEFT JOIN registry.claims c ON c.radio_id = r.id AND c.confirmed_at IS NOT NULL
LEFT JOIN public.users u ON u.id = c.user_id
`

func (s *Store) radios(ctx context.Context, where string, args ...any) ([]*Radio, error) {
	var rs []*Radio
	if err := s.db.SelectContext(ctx, &rs, selectRadios+where, args...); err != nil {
		return nil, err
	}
	if len(rs) == 0 {
		return rs, nil
	}
	byID := make(map[int64]*Radio, len(rs))
	ids := make([]int64, 0, len(rs))
	for _, r := range rs {
		byID[r.ID] = r
		ids = append(ids, r.ID)
	}
	q, a, err := sqlx.In(`SELECT DISTINCT ON (radio_id) * FROM registry.builds WHERE radio_id IN (?)
		ORDER BY radio_id, effective_from DESC NULLS LAST, id DESC`, ids)
	if err != nil {
		return nil, err
	}
	var bs []*Build
	if err := s.db.SelectContext(ctx, &bs, s.db.Rebind(q), a...); err != nil {
		return nil, err
	}
	for _, b := range bs {
		byID[b.RadioID].Build = b
	}
	return rs, nil
}

// All lists every radio by name.
func (s *Store) All(ctx context.Context) ([]*Radio, error) {
	return s.radios(ctx, `ORDER BY LOWER(r.name), r.id`)
}

// OwnedBy lists a member's radios.
func (s *Store) OwnedBy(ctx context.Context, userID int) ([]*Radio, error) {
	return s.radios(ctx, `WHERE c.user_id = $1 ORDER BY LOWER(r.name), r.id`, userID)
}

// ByKey finds a MeshCore radio by its public key.
func (s *Store) ByKey(ctx context.Context, key string) (*Radio, error) {
	rs, err := s.radios(ctx, `WHERE r.protocol = 'meshcore' AND r.node_key = $1`, strings.ToLower(key))
	if err != nil {
		return nil, err
	}
	if len(rs) == 0 {
		return nil, ErrNotFound
	}
	return rs[0], nil
}

// Search finds radios by part of a name or the start of a key.
func (s *Store) Search(ctx context.Context, q string) ([]*Radio, error) {
	like := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(strings.ToLower(strings.TrimSpace(q)))
	return s.radios(ctx, `WHERE LOWER(r.name) LIKE '%' || $1 || '%' OR r.node_key LIKE $1 || '%'
		ORDER BY r.last_heard DESC NULLS LAST, r.id LIMIT 25`, like)
}

// ByNameOrKey resolves what someone typed into a "linked to" box. The name
// has to match exactly one radio.
func (s *Store) ByNameOrKey(ctx context.Context, q string) (*Radio, error) {
	q = strings.TrimSpace(q)
	if key, ok := NormalizeKey(q); ok {
		return s.ByKey(ctx, key)
	}
	rs, err := s.radios(ctx, `WHERE LOWER(TRIM(r.name)) = LOWER($1) LIMIT 2`, q)
	if err != nil {
		return nil, err
	}
	if len(rs) != 1 {
		return nil, ErrNotFound
	}
	return rs[0], nil
}

// History lists a radio's builds, newest first.
func (s *Store) History(ctx context.Context, radioID int64) ([]*Build, error) {
	var bs []*Build
	err := s.db.SelectContext(ctx, &bs, `SELECT * FROM registry.builds WHERE radio_id = $1
		ORDER BY effective_from DESC NULLS LAST, id DESC`, radioID)
	return bs, err
}

// SaveBuild records details. With changedOn nil they correct the latest
// build; otherwise the build changed that day and the old one is kept.
func (s *Store) SaveBuild(ctx context.Context, radioID int64, userID int, b Build, changedOn *time.Time, hasLinks, positionVisibility string) error {
	return s.inTx(ctx, func(tx *sqlx.Tx) error {
		// The lock keeps two saves from each adding a build
		res, err := tx.ExecContext(ctx, `UPDATE registry.radios SET has_links = $2, position_visibility = $3 WHERE id = $1`, radioID, hasLinks, positionVisibility)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		var last Build
		err = tx.GetContext(ctx, &last, `SELECT * FROM registry.builds WHERE radio_id = $1
			ORDER BY effective_from DESC NULLS LAST, id DESC LIMIT 1`, radioID)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		update := err == nil
		if !update {
			last = Build{} // sqlx leaves zero dates behind when there's no row
		}
		b.RadioID, b.UpdatedBy = radioID, &userID
		if changedOn != nil {
			if last.EffectiveFrom != nil {
				day, lastDay := changedOn.Format(time.DateOnly), last.EffectiveFrom.Format(time.DateOnly)
				if day < lastDay {
					return ErrBeforeLast
				}
				update = day == lastDay // a second change on one day is the same change
			} else {
				update = false
			}
			b.EffectiveFrom = changedOn
		} else {
			b.EffectiveFrom, b.Note = last.EffectiveFrom, last.Note
		}
		if update {
			b.ID = last.ID
			_, err = tx.NamedExecContext(ctx, `UPDATE registry.builds SET note = :note, status = :status,
				hardware = :hardware, antenna = :antenna, gain_dbi = :gain_dbi, height_ft = :height_ft,
				placement = :placement, power = :power, panel_w = :panel_w, battery_mah = :battery_mah,
				tilt_deg = :tilt_deg, facing = :facing, shade = :shade, lat = :lat, lon = :lon, cable = :cable,
				filter = :filter, antenna_direction = :antenna_direction, tx_power = :tx_power,
				updated_by = :updated_by, updated_at = NOW() WHERE id = :id`, b)
			return err
		}
		_, err = tx.NamedExecContext(ctx, `INSERT INTO registry.builds (radio_id, effective_from, note, status,
			hardware, antenna, gain_dbi, height_ft, placement, power, panel_w, battery_mah, tilt_deg, facing,
			shade, lat, lon, cable, filter, antenna_direction, tx_power, updated_by)
			VALUES (:radio_id, :effective_from, :note, :status, :hardware, :antenna, :gain_dbi, :height_ft,
			:placement, :power, :panel_w, :battery_mah, :tilt_deg, :facing, :shade, :lat, :lon, :cable, :filter,
			:antenna_direction, :tx_power, :updated_by)`, b)
		return err
	})
}

// ---------- claims ----------

// Claim is a member's request to be recorded as a radio's owner.
type Claim struct {
	ID        int64      `db:"id"`
	RadioID   int64      `db:"radio_id"`
	UserID    int        `db:"user_id"`
	Code      string     `db:"code"`
	AskAdmin  bool       `db:"ask_admin"`
	Confirmed *time.Time `db:"confirmed_at"`
	How       string     `db:"confirmed_how"`
	Created   time.Time  `db:"created"`
	UserName  string     `db:"user_name"`
	NodeKey   string     `db:"node_key"`
	NodeName  string     `db:"node_name"`
}

var keyPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// NormalizeKey accepts a MeshCore public key as typed or pasted.
func NormalizeKey(s string) (string, bool) {
	s = strings.ToLower(strings.TrimSpace(s))
	return s, keyPattern.MatchString(s)
}

// newCode makes a claim code without letters and digits that look alike.
func newCode() (string, error) {
	const alphabet = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ" // 32, so a byte maps evenly
	b := make([]byte, 5)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	for i := range b {
		b[i] = alphabet[b[i]%32]
	}
	return string(b), nil
}

// StartClaim begins a claim, or returns the member's existing one. A key we
// haven't heard yet is added, so a node can be described before it's on air.
func (s *Store) StartClaim(ctx context.Context, key string, userID int) (*Claim, error) {
	code, err := newCode()
	if err != nil {
		return nil, err
	}
	err = s.inTx(ctx, func(tx *sqlx.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO registry.radios (protocol, node_key) VALUES ('meshcore', $1)
			ON CONFLICT DO NOTHING`, key); err != nil {
			return err
		}
		var owner int
		err := tx.GetContext(ctx, &owner, `SELECT c.user_id FROM registry.claims c JOIN registry.radios r ON r.id = c.radio_id
			WHERE r.protocol = 'meshcore' AND r.node_key = $1 AND c.confirmed_at IS NOT NULL`, key)
		if err == nil && owner != userID {
			return ErrAlreadyClaimed
		}
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO registry.claims (radio_id, user_id, code)
			SELECT id, $2, $3 FROM registry.radios WHERE protocol = 'meshcore' AND node_key = $1
			ON CONFLICT (radio_id, user_id) DO NOTHING`, key, userID, code)
		return err
	})
	if err != nil {
		return nil, err
	}
	return s.ClaimFor(ctx, key, userID)
}

const selectClaims = `
SELECT c.*, COALESCE(u.display_name, u.mqtt_user) AS user_name, r.node_key, r.name AS node_name
FROM registry.claims c
JOIN registry.radios r ON r.id = c.radio_id
JOIN public.users u ON u.id = c.user_id
`

// ClaimFor returns a member's claim on a radio.
func (s *Store) ClaimFor(ctx context.Context, key string, userID int) (*Claim, error) {
	var c Claim
	err := s.db.GetContext(ctx, &c, selectClaims+`WHERE r.protocol = 'meshcore' AND r.node_key = $1 AND c.user_id = $2`, key, userID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &c, err
}

// AskAdmin puts a claim in front of the admins.
func (s *Store) AskAdmin(ctx context.Context, claimID int64) error {
	_, err := s.db.ExecContext(ctx, `UPDATE registry.claims SET ask_admin = TRUE WHERE id = $1`, claimID)
	return err
}

// ClaimsForAdmins lists unanswered claims on radios that still have no owner.
func (s *Store) ClaimsForAdmins(ctx context.Context) ([]*Claim, error) {
	var cs []*Claim
	err := s.db.SelectContext(ctx, &cs, selectClaims+`WHERE c.ask_admin AND c.confirmed_at IS NULL
		AND NOT EXISTS (SELECT 1 FROM registry.claims o WHERE o.radio_id = c.radio_id AND o.confirmed_at IS NOT NULL)
		ORDER BY c.created`)
	return cs, err
}

// Approve confirms a claim on an admin's word.
func (s *Store) Approve(ctx context.Context, claimID int64) error {
	res, err := s.db.ExecContext(ctx, `UPDATE registry.claims c SET confirmed_at = NOW(), confirmed_how = 'admin'
		WHERE c.id = $1 AND c.confirmed_at IS NULL
		AND NOT EXISTS (SELECT 1 FROM registry.claims o WHERE o.radio_id = c.radio_id AND o.confirmed_at IS NOT NULL)`, claimID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrAlreadyClaimed
	}
	return nil
}

// Reject deletes a pending claim.
func (s *Store) Reject(ctx context.Context, claimID int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM registry.claims WHERE id = $1 AND confirmed_at IS NULL`, claimID)
	return err
}

// ConfirmHeardClaims confirms every pending claim whose code is now in the
// radio's name. CoreScope drops adverts with a bad signature, so a changed
// name proves control of the radio's private key.
func (s *Store) ConfirmHeardClaims(ctx context.Context) (int64, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE registry.claims SET confirmed_at = NOW(), confirmed_how = 'code'
		WHERE id IN (
			SELECT DISTINCT ON (c.radio_id) c.id FROM registry.claims c JOIN registry.radios r ON r.id = c.radio_id
			WHERE c.confirmed_at IS NULL AND c.code <> '' AND STRPOS(UPPER(r.name), c.code) > 0
			AND NOT EXISTS (SELECT 1 FROM registry.claims o WHERE o.radio_id = c.radio_id AND o.confirmed_at IS NOT NULL)
			ORDER BY c.radio_id, c.id)`)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// ImportObserverClaims carries over observers members have already proved are
// theirs on the MQTT server.
func (s *Store) ImportObserverClaims(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO registry.claims (radio_id, user_id, confirmed_at, confirmed_how)
		SELECT r.id, o.user_id, NOW(), 'observer'
		FROM public.observer_claims o JOIN registry.radios r ON r.protocol = 'meshcore' AND r.node_key = LOWER(o.pub_key)
		WHERE o.confirmed_at IS NOT NULL
		AND NOT EXISTS (SELECT 1 FROM registry.claims c WHERE c.radio_id = r.id AND c.confirmed_at IS NOT NULL)
		ON CONFLICT (radio_id, user_id) DO UPDATE SET confirmed_at = NOW(), confirmed_how = 'observer'`)
	return err
}

// ---------- links ----------

// linkColumns reads a link from the side of radio m; o is the other end.
const selectLinks = `
SELECT l.id, l.suspected_at, l.since, l.until, m.id AS mine_id, m.node_key AS mine_key, m.name AS mine_name,
	o.node_key AS other_key, o.name AS other_name,
	ma.link_id IS NOT NULL AS mine_answered, ma.non_rf AS mine_non_rf, COALESCE(ma.radio, '') AS mine_radio,
	COALESCE(ma.how, '') AS mine_how, COALESCE(ma.publish, FALSE) AS mine_publish,
	oa.link_id IS NOT NULL AS other_answered, oa.non_rf AS other_non_rf, COALESCE(oa.radio, '') AS other_radio,
	COALESCE(oa.how, '') AS other_how, COALESCE(oa.publish, FALSE) AS other_publish
FROM registry.links l
JOIN registry.radios m ON m.id IN (l.radio_a, l.radio_b)
JOIN registry.radios o ON o.id IN (l.radio_a, l.radio_b) AND o.id <> m.id
LEFT JOIN registry.link_answers ma ON ma.link_id = l.id AND ma.radio_id = m.id
LEFT JOIN registry.link_answers oa ON oa.link_id = l.id AND oa.radio_id = o.id
`

func (s *Store) links(ctx context.Context, where string, args ...any) ([]*Link, error) {
	var ls []*Link
	err := s.db.SelectContext(ctx, &ls, selectLinks+where, args...)
	return ls, err
}

// LinksOf lists a radio's links.
func (s *Store) LinksOf(ctx context.Context, radioID int64) ([]*Link, error) {
	return s.links(ctx, `WHERE m.id = $1 ORDER BY LOWER(o.name), l.id`, radioID)
}

// Questions lists links a member should be asked about: ones the report
// suspects or the other operator declared, that they haven't answered.
func (s *Store) Questions(ctx context.Context, userID int) ([]*Link, error) {
	return s.links(ctx, `JOIN registry.claims c ON c.radio_id = m.id AND c.confirmed_at IS NOT NULL AND c.user_id = $1
		WHERE ma.link_id IS NULL AND (oa.non_rf OR (l.suspected_at IS NOT NULL AND `+notOnOneBridge+`)) ORDER BY l.id`, userID)
}

// notOnOneBridge leaves out pairs that a shared bridge already explains.
const notOnOneBridge = `NOT EXISTS (SELECT 1 FROM registry.bridge_members x JOIN registry.bridge_members y ON y.bridge_id = x.bridge_id
			WHERE x.radio_id = l.radio_a AND y.radio_id = l.radio_b AND x.state = 'in' AND y.state = 'in'
			AND (x.until IS NULL OR x.until > CURRENT_DATE) AND (y.until IS NULL OR y.until > CURRENT_DATE))`

// Unexplained lists suspected links nobody has answered.
func (s *Store) Unexplained(ctx context.Context) ([]*Link, error) {
	return s.links(ctx, `WHERE m.id = l.radio_a AND l.suspected_at IS NOT NULL AND ma.link_id IS NULL AND oa.link_id IS NULL AND `+notOnOneBridge+` ORDER BY l.id`)
}

// AllLinks lists every link once.
func (s *Store) AllLinks(ctx context.Context) ([]*Link, error) {
	return s.links(ctx, `WHERE m.id = l.radio_a ORDER BY l.id`)
}

func upsertLink(ctx context.Context, tx *sqlx.Tx, a, b int64, suspected bool) (int64, error) {
	if a == b {
		return 0, ErrSameNode
	}
	if a > b {
		a, b = b, a
	}
	var id int64
	err := tx.GetContext(ctx, &id, `INSERT INTO registry.links (radio_a, radio_b, suspected_at)
		VALUES ($1, $2, CASE WHEN $3::boolean THEN NOW() END)
		ON CONFLICT (radio_a, radio_b) DO UPDATE SET suspected_at = COALESCE(registry.links.suspected_at, EXCLUDED.suspected_at)
		RETURNING id`, a, b, suspected)
	return id, err
}

// Answer is what an operator says about one link.
type Answer struct {
	NonRF   *bool
	Radio   string
	How     string
	Publish bool
	// Since and Until apply to the link itself, so either operator can set
	// them. They're only saved when Dated is true.
	Dated        bool
	Since, Until *time.Time
}

// AnswerLink records an operator's answer for their end, and for the other
// end too when they own both.
func (s *Store) AnswerLink(ctx context.Context, mine, other int64, userID int, a Answer) error {
	if !isTrue(a.NonRF) {
		a.Publish = false
	}
	return s.inTx(ctx, func(tx *sqlx.Tx) error {
		id, err := upsertLink(ctx, tx, mine, other, false)
		if err != nil {
			return err
		}
		if a.Dated {
			if _, err := tx.ExecContext(ctx, `UPDATE registry.links SET since = $2, until = $3 WHERE id = $1`, id, a.Since, a.Until); err != nil {
				return err
			}
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO registry.link_answers (link_id, radio_id, non_rf, radio, how, publish, answered_by)
			SELECT $1, r.id, $4, $5, $6, $7, $8 FROM registry.radios r WHERE r.id = $2 OR (r.id = $3 AND EXISTS (
				SELECT 1 FROM registry.claims x JOIN registry.claims y ON y.user_id = x.user_id
				WHERE x.radio_id = $2 AND y.radio_id = $3 AND x.confirmed_at IS NOT NULL AND y.confirmed_at IS NOT NULL))
			ON CONFLICT (link_id, radio_id) DO UPDATE SET non_rf = EXCLUDED.non_rf, radio = EXCLUDED.radio,
				how = EXCLUDED.how, publish = EXCLUDED.publish, answered_by = EXCLUDED.answered_by, answered_at = NOW()`,
			id, mine, other, a.NonRF, a.Radio, a.How, a.Publish, userID)
		return err
	})
}

// Suspect records pairs the weekly report thinks are linked. Unknown keys
// are skipped and returned.
func (s *Store) Suspect(ctx context.Context, pairs [][2]string) (unknown []string, err error) {
	err = s.inTx(ctx, func(tx *sqlx.Tx) error {
		for _, p := range pairs {
			var ids [2]int64
			found := true
			for i, key := range p {
				err := tx.GetContext(ctx, &ids[i], `SELECT id FROM registry.radios WHERE protocol = 'meshcore' AND node_key = $1`, strings.ToLower(key))
				if errors.Is(err, sql.ErrNoRows) {
					unknown, found = append(unknown, key), false
				} else if err != nil {
					return err
				}
			}
			if !found {
				continue
			}
			if _, err := upsertLink(ctx, tx, ids[0], ids[1], true); err != nil {
				return err
			}
		}
		return nil
	})
	return unknown, err
}

// ---------- roster ----------

// Heard is what a mesh analyzer knows about a radio.
type Heard struct {
	Key, Name, Role string
	Lat, Lon        *float64
	LastHeard       *time.Time
	// Add creates the radio if the registry doesn't have it yet.
	Add bool
}

// UpsertHeard updates known radios and adds the ones marked Add.
func (s *Store) UpsertHeard(ctx context.Context, hs []Heard) error {
	return s.inTx(ctx, func(tx *sqlx.Tx) error {
		for _, h := range hs {
			if h.Add {
				if _, err := tx.ExecContext(ctx, `INSERT INTO registry.radios (protocol, node_key) VALUES ('meshcore', $1) ON CONFLICT DO NOTHING`, h.Key); err != nil {
					return err
				}
			}
			if _, err := tx.ExecContext(ctx, `UPDATE registry.radios SET name = COALESCE(NULLIF($2, ''), name),
				role = COALESCE(NULLIF($3, ''), role), advert_lat = COALESCE($4, advert_lat), advert_lon = COALESCE($5, advert_lon),
				last_heard = GREATEST(last_heard, $6) WHERE protocol = 'meshcore' AND node_key = $1`,
				h.Key, h.Name, h.Role, h.Lat, h.Lon, h.LastHeard); err != nil {
				return err
			}
		}
		return nil
	})
}
