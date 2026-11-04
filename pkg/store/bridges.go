package store

import (
	"database/sql"

	"github.com/jmoiron/sqlx"
	"github.com/kabili207/mesh-mqtt-server/pkg/models"
)

type BridgeStore interface {
	GetByID(id int) (*models.MqttBridge, error)
	GetByUserName(username string) (*models.MqttBridge, error)
	GetByOwner(userID int) ([]*models.MqttBridge, error)
	GetAll() ([]*models.MqttBridge, error)
	Add(bridge *models.MqttBridge) error
	SetPassword(id int, passwordHash, salt string) error
	SetGrants(id int, observer, meshcore, meshtastic bool, reviewerID int) error
	Delete(id int) error
}

type postgresBridgeStore struct {
	db *sqlx.DB
}

func NewBridgeStore(dbconn *sqlx.DB) BridgeStore {
	return &postgresBridgeStore{db: dbconn}
}

func (s *postgresBridgeStore) getOne(query string, args ...any) (*models.MqttBridge, error) {
	var b models.MqttBridge
	err := s.db.Get(&b, query, args...)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &b, nil
}

func (s *postgresBridgeStore) GetByID(id int) (*models.MqttBridge, error) {
	return s.getOne(`SELECT * FROM mqtt_bridges WHERE id = $1;`, id)
}

func (s *postgresBridgeStore) GetByUserName(username string) (*models.MqttBridge, error) {
	return s.getOne(`SELECT * FROM mqtt_bridges WHERE mqtt_user = $1;`, username)
}

func (s *postgresBridgeStore) GetByOwner(userID int) ([]*models.MqttBridge, error) {
	bridges := []*models.MqttBridge{}
	err := s.db.Select(&bridges, `SELECT * FROM mqtt_bridges WHERE user_id = $1 ORDER BY created;`, userID)
	return bridges, err
}

func (s *postgresBridgeStore) GetAll() ([]*models.MqttBridge, error) {
	bridges := []*models.MqttBridge{}
	err := s.db.Select(&bridges, `SELECT * FROM mqtt_bridges ORDER BY created;`)
	return bridges, err
}

// Add inserts the bridge and fills in its generated ID and creation time.
func (s *postgresBridgeStore) Add(b *models.MqttBridge) error {
	rows, err := s.db.NamedQuery(`
	INSERT INTO mqtt_bridges (user_id, name, notes, mqtt_user, password_hash, salt,
	                          request_observer, request_meshcore, request_meshtastic)
	VALUES (:user_id, :name, :notes, :mqtt_user, :password_hash, :salt,
	        :request_observer, :request_meshcore, :request_meshtastic)
	RETURNING id, created;
	`, b)
	if err != nil {
		return err
	}
	defer rows.Close()
	if rows.Next() {
		return rows.Scan(&b.ID, &b.Created)
	}
	return rows.Err()
}

func (s *postgresBridgeStore) SetPassword(id int, passwordHash, salt string) error {
	_, err := s.db.Exec(`UPDATE mqtt_bridges SET password_hash = $1, salt = $2 WHERE id = $3;`,
		passwordHash, salt, id)
	return err
}

func (s *postgresBridgeStore) SetGrants(id int, observer, meshcore, meshtastic bool, reviewerID int) error {
	_, err := s.db.Exec(`
	UPDATE mqtt_bridges
	SET allow_observer = $1, allow_meshcore = $2, allow_meshtastic = $3,
	    reviewed_by = $4, reviewed_at = NOW()
	WHERE id = $5;
	`, observer, meshcore, meshtastic, reviewerID, id)
	return err
}

func (s *postgresBridgeStore) Delete(id int) error {
	_, err := s.db.Exec(`DELETE FROM mqtt_bridges WHERE id = $1;`, id)
	return err
}
