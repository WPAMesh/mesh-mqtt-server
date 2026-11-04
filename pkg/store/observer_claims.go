package store

import (
	"database/sql"
	"errors"

	"github.com/jmoiron/sqlx"
	"github.com/kabili207/mesh-mqtt-server/pkg/models"
)

// ErrClaimNotPending is returned when confirming a claim that is already
// confirmed or no longer exists.
var ErrClaimNotPending = errors.New("observer claim is not pending")

type ObserverClaimStore interface {
	GetByID(id int) (*models.ObserverClaim, error)
	GetByOwner(userID int) ([]*models.ObserverClaim, error)
	GetPending() ([]*models.ObserverClaim, error)
	GetConfirmed() ([]*models.ObserverClaim, error)
	GetConfirmedByPubKey(pubKey string) (*models.ObserverClaim, error)
	Add(claim *models.ObserverClaim) error
	// Confirm marks a pending claim as confirmed and drops every other pending
	// claim on the same key. reviewerID is nil for an automatic IP match.
	Confirm(id int, reviewerID *int) error
	// ConfirmByIP confirms the pending claim on pubKey made from ip, if there
	// is exactly one and the key has no confirmed owner yet.
	ConfirmByIP(pubKey, ip string) (bool, error)
	Delete(id int) error
}

type postgresObserverClaimStore struct {
	db *sqlx.DB
}

func NewObserverClaimStore(dbconn *sqlx.DB) ObserverClaimStore {
	return &postgresObserverClaimStore{db: dbconn}
}

func (s *postgresObserverClaimStore) getOne(query string, args ...any) (*models.ObserverClaim, error) {
	var c models.ObserverClaim
	err := s.db.Get(&c, query, args...)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &c, nil
}

func (s *postgresObserverClaimStore) GetByID(id int) (*models.ObserverClaim, error) {
	return s.getOne(`SELECT * FROM observer_claims WHERE id = $1;`, id)
}

func (s *postgresObserverClaimStore) GetByOwner(userID int) ([]*models.ObserverClaim, error) {
	claims := []*models.ObserverClaim{}
	err := s.db.Select(&claims, `SELECT * FROM observer_claims WHERE user_id = $1 ORDER BY created;`, userID)
	return claims, err
}

func (s *postgresObserverClaimStore) GetPending() ([]*models.ObserverClaim, error) {
	claims := []*models.ObserverClaim{}
	err := s.db.Select(&claims, `SELECT * FROM observer_claims WHERE confirmed_at IS NULL ORDER BY created;`)
	return claims, err
}

func (s *postgresObserverClaimStore) GetConfirmed() ([]*models.ObserverClaim, error) {
	claims := []*models.ObserverClaim{}
	err := s.db.Select(&claims, `SELECT * FROM observer_claims WHERE confirmed_at IS NOT NULL;`)
	return claims, err
}

func (s *postgresObserverClaimStore) GetConfirmedByPubKey(pubKey string) (*models.ObserverClaim, error) {
	return s.getOne(`SELECT * FROM observer_claims WHERE pub_key = $1 AND confirmed_at IS NOT NULL;`, pubKey)
}

// Add inserts the claim and fills in its generated ID and creation time.
func (s *postgresObserverClaimStore) Add(c *models.ObserverClaim) error {
	return s.db.QueryRowx(`
	INSERT INTO observer_claims (user_id, pub_key, claim_ip)
	VALUES ($1, $2, $3)
	RETURNING id, created;
	`, c.UserID, c.PubKey, c.ClaimIP).Scan(&c.ID, &c.Created)
}

func (s *postgresObserverClaimStore) Confirm(id int, reviewerID *int) error {
	tx, err := s.db.Beginx()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var pubKey string
	err = tx.Get(&pubKey, `
	UPDATE observer_claims
	SET confirmed_at = NOW(), confirmed_by = $2, claim_ip = ''
	WHERE id = $1 AND confirmed_at IS NULL
	RETURNING pub_key;
	`, id, reviewerID)
	if err == sql.ErrNoRows {
		return ErrClaimNotPending
	}
	if err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM observer_claims WHERE pub_key = $1 AND confirmed_at IS NULL;`, pubKey); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *postgresObserverClaimStore) ConfirmByIP(pubKey, ip string) (bool, error) {
	if ip == "" {
		return false, nil
	}
	ids := []int{}
	err := s.db.Select(&ids, `
	SELECT id FROM observer_claims
	WHERE pub_key = $1 AND claim_ip = $2 AND confirmed_at IS NULL
	  AND NOT EXISTS (SELECT 1 FROM observer_claims WHERE pub_key = $1 AND confirmed_at IS NOT NULL);
	`, pubKey, ip)
	if err != nil {
		return false, err
	}
	// Two members claiming from one address (a shared house, say) is
	// ambiguous, so leave that for an admin.
	if len(ids) != 1 {
		return false, nil
	}
	if err := s.Confirm(ids[0], nil); err != nil {
		return false, err
	}
	return true, nil
}

func (s *postgresObserverClaimStore) Delete(id int) error {
	_, err := s.db.Exec(`DELETE FROM observer_claims WHERE id = $1;`, id)
	return err
}
