package models

import "time"

// ObserverClaim links a MeshCore observer's public key to the member who runs
// it. Observers authenticate with their own key, so this is the only tie
// between an observer and a user account.
type ObserverClaim struct {
	ID     int    `db:"id"`
	UserID int    `db:"user_id"`
	PubKey string `db:"pub_key"` // uppercase hex
	// ClaimIP is the claimant's IP while the claim is pending. Cleared once
	// confirmed.
	ClaimIP     string     `db:"claim_ip"`
	ConfirmedBy *int       `db:"confirmed_by"` // nil when confirmed by IP match
	ConfirmedAt *time.Time `db:"confirmed_at"`
	Created     time.Time  `db:"created"`
}

func (c *ObserverClaim) IsConfirmed() bool {
	return c.ConfirmedAt != nil
}
