package models

import "time"

// MqttBridge is a credential for an external broker that forwards traffic to
// this server. The Request* flags are what the owner asked for; the Allow*
// flags are what an admin granted. A bridge with no grants cannot connect.
type MqttBridge struct {
	ID                int        `db:"id"`
	UserID            int        `db:"user_id"`
	Name              string     `db:"name"`
	Notes             string     `db:"notes"`
	UserName          string     `db:"mqtt_user"`
	PasswordHash      string     `db:"password_hash"`
	Salt              string     `db:"salt"`
	RequestObserver   bool       `db:"request_observer"`
	RequestMeshCore   bool       `db:"request_meshcore"`
	RequestMeshtastic bool       `db:"request_meshtastic"`
	AllowObserver     bool       `db:"allow_observer"`
	AllowMeshCore     bool       `db:"allow_meshcore"`
	AllowMeshtastic   bool       `db:"allow_meshtastic"`
	ReviewedBy        *int       `db:"reviewed_by"`
	ReviewedAt        *time.Time `db:"reviewed_at"`
	Created           time.Time  `db:"created"`
}

// IsApproved reports whether an admin has granted the bridge any permission.
func (b *MqttBridge) IsApproved() bool {
	return b.AllowObserver || b.AllowMeshCore || b.AllowMeshtastic
}
