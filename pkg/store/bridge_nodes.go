package store

import (
	"github.com/jmoiron/sqlx"
	"github.com/kabili207/mesh-mqtt-server/pkg/models"
)

// BridgeNodeStore records which MeshCore nodes use our bridge topics.
type BridgeNodeStore interface {
	// Seen records nodes as active on a bridge topic now.
	Seen(nodes []models.BridgeNode) error
}

type postgresBridgeNodeStore struct{ db *sqlx.DB }

func NewBridgeNodeStore(dbconn *sqlx.DB) BridgeNodeStore {
	return &postgresBridgeNodeStore{db: dbconn}
}

func (s *postgresBridgeNodeStore) Seen(nodes []models.BridgeNode) error {
	if len(nodes) == 0 {
		return nil
	}
	_, err := s.db.NamedExec(`INSERT INTO mc_bridge_nodes (pub_key, topic, certain, receives)
		VALUES (:pub_key, :topic, :certain, :receives)
		ON CONFLICT (pub_key, topic) DO UPDATE SET last_seen = NOW(), receives = EXCLUDED.receives,
			certain = mc_bridge_nodes.certain OR EXCLUDED.certain`, nodes)
	return err
}
