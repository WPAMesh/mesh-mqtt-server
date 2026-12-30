package models

import (
	"time"

	"github.com/kabili207/meshcore-go/core"
)

// MeshCoreNodeInfo represents a MeshCore node stored in the database.
type MeshCoreNodeInfo struct {
	PubKey    []byte     `db:"pub_key"`
	NodeType  int16      `db:"node_type"`
	Name      string     `db:"name"`
	Latitude  *float64   `db:"latitude"`
	Longitude *float64   `db:"longitude"`
	IsDirect  bool       `db:"is_direct"`
	UserID    *int       `db:"user_id"`
	LastSeen  *time.Time `db:"last_seen"`
}

// GetMeshCoreID returns the node's public key as a MeshCoreID.
func (n *MeshCoreNodeInfo) GetMeshCoreID() core.MeshCoreID {
	var id core.MeshCoreID
	if len(n.PubKey) >= 32 {
		copy(id[:], n.PubKey[:32])
	}
	return id
}

// HasLocation returns true if the node has location information.
func (n *MeshCoreNodeInfo) HasLocation() bool {
	return n.Latitude != nil && n.Longitude != nil
}

// BridgeNode is a MeshCore node sending on one of our bridge topics.
type BridgeNode struct {
	PubKey string `db:"pub_key"` // lowercase hex
	Topic  string `db:"topic"`
	// Certain is false when the node may only have been heard over the air by
	// a bridge set to forward what it receives.
	Certain bool `db:"certain"`
	// Receives is whether the client also subscribes to the topic.
	Receives bool `db:"receives"`
}
