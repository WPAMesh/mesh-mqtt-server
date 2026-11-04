package hooks

import (
	"strings"
	"time"

	mqtt "github.com/mochi-mqtt/server/v2"
	"github.com/mochi-mqtt/server/v2/packets"

	"github.com/kabili207/mesh-mqtt-server/pkg/auth"
	"github.com/kabili207/mesh-mqtt-server/pkg/models"
	meshtastic "github.com/kabili207/meshtastic-go/core"
)

// BridgeUserPrefix starts every generated bridge MQTT username.
const BridgeUserPrefix = "bridge_"

func isBridgeUsername(user string) bool {
	return strings.HasPrefix(user, BridgeUserPrefix)
}

// authenticateBridge checks a bridge credential. found is false when no bridge
// has this username, so the caller can fall back to regular user auth (a user
// account could predate the reserved prefix).
func (h *AuthHook) authenticateBridge(cl *mqtt.Client, user, pass string) (cd *models.ClientDetails, found bool) {
	if h.config.Storage.Bridges == nil {
		return nil, false
	}
	bridge, err := h.config.Storage.Bridges.GetByUserName(user)
	if err != nil {
		h.Log.Error("unable to query mqtt bridge", "user", user, "error", err)
		return nil, true
	}
	if bridge == nil {
		return nil, false
	}
	if auth.HashPasswordWithSalt(pass, bridge.Salt) != bridge.PasswordHash {
		return nil, true
	}
	if !bridge.IsApproved() {
		h.Log.Warn("bridge rejected: awaiting admin approval",
			"bridge", bridge.Name, "username", user, "client", cl.ID, "remote_addr", cl.Net.Remote)
		return nil, true
	}

	h.Log.Info("bridge authenticated",
		"bridge", bridge.Name,
		"client", cl.ID,
		"observer", bridge.AllowObserver,
		"meshcore", bridge.AllowMeshCore,
		"meshtastic", bridge.AllowMeshtastic)

	return &models.ClientDetails{
		MqttUserName:       user,
		ClientID:           cl.ID,
		UserID:             bridge.UserID,
		Address:            cl.Net.Remote,
		ConnectedAt:        time.Now(),
		Bridge:             bridge,
		OkToMqttViolations: models.NewOkToMqttWindow(10 * time.Minute),
	}, true
}

// GetBridgeForGateway returns the connected Meshtastic bridge that has
// published as the given gateway node, or nil.
func (h *AuthHook) GetBridgeForGateway(nodeID meshtastic.NodeID) *models.ClientDetails {
	key := nodeID.String()
	h.clientLock.RLock()
	defer h.clientLock.RUnlock()
	for _, c := range h.knownClients {
		if c.IsMeshtasticBridge() && c.BridgedOrigins.Has(key) {
			return c
		}
	}
	return nil
}

// DisconnectUser drops every live session authenticated as username, so a
// changed or revoked credential takes effect immediately. It returns the
// number of sessions disconnected.
func (h *AuthHook) DisconnectUser(username string) int {
	h.clientLock.RLock()
	ids := []string{}
	for id, c := range h.knownClients {
		if c.MqttUserName == username {
			ids = append(ids, id)
		}
	}
	h.clientLock.RUnlock()

	// OnDisconnect takes clientLock, so disconnect only after releasing it.
	count := 0
	for _, id := range ids {
		cl, ok := h.config.Server.Clients.Get(id)
		if !ok || string(cl.Properties.Username) != username {
			continue
		}
		// mochi returns the reason code itself as the error, so there's nothing to check.
		_ = h.config.Server.DisconnectClient(cl, packets.ErrNotAuthorized)
		count++
	}
	return count
}
