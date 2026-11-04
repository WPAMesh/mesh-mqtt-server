package hooks

import (
	"strings"

	"github.com/kabili207/mesh-mqtt-server/pkg/models"
	meshtastic "github.com/kabili207/meshtastic-go/core"
)

// checkBridgeACL applies Meshtastic rules to a bridge connection. A bridge
// with the Meshtastic grant stands in for every gateway behind it: its gateway
// publishes are trusted like a validated gateway's, and it reads gateway
// traffic the way a validated gateway does.
func (h *MeshtasticHook) checkBridgeACL(cd *models.ClientDetails, topic string, write bool) (bool, bool) {
	if !strings.HasPrefix(topic, "msh/") {
		return false, false
	}
	if !cd.Bridge.AllowMeshtastic {
		h.Log.Debug("ACL denied: bridge lacks Meshtastic grant",
			"client", cd.ClientID, "bridge", cd.Bridge.Name, "topic", topic, "write", write)
		return true, false
	}
	if write {
		return true, h.checkBridgePublish(cd, topic)
	}
	return true, h.checkBridgeRead(cd, topic)
}

func (h *MeshtasticHook) checkBridgePublish(cd *models.ClientDetails, topic string) bool {
	matches := gatewayPublishRegex.FindStringSubmatch(topic)
	if matches == nil {
		// Non-gateway mesh topics only feed mapping, same as for any gateway.
		return true
	}
	gwID, err := meshtastic.ParseNodeID(matches[3])
	if err != nil {
		return false
	}

	// A bridge must not impersonate this server or a directly connected node,
	// since either would let it borrow trust it wasn't granted.
	if gwID == h.config.MeshSettings.SelfNode.NodeID {
		h.Log.Warn("ACL denied: bridge publishing as server node",
			"client", cd.ClientID, "bridge", cd.Bridge.Name, "topic", topic)
		return false
	}
	if direct := h.config.AuthHook.GetClientByNodeID(gwID); direct != nil {
		h.Log.Warn("ACL denied: bridge publishing as directly connected node",
			"client", cd.ClientID, "bridge", cd.Bridge.Name, "gateway", gwID, "direct_client", direct.ClientID)
		return false
	}

	if cd.BridgedOrigins.Add(gwID.String()) {
		h.Log.Info("bridge forwarding for gateway",
			"client", cd.ClientID, "bridge", cd.Bridge.Name, "gateway", gwID,
			"gateway_count", cd.BridgedOrigins.Len())
	}
	return true
}

func (h *MeshtasticHook) checkBridgeRead(cd *models.ClientDetails, topic string) bool {
	if !gatewaySubRegex.MatchString(topic) {
		// Like validated gateways, bridges get no concrete non-gateway traffic.
		// That feed is unvalidated and must not be re-transmitted elsewhere.
		return strings.ContainsAny(topic, "+#")
	}

	matches := gatewayPublishRegex.FindStringSubmatch(topic)
	if matches == nil {
		return true // subscription filter
	}
	pubID, err := meshtastic.ParseNodeID(matches[3])
	if err != nil {
		return true
	}

	// Never hand a bridge its own traffic. With a two-way broker bridge, the
	// echo would be re-forwarded back here indefinitely.
	if cd.BridgedOrigins.Has(pubID.String()) {
		return false
	}
	if pubID == h.config.MeshSettings.SelfNode.NodeID {
		return true
	}
	return h.isPublisherValidGateway(pubID)
}
