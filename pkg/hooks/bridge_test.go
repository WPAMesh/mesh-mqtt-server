package hooks

import (
	"log/slog"
	"testing"

	mqtt "github.com/mochi-mqtt/server/v2"

	"github.com/kabili207/mesh-mqtt-server/pkg/config"
	"github.com/kabili207/mesh-mqtt-server/pkg/models"
	meshtastic "github.com/kabili207/meshtastic-go/core"
)

const testSelfNode = meshtastic.NodeID(0xaabbccdd)

// newBridgeTestHooks wires the ACL checkers in the same order as main.go.
func newBridgeTestHooks(t *testing.T) *AuthHook {
	t.Helper()
	authHook := &AuthHook{knownClients: map[string]*models.ClientDetails{}}
	authHook.Log = slog.Default()

	observer := newObserverHook(t)

	meshSettings := config.MeshSettings{}
	meshSettings.SelfNode.NodeID = testSelfNode
	mesh := &MeshtasticHook{config: &MeshtasticHookOptions{MeshSettings: meshSettings, AuthHook: authHook}}
	mesh.Log = slog.Default()

	meshCore := &MeshCoreHook{config: &MeshCoreHookOptions{Settings: config.MeshCoreSettings{
		Enabled:     true,
		BridgeTopic: "meshcore/bridge/packets",
		TopicPrefix: "meshcore",
	}}}
	meshCore.Log = slog.Default()

	authHook.RegisterACLChecker(observer)
	authHook.RegisterACLChecker(mesh)
	authHook.RegisterACLChecker(meshCore)
	return authHook
}

// connectBridge registers a bridge connection and returns its live client.
func connectBridge(h *AuthHook, id string, bridge *models.MqttBridge) (*models.ClientDetails, *mqtt.Client) {
	bridge.UserName = BridgeUserPrefix + id
	cd := &models.ClientDetails{ClientID: id, MqttUserName: bridge.UserName, Bridge: bridge}
	h.knownClients[id] = cd
	cl := clientWithUser(bridge.UserName)
	cl.ID = id
	return cd, cl
}

func expectACL(t *testing.T, h *AuthHook, cl *mqtt.Client, topic string, write, want bool) {
	t.Helper()
	if got := h.OnACLCheck(cl, topic, write); got != want {
		t.Errorf("ACL %s write=%v: got %v, want %v", topic, write, got, want)
	}
}

func TestBridgeACL_NoGrantsDeniesEverything(t *testing.T) {
	h := newBridgeTestHooks(t)
	_, cl := connectBridge(h, "b1", &models.MqttBridge{Name: "empty"})

	for _, topic := range []string{
		"msh/US/Gateway/2/e/LongFast/!11223344",
		"msh/US/2/e/LongFast/!11223344",
		"meshcore/bridge/packets",
		"meshcore/PIT/DEADBEEF/packets",
		"$SYS/broker/connection/b1/state",
		"some/other/topic",
	} {
		expectACL(t, h, cl, topic, true, false)
	}
	// The observer feed stays readable, as it is for any mapping client.
	expectACL(t, h, cl, "meshcore/PIT/DEADBEEF/packets", false, true)
	// But a bridge does not inherit the mapping catch-all on msh topics.
	expectACL(t, h, cl, "msh/US/2/e/LongFast/!11223344", false, false)
}

func TestBridgeACL_MeshtasticTrustedGateway(t *testing.T) {
	h := newBridgeTestHooks(t)
	_, clA := connectBridge(h, "a", &models.MqttBridge{Name: "A", AllowMeshtastic: true})
	_, clB := connectBridge(h, "b", &models.MqttBridge{Name: "B", AllowMeshtastic: true})

	gwTopic := "msh/US/Gateway/2/e/LongFast/!11223344"
	expectACL(t, h, clA, gwTopic, true, true)
	expectACL(t, h, clA, "msh/US/2/e/LongFast/!11223344", true, true)

	// Another trusted bridge receives it, as a validated gateway would.
	expectACL(t, h, clB, gwTopic, false, true)
	// The publishing bridge never gets its own traffic back.
	expectACL(t, h, clA, gwTopic, false, false)

	// Unclaimed gateway IDs aren't trusted.
	expectACL(t, h, clB, "msh/US/Gateway/2/e/LongFast/!55667788", false, false)
	// Server messages are always delivered.
	expectACL(t, h, clB, "msh/US/Gateway/2/e/LongFast/"+testSelfNode.String(), false, true)

	// Subscription filters are allowed; concrete non-gateway delivery is not.
	expectACL(t, h, clB, "msh/US/Gateway/2/e/#", false, true)
	expectACL(t, h, clB, "msh/US/2/e/#", false, true)
	expectACL(t, h, clB, "msh/US/2/e/LongFast/!11223344", false, false)

	// Meshtastic grant doesn't extend to MeshCore.
	expectACL(t, h, clA, "meshcore/bridge/packets", true, false)
}

func TestBridgeACL_MeshtasticNoImpersonation(t *testing.T) {
	h := newBridgeTestHooks(t)
	_, cl := connectBridge(h, "a", &models.MqttBridge{Name: "A", AllowMeshtastic: true})

	direct := meshtastic.NodeID(0x01020304)
	h.knownClients["!01020304"] = &models.ClientDetails{
		ClientID:    "!01020304",
		NodeDetails: &models.NodeInfo{NodeID: direct},
	}

	expectACL(t, h, cl, "msh/US/Gateway/2/e/LongFast/"+testSelfNode.String(), true, false)
	expectACL(t, h, cl, "msh/US/Gateway/2/e/LongFast/"+direct.String(), true, false)
}

func TestBridgeACL_GatewayTrustMatchesValidatedReader(t *testing.T) {
	h := newBridgeTestHooks(t)
	_, cl := connectBridge(h, "a", &models.MqttBridge{Name: "A", AllowMeshtastic: true})
	expectACL(t, h, cl, "msh/US/Gateway/2/e/LongFast/!11223344", true, true)

	mesh := h.aclCheckers[1].(*MeshtasticHook)
	if !mesh.isPublisherValidGateway(meshtastic.NodeID(0x11223344)) {
		t.Fatal("bridged gateway should count as a valid publisher")
	}

	// Revoking the grant (snapshot replaced on reconnect) removes the trust.
	h.knownClients["a"].Bridge = &models.MqttBridge{Name: "A"}
	if mesh.isPublisherValidGateway(meshtastic.NodeID(0x11223344)) {
		t.Fatal("bridge without Meshtastic grant should not be trusted")
	}
}

func TestBridgeACL_MeshCore(t *testing.T) {
	h := newBridgeTestHooks(t)
	_, cl := connectBridge(h, "a", &models.MqttBridge{Name: "A", AllowMeshCore: true})

	for _, write := range []bool{true, false} {
		expectACL(t, h, cl, "meshcore/bridge/packets", write, true)
		expectACL(t, h, cl, "meshcore/mymesh", write, true)
	}
	// The MeshCore grant doesn't let it write the observer feed.
	expectACL(t, h, cl, "meshcore/PIT/DEADBEEF/packets", true, false)
	expectACL(t, h, cl, "msh/US/Gateway/2/e/LongFast/!11223344", true, false)
}

func TestBridgeACL_Observer(t *testing.T) {
	h := newBridgeTestHooks(t)
	_, clA := connectBridge(h, "a", &models.MqttBridge{Name: "A", AllowObserver: true})
	_, clB := connectBridge(h, "b", &models.MqttBridge{Name: "B", AllowObserver: true})

	// Any observer key, either feed kind.
	expectACL(t, h, clA, "meshcore/PIT/DEADBEEF/packets", true, true)
	expectACL(t, h, clA, "meshcore/PIT/DEADBEEF/status", true, true)
	expectACL(t, h, clA, "meshcore/AGC/CAFEF00D/packets", true, true)

	// Other bridges read it; the publisher doesn't get it echoed.
	expectACL(t, h, clB, "meshcore/PIT/DEADBEEF/packets", false, true)
	expectACL(t, h, clA, "meshcore/PIT/DEADBEEF/packets", false, false)
	expectACL(t, h, clA, "meshcore/PIT/DEADBEEF/status", false, false)
	expectACL(t, h, clA, "meshcore/+/+/packets", false, true)

	// Observer grant doesn't extend to the MeshCore bridge topic.
	expectACL(t, h, clA, "meshcore/bridge/packets", true, false)
}

func TestBridgeACL_ClientIDReuseDenied(t *testing.T) {
	h := newBridgeTestHooks(t)
	connectBridge(h, "shared", &models.MqttBridge{Name: "A", AllowMeshtastic: true})

	// A regular user reusing the bridge's client ID must not borrow its grants.
	other := clientWithUser("someuser")
	other.ID = "shared"
	expectACL(t, h, other, "msh/US/Gateway/2/e/LongFast/!11223344", true, false)
}
