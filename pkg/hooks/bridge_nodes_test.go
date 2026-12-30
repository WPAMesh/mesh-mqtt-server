package hooks

import (
	"crypto/ed25519"
	"encoding/hex"
	"log/slog"
	"testing"
	"time"

	"github.com/kabili207/meshcore-go/core/codec"
	"github.com/kabili207/meshcore-go/core/crypto"
	mqtt "github.com/mochi-mqtt/server/v2"
	"github.com/mochi-mqtt/server/v2/packets"

	"github.com/kabili207/mesh-mqtt-server/pkg/config"
	"github.com/kabili207/mesh-mqtt-server/pkg/models"
	"github.com/kabili207/mesh-mqtt-server/pkg/store"
)

func advertPacket(t *testing.T, nodeType uint8, hops int, forge bool) (*codec.Packet, string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	app := &codec.AdvertAppData{NodeType: nodeType, Name: "Test"}
	sig, err := crypto.SignAdvert(priv, [32]byte(pub), 1, codec.BuildAdvertAppData(app))
	if err != nil {
		t.Fatal(err)
	}
	if forge {
		sig[0] ^= 1
	}
	payload := codec.BuildAdvertPayload([32]byte(pub), 1, sig, app)
	// header: flood route, advert payload; then path length and one-byte hops
	raw := append([]byte{codec.PayloadTypeAdvert<<2 | 1, byte(hops)}, make([]byte, hops)...)
	var p codec.Packet
	if err := p.ReadFrom(append(raw, payload...)); err != nil {
		t.Fatal(err)
	}
	return &p, hex.EncodeToString(pub)
}

func TestBridgeNodeTracker(t *testing.T) {
	now := time.Now()
	for name, c := range map[string]struct {
		nodeType byte
		hops     int
		forge    bool
		want     int
	}{
		"repeater": {codec.NodeTypeRepeater, 0, false, 1}, "room server": {codec.NodeTypeRoom, 0, false, 1},
		"someone's phone": {codec.NodeTypeChat, 0, false, 0}, "relayed": {codec.NodeTypeRepeater, 1, false, 0},
		"forged": {codec.NodeTypeRepeater, 0, true, 0},
	} {
		p, _ := advertPacket(t, c.nodeType, c.hops, c.forge)
		var tr bridgeNodeTracker
		if got := tr.note("mc-br-a1b2c3", "t", p, true, now); len(got) != c.want {
			t.Errorf("%s: %d nodes recorded, want %d", name, len(got), c.want)
		}
	}

	var tr bridgeNodeTracker
	p, key := advertPacket(t, codec.NodeTypeRepeater, 0, false)
	if got := tr.note("mc-bridge-"+key[:32], "t", p, true, now); len(got) != 1 || !got[0].Certain || got[0].PubKey != key {
		t.Errorf("client named after its key: %+v", got)
	}
	if got := tr.note("mc-br-a1b2c3", "t", p, false, now); len(got) != 1 || got[0].Certain || got[0].Receives {
		t.Errorf("client named after something else: %+v", got)
	}

	// Later traffic keeps the node fresh, but not on every packet
	other, _ := advertPacket(t, codec.NodeTypeRepeater, 3, false)
	if got := tr.note("mc-br-a1b2c3", "t", other, false, now.Add(time.Minute)); got != nil {
		t.Errorf("saved again after a minute: %+v", got)
	}
	if got := tr.note("mc-br-a1b2c3", "t", other, false, now.Add(time.Hour)); len(got) != 1 || got[0].PubKey != key {
		t.Errorf("after an hour: %+v", got)
	}
	tr.forget("mc-br-a1b2c3")
	if got := tr.note("mc-br-a1b2c3", "t", other, false, now.Add(2*time.Hour)); got != nil {
		t.Errorf("after disconnecting: %+v", got)
	}
}

type fakeBridgeNodes struct{ seen []models.BridgeNode }

func (f *fakeBridgeNodes) Seen(n []models.BridgeNode) error {
	f.seen = append(f.seen, n...)
	return nil
}

type fakeMeshCoreNodes struct{ store.MeshCoreNodeStore }

func (fakeMeshCoreNodes) SaveNode(*models.MeshCoreNodeInfo) error { return nil }

// Two bridges can share a topic with different secrets. Only nodes using ours
// may be put on our bridge.
func TestSharedTopicWithAnotherSecret(t *testing.T) {
	const topic = "meshcore/bridge/packets"
	fake := &fakeBridgeNodes{}
	h := &MeshCoreHook{config: &MeshCoreHookOptions{
		Storage:  &store.Stores{BridgeNodes: fake, MeshCoreNodes: fakeMeshCoreNodes{}},
		Settings: config.MeshCoreSettings{Enabled: true, BridgeTopic: topic, BridgeSecret: "ours"},
	}}
	h.Log = slog.New(slog.DiscardHandler)
	send := func(secret string) string {
		p, key := advertPacket(t, codec.NodeTypeRepeater, 0, false)
		frame, err := codec.EncodeBridgeFrame(p.WriteTo(), secret)
		if err != nil {
			t.Fatal(err)
		}
		cl := &mqtt.Client{}
		cl.ID = "mc-br-" + key[:6]
		if _, err := h.OnPublish(cl, packets.Packet{TopicName: topic, Payload: frame}); err != nil {
			t.Fatal(err)
		}
		return key
	}
	ours := send("ours")
	send("theirs")
	send("")
	if len(fake.seen) != 1 || fake.seen[0].PubKey != ours {
		t.Errorf("recorded %+v, want only %s", fake.seen, ours)
	}
}
