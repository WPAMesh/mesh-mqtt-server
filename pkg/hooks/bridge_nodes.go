package hooks

import (
	"encoding/hex"
	"strings"
	"sync"
	"time"

	"github.com/kabili207/meshcore-go/core/codec"
	"github.com/kabili207/meshcore-go/core/crypto"
	mqtt "github.com/mochi-mqtt/server/v2"

	"github.com/kabili207/mesh-mqtt-server/pkg/models"
)

// bridgeNodeSaveEvery limits how often a busy bridge refreshes its nodes.
const bridgeNodeSaveEvery = 10 * time.Minute

type bridgeSession struct{ clientID, topic string }

type bridgeSessionNodes struct {
	certain map[string]bool // by public key
	saved   time.Time
}

// bridgeNodeTracker works out which nodes sit behind each bridge client. Call
// it only for packets that decoded, because that is what proves the client
// uses our key: another client on the same topic may use a different one.
type bridgeNodeTracker struct {
	mu       sync.Mutex
	sessions map[bridgeSession]*bridgeSessionNodes
}

// note takes one decoded packet and returns the nodes to record, if any.
func (t *bridgeNodeTracker) note(clientID, topic string, packet *codec.Packet, receives bool, now time.Time) []models.BridgeNode {
	key, certain, isNew := "", false, false
	if packet.PayloadType() == codec.PayloadTypeAdvert && packet.HopCount() == 0 {
		key, certain = bridgeAdvertKey(clientID, packet)
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	s := bridgeSession{clientID, topic}
	nodes := t.sessions[s]
	if key != "" {
		if nodes == nil {
			nodes = &bridgeSessionNodes{certain: map[string]bool{}}
			if t.sessions == nil {
				t.sessions = map[bridgeSession]*bridgeSessionNodes{}
			}
			t.sessions[s] = nodes
		}
		_, known := nodes.certain[key]
		isNew = !known
		nodes.certain[key] = certain
	}
	if nodes == nil || (!isNew && now.Sub(nodes.saved) < bridgeNodeSaveEvery) {
		return nil
	}
	nodes.saved = now
	out := make([]models.BridgeNode, 0, len(nodes.certain))
	for k, c := range nodes.certain {
		out = append(out, models.BridgeNode{PubKey: k, Topic: topic, Certain: c, Receives: receives})
	}
	return out
}

func (t *bridgeNodeTracker) forget(clientID string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for s := range t.sessions {
		if s.clientID == clientID {
			delete(t.sessions, s)
		}
	}
}

// bridgeAdvertKey returns the key of a repeater or room server whose advert
// arrived with no hops. The node is certain when the client ID starts with its
// key, as meshcore-go's default does. A bridge with bridge.source set to logRx
// also forwards its neighbours' adverts, and those look the same.
func bridgeAdvertKey(clientID string, packet *codec.Packet) (key string, certain bool) {
	advert, err := codec.ParseAdvertPayload(packet.Payload)
	if err != nil || advert.AppData == nil {
		return "", false
	}
	if t := advert.AppData.NodeType; t != codec.NodeTypeRepeater && t != codec.NodeTypeRoom {
		return "", false // companions are people's own devices
	}
	if !crypto.VerifyAdvert(advert) {
		return "", false
	}
	key = hex.EncodeToString(advert.PubKey[:])
	id := strings.ToLower(strings.TrimPrefix(clientID, "mc-bridge-"))
	return key, len(id) >= 12 && strings.HasPrefix(key, id)
}

// subscribesTo reports whether any of a client's subscriptions cover topic.
func subscribesTo(cl *mqtt.Client, topic string) bool {
	if cl.State.Subscriptions == nil {
		return false
	}
	for filter := range cl.State.Subscriptions.GetAll() {
		if topicMatches(filter, topic) {
			return true
		}
	}
	return false
}
