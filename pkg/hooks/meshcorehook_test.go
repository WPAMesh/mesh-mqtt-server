package hooks

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	mqtt "github.com/mochi-mqtt/server/v2"
	"github.com/mochi-mqtt/server/v2/packets"

	"github.com/kabili207/meshcore-go/core/codec"

	"github.com/kabili207/mesh-mqtt-server/pkg/config"
)

// TestMeshCoreHookIgnoresObserverTopics verifies the legacy bridge hook does not
// try to base64-decode observer feed topics ({prefix}/{IATA}/{PUBKEY}/{...}),
// which share the "meshcore" prefix but carry JSON, not base64 packets. The
// multi-segment guard must return before any Storage access, so a nil Storage
// here would panic if the guard regressed.
func TestMeshCoreHookIgnoresObserverTopics(t *testing.T) {
	h := &MeshCoreHook{
		config: &MeshCoreHookOptions{
			Settings: config.MeshCoreSettings{
				Enabled:     true,
				TopicPrefix: "meshcore",
			},
			// Storage intentionally nil: observer topics must be skipped before use.
		},
	}
	h.Log = slog.Default()

	cl := &mqtt.Client{}
	cl.ID = "meshcore-observer-7a3abc4e"

	for _, topic := range []string{
		"meshcore/PIT/7A3ABC/status",
		"meshcore/PIT/7A3ABC/packets",
	} {
		pk := packets.Packet{TopicName: topic, Payload: []byte(`{"status":"online"}`)}
		out, err := h.OnPublish(cl, pk)
		if err != nil {
			t.Fatalf("%s: unexpected error: %v", topic, err)
		}
		if out.TopicName != topic {
			t.Fatalf("%s: packet modified", topic)
		}
	}
}

// TestMeshCoreHookBridgeFraming checks that bridge-framed payloads are unwrapped
// before parsing and that a frame XORed with the wrong secret is dropped.
// OnPublish has no output besides logging, so the debug log is the signal.
func TestMeshCoreHookBridgeFraming(t *testing.T) {
	const topic = "meshcore/bridge/packets"
	raw := codec.NewPacket(codec.PayloadTypeTxtMsg, codec.RouteTypeFlood, []byte("hello mesh")).WriteTo()

	for _, tc := range []struct {
		name       string
		secret     string
		wantParsed bool
	}{
		{"matching secret", "hunter2", true},
		{"wrong secret", "nope", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			h := &MeshCoreHook{
				config: &MeshCoreHookOptions{
					Settings: config.MeshCoreSettings{
						Enabled:      true,
						BridgeTopic:  topic,
						BridgeSecret: "hunter2",
					},
				},
			}
			h.Log = slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))

			frame, err := codec.EncodeBridgeFrame(raw, tc.secret)
			if err != nil {
				t.Fatalf("encode: %v", err)
			}

			cl := &mqtt.Client{}
			cl.ID = "mc-br-a1b2c3"
			if _, err := h.OnPublish(cl, packets.Packet{TopicName: topic, Payload: frame}); err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			if got := strings.Contains(logs.String(), "MeshCore packet received"); got != tc.wantParsed {
				t.Fatalf("parsed = %v, want %v\nlogs: %s", got, tc.wantParsed, logs.String())
			}
		})
	}
}

func TestMeshCoreClientRegex(t *testing.T) {
	for id, want := range map[string]bool{
		"mc-bridge-node1": true,
		"mc-br-a1b2c3":    true,
		"mc-br-":          false,
		"mc-observer-1":   false,
		"!a1b2c3d4":       false,
	} {
		if got := meshcoreClientRegex.MatchString(id); got != want {
			t.Errorf("%q: match = %v, want %v", id, got, want)
		}
	}
}
