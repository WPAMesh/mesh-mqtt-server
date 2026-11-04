package routes

import "testing"

func TestPublicMapNodesHidesOwnerAndRoundsPosition(t *testing.T) {
	in := []MapNodeData{{
		NodeID:      "!83d5ff43",
		LongName:    "Kabi Gateway",
		Latitude:    40.4412345,
		Longitude:   -79.9912345,
		Source:      "meshtastic",
		UserDisplay: "kabi",
	}}

	out := publicMapNodes(in)

	if out[0].UserDisplay != "" {
		t.Errorf("owner leaked on public map: %q", out[0].UserDisplay)
	}
	wantLat, wantLon := truncatePosition(40.4412345, -79.9912345, publicPositionBits)
	if out[0].Latitude != wantLat || out[0].Longitude != wantLon {
		t.Errorf("position not rounded: got %v,%v want %v,%v", out[0].Latitude, out[0].Longitude, wantLat, wantLon)
	}
	if out[0].Latitude == 40.4412345 {
		t.Error("latitude unchanged by rounding")
	}
	if in[0].UserDisplay != "kabi" {
		t.Error("publicMapNodes modified its input")
	}
}
