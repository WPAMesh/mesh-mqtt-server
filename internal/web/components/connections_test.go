package components

import "testing"

func TestBuildConnectionRowsStatuses(t *testing.T) {
	rows := BuildConnectionRows(
		[]NodeData{
			{NodeID: "!1", LongName: "Good", IsConnected: true, IsValidGateway: true, IsDownlink: true},
			{NodeID: "!2", LongName: "Bad", IsConnected: true, ValidationErrors: []string{"wrong topic"}},
			{NodeID: "!3", LongName: "Gone"},
		},
		[]MeshCoreClientData{
			{ClientID: "mc-a", NodeName: "Room", IsConnected: true},
			{ClientID: "mc-b", IsConnected: true},
		},
		[]ObserverClientData{{Name: "Obs", PubKey: "AA", IsConnected: true, Connections: 2}},
		[]OtherClientData{{ClientID: "script"}},
		[]BridgeRowData{{ID: 7, Name: "EMQX"}, {ID: 8, Name: "Live", Approved: true, Connections: 1}},
	)

	want := []struct {
		id, kind, tone, status string
	}{
		{"obs-AA", ConnKindMeshCore, ToneOK, "Connected · 2 sessions"},
		{"mc-mc-a", ConnKindMeshCore, ToneOK, "Connected"},
		{"mc-mc-b", ConnKindMeshCore, ToneWarn, "No advert yet"},
		{"mt-!1", ConnKindMeshtastic, ToneOK, "Connected"},
		{"mt-!2", ConnKindMeshtastic, ToneWarn, "Gateway checks failing"},
		{"mt-!3", ConnKindMeshtastic, ToneOff, "Offline"},
		{"br-7", ConnKindBridge, ToneWarn, "Awaiting approval"},
		{"br-8", ConnKindBridge, ToneOK, "1 session"},
		{"other-script", ConnKindOther, ToneOK, "Connected"},
	}
	if len(rows) != len(want) {
		t.Fatalf("got %d rows, want %d", len(rows), len(want))
	}
	for i, w := range want {
		r := rows[i]
		if r.ID != w.id || r.Kind != w.kind || r.Tone != w.tone || r.Status != w.status {
			t.Errorf("row %d = {%s %s %s %q}, want {%s %s %s %q}", i, r.ID, r.Kind, r.Tone, r.Status, w.id, w.kind, w.tone, w.status)
		}
	}
	if got := rows[4].Problems; len(got) != 1 || got[0] != "wrong topic" {
		t.Errorf("validation errors not carried through: %v", got)
	}
	if len(rows[5].Checks) != 0 {
		t.Error("offline node should not show gateway checks")
	}
}

func TestObserverRowClaims(t *testing.T) {
	pending := observerRow(ObserverClientData{PubKey: "BB", Address: "203.0.113.5", IsConnected: true, Pending: true, ClaimID: 3})
	if pending.Tone != ToneWarn || pending.Status != "Awaiting approval" {
		t.Errorf("pending claim = {%s %q}, want warn / Awaiting approval", pending.Tone, pending.Status)
	}
	if pending.Address != "—" {
		t.Errorf("pending claim leaked address %q", pending.Address)
	}
	if !pending.HasActions() {
		t.Error("claimed observer should offer a remove action")
	}

	offline := observerRow(ObserverClientData{PubKey: "CC", ClaimID: 4})
	if offline.Tone != ToneOff || offline.Status != "Offline" {
		t.Errorf("offline claimed observer = {%s %q}, want off / Offline", offline.Tone, offline.Status)
	}
}
