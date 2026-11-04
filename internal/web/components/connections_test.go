package components

import (
	"strings"
	"testing"
)

func TestBuildConnectionRowsStatuses(t *testing.T) {
	rows := BuildConnectionRows(
		[]NodeData{
			{NodeID: "!1", LongName: "Good", IsConnected: true, IsValidGateway: true, IsDownlink: true},
			{NodeID: "!2", LongName: "Bad", IsConnected: true, IsGatewayTopic: true, ValidationErrors: []string{"downlink not verified"}},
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
	if got := rows[4].Problems; len(got) != 1 || got[0] != "downlink not verified" {
		t.Errorf("validation errors not carried through: %v", got)
	}
	if len(rows[5].Checks) != 0 {
		t.Error("offline node should not show gateway checks")
	}
}

func TestMappingOnlyNode(t *testing.T) {
	row := meshtasticRow(NodeData{NodeID: "!5", IsConnected: true, ValidationErrors: []string{"Not using a gateway root topic"}})
	if row.Tone != ToneOK || row.Status != "Mapping only" {
		t.Errorf("mapping node = {%s %q}, want ok / Mapping only", row.Tone, row.Status)
	}
	if len(row.Problems) != 0 || len(row.Checks) != 0 {
		t.Errorf("mapping node should not show gateway problems or checks: %v %v", row.Problems, row.Checks)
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

func TestBuildAdminConnectionRows(t *testing.T) {
	rows := BuildAdminConnectionRows(
		[]NodeData{{NodeID: "!1", LongName: "Hill", IsConnected: true, IsValidGateway: true, UserDisplay: "amy"}},
		nil,
		[]ObserverClientData{{Name: "Obs", PubKey: "AA", IsConnected: true, UserDisplay: "sam", ClaimID: 9}},
		[]OtherClientData{{ClientID: "script", UserDisplay: "lee"}},
		[]BridgeRowData{{ID: 4, Name: "EMQX", Owner: "kim"}},
	)
	byID := map[string]ConnectionRow{}
	for _, r := range rows {
		if !r.Admin {
			t.Errorf("row %s not marked admin", r.ID)
		}
		byID[r.ID] = r
	}

	mt := byID["mt-!1"]
	if mt.Owner != "amy" || mt.NodeID != "!1" || !mt.HasActions() {
		t.Errorf("meshtastic admin row = %+v, want owner amy with a block action", mt)
	}
	if obs := byID["obs-AA"]; obs.Owner != "sam" || obs.ClaimID != 9 {
		t.Errorf("observer admin row = %+v, want owner sam and claim 9", obs)
	}
	if br := byID["br-4"]; br.Owner != "kim" || br.Note == "" || br.BridgeID != 4 {
		t.Errorf("bridge admin row = %+v, want owner kim, review note and bridge ID", br)
	}
	if other := byID["other-script"]; other.HasActions() || strings.Contains(other.Note, "your") {
		t.Errorf("other admin row = %+v, want no actions and no owner-facing wording", other)
	}
}

func TestForwardingSummary(t *testing.T) {
	cases := []struct {
		targets []ForwardingTargetData
		tone    string
		text    string
	}{
		{nil, ToneOff, "Forwarding is on, but no targets are configured"},
		{[]ForwardingTargetData{{Connected: true}, {Connected: true}}, ToneOK, "Forwarding to 2 targets"},
		{[]ForwardingTargetData{{Connected: true}, {}}, ToneWarn, "Forwarding: 1 of 2 targets disconnected"},
	}
	for _, c := range cases {
		s := &ForwardingStatusData{Enabled: true, Targets: c.targets}
		if tone, text := forwardingTone(s), forwardingSummary(s); tone != c.tone || text != c.text {
			t.Errorf("got %s %q, want %s %q", tone, text, c.tone, c.text)
		}
	}
}
