package components

import (
	"fmt"
	"strings"
)

// Connection kinds, used for the filter pills on My connections.
const (
	ConnKindMeshCore   = "mc"
	ConnKindMeshtastic = "mt"
	ConnKindBridge     = "bridge"
	ConnKindOther      = "other"
)

// Status tones. Each tone has a text label too, so color is never the only cue.
const (
	ToneOK   = "ok"
	ToneWarn = "warn"
	ToneOff  = "off"
)

// BridgeRowData is a broker bridge owned by the current user.
type BridgeRowData struct {
	ID          int
	Name        string
	Username    string
	Forwards    []string // human-readable labels of the traffic requested
	Approved    bool
	Connections int
	Origins     int
	Owner       string // admin view only
}

// ConnFact is one label/value pair in a connection's detail panel.
type ConnFact struct {
	Label string
	Value string
	Mono  bool
}

// ConnCheck is a pass/fail gateway check.
type ConnCheck struct {
	Label string
	OK    bool
}

// ConnectionRow is one entry in the unified My connections list.
type ConnectionRow struct {
	ID        string
	Kind      string
	ChipLabel string
	ChipClass string
	Name      string
	Ident     string
	TypeLabel string
	Status    string
	Tone      string
	Address   string
	Facts     []ConnFact
	Checks    []ConnCheck
	// Problems are shown in a warning box when the connection needs attention.
	ProblemTitle string
	Problems     []string
	// Note is neutral guidance shown at the top of the detail panel.
	Note string

	// Set for Meshtastic rows (setup button), bridge rows and claimed
	// observers (actions).
	IsMeshtastic bool
	BridgeID     int
	ClaimID      int
	// Online is only set on claimed observers, where a pending claim hides
	// the address. The setup flow reads it.
	Online bool

	// Admin rows come from the All connections page. They show an owner and
	// get admin actions instead of the owner's.
	Admin  bool
	Owner  string
	NodeID string // Meshtastic node ID, for blocking
}

func (r ConnectionRow) HasActions() bool {
	if r.Admin {
		return r.NodeID != "" || r.BridgeID != 0 || r.ClaimID != 0
	}
	return r.IsMeshtastic || r.BridgeID != 0 || r.ClaimID != 0
}

func (r ConnectionRow) StatusIcon() string {
	switch r.Tone {
	case ToneOK:
		return "●"
	case ToneWarn:
		return "▲"
	}
	return "○"
}

func factIf(facts []ConnFact, label, value string, mono bool) []ConnFact {
	if value == "" {
		return facts
	}
	return append(facts, ConnFact{Label: label, Value: value, Mono: mono})
}

func plural(n int, one, many string) string {
	if n == 1 {
		return fmt.Sprintf("%d %s", n, one)
	}
	return fmt.Sprintf("%d %s", n, many)
}

func orDash(s string) string {
	if s == "" {
		return "—"
	}
	return s
}

func meshtasticRow(n NodeData) ConnectionRow {
	row := ConnectionRow{
		ID:           "mt-" + orDash(firstNonEmpty(n.NodeID, n.ClientID)),
		Kind:         ConnKindMeshtastic,
		ChipLabel:    "MT",
		ChipClass:    "chip--mt",
		Name:         getLongName(n),
		TypeLabel:    "Meshtastic gateway",
		Address:      orDash(n.Address),
		IsMeshtastic: true,
		Owner:        n.UserDisplay,
		NodeID:       n.NodeID,
	}
	ident := []string{}
	if s := getShortName(n); s != "" && s != row.Name {
		ident = append(ident, s)
	}
	if n.NodeID != "" {
		ident = append(ident, n.NodeID)
	}
	row.Ident = strings.Join(ident, " · ")
	if n.ProxyType != "" {
		row.TypeLabel = "Meshtastic · " + n.ProxyType + " proxy"
	}

	switch {
	case !n.IsConnected:
		row.Status, row.Tone = "Offline", ToneOff
	case n.IsValidGateway:
		row.Status, row.Tone = "Connected", ToneOK
	case !n.IsGatewayTopic:
		row.Status, row.Tone = "Mapping only", ToneOK
		row.Note = "This node publishes to a non-gateway topic, so its packets feed the map but aren't relayed to the mesh. To run it as a gateway, use a root topic ending in /Gateway."
	default:
		row.Status, row.Tone = "Gateway checks failing", ToneWarn
		row.ProblemTitle = "This node is connected but isn't trusted as a gateway yet:"
		row.Problems = n.ValidationErrors
	}

	if n.IsConnected && n.IsGatewayTopic {
		row.Checks = []ConnCheck{
			{Label: "Downlink", OK: n.IsDownlink},
			{Label: "Valid gateway", OK: n.IsValidGateway},
		}
	}

	f := []ConnFact{}
	f = factIf(f, "Root topic", n.RootTopic, true)
	f = factIf(f, "Device role", n.NodeRole, false)
	f = factIf(f, "Node ID", n.NodeID, true)
	f = factIf(f, "Hardware", n.HwModel, false)
	if n.LastSeen != nil {
		f = factIf(f, "Last seen (UTC)", *n.LastSeen, false)
	}
	f = factIf(f, "Client ID", n.ClientID, true)
	row.Facts = f
	return row
}

func meshCoreClientRow(c MeshCoreClientData) ConnectionRow {
	row := ConnectionRow{
		ID:        "mc-" + c.ClientID,
		Kind:      ConnKindMeshCore,
		ChipLabel: "MC",
		ChipClass: "chip--mc",
		Name:      c.NodeName,
		Ident:     c.ClientID,
		TypeLabel: "MeshCore bridge",
		Address:   orDash(c.Address),
		Owner:     c.UserDisplay,
	}
	if c.NodeType != "" {
		row.TypeLabel = "MeshCore bridge · " + strings.ToLower(c.NodeType)
	}
	if row.Name == "" {
		row.Name = c.ClientID
		row.Ident = "No node identified yet"
	}

	switch {
	case !c.IsConnected:
		row.Status, row.Tone = "Offline", ToneOff
	case c.NodeName == "":
		row.Status, row.Tone = "No advert yet", ToneWarn
		row.ProblemTitle = "Connected, but this bridge hasn't announced a node yet."
		row.Problems = []string{"Send an advert from the device. It shows up here as soon as one arrives."}
	default:
		row.Status, row.Tone = "Connected", ToneOK
	}

	f := []ConnFact{}
	f = factIf(f, "Client ID", c.ClientID, true)
	f = factIf(f, "Node type", c.NodeType, false)
	f = factIf(f, "Public key", c.PubKey, true)
	if c.LastSeen != nil {
		f = factIf(f, "Last seen (UTC)", *c.LastSeen, false)
	}
	row.Facts = f
	return row
}

func observerRow(o ObserverClientData) ConnectionRow {
	row := ConnectionRow{
		ID:        "obs-" + orDash(firstNonEmpty(o.PubKey, o.Name)),
		Kind:      ConnKindMeshCore,
		ChipLabel: "MC",
		ChipClass: "chip--mc",
		Name:      o.Name,
		Ident:     observerShortKey(o.PubKey),
		TypeLabel: "MeshCore observer",
		Address:   orDash(o.Address),
		ClaimID:   o.ClaimID,
		Online:    o.ClaimID != 0 && o.IsConnected,
		Owner:     o.UserDisplay,
	}
	if row.Name == "" {
		row.Name = "Unnamed observer"
	}
	switch {
	case o.Pending:
		row.Address = "—"
		row.Status, row.Tone = "Awaiting approval", ToneWarn
		if o.IsConnected {
			row.ProblemTitle = "Your observer is online, but from a different internet connection than the one you claimed it from."
			row.Problems = []string{"An admin will check it and link it to your account."}
		} else {
			row.ProblemTitle = "This observer hasn't connected yet."
			row.Problems = []string{
				"It's linked to you automatically if it connects from the same internet connection you claimed it from.",
				"Otherwise an admin will check it.",
			}
		}
	case o.IsConnected:
		row.Status, row.Tone = "Connected", ToneOK
		if o.Connections > 1 {
			row.Status = "Connected · " + plural(o.Connections, "session", "sessions")
		}
	default:
		row.Status, row.Tone = "Offline", ToneOff
	}
	f := []ConnFact{}
	f = factIf(f, "Public key", o.PubKey, true)
	if o.Connections > 0 {
		f = factIf(f, "Sessions", fmt.Sprint(o.Connections), false)
	}
	row.Facts = f
	return row
}

func bridgeRow(b BridgeRowData) ConnectionRow {
	row := ConnectionRow{
		ID:        fmt.Sprintf("br-%d", b.ID),
		Kind:      ConnKindBridge,
		ChipLabel: "BR",
		ChipClass: "chip--br",
		Name:      b.Name,
		Ident:     b.Username,
		TypeLabel: "Broker bridge",
		Address:   "—",
		BridgeID:  b.ID,
		Owner:     b.Owner,
	}
	switch {
	case !b.Approved:
		row.Status, row.Tone = "Awaiting approval", ToneWarn
		row.Note = "An admin needs to approve this bridge before it can connect."
	case b.Connections > 0:
		row.Status, row.Tone = plural(b.Connections, "session", "sessions"), ToneOK
	default:
		row.Status, row.Tone = "Approved · not connected", ToneOff
	}
	f := []ConnFact{}
	f = factIf(f, "Username", b.Username, true)
	f = factIf(f, "Forwards", strings.Join(b.Forwards, ", "), false)
	if b.Origins > 0 {
		f = factIf(f, "Forwarded sources", fmt.Sprint(b.Origins), false)
	}
	row.Facts = f
	return row
}

func otherClientRow(c OtherClientData) ConnectionRow {
	return ConnectionRow{
		ID:        "other-" + c.ClientID,
		Kind:      ConnKindOther,
		ChipLabel: "—",
		ChipClass: "chip--other",
		Name:      c.ClientID,
		Ident:     "Not a mesh device",
		TypeLabel: "Other client",
		Status:    "Connected",
		Tone:      ToneOK,
		Address:   orDash(c.Address),
		Owner:     c.UserDisplay,
		Note:      "Logged in with your credentials but not publishing mesh traffic. This is usually a map, dashboard or script reading the feed.",
		Facts:     []ConnFact{{Label: "Client ID", Value: c.ClientID, Mono: true}},
	}
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

// BuildConnectionRows merges every kind of connection into one list, MeshCore
// first since that's where new users are pointed.
func BuildConnectionRows(nodes []NodeData, mc []MeshCoreClientData, observers []ObserverClientData, other []OtherClientData, bridges []BridgeRowData) []ConnectionRow {
	rows := make([]ConnectionRow, 0, len(nodes)+len(mc)+len(observers)+len(other)+len(bridges))
	for _, o := range observers {
		rows = append(rows, observerRow(o))
	}
	for _, c := range mc {
		rows = append(rows, meshCoreClientRow(c))
	}
	for _, n := range nodes {
		rows = append(rows, meshtasticRow(n))
	}
	for _, b := range bridges {
		rows = append(rows, bridgeRow(b))
	}
	for _, c := range other {
		rows = append(rows, otherClientRow(c))
	}
	return rows
}

// BuildAdminConnectionRows is BuildConnectionRows for the admin All
// connections page: every user's connections, with owners and admin actions.
func BuildAdminConnectionRows(nodes []NodeData, mc []MeshCoreClientData, observers []ObserverClientData, other []OtherClientData, bridges []BridgeRowData) []ConnectionRow {
	rows := BuildConnectionRows(nodes, mc, observers, other, bridges)
	for i := range rows {
		r := &rows[i]
		r.Admin = true
		switch {
		case r.Kind == ConnKindOther:
			r.Note = "Not publishing mesh traffic. Usually a map, dashboard or script reading the feed."
		case r.Kind == ConnKindBridge && r.Tone == ToneWarn:
			r.Note = "Waiting for an admin to approve it on Bridge requests."
		}
	}
	return rows
}

func getShortName(node NodeData) string {
	if node.ShortName != "" {
		return node.ShortName
	}
	return "?"
}

func getLongName(node NodeData) string {
	if node.LongName != "" {
		return node.LongName
	}
	return "unknown"
}

// observerShortKey abbreviates a hex public key for compact display.
func observerShortKey(pubKey string) string {
	if len(pubKey) <= 16 {
		return pubKey
	}
	return pubKey[:8] + "…" + pubKey[len(pubKey)-8:]
}
