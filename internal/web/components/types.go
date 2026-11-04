package components

// PortNumStatsData holds packet counts for a specific port number
type PortNumStatsData struct {
	PortNum     int32  `json:"port_num"`
	PortName    string `json:"port_name"`
	WithFlag    uint64 `json:"with_flag"`
	WithoutFlag uint64 `json:"without_flag"`
}

// OkToMqttStatsData holds OK to MQTT statistics for a gateway
type OkToMqttStatsData struct {
	TotalWithFlag    uint64             `json:"total_with_flag"`
	TotalWithoutFlag uint64             `json:"total_without_flag"`
	ByPortNum        []PortNumStatsData `json:"by_port_num,omitempty"`
}

// NodeData represents a node for display and API responses
type NodeData struct {
	NodeID           string             `json:"node_id"`
	ShortName        string             `json:"short_name"`
	LongName         string             `json:"long_name"`
	NodeColor        string             `json:"node_color,omitempty"`
	ProxyType        string             `json:"proxy_type"`
	Address          string             `json:"address"`
	RootTopic        string             `json:"root_topic"`
	NodeRole         string             `json:"node_role,omitempty"`
	HwModel          string             `json:"hw_model,omitempty"`
	Latitude         *float64           `json:"latitude,omitempty"`
	Longitude        *float64           `json:"longitude,omitempty"`
	LastSeen         *string            `json:"last_seen,omitempty"`
	IsDownlink       bool               `json:"is_downlink"`
	IsValidGateway   bool               `json:"is_valid_gateway"`
	IsGatewayTopic   bool               `json:"is_gateway_topic"`
	IsConnected      bool               `json:"is_connected"`
	IsMeshDevice     bool               `json:"is_mesh_device"`
	ClientID         string             `json:"client_id"`
	UserDisplay      string             `json:"user_display,omitempty"`
	ValidationErrors []string           `json:"validation_errors,omitempty"`
	OkToMqttStats    *OkToMqttStatsData `json:"ok_to_mqtt_stats,omitempty"`
}

// OtherClientData represents a non-mesh client for display and API responses
type OtherClientData struct {
	ClientID    string `json:"client_id"`
	Address     string `json:"address"`
	UserDisplay string `json:"user_display,omitempty"`
}

// ObserverClientData represents a MeshCore observer for display and API
// responses. Observers are deduplicated by public key, so a single row may
// represent multiple live connections (Connections) from the same identity.
type ObserverClientData struct {
	Name        string `json:"name,omitempty"`
	PubKey      string `json:"pub_key,omitempty"`
	Address     string `json:"address"`
	IsConnected bool   `json:"is_connected"`
	UserDisplay string `json:"user_display,omitempty"`
	Connections int    `json:"connections"`
	// ClaimID is set when the row comes from the viewer's own observer claim.
	// Pending claims hide the address until the claim is confirmed.
	ClaimID int  `json:"claim_id,omitempty"`
	Pending bool `json:"pending,omitempty"`
}

// MeshCoreClientData represents a MeshCore client for display and API responses
type MeshCoreClientData struct {
	ClientID    string   `json:"client_id"`
	Address     string   `json:"address"`
	IsConnected bool     `json:"is_connected"`
	UserDisplay string   `json:"user_display,omitempty"`
	PubKey      string   `json:"pub_key,omitempty"`
	NodeType    string   `json:"node_type,omitempty"`
	NodeName    string   `json:"node_name,omitempty"`
	Latitude    *float64 `json:"latitude,omitempty"`
	Longitude   *float64 `json:"longitude,omitempty"`
	LastSeen    *string  `json:"last_seen,omitempty"`
}

// MqttConfigData holds MQTT configuration for display
type MqttConfigData struct {
	ServerAddress string
	Username      string
	Password      string
	RootTopic     string
	GatewayTopic  string
	Channels      []ChannelInfo

	MqttPort    string
	HasPassword bool

	// MeshCore bridge setup. MeshCoreTopic is where bridge firmware publishes.
	MeshCoreEnabled   bool
	MeshCoreTopic     string
	NeedsBridgeSecret bool

	// MeshCore observer setup
	ObserverEnabled     bool
	ObserverTopicPrefix string
	ObserverAudience    string
}

// ChannelInfo holds channel configuration
type ChannelInfo struct {
	Name   string
	PSK    string
	Export bool
}

// MyNodesPageData holds all data for the my nodes page
type MyNodesPageData struct {
	Nodes           []NodeData
	MeshCoreClients []MeshCoreClientData
	Observers       []ObserverClientData
	OtherClients    []OtherClientData
	Bridges         []BridgeRowData
	MqttConfig      *MqttConfigData
	ShowOnboarding  bool
	IsSuperuser     bool
	IsAdmin         bool
}

// AllNodesPageData holds all data for the all nodes page
type AllNodesPageData struct {
	Nodes            []NodeData
	MeshCoreClients  []MeshCoreClientData
	Observers        []ObserverClientData
	OtherClients     []OtherClientData
	Bridges          []BridgeRowData
	IsSuperuser      bool
	IsAdmin          bool
	ForwardingStatus *ForwardingStatusData
}

// UsersPageData holds data for the users page
type UsersPageData struct {
	IsSuperuser bool
	IsAdmin     bool
}

// MapPageData holds data for the map page. The map is public: LoggedIn is
// false for visitors, and only admins see owners and exact positions.
type MapPageData struct {
	IsSuperuser bool
	IsAdmin     bool
	LoggedIn    bool
}

// BlockedNodesPageData holds data for the blocked nodes page
type BlockedNodesPageData struct {
	IsSuperuser bool
	IsAdmin     bool
}

// BlockedNodeRowData represents a blocked node for display
type BlockedNodeRowData struct {
	NodeID    string `json:"node_id"`
	NodeColor string `json:"node_color,omitempty"`
	LongName  string `json:"long_name,omitempty"`
	ShortName string `json:"short_name,omitempty"`
	Reason    string `json:"reason"`
	BlockedAt string `json:"blocked_at"`
	BlockedBy string `json:"blocked_by,omitempty"`
}

// ForwardingTargetData holds forwarding target status for display
type ForwardingTargetData struct {
	Name          string
	Address       string
	Connected     bool
	LastError     string
	LastErrorTime string
	ConnectedAt   string
	Topics        []string
}

// ForwardingStatusData holds forwarding status for display
type ForwardingStatusData struct {
	Enabled bool
	Targets []ForwardingTargetData
}

// BridgesPageData holds data for the admin bridges page
type BridgesPageData struct {
	IsSuperuser bool
	IsAdmin     bool
}
