package models

import (
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	meshtastic "github.com/kabili207/meshtastic-go/core"
	pb "github.com/kabili207/meshtastic-go/core/proto"
)

const (
	MaxValidationAge = 3 * 24 * time.Hour
	// ChannelVerifyTimeout is how long to wait for a response on a single channel
	// before trying the next channel in the verification channel list.
	ChannelVerifyTimeout = 60 * time.Second
	// MaxVerifyTimeout is the overall timeout for verification attempts across all channels.
	MaxVerifyTimeout = 15 * time.Minute
)

type MeshMqttServer interface {
	GetAllClients() []*ClientDetails
	GetUserClients(userID string) []*ClientDetails
	GetClient(clientID string) *ClientDetails
	DisconnectUser(username string) int
}

// PortNumStats tracks packet counts for a specific port number
type PortNumStats struct {
	WithFlag    uint64 // Packets with OK to MQTT flag set
	WithoutFlag uint64 // Packets without OK to MQTT flag
}

// OkToMqttStats tracks statistics about OK to MQTT flag on packets from gateway nodes
type OkToMqttStats struct {
	// ByPortNum tracks stats per port number for packets from the gateway node itself
	ByPortNum map[int32]*PortNumStats
}

// OkToMqttWindow tracks recent OkToMQTT violations using a ring buffer of timestamps.
// If any violation falls within the window duration, the node is considered to have
// missing OkToMQTT. Violations age out automatically, allowing recovery without reconnection.
type OkToMqttWindow struct {
	violations [8]time.Time // Ring buffer of violation timestamps
	pos        int          // Next write position
	count      int          // Number of recorded violations (capped at buffer size)
	window     time.Duration
}

// NewOkToMqttWindow creates a window tracker with the given duration.
func NewOkToMqttWindow(window time.Duration) OkToMqttWindow {
	return OkToMqttWindow{window: window}
}

// RecordViolation records a packet that was missing the OkToMQTT flag.
func (w *OkToMqttWindow) RecordViolation(t time.Time) {
	w.violations[w.pos] = t
	w.pos = (w.pos + 1) % len(w.violations)
	if w.count < len(w.violations) {
		w.count++
	}
}

// HasRecentViolation returns true if any recorded violation is within the window.
func (w *OkToMqttWindow) HasRecentViolation(now time.Time) bool {
	cutoff := now.Add(-w.window)
	limit := w.count
	for i := range limit {
		if w.violations[i].After(cutoff) {
			return true
		}
	}
	return false
}

// RecordPacket records a packet from the gateway node with or without the OK to MQTT flag
func (s *OkToMqttStats) RecordPacket(portNum int32, hasFlag bool) {
	if s.ByPortNum == nil {
		s.ByPortNum = make(map[int32]*PortNumStats)
	}
	if s.ByPortNum[portNum] == nil {
		s.ByPortNum[portNum] = &PortNumStats{}
	}
	if hasFlag {
		s.ByPortNum[portNum].WithFlag++
	} else {
		s.ByPortNum[portNum].WithoutFlag++
	}
}

// GetTotals returns the total counts across all port numbers
func (s *OkToMqttStats) GetTotals() (withFlag, withoutFlag uint64) {
	if s.ByPortNum == nil {
		return 0, 0
	}
	for _, stats := range s.ByPortNum {
		withFlag += stats.WithFlag
		withoutFlag += stats.WithoutFlag
	}
	return
}

type ClientDetails struct {
	sync.RWMutex
	MqttUserName       string
	UserID             int
	ClientID           string
	NodeDetails        *NodeInfo
	ProxyType          string
	Address            string
	RootTopic          string
	VerifyPacketID     uint32
	VerifyReqTime      *time.Time
	VerifyChannel      string // Channel used for the current verification request
	InvalidPackets     int
	ValidGWChecker     func() bool
	IsMeshCoreClient   bool            // True if this is a MeshCore client (mc-bridge-* or mc-br-*)
	IsMeshCoreObserver bool            // True if this is a MeshCore observer client (v1_<pubkey>)
	ObserverPubKey     []byte          // Ed25519 public key of a MeshCore observer client
	ObserverName       string          // Human-readable name reported by an observer (origin field)
	HasPublished       bool            // True if this non-mesh client has published to mesh topics
	OkToMqttViolations OkToMqttWindow  // Rolling window of packets missing the OkToMQTT bit
	OkToMqttStats      OkToMqttStats   // Stats tracking for OK to MQTT flag on gateway packets
	DirectMCNodes      map[string]bool // Direct-connect MeshCore node pubkey hexes tracked by this MeshCore client
	ConnectedAt        time.Time       // When this client connected

	// Bridge is set when the client authenticated with a bridge credential.
	// It is a snapshot taken at connect time; grant changes kick the session.
	Bridge *MqttBridge
	// BridgedOrigins holds the Meshtastic gateway IDs and observer feeds this
	// bridge has published as, so they can be credited to it and never echoed back.
	BridgedOrigins OriginSet
}

// OriginSet is a concurrency-safe set of origin identifiers. It has its own
// lock so ACL checks can consult it without taking the ClientDetails lock.
type OriginSet struct {
	mu  sync.RWMutex
	ids map[string]struct{}
}

// Add records id and reports whether it was not already present.
func (s *OriginSet) Add(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ids == nil {
		s.ids = make(map[string]struct{})
	}
	if _, ok := s.ids[id]; ok {
		return false
	}
	s.ids[id] = struct{}{}
	return true
}

func (s *OriginSet) Has(id string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, ok := s.ids[id]
	return ok
}

func (s *OriginSet) Len() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.ids)
}

type NodeInfo struct {
	NodeID         meshtastic.NodeID `db:"node_id"`
	UserID         *int              `db:"user_id"`
	LongName       string            `db:"long_name"`
	ShortName      string            `db:"short_name"`
	NodeRole       string            `db:"node_role"`
	HwModel        string            `db:"hw_model"`
	PrimaryChannel string            `db:"primary_channel"`
	Latitude       *float64          `db:"latitude"`
	Longitude      *float64          `db:"longitude"`
	LastSeen       *time.Time        `db:"last_seen"`
	VerifiedDate   *time.Time        `db:"last_verified"`
}

// HasLocation returns true if the node has valid location data.
func (n *NodeInfo) HasLocation() bool {
	return n.Latitude != nil && n.Longitude != nil
}

func (c *ClientDetails) IsMeshDevice() bool {
	return c.NodeDetails != nil || c.ProxyType != ""
}

// IsMeshtasticBridge reports whether this is a bridge trusted to carry
// Meshtastic gateway traffic.
func (c *ClientDetails) IsMeshtasticBridge() bool {
	return c.Bridge != nil && c.Bridge.AllowMeshtastic
}

// AddDirectMCNode registers a direct-connect MeshCore node pubkey on this client.
func (c *ClientDetails) AddDirectMCNode(pubKeyHex string) {
	c.Lock()
	defer c.Unlock()
	if c.DirectMCNodes == nil {
		c.DirectMCNodes = make(map[string]bool)
	}
	c.DirectMCNodes[pubKeyHex] = true
}

func (c *ClientDetails) GetDisplayName() string {
	if c.Bridge != nil {
		return c.Bridge.Name
	}
	if c.NodeDetails != nil {
		return c.NodeDetails.GetDisplayName()
	}
	if c.IsMeshDevice() {
		return "unknown"
	}
	return c.ClientID
}

func (c *ClientDetails) GetLongName() string {
	if c.NodeDetails != nil {
		return c.NodeDetails.GetSafeLongName()
	}
	return "unknown"
}

func (c *ClientDetails) GetShortName() string {
	if c.NodeDetails != nil {
		return c.NodeDetails.GetSafeShortName()
	}
	return ""
}

func (c *ClientDetails) SetVerificationPending(packetID uint32, channel string) {
	c.VerifyPacketID = packetID
	c.VerifyChannel = channel
	if packetID == 0 {
		c.VerifyReqTime = nil
		c.VerifyChannel = ""
	} else {
		now := time.Now()
		c.VerifyReqTime = &now
	}
}

func (c *ClientDetails) IsPendingVerification() bool {
	if c.VerifyReqTime != nil {
		expireDate := c.VerifyReqTime.Add(MaxVerifyTimeout)
		return time.Now().Before(expireDate)
	}
	return false
}

// ShouldTryNextChannel returns true if a verification request is pending but the
// per-channel timeout has expired, indicating we should try the next channel.
func (c *ClientDetails) ShouldTryNextChannel() bool {
	if c.VerifyReqTime == nil || c.VerifyChannel == "" {
		return false
	}
	channelExpireDate := c.VerifyReqTime.Add(ChannelVerifyTimeout)
	overallExpireDate := c.VerifyReqTime.Add(MaxVerifyTimeout)
	now := time.Now()
	// Channel timeout expired but overall verification window still open
	return now.After(channelExpireDate) && now.Before(overallExpireDate)
}

func (c *ClientDetails) IsExpiringSoon() bool {
	return c.NodeDetails == nil || c.NodeDetails.IsExpiringSoon()
}

func (c *ClientDetails) IsDownlinkVerified() bool {
	return c.NodeDetails != nil && c.NodeDetails.IsDownlinkVerified()
}

func (c *ClientDetails) IsUsingGatewayTopic() bool {
	return strings.HasSuffix(c.RootTopic, "/Gateway")
}

// NeedsVerification returns true if the client's verification has expired
// or is expiring soon and needs to be renewed.
func (c *ClientDetails) NeedsVerification() bool {
	return !c.IsDownlinkVerified() || c.IsExpiringSoon()
}

// ShouldStartVerification returns true if a new verification request should
// be initiated for a gateway client. Checks that the client is using a gateway
// topic, has no pending verification, and either needs verification or force is true.
func (c *ClientDetails) ShouldStartVerification(force bool) bool {
	if !c.IsUsingGatewayTopic() || c.IsPendingVerification() {
		return false
	}
	return c.NeedsVerification() || force
}

func (c *ClientDetails) IsValidGateway() bool {
	extValid := true
	if c.ValidGWChecker != nil {
		extValid = c.ValidGWChecker()
	}
	return extValid && c.NodeDetails != nil && c.ProxyType == "" && c.IsDownlinkVerified() &&
		c.IsUsingGatewayTopic() && !c.OkToMqttViolations.HasRecentViolation(time.Now()) && c.NodeDetails.NodeRole != "" &&
		c.NodeDetails.NodeRole != pb.Config_DeviceConfig_CLIENT_MUTE.String() &&
		c.NodeDetails.NodeRole != pb.Config_DeviceConfig_ROUTER_CLIENT.String()
}

func (c *ClientDetails) SyncUserID() {
	if c.NodeDetails != nil {
		c.NodeDetails.UserID = &c.UserID
	}
}

func (c *ClientDetails) GetIPAddress() (string, error) {
	host, _, err := net.SplitHostPort(c.Address)
	return host, err
}

func (c *ClientDetails) GetNodeID() *meshtastic.NodeID {
	if c.NodeDetails != nil && !c.NodeDetails.NodeID.IsReservedID() {
		return &c.NodeDetails.NodeID
	}
	return nil
}

func (c *ClientDetails) GetValidationErrors() []string {
	errs := []string{}

	// Check gateway permission (ValidGWChecker uses database cache)
	if c.ValidGWChecker != nil && !c.ValidGWChecker() {
		errs = append(errs, "Gateway not allowed by mesh admin")
	}
	if c.ProxyType != "" {
		errs = append(errs, "Node is connected via client proxy")
	}
	if !c.IsUsingGatewayTopic() {
		errs = append(errs, "Not using a gateway root topic")
	}
	if c.IsUsingGatewayTopic() && !c.IsDownlinkVerified() {
		channelName := "primary channel"
		if c.NodeDetails != nil && c.NodeDetails.PrimaryChannel != "" {
			channelName = c.NodeDetails.PrimaryChannel
		}
		errs = append(errs, fmt.Sprintf("Downlink over %s has not been verified", channelName))
	}
	if c.NodeDetails == nil {
		errs = append(errs, "Node info not received yet")
	} else if c.NodeDetails.NodeRole == "" {
		errs = append(errs, "Node role not yet known")
	} else if c.NodeDetails.NodeRole == pb.Config_DeviceConfig_CLIENT_MUTE.String() {
		errs = append(errs, fmt.Sprintf("Invalid node role: %s", pb.Config_DeviceConfig_CLIENT_MUTE.String()))
	} else if c.NodeDetails.NodeRole == pb.Config_DeviceConfig_ROUTER_CLIENT.String() {
		errs = append(errs, fmt.Sprintf("Deprecated node role: %s", pb.Config_DeviceConfig_ROUTER_CLIENT.String()))
	}
	if c.OkToMqttViolations.HasRecentViolation(time.Now()) {
		errs = append(errs, "Node is sending packets without OK to MQTT enabled")
	}

	return errs
}

func (c *NodeInfo) GetDisplayName() string {
	if c.LongName != "" {
		return fmt.Sprintf("%s (%s)", c.LongName, c.ShortName)
	}
	long, short := c.NodeID.DefaultLongName(), c.NodeID.DefaultShortName()
	return fmt.Sprintf("%s (%s)", long, short)
}

func (c *NodeInfo) GetSafeLongName() string {
	if c.LongName != "" {
		return c.LongName
	}
	long := c.NodeID.DefaultLongName()
	return long
}

func (c *NodeInfo) GetSafeShortName() string {
	if c.ShortName != "" {
		return c.ShortName
	}
	short := c.NodeID.DefaultShortName()
	return short
}

func (c *NodeInfo) IsDownlinkVerified() bool {
	if c.VerifiedDate != nil {
		expireDate := c.VerifiedDate.Add(MaxValidationAge)
		return time.Now().Before(expireDate)
	}
	return false
}

func (c *NodeInfo) IsExpiringSoon() bool {
	if c.VerifiedDate != nil {
		expireDate := c.VerifiedDate.Add(MaxValidationAge / 3)
		return time.Now().After(expireDate)
	}
	return true
}

func (n *NodeInfo) GetNodeColor() string {
	return n.NodeID.GetNodeColor()
}
