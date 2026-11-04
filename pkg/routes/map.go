package routes

import (
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/kabili207/mesh-mqtt-server/internal/web/components"
	"github.com/kabili207/mesh-mqtt-server/pkg/models"
	mccodec "github.com/kabili207/meshcore-go/core/codec"
)

const (
	// mapWindow is how recently a node must have been seen to appear on the map.
	mapWindow = 24 * time.Hour
	// publicPositionBits rounds positions on the public map to roughly 2–3 km,
	// the same precision MeshCore positions already use.
	publicPositionBits = 14
	// publicMapCacheTTL limits how often anonymous visitors cause a rebuild.
	publicMapCacheTTL = time.Minute
)

// MapNodeData is a lightweight node representation for the map endpoint
type MapNodeData struct {
	NodeID         string  `json:"node_id"`
	ShortName      string  `json:"short_name"`
	LongName       string  `json:"long_name"`
	NodeColor      string  `json:"node_color"`
	Latitude       float64 `json:"latitude"`
	Longitude      float64 `json:"longitude"`
	IsValidGateway bool    `json:"is_valid_gateway"`
	IsConnected    bool    `json:"is_connected"`
	NodeRole       string  `json:"node_role,omitempty"`
	Source         string  `json:"source"`
	UserDisplay    string  `json:"user_display,omitempty"`
}

// publicMapCache holds the anonymised map JSON so the public endpoint doesn't
// hit the database on every request.
type publicMapCache struct {
	mu      sync.Mutex
	body    []byte
	builtAt time.Time
}

var publicMap publicMapCache

// buildMapNodes returns every node seen within mapWindow that has a position,
// with full detail. Callers strip detail for the public view.
func (wr *WebRouter) buildMapNodes() []MapNodeData {
	nodes, _, _, _ := wr.getNodesData(nil, true, false, false)

	mapNodes := []MapNodeData{}
	cutoffDate := time.Now().Add(-mapWindow)

	// Meshtastic nodes with location
	for _, n := range nodes {
		if n.Latitude == nil || n.Longitude == nil || n.LastSeen == nil {
			continue
		}
		lastSeen, err := time.ParseInLocation("2006-01-02 15:04:05", *n.LastSeen, time.UTC)
		if err != nil || cutoffDate.After(lastSeen) {
			continue
		}
		mapNodes = append(mapNodes, MapNodeData{
			NodeID:         n.NodeID,
			ShortName:      n.ShortName,
			LongName:       n.LongName,
			NodeColor:      n.NodeColor,
			Latitude:       *n.Latitude,
			Longitude:      *n.Longitude,
			IsValidGateway: n.IsValidGateway,
			IsConnected:    n.IsConnected,
			NodeRole:       n.NodeRole,
			Source:         "meshtastic",
			UserDisplay:    n.UserDisplay,
		})
	}

	// Build set of connected MeshCore pubkeys from active MeshCore clients
	connectedMCKeys := make(map[string]bool)
	for _, c := range wr.MqttServer.GetAllClients() {
		if c.IsMeshCoreClient {
			c.RLock()
			for k := range c.DirectMCNodes {
				connectedMCKeys[k] = true
			}
			c.RUnlock()
		}
	}

	// MeshCore direct-connect (gateway) nodes with location
	mcNodes, err := wr.storage.MeshCoreNodes.GetAllNodes()
	if err != nil {
		slog.Error("error loading meshcore nodes for map", "error", err)
		return mapNodes
	}
	for _, mc := range mcNodes {
		if !mc.IsDirect || !mc.HasLocation() {
			continue
		}
		if mc.LastSeen == nil || cutoffDate.After(*mc.LastSeen) {
			continue
		}

		fullHex := strings.ToUpper(mc.GetMeshCoreID().String())
		nodeID := fullHex[:8] + "..." + fullHex[len(fullHex)-8:]
		lat, lon := truncatePosition(*mc.Latitude, *mc.Longitude, publicPositionBits)
		pubKeyHex := hex.EncodeToString(mc.PubKey)
		var userDisplay string
		if mc.UserID != nil {
			userDisplay = wr.getUserDisplayByID(*mc.UserID)
		}
		mapNodes = append(mapNodes, MapNodeData{
			NodeID:         nodeID,
			ShortName:      mc.Name,
			LongName:       mc.Name,
			NodeColor:      "#6c757d",
			Latitude:       lat,
			Longitude:      lon,
			IsValidGateway: true,
			IsConnected:    connectedMCKeys[pubKeyHex],
			NodeRole:       mccodec.NodeTypeName(uint8(mc.NodeType)),
			Source:         "meshcore",
			UserDisplay:    userDisplay,
		})
	}

	return mapNodes
}

// publicMapNodes strips owner details and rounds positions.
func publicMapNodes(nodes []MapNodeData) []MapNodeData {
	out := make([]MapNodeData, len(nodes))
	for i, n := range nodes {
		n.UserDisplay = ""
		n.Latitude, n.Longitude = truncatePosition(n.Latitude, n.Longitude, publicPositionBits)
		out[i] = n
	}
	return out
}

// mapViewer reports who is looking at the map. Errors mean "anonymous".
func (wr *WebRouter) mapViewer(r *http.Request) *models.User {
	session, err := wr.getSession(r)
	if err != nil {
		return nil
	}
	user, err := wr.getUser(session)
	if err != nil {
		return nil
	}
	return user
}

// getMapData serves map nodes. Admins get full detail; everyone else,
// including visitors who aren't logged in, gets the public view.
func (wr *WebRouter) getMapData(w http.ResponseWriter, r *http.Request) {
	user := wr.mapViewer(r)
	w.Header().Set("Content-Type", "application/json")
	// The same URL answers differently for admins, so caches must key on the session.
	w.Header().Set("Vary", "Cookie")

	if user != nil && user.IsAdminOrAbove() {
		w.Header().Set("Cache-Control", "private, no-store")
		json.NewEncoder(w).Encode(wr.buildMapNodes())
		return
	}

	publicMap.mu.Lock()
	if publicMap.body == nil || time.Since(publicMap.builtAt) > publicMapCacheTTL {
		body, err := json.Marshal(publicMapNodes(wr.buildMapNodes()))
		if err != nil {
			publicMap.mu.Unlock()
			slog.Error("error encoding public map data", "error", err)
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}
		publicMap.body = body
		publicMap.builtAt = time.Now()
	}
	body := publicMap.body
	publicMap.mu.Unlock()

	w.Header().Set("Cache-Control", "public, max-age=60")
	w.Write(body)
}

func (wr *WebRouter) mapPage(w http.ResponseWriter, r *http.Request) {
	user := wr.mapViewer(r)

	pageData := components.MapPageData{}
	if user != nil {
		pageData.IsSuperuser = user.IsSuperuser
		pageData.IsAdmin = user.IsAdminOrAbove()
		pageData.LoggedIn = true
	}

	if err := components.MapPage(pageData).Render(r.Context(), w); err != nil {
		slog.Error("error rendering map page", "error", err)
		http.Error(w, "Error rendering page", http.StatusInternalServerError)
	}
}
