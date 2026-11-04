package routes

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"github.com/gorilla/mux"
	"github.com/kabili207/mesh-mqtt-server/internal/web/components"
	"github.com/kabili207/mesh-mqtt-server/pkg/auth"
	"github.com/kabili207/mesh-mqtt-server/pkg/hooks"
	"github.com/kabili207/mesh-mqtt-server/pkg/models"
)

const maxBridgeNameLen = 64

type BridgeResponse struct {
	ID                int     `json:"id"`
	Name              string  `json:"name"`
	Notes             string  `json:"notes"`
	UserName          string  `json:"username"`
	Owner             string  `json:"owner,omitempty"`
	RequestObserver   bool    `json:"request_observer"`
	RequestMeshCore   bool    `json:"request_meshcore"`
	RequestMeshtastic bool    `json:"request_meshtastic"`
	AllowObserver     bool    `json:"allow_observer"`
	AllowMeshCore     bool    `json:"allow_meshcore"`
	AllowMeshtastic   bool    `json:"allow_meshtastic"`
	ReviewedBy        string  `json:"reviewed_by,omitempty"`
	ReviewedAt        *string `json:"reviewed_at,omitempty"`
	Created           string  `json:"created"`
	Connections       int     `json:"connections"`
	Origins           int     `json:"origins"`
}

type BridgesResponse struct {
	Bridges []BridgeResponse `json:"bridges"`
}

type CreateBridgeRequest struct {
	Name              string `json:"name"`
	Notes             string `json:"notes"`
	RequestObserver   bool   `json:"request_observer"`
	RequestMeshCore   bool   `json:"request_meshcore"`
	RequestMeshtastic bool   `json:"request_meshtastic"`
}

type UpdateBridgeRequest struct {
	AllowObserver   bool `json:"allow_observer"`
	AllowMeshCore   bool `json:"allow_meshcore"`
	AllowMeshtastic bool `json:"allow_meshtastic"`
}

// BridgeCredentialResponse carries a newly generated password. It is the only
// time the password is ever sent; only its hash is stored.
type BridgeCredentialResponse struct {
	Bridge   BridgeResponse `json:"bridge"`
	Password string         `json:"password"`
}

func (wr *WebRouter) bridgeToResponse(b *models.MqttBridge, includeOwner bool) BridgeResponse {
	resp := BridgeResponse{
		ID:                b.ID,
		Name:              b.Name,
		Notes:             b.Notes,
		UserName:          b.UserName,
		RequestObserver:   b.RequestObserver,
		RequestMeshCore:   b.RequestMeshCore,
		RequestMeshtastic: b.RequestMeshtastic,
		AllowObserver:     b.AllowObserver,
		AllowMeshCore:     b.AllowMeshCore,
		AllowMeshtastic:   b.AllowMeshtastic,
		Created:           b.Created.Format("2006-01-02 15:04:05"),
	}
	if includeOwner {
		resp.Owner = wr.getUserDisplayByID(b.UserID)
	}
	if b.ReviewedBy != nil {
		resp.ReviewedBy = wr.getUserDisplayByID(*b.ReviewedBy)
	}
	if b.ReviewedAt != nil {
		at := b.ReviewedAt.Format("2006-01-02 15:04:05")
		resp.ReviewedAt = &at
	}
	for _, c := range wr.MqttServer.GetUserClients(b.UserName) {
		resp.Connections++
		resp.Origins += c.BridgedOrigins.Len()
	}
	return resp
}

// getBridgeRows returns the user's bridges for the My connections list.
func (wr *WebRouter) getBridgeRows(user *models.User) []components.BridgeRowData {
	bridges, err := wr.storage.Bridges.GetByOwner(user.ID)
	if err != nil {
		slog.Error("error fetching bridges for connections list", "error", err, "user_id", user.ID)
		return nil
	}
	return wr.bridgeRows(bridges, false)
}

// getAllBridgeRows returns every bridge, with owners, for All connections.
func (wr *WebRouter) getAllBridgeRows() []components.BridgeRowData {
	bridges, err := wr.storage.Bridges.GetAll()
	if err != nil {
		slog.Error("error fetching bridges for connections list", "error", err)
		return nil
	}
	return wr.bridgeRows(bridges, true)
}

func (wr *WebRouter) bridgeRows(bridges []*models.MqttBridge, includeOwner bool) []components.BridgeRowData {
	rows := make([]components.BridgeRowData, 0, len(bridges))
	for _, b := range bridges {
		resp := wr.bridgeToResponse(b, includeOwner)
		forwards := []string{}
		if b.RequestMeshtastic {
			forwards = append(forwards, "Meshtastic gateways")
		}
		if b.RequestMeshCore {
			forwards = append(forwards, "MeshCore bridge")
		}
		if b.RequestObserver {
			forwards = append(forwards, "MeshCore observers")
		}
		rows = append(rows, components.BridgeRowData{
			ID:          b.ID,
			Name:        b.Name,
			Username:    b.UserName,
			Forwards:    forwards,
			Approved:    b.IsApproved(),
			Connections: resp.Connections,
			Origins:     resp.Origins,
			Owner:       resp.Owner,
		})
	}
	return rows
}

func (wr *WebRouter) writeBridges(w http.ResponseWriter, bridges []*models.MqttBridge, includeOwner bool) {
	resp := BridgesResponse{Bridges: make([]BridgeResponse, len(bridges))}
	for i, b := range bridges {
		resp.Bridges[i] = wr.bridgeToResponse(b, includeOwner)
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(resp)
}

// loadBridgeFromPath returns the bridge named in the URL, or writes an error
// and returns nil.
func (wr *WebRouter) loadBridgeFromPath(w http.ResponseWriter, r *http.Request) *models.MqttBridge {
	id, err := strconv.Atoi(mux.Vars(r)["id"])
	if err != nil {
		http.Error(w, "Invalid bridge ID", http.StatusBadRequest)
		return nil
	}
	bridge, err := wr.storage.Bridges.GetByID(id)
	if err != nil {
		slog.Error("error fetching bridge", "error", err, "bridge_id", id)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return nil
	}
	if bridge == nil {
		http.Error(w, "Bridge not found", http.StatusNotFound)
		return nil
	}
	return bridge
}

// newBridgeUserName picks an unused bridge username. It also checks the users
// table so a bridge can never shadow an existing user's login.
func (wr *WebRouter) newBridgeUserName() (string, error) {
	for {
		suffix, err := auth.RandomHex(4)
		if err != nil {
			return "", err
		}
		name := hooks.BridgeUserPrefix + suffix
		b, err := wr.storage.Bridges.GetByUserName(name)
		if err != nil {
			return "", err
		}
		u, err := wr.storage.Users.GetByUserName(name)
		if err != nil {
			return "", err
		}
		if b != nil || u != nil {
			continue
		}
		return name, nil
	}
}

func (wr *WebRouter) bridgesPage(w http.ResponseWriter, r *http.Request) {
	session, _ := wr.getSession(r)
	user, err := wr.getUser(session)
	if err != nil || user == nil {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	if !user.IsAdminOrAbove() {
		http.Redirect(w, r, "/", http.StatusFound)
		return
	}

	pageData := components.BridgesPageData{
		IsSuperuser: user.IsSuperuser,
		IsAdmin:     user.IsAdminOrAbove(),
	}
	if err := components.BridgesPage(pageData).Render(r.Context(), w); err != nil {
		slog.Error("error rendering bridges page", "error", err)
		http.Error(w, "Error rendering page", http.StatusInternalServerError)
	}
}

// getBridges lists the caller's own bridges, or every bridge for admins
// passing all_users=true.
func (wr *WebRouter) getBridges(w http.ResponseWriter, r *http.Request) {
	session, _ := wr.getSession(r)
	user, err := wr.getUser(session)
	if err != nil || user == nil {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}

	allUsers := r.URL.Query().Get("all_users") == "true"
	if allUsers && !user.IsAdminOrAbove() {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}

	var bridges []*models.MqttBridge
	if allUsers {
		bridges, err = wr.storage.Bridges.GetAll()
	} else {
		bridges, err = wr.storage.Bridges.GetByOwner(user.ID)
	}
	if err != nil {
		slog.Error("error fetching bridges", "error", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
	wr.writeBridges(w, bridges, allUsers)
}

func (wr *WebRouter) createBridge(w http.ResponseWriter, r *http.Request) {
	session, _ := wr.getSession(r)
	user, err := wr.getUser(session)
	if err != nil || user == nil {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}

	var req CreateBridgeRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Invalid request", http.StatusBadRequest)
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" || len(req.Name) > maxBridgeNameLen {
		http.Error(w, "Name is required and must be at most 64 characters", http.StatusBadRequest)
		return
	}
	if !req.RequestObserver && !req.RequestMeshCore && !req.RequestMeshtastic {
		http.Error(w, "Select at least one kind of traffic to forward", http.StatusBadRequest)
		return
	}

	username, err := wr.newBridgeUserName()
	if err != nil {
		slog.Error("error generating bridge username", "error", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
	password, err := auth.RandomHex(16)
	if err != nil {
		slog.Error("error generating bridge password", "error", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
	hash, salt := auth.GenerateHashAndSalt(password)

	bridge := &models.MqttBridge{
		UserID:            user.ID,
		Name:              req.Name,
		Notes:             strings.TrimSpace(req.Notes),
		UserName:          username,
		PasswordHash:      hash,
		Salt:              salt,
		RequestObserver:   req.RequestObserver,
		RequestMeshCore:   req.RequestMeshCore,
		RequestMeshtastic: req.RequestMeshtastic,
	}
	if err := wr.storage.Bridges.Add(bridge); err != nil {
		slog.Error("error creating bridge", "error", err, "user_id", user.ID)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	slog.Info("bridge requested", "bridge", bridge.Name, "username", username, "user_id", user.ID,
		"observer", req.RequestObserver, "meshcore", req.RequestMeshCore, "meshtastic", req.RequestMeshtastic)

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(BridgeCredentialResponse{
		Bridge:   wr.bridgeToResponse(bridge, false),
		Password: password,
	})
}

// updateBridge sets the admin-granted permissions. Live sessions are dropped
// so they reconnect under the new grants.
func (wr *WebRouter) updateBridge(w http.ResponseWriter, r *http.Request) {
	session, _ := wr.getSession(r)
	user, err := wr.getUser(session)
	if err != nil || user == nil {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}
	if !user.IsAdminOrAbove() {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}

	bridge := wr.loadBridgeFromPath(w, r)
	if bridge == nil {
		return
	}

	var req UpdateBridgeRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Invalid request", http.StatusBadRequest)
		return
	}

	if err := wr.storage.Bridges.SetGrants(bridge.ID, req.AllowObserver, req.AllowMeshCore, req.AllowMeshtastic, user.ID); err != nil {
		slog.Error("error updating bridge grants", "error", err, "bridge_id", bridge.ID)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
	kicked := wr.MqttServer.DisconnectUser(bridge.UserName)

	slog.Info("bridge grants updated", "bridge", bridge.Name, "username", bridge.UserName, "reviewer", user.ID,
		"observer", req.AllowObserver, "meshcore", req.AllowMeshCore, "meshtastic", req.AllowMeshtastic,
		"sessions_dropped", kicked)

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"success": true})
}

// resetBridgePassword issues a new password to the bridge's owner and drops
// sessions using the old one.
func (wr *WebRouter) resetBridgePassword(w http.ResponseWriter, r *http.Request) {
	session, _ := wr.getSession(r)
	user, err := wr.getUser(session)
	if err != nil || user == nil {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}

	bridge := wr.loadBridgeFromPath(w, r)
	if bridge == nil {
		return
	}
	if bridge.UserID != user.ID {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}

	password, err := auth.RandomHex(16)
	if err != nil {
		slog.Error("error generating bridge password", "error", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
	hash, salt := auth.GenerateHashAndSalt(password)
	if err := wr.storage.Bridges.SetPassword(bridge.ID, hash, salt); err != nil {
		slog.Error("error setting bridge password", "error", err, "bridge_id", bridge.ID)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
	wr.MqttServer.DisconnectUser(bridge.UserName)

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(BridgeCredentialResponse{
		Bridge:   wr.bridgeToResponse(bridge, false),
		Password: password,
	})
}

// deleteBridge removes a bridge. Owners can delete their own; admins can
// delete any.
func (wr *WebRouter) deleteBridge(w http.ResponseWriter, r *http.Request) {
	session, _ := wr.getSession(r)
	user, err := wr.getUser(session)
	if err != nil || user == nil {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}

	bridge := wr.loadBridgeFromPath(w, r)
	if bridge == nil {
		return
	}
	if bridge.UserID != user.ID && !user.IsAdminOrAbove() {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}

	if err := wr.storage.Bridges.Delete(bridge.ID); err != nil {
		slog.Error("error deleting bridge", "error", err, "bridge_id", bridge.ID)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
	wr.MqttServer.DisconnectUser(bridge.UserName)

	slog.Info("bridge deleted", "bridge", bridge.Name, "username", bridge.UserName, "deleted_by", user.ID)
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"success": true})
}
