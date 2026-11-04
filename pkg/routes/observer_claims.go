package routes

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"github.com/gorilla/mux"

	"github.com/kabili207/mesh-mqtt-server/internal/web/components"
	"github.com/kabili207/mesh-mqtt-server/pkg/models"
	"github.com/kabili207/mesh-mqtt-server/pkg/store"
	"github.com/kabili207/mesh-mqtt-server/pkg/util"
)

type ObserverClaimRequest struct {
	PubKey string `json:"pub_key"`
}

type ObserverClaimResponse struct {
	ID        int    `json:"id"`
	PubKey    string `json:"pub_key"`
	Confirmed bool   `json:"confirmed"`
}

// PendingObserverClaim is a claim awaiting admin review, with what the admin
// needs to judge it: who claimed it, from where, and where the observer is.
type PendingObserverClaim struct {
	ID           int      `json:"id"`
	PubKey       string   `json:"pub_key"`
	Owner        string   `json:"owner"`
	ClaimIP      string   `json:"claim_ip"`
	Created      string   `json:"created"`
	ObserverName string   `json:"observer_name,omitempty"`
	ObserverIPs  []string `json:"observer_ips"`
	LinkedTo     string   `json:"linked_to,omitempty"`
}

// normalizeObserverKey accepts a public key as typed or pasted, including the
// observer's "v1_" username form, and returns it as uppercase hex.
func normalizeObserverKey(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if len(s) > 3 && strings.EqualFold(s[:3], "v1_") {
		s = s[3:]
	}
	s = strings.ToUpper(s)
	if len(s) != 64 {
		return "", false
	}
	if _, err := hex.DecodeString(s); err != nil {
		return "", false
	}
	return s, true
}

// liveObservers groups the server's observer connections by public key.
func (wr *WebRouter) liveObservers() map[string][]*models.ClientDetails {
	live := map[string][]*models.ClientDetails{}
	for _, c := range wr.MqttServer.GetAllClients() {
		if !c.IsMeshCoreObserver {
			continue
		}
		c.RLock()
		key := strings.ToUpper(hex.EncodeToString(c.ObserverPubKey))
		c.RUnlock()
		live[key] = append(live[key], c)
	}
	return live
}

// addClaimedObservers adds the user's claimed observers to their connections.
// Confirmed claims are listed like the user's own clients. Pending claims show
// only whether the observer is online, never its address, and claimed
// observers that aren't connected still get a row.
func (wr *WebRouter) addClaimedObservers(user *models.User, byKey map[string]*components.ObserverClientData, connectedOnly bool) {
	claims, err := wr.storage.ObserverClaims.GetByOwner(user.ID)
	if err != nil {
		slog.Error("error fetching observer claims", "error", err, "user_id", user.ID)
		return
	}
	if len(claims) == 0 {
		return
	}
	live := wr.liveObservers()
	for _, claim := range claims {
		if claim.IsConfirmed() {
			for _, c := range live[claim.PubKey] {
				if connectedOnly && c.Address == "" {
					continue
				}
				ipAddr, _ := c.GetIPAddress()
				addObserverClient(byKey, c, ipAddr, "")
			}
		}
		o := byKey[claim.PubKey]
		if o == nil {
			o = &components.ObserverClientData{PubKey: claim.PubKey}
			byKey[claim.PubKey] = o
		}
		o.ClaimID = claim.ID
		if claim.IsConfirmed() {
			continue
		}
		o.Pending = true
		for _, c := range live[claim.PubKey] {
			c.RLock()
			if c.Address != "" {
				o.IsConnected = true
			}
			if o.Name == "" {
				o.Name = c.ObserverName
			}
			c.RUnlock()
		}
	}
}

// addObserverOwners labels observers on All connections with their confirmed
// owner, so admins can unlink them.
func (wr *WebRouter) addObserverOwners(byKey map[string]*components.ObserverClientData) {
	claims, err := wr.storage.ObserverClaims.GetConfirmed()
	if err != nil {
		slog.Error("error fetching observer claims", "error", err)
		return
	}
	for _, claim := range claims {
		if o := byKey[claim.PubKey]; o != nil {
			o.UserDisplay = wr.getUserDisplayByID(claim.UserID)
			o.ClaimID = claim.ID
		}
	}
}

func (wr *WebRouter) createObserverClaim(w http.ResponseWriter, r *http.Request) {
	session, _ := wr.getSession(r)
	user, err := wr.getUser(session)
	if err != nil || user == nil {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}

	var req ObserverClaimRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Invalid request", http.StatusBadRequest)
		return
	}
	pubKey, ok := normalizeObserverKey(req.PubKey)
	if !ok {
		http.Error(w, "That doesn't look like a public key. It should be 64 hex characters.", http.StatusBadRequest)
		return
	}

	owner, err := wr.storage.ObserverClaims.GetConfirmedByPubKey(pubKey)
	if err != nil {
		slog.Error("error checking observer claim", "error", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
	if owner != nil {
		if owner.UserID == user.ID {
			http.Error(w, "This observer is already linked to your account.", http.StatusConflict)
		} else {
			http.Error(w, "This observer is already linked to another member. Ask an admin if it's yours.", http.StatusConflict)
		}
		return
	}

	claim, err := wr.findOrAddClaim(user, pubKey, util.HostIP(r.RemoteAddr))
	if err != nil {
		slog.Error("error adding observer claim", "error", err, "user_id", user.ID)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	// The observer may already be online. If it's on the same connection as
	// the browser, that's proof enough.
	if claim.ClaimIP != "" {
		for _, c := range wr.liveObservers()[pubKey] {
			if c.Address != "" && util.HostIP(c.Address) == claim.ClaimIP {
				confirmed, err := wr.storage.ObserverClaims.ConfirmByIP(pubKey, claim.ClaimIP)
				if err != nil {
					slog.Error("error confirming observer claim", "error", err, "claim_id", claim.ID)
				}
				if confirmed {
					slog.Info("observer claim confirmed by IP match", "pub_key", pubKey, "user_id", user.ID)
					claim.ConfirmedAt = util.Ptr(claim.Created)
				}
				break
			}
		}
	}

	slog.Info("observer claimed", "pub_key", pubKey, "user_id", user.ID, "confirmed", claim.IsConfirmed())
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(ObserverClaimResponse{ID: claim.ID, PubKey: pubKey, Confirmed: claim.IsConfirmed()})
}

// findOrAddClaim returns the user's existing pending claim on pubKey, with its
// IP refreshed, or adds a new one. Claiming twice is harmless.
func (wr *WebRouter) findOrAddClaim(user *models.User, pubKey, ip string) (*models.ObserverClaim, error) {
	claims, err := wr.storage.ObserverClaims.GetByOwner(user.ID)
	if err != nil {
		return nil, err
	}
	for _, c := range claims {
		if c.PubKey == pubKey {
			if err := wr.storage.ObserverClaims.Delete(c.ID); err != nil {
				return nil, err
			}
			break
		}
	}
	claim := &models.ObserverClaim{UserID: user.ID, PubKey: pubKey, ClaimIP: ip}
	return claim, wr.storage.ObserverClaims.Add(claim)
}

// loadClaimFromPath returns the claim named in the URL, or writes an error and
// returns nil.
func (wr *WebRouter) loadClaimFromPath(w http.ResponseWriter, r *http.Request) *models.ObserverClaim {
	id, err := strconv.Atoi(mux.Vars(r)["id"])
	if err != nil {
		http.Error(w, "Invalid claim ID", http.StatusBadRequest)
		return nil
	}
	claim, err := wr.storage.ObserverClaims.GetByID(id)
	if err != nil {
		slog.Error("error fetching observer claim", "error", err, "claim_id", id)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return nil
	}
	if claim == nil {
		http.Error(w, "Claim not found", http.StatusNotFound)
		return nil
	}
	return claim
}

// deleteObserverClaim unlinks an observer. Owners can remove their own claims;
// admins can remove any, which is also how a pending claim is rejected.
func (wr *WebRouter) deleteObserverClaim(w http.ResponseWriter, r *http.Request) {
	session, _ := wr.getSession(r)
	user, err := wr.getUser(session)
	if err != nil || user == nil {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}
	claim := wr.loadClaimFromPath(w, r)
	if claim == nil {
		return
	}
	if claim.UserID != user.ID && !user.IsAdminOrAbove() {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	if err := wr.storage.ObserverClaims.Delete(claim.ID); err != nil {
		slog.Error("error deleting observer claim", "error", err, "claim_id", claim.ID)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
	slog.Info("observer claim removed", "pub_key", claim.PubKey, "owner", claim.UserID, "removed_by", user.ID)
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"success": true})
}

func (wr *WebRouter) confirmObserverClaim(w http.ResponseWriter, r *http.Request) {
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
	claim := wr.loadClaimFromPath(w, r)
	if claim == nil {
		return
	}
	owner, err := wr.storage.ObserverClaims.GetConfirmedByPubKey(claim.PubKey)
	if err != nil {
		slog.Error("error checking observer claim", "error", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
	if owner != nil {
		http.Error(w, "This observer is already linked to "+wr.getUserDisplayByID(owner.UserID)+". Remove that link first.", http.StatusConflict)
		return
	}
	err = wr.storage.ObserverClaims.Confirm(claim.ID, &user.ID)
	if errors.Is(err, store.ErrClaimNotPending) {
		http.Error(w, "This claim is no longer pending.", http.StatusConflict)
		return
	}
	if err != nil {
		slog.Error("error confirming observer claim", "error", err, "claim_id", claim.ID)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
	slog.Info("observer claim confirmed by admin", "pub_key", claim.PubKey, "owner", claim.UserID, "reviewer", user.ID)
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"success": true})
}

// getPendingObserverClaims lists claims awaiting review, for admins.
func (wr *WebRouter) getPendingObserverClaims(w http.ResponseWriter, r *http.Request) {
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
	claims, err := wr.storage.ObserverClaims.GetPending()
	if err != nil {
		slog.Error("error fetching pending observer claims", "error", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	live := wr.liveObservers()
	resp := make([]PendingObserverClaim, 0, len(claims))
	for _, c := range claims {
		p := PendingObserverClaim{
			ID:          c.ID,
			PubKey:      c.PubKey,
			Owner:       wr.getUserDisplayByID(c.UserID),
			ClaimIP:     c.ClaimIP,
			Created:     c.Created.Format("2006-01-02 15:04:05"),
			ObserverIPs: []string{},
		}
		for _, cl := range live[c.PubKey] {
			if ip, err := cl.GetIPAddress(); err == nil && ip != "" {
				p.ObserverIPs = append(p.ObserverIPs, ip)
			}
			cl.RLock()
			if p.ObserverName == "" {
				p.ObserverName = cl.ObserverName
			}
			cl.RUnlock()
		}
		if owner, err := wr.storage.ObserverClaims.GetConfirmedByPubKey(c.PubKey); err == nil && owner != nil {
			p.LinkedTo = wr.getUserDisplayByID(owner.UserID)
		}
		resp = append(resp, p)
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"claims": resp})
}
