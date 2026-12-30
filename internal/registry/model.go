// Package registry is the node registry: members describe how the nodes they
// run are built, so WPAmesh's reports can use it. It must not import the MQTT
// broker code (pkg/hooks); the two programs share only a database and a login.
package registry

import (
	_ "embed"
	"encoding/json"
	"math"
	"time"

	"github.com/kabili207/mesh-mqtt-server/pkg/util"
)

// Build is the state of a node's hardware from EffectiveFrom until the next
// build. Empty text and nil numbers mean nobody has filled them in.
type Build struct {
	ID               int64      `db:"id" json:"-"`
	RadioID          int64      `db:"radio_id" json:"-"`
	EffectiveFrom    *time.Time `db:"effective_from" json:"effective_from"`
	Note             string     `db:"note" json:"note,omitempty"`
	Status           string     `db:"status" json:"status"`
	Hardware         string     `db:"hardware" json:"hardware,omitempty"`
	Antenna          string     `db:"antenna" json:"antenna,omitempty"`
	GainDBi          *float64   `db:"gain_dbi" json:"gain_dbi"`
	HeightFt         *float64   `db:"height_ft" json:"height_ft"`
	Placement        string     `db:"placement" json:"placement,omitempty"`
	Power            string     `db:"power" json:"power,omitempty"`
	PanelW           *float64   `db:"panel_w" json:"panel_w"`
	BatteryMAh       *float64   `db:"battery_mah" json:"battery_mah"`
	TiltDeg          *float64   `db:"tilt_deg" json:"tilt_deg"`
	Facing           string     `db:"facing" json:"facing,omitempty"`
	Shade            string     `db:"shade" json:"shade,omitempty"`
	Lat              *float64   `db:"lat" json:"-"`
	Lon              *float64   `db:"lon" json:"-"`
	Cable            string     `db:"cable" json:"cable,omitempty"`
	Filter           string     `db:"filter" json:"filter,omitempty"`
	AntennaDirection string     `db:"antenna_direction" json:"antenna_direction,omitempty"`
	TXPower          string     `db:"tx_power" json:"-"` // admins and the owner only
	UpdatedBy        *int       `db:"updated_by" json:"-"`
	UpdatedAt        time.Time  `db:"updated_at" json:"updated_at"`
}

// Missing lists the details worth asking for. "Not sure" counts as an answer.
func (b *Build) Missing() []string {
	if b == nil {
		return []string{"everything so far"}
	}
	var m []string
	add := func(missing bool, what string) {
		if missing {
			m = append(m, what)
		}
	}
	add(b.Hardware == "", "hardware")
	add(b.Antenna == "", "antenna")
	add(b.GainDBi == nil && b.Antenna != antennaUnsure, "antenna gain")
	add(b.HeightFt == nil, "height off the ground")
	add(b.Placement == "", "where the antenna is")
	add(b.Power == "", "power source")
	if b.Power == "solar" {
		add(b.PanelW == nil, "panel size")
		add(b.TiltDeg == nil, "panel tilt")
		add(b.Facing == "", "panel direction")
		add(b.BatteryMAh == nil, "battery size")
	}
	return m
}

// Radio is a node, with its owner and latest build when it has them.
type Radio struct {
	ID                 int64      `db:"id"`
	Protocol           string     `db:"protocol"`
	NodeKey            string     `db:"node_key"`
	Name               string     `db:"name"`
	Role               string     `db:"role"`
	AdvertLat          *float64   `db:"advert_lat"`
	AdvertLon          *float64   `db:"advert_lon"`
	LastHeard          *time.Time `db:"last_heard"`
	HasLinks           string     `db:"has_links"`
	PositionVisibility string     `db:"position_visibility"`
	Created            time.Time  `db:"created"`

	OwnerID   *int    `db:"owner_id"`
	OwnerName *string `db:"owner_name"`
	Build     *Build  `db:"-"`
}

// DisplayName is the node's name, or the start of its key before we've heard one.
func (r *Radio) DisplayName() string {
	if r.Name != "" {
		return r.Name
	}
	if len(r.NodeKey) > 12 {
		return r.NodeKey[:12] + "…"
	}
	return r.NodeKey
}

// Position is where the node really is: what its owner entered, else what it
// advertises. Show it only to the owner and admins.
func (r *Radio) Position() (lat, lon float64, ok bool) {
	if r.Build != nil && r.Build.Lat != nil && r.Build.Lon != nil {
		return *r.Build.Lat, *r.Build.Lon, true
	}
	if r.AdvertLat != nil && r.AdvertLon != nil && !util.IsNullIsland(*r.AdvertLat, *r.AdvertLon) {
		return *r.AdvertLat, *r.AdvertLon, true
	}
	return 0, 0, false
}

// PublicPosition is what everyone may see: nothing unless the owner opted in.
// Rounding to 0.04 degrees keeps it within two miles of the real place.
func (r *Radio) PublicPosition() (lat, lon float64, ok bool) {
	lat, lon, ok = r.Position()
	if !ok {
		return 0, 0, false
	}
	switch r.PositionVisibility {
	case "exact":
		return lat, lon, true
	case "rounded":
		const step = 25 // per degree
		return math.Round(lat*step) / step, math.Round(lon*step) / step, true
	}
	return 0, 0, false
}

// County is the Pennsylvania county the node is in, or "".
func (r *Radio) County() string {
	lat, lon, ok := r.Position()
	if !ok {
		return ""
	}
	return countyAt(lat, lon)
}

// Link is a possible non-RF link, seen from one of its ends.
type Link struct {
	ID        int64      `db:"id"`
	Suspected *time.Time `db:"suspected_at"`
	Since     *time.Time `db:"since"`
	Until     *time.Time `db:"until"`
	MineID    int64      `db:"mine_id"`
	MineKey   string     `db:"mine_key"`
	MineName  string     `db:"mine_name"`
	OtherKey  string     `db:"other_key"`
	OtherName string     `db:"other_name"`

	MineAnswered  bool   `db:"mine_answered"`
	MineNonRF     *bool  `db:"mine_non_rf"`
	MineRadio     string `db:"mine_radio"`
	MineHow       string `db:"mine_how"`
	MinePublish   bool   `db:"mine_publish"`
	OtherAnswered bool   `db:"other_answered"`
	OtherNonRF    *bool  `db:"other_non_rf"`
	OtherRadio    string `db:"other_radio"`
	OtherHow      string `db:"other_how"` // admins only
	OtherPublish  bool   `db:"other_publish"`
}

func isTrue(b *bool) bool  { return b != nil && *b }
func isFalse(b *bool) bool { return b != nil && !*b }

// Ended reports whether the link is over.
func (l *Link) Ended() bool { return l.Until != nil && !l.Until.After(time.Now()) }

// Public reports whether both operators confirmed the link and agreed to show it.
func (l *Link) Public() bool {
	return isTrue(l.MineNonRF) && isTrue(l.OtherNonRF) && l.MinePublish && l.OtherPublish && !l.Ended()
}

// Summary says what the two operators' answers add up to.
func (l *Link) Summary() string {
	switch {
	case l.Ended():
		return "Ended " + formatDay(l.Until) + "."
	case isTrue(l.MineNonRF) && isTrue(l.OtherNonRF):
		return "Both operators confirmed it."
	case isTrue(l.MineNonRF) && isFalse(l.OtherNonRF), isFalse(l.MineNonRF) && isTrue(l.OtherNonRF):
		return "The two operators disagree."
	case isTrue(l.MineNonRF) || isTrue(l.OtherNonRF):
		return "Confirmed by one operator."
	case isFalse(l.MineNonRF) || isFalse(l.OtherNonRF):
		return "Not a non-RF link, according to an operator."
	case l.Suspected != nil:
		return "Suspected by the weekly report."
	}
	return "Nobody is sure yet."
}

//go:embed counties.geojson
var countiesJSON []byte

type county struct {
	name  string
	polys [][][][2]float64
}

var counties = loadCounties()

func loadCounties() []county {
	var fc struct {
		Features []struct {
			Properties struct{ NAME string }
			Geometry   struct {
				Type        string
				Coordinates json.RawMessage
			}
		}
	}
	if err := json.Unmarshal(countiesJSON, &fc); err != nil {
		panic("counties.geojson: " + err.Error())
	}
	var out []county
	for _, f := range fc.Features {
		c := county{name: f.Properties.NAME}
		if f.Geometry.Type == "Polygon" {
			var p [][][2]float64
			if err := json.Unmarshal(f.Geometry.Coordinates, &p); err != nil {
				panic("counties.geojson: " + err.Error())
			}
			c.polys = [][][][2]float64{p}
		} else if err := json.Unmarshal(f.Geometry.Coordinates, &c.polys); err != nil {
			panic("counties.geojson: " + err.Error())
		}
		out = append(out, c)
	}
	return out
}

func countyAt(lat, lon float64) string {
	for _, c := range counties {
		for _, poly := range c.polys {
			inside := false // even-odd rule, so holes work too
			for _, ring := range poly {
				for i, j := 0, len(ring)-1; i < len(ring); j, i = i, i+1 {
					a, b := ring[i], ring[j]
					if (a[1] > lat) != (b[1] > lat) && lon < (b[0]-a[0])*(lat-a[1])/(b[1]-a[1])+a[0] {
						inside = !inside
					}
				}
			}
			if inside {
				return c.name
			}
		}
	}
	return ""
}
