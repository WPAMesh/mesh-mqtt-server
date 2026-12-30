package registry

import (
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

const antennaUnsure = "Not sure"

type option struct{ Value, Label string }

type antennaOption struct {
	Name string // what's saved, so don't reword one that's in use
	Gain string // dBi, filled in for people who don't know it
	Note string // shown after the name in the list only
}

type antennaGroup struct {
	Label    string
	Antennas []antennaOption
}

var (
	statuses     = []option{{"active", "Active"}, {"planned", "Planned"}, {"seasonal", "Seasonal"}, {"mobile", "Mobile"}, {"retired", "Retired"}}
	placements   = []option{{"outdoors", "Outdoors"}, {"attic", "Attic"}, {"indoors", "Indoors"}}
	powers       = []option{{"mains", "Mains"}, {"solar", "Solar"}, {"poe", "PoE"}, {"battery", "Battery only"}, {"unsure", "Not sure"}}
	facings      = []option{{"N", "north"}, {"NE", "northeast"}, {"E", "east"}, {"SE", "southeast"}, {"S", "south"}, {"SW", "southwest"}, {"W", "west"}, {"NW", "northwest"}}
	shades       = []option{{"none", "None"}, {"some", "Some"}, {"lots", "A lot"}, {"unsure", "Not sure"}}
	linkChoices  = []option{{"no", "No"}, {"yes", "Yes"}, {"unsure", "Not sure"}}
	radioChoices = []option{{"never", "Never"}, {"sometimes", "Sometimes"}, {"usually", "Usually"}, {"unsure", "Not sure"}}
	directions   = []option{{"both", "Sends and receives"}, {"sends", "Only sends"}, {"receives", "Only receives"}}
	positions    = []option{{"county", "County only"}, {"rounded", "Within 2 miles"}, {"exact", "Exact position"}}
	antennas     = []antennaGroup{
		{"Popular antennas", []antennaOption{
			{"Alfa 915 outdoor", "5", "7 in, 5 dBi"},
			{"Rokland fiberglass", "5.8", "32 in, 5.8 dBi"},
			// MuziWorks lists no gain, and MakerHawk's is sold as 10 dBi, which a
			// whip this size can't reach. 2 to 3 dBi is realistic, so use the middle.
			{"MuziWorks 17 cm whip", "2.5", "2–3 dBi"},
			{"MakerHawk 17 cm whip", "2.5", "2–3 dBi"},
		}},
		{"Other types", []antennaOption{
			{"Fiberglass omni, 3 dBi", "3", ""}, {"Fiberglass omni, 5.8 dBi", "5.8", ""}, {"Fiberglass omni, 8 dBi", "8", ""},
			{"Fiberglass omni, other gain", "", ""}, {"Yagi", "", ""}, {"Panel or patch", "", ""}, {"Magnetic mount", "", ""},
			{"Stock antenna", "", ""}, {"Something else", "", ""}, {antennaUnsure, "", ""},
		}},
	}
)

func label(opts []option, value string) string {
	for _, o := range opts {
		if o.Value == value {
			return o.Label
		}
	}
	return ""
}

// knownGain is the gain to use for an antenna when nobody typed one.
func knownGain(name string) *float64 {
	for _, g := range antennas {
		for _, a := range g.Antennas {
			if a.Name == name && a.Gain != "" {
				f, _ := strconv.ParseFloat(a.Gain, 64)
				return &f
			}
		}
	}
	return nil
}

func formatNumber(f *float64) string {
	if f == nil {
		return ""
	}
	return strconv.FormatFloat(*f, 'f', -1, 64)
}

// detailsForm fills the edit form from what's recorded.
func detailsForm(r *Radio) url.Values {
	v := url.Values{"status": {"active"}, "why": {"correct"}, "has_links": {r.HasLinks}, "position": {r.PositionVisibility}}
	if b := r.Build; b != nil {
		for name, value := range map[string]string{
			"status": b.Status, "hardware": b.Hardware, "antenna": b.Antenna, "placement": b.Placement, "power": b.Power,
			"facing": b.Facing, "shade": b.Shade, "cable": b.Cable, "filter": b.Filter,
			"antenna_direction": b.AntennaDirection, "tx_power": b.TXPower,
			"gain": formatNumber(b.GainDBi), "height": formatNumber(b.HeightFt), "panel": formatNumber(b.PanelW),
			"battery": formatNumber(b.BatteryMAh), "tilt": formatNumber(b.TiltDeg), "lat": formatNumber(b.Lat), "lon": formatNumber(b.Lon),
		} {
			v.Set(name, value)
		}
	}
	return v
}

// parseDates reads the optional start and end of a link or membership.
func parseDates(v url.Values) (since, until *time.Time, ok bool) {
	for _, f := range []struct {
		name string
		to   **time.Time
	}{{"since", &since}, {"until", &until}} {
		if s := strings.TrimSpace(v.Get(f.name)); s != "" {
			d, err := time.Parse(time.DateOnly, s)
			if err != nil {
				return nil, nil, false
			}
			*f.to = &d
		}
	}
	return since, until, since == nil || until == nil || !until.Before(*since)
}

func dateValue(t *time.Time) string {
	if t == nil {
		return ""
	}
	return t.Format(time.DateOnly)
}

type details struct {
	build     Build
	changedOn *time.Time
	hasLinks  string
	position  string
}

// parseDetails checks a submitted edit form. Problems are written for the
// person filling it in.
func parseDetails(v url.Values, today time.Time) (d details, problems []string) {
	bad := func(format string, a ...any) { problems = append(problems, fmt.Sprintf(format, a...)) }
	text := func(name, what string) string {
		s := strings.TrimSpace(v.Get(name))
		if len([]rune(s)) > 200 {
			bad("%s is too long. Keep it under 200 characters.", what)
		}
		return s
	}
	choice := func(name, what, fallback string, opts []option) string {
		s := v.Get(name)
		if s == "" {
			return fallback
		}
		if !slices.ContainsFunc(opts, func(o option) bool { return o.Value == s }) {
			bad("Pick one of the choices for %s.", what)
		}
		return s
	}
	number := func(name, what string, lo, hi float64) *float64 {
		s := strings.ReplaceAll(strings.TrimSpace(v.Get(name)), ",", "")
		if s == "" {
			return nil
		}
		f, err := strconv.ParseFloat(s, 64)
		if err != nil || !(f >= lo && f <= hi) { // written this way round so NaN fails
			bad("%s should be a number from %s to %s.", what, formatNumber(&lo), formatNumber(&hi))
			return nil
		}
		return &f
	}

	b := &d.build
	b.Status = choice("status", "status", "active", statuses)
	b.Hardware = text("hardware", "Hardware")
	b.Antenna = text("antenna", "Antenna")
	b.GainDBi = number("gain", "Antenna gain", -20, 40)
	if strings.TrimSpace(v.Get("gain")) == "" {
		b.GainDBi = knownGain(b.Antenna)
	}
	b.HeightFt = number("height", "Height off the ground", 0, 2500)
	b.Placement = choice("placement", "where the antenna is", "", placements)
	b.Power = choice("power", "power", "", powers)
	if b.Power == "solar" {
		b.PanelW = number("panel", "Panel size", 0, 5000)
		b.TiltDeg = number("tilt", "Panel tilt", 0, 90)
		b.Facing = choice("facing", "which way the panel faces", "", facings)
		b.Shade = choice("shade", "winter shade", "", shades)
	}
	if b.Power == "solar" || b.Power == "battery" {
		b.BatteryMAh = number("battery", "Battery size", 0, 10_000_000)
	}
	b.Lat = number("lat", "Latitude", -90, 90)
	b.Lon = number("lon", "Longitude", -180, 180)
	if (strings.TrimSpace(v.Get("lat")) == "") != (strings.TrimSpace(v.Get("lon")) == "") {
		bad("Fill in both latitude and longitude, or leave both empty.")
	}
	b.Cable = text("cable", "Cable")
	b.Filter = text("filter", "Filter")
	b.AntennaDirection = text("antenna_direction", "Antenna direction")
	b.TXPower = text("tx_power", "Transmit power")
	d.hasLinks = choice("has_links", "non-RF links", "", linkChoices)
	d.position = choice("position", "what everyone else sees", "county", positions)

	if v.Get("why") == "changed" {
		b.Note = text("note", "What changed")
		if b.Note == "" {
			bad("Say briefly what changed, such as “Swapped the antenna”.")
		}
		day, err := time.Parse(time.DateOnly, v.Get("changed_on"))
		switch {
		case err != nil:
			bad("Fill in the date of the change.")
		case day.Format(time.DateOnly) > today.Format(time.DateOnly):
			bad("The date of the change can't be in the future.")
		default:
			d.changedOn = &day
		}
	}
	return d, problems
}
