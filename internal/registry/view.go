package registry

import (
	"fmt"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/kabili207/mesh-mqtt-server/pkg/models"
)

type nav struct {
	User   *models.User // nil for visitors
	Active string
}

type nodeView struct {
	*Radio
	History []*Build
	Links   []*Link
	// Partners share a bridge with this node and agreed, as it did, to show it.
	Partners []*Radio
	Bridges  []*Member
	CanEdit  bool
	Admin    bool
	// Private shows what only the owner and admins may see.
	Private bool
	Saved   bool
}

type namedNode struct{ Key, Name string }

// publicLinks lists the nodes everyone may know this one is linked to. It
// doesn't tell cables and shared bridges apart.
func (v nodeView) publicLinks() []namedNode {
	var out []namedNode
	seen := map[string]bool{}
	add := func(key, name string) {
		if !seen[key] {
			seen[key] = true
			out = append(out, namedNode{key, nameOr(name, key)})
		}
	}
	for _, l := range v.Links {
		if l.Public() {
			add(l.OtherKey, l.OtherName)
		}
	}
	for _, p := range v.Partners {
		add(p.NodeKey, p.Name)
	}
	return out
}

type editView struct {
	*Radio
	Form        url.Values
	Problems    []string
	Links       []*Link
	Bridges     []*Member
	LinkProblem string
	Admin       bool
	Today       string
}

func plural(n int, what string) string {
	if n == 1 {
		return "1 " + what
	}
	return fmt.Sprintf("%d %ss", n, what)
}

func formatDay(t *time.Time) string {
	if t == nil {
		return "Date not known"
	}
	return t.Format("Jan 2, 2006")
}

func capitalize(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

func orUnknown(s string) string {
	if s == "" {
		return "Not filled in"
	}
	return s
}

func withUnit(f *float64, unit string) string {
	if f == nil {
		return ""
	}
	return formatNumber(f) + " " + unit
}

func antennaText(b *Build) string {
	if b.Antenna == "" || b.GainDBi == nil || strings.Contains(b.Antenna, formatNumber(b.GainDBi)+" dBi") {
		return b.Antenna
	}
	return b.Antenna + ", " + formatNumber(b.GainDBi) + " dBi"
}

func panelText(b *Build) string {
	var parts []string
	if b.Facing != "" {
		parts = append(parts, "faces "+label(facings, b.Facing))
	}
	if b.TiltDeg != nil {
		switch *b.TiltDeg {
		case 0:
			parts = append(parts, "flat")
		case 90:
			parts = append(parts, "upright")
		default:
			parts = append(parts, formatNumber(b.TiltDeg)+"° from flat")
		}
	}
	return capitalize(strings.Join(parts, ", "))
}

func roleText(r *Radio) string {
	switch r.Role {
	case "room":
		return "Room server"
	case "":
		return "Not heard yet"
	}
	return capitalize(r.Role)
}

func heardText(t *time.Time) string {
	if t == nil {
		return "not heard yet"
	}
	switch d := time.Since(*t); {
	case d < time.Hour:
		return "heard in the last hour"
	case d < 24*time.Hour:
		return "heard in the last day"
	case d < 14*24*time.Hour:
		return "last heard " + plural(int(d.Hours()/24), "day") + " ago"
	}
	return "last heard " + t.Format("Jan 2, 2006")
}

func summaryLine(r *Radio) string {
	parts := []string{roleText(r)}
	if r.Build != nil {
		if p := label(powers, r.Build.Power); p != "" && r.Build.Power != "unsure" {
			parts = append(parts, p)
		}
		if p := label(placements, r.Build.Placement); p != "" {
			parts = append(parts, p)
		}
	}
	return strings.Join(parts, " · ")
}

// claimName fits a claim code onto the node's name. MeshCore keeps names to
// 31 bytes.
func claimName(name, code string) string {
	name = strings.TrimSpace(strings.Map(func(r rune) rune {
		if r < ' ' {
			return -1
		}
		return r
	}, name))
	for len(name)+1+len(code) > 31 {
		_, size := utf8.DecodeLastRuneInString(name)
		name = name[:len(name)-size]
	}
	return strings.TrimSpace(strings.TrimSpace(name) + " " + code)
}

func doneCount(rs []*Radio) (done int) {
	for _, r := range rs {
		if len(r.Build.Missing()) == 0 {
			done++
		}
	}
	return done
}
