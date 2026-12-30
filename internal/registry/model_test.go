package registry

import (
	"math"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestCounties(t *testing.T) {
	for want, at := range map[string][2]float64{
		"Allegheny": {40.4406, -79.9959}, "Westmoreland": {40.3015, -79.5389}, "Butler": {40.8612, -79.8953}, "": {39.9612, -82.9988},
	} {
		if got := countyAt(at[0], at[1]); got != want {
			t.Errorf("county at %v = %q, want %q", at, got, want)
		}
	}
}

func TestPublicPositionStaysWithinTwoMiles(t *testing.T) {
	for i := range 200 {
		lat, lon := 39.7+float64(i)*0.0131, -80.5+float64(i)*0.0077
		r := &Radio{AdvertLat: &lat, AdvertLon: &lon, PositionVisibility: "county"}
		if _, _, ok := r.PublicPosition(); ok {
			t.Fatal("county only still gives a position")
		}
		r.PositionVisibility = "rounded"
		plat, plon, _ := r.PublicPosition()
		miles := math.Hypot((plat-lat)*69.2, (plon-lon)*69.2*math.Cos(lat*math.Pi/180))
		if miles > 2 {
			t.Fatalf("%v, %v rounds to %.2f miles away", lat, lon, miles)
		}
	}
}

func TestClaimNameFits(t *testing.T) {
	for _, name := range []string{"", "Kabi T3S3", strings.Repeat("x", 31), strings.Repeat("🏠", 7) + "abc", "line\nbreak"} {
		got := claimName(name, "ABCDE")
		if len(got) > 31 || !strings.HasSuffix(got, "ABCDE") || strings.ContainsAny(got, "\n\ufffd") {
			t.Errorf("claimName(%q) = %q (%d bytes)", name, got, len(got))
		}
	}
}

func TestKnownAntennaFillsInGain(t *testing.T) {
	for _, c := range []struct{ antenna, typed, want string }{
		{"Alfa 915 outdoor", "", "5"}, {"MuziWorks 17 cm whip", "", "2.5"}, {"Alfa 915 outdoor", "4.5", "4.5"}, {"Yagi", "", ""},
	} {
		d, problems := parseDetails(url.Values{"antenna": {c.antenna}, "gain": {c.typed}}, time.Now())
		if got := formatNumber(d.build.GainDBi); got != c.want || problems != nil {
			t.Errorf("%s with %q typed: gain %q, want %q (%v)", c.antenna, c.typed, got, c.want, problems)
		}
	}
	// A saved name must always find its option again
	seen := map[string]bool{}
	for _, g := range antennas {
		for _, a := range g.Antennas {
			if seen[a.Name] {
				t.Errorf("%q is listed twice", a.Name)
			}
			seen[a.Name] = true
		}
	}
}
