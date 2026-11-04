package util

import "math"

// nullIslandRadius is in degrees (~11 km at the equator). Firmware without a
// GPS fix sometimes reports small non-zero values like 0.01311 instead of 0,0.
// The area around 0,0 is open ocean, so nothing real lives there.
const nullIslandRadius = 0.1

// IsNullIsland reports whether a position is at or near 0,0, which nodes send
// when they have no real location.
func IsNullIsland(lat, lon float64) bool {
	return math.Abs(lat) < nullIslandRadius && math.Abs(lon) < nullIslandRadius
}
